import logging
from datetime import timedelta
from secrets import token_urlsafe
from time import time

from django.conf import settings
from django.contrib.auth import login
from django.contrib.auth.backends import ModelBackend
from django.contrib.auth.forms import AuthenticationForm
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods

from dojo.decorators import dojo_ratelimit
from dojo.middleware import LoginRequiredMiddleware
from dojo.user.ui.views import DojoLoginView, login_password_ratelimit_key

from .access import role_of
from .identity_models import LoginBranding
from .models import Squad
from .okta import (
    SESSION_IDENTITY_KEY,
    SESSION_TRANSACTION_KEY,
    OktaError,
    authorize_url,
    exchange_code,
    same_secret,
)

from .provisioning import resolve_okta_identity

logger = logging.getLogger(__name__)


class OktaSessionBackend(ModelBackend):
    """Load already verified users from Django sessions and reject password authentication."""

    def authenticate(self, request, **credentials):
        return None


class CompanyLoginRequiredMiddleware(LoginRequiredMiddleware):
    def __call__(self, request):
        if settings.ZENVI_AUTH_MODE == "okta" and request.user.is_authenticated and getattr(
            getattr(request.user, "usercontactinfo", None), "force_password_reset", False,
        ):
            return self.get_response(request)
        return super().__call__(request)


def branding_context():
    branding = LoginBranding.objects.filter(pk=1).first()
    return {"logo_version": int(branding.updated_at.timestamp() * 1000) if branding and branding.logo else None}


class PasswordLoginView(DojoLoginView):
    template_name = "zenvi/login.html"

    def get_context_data(self, **kwargs):
        return {**super().get_context_data(**kwargs), **branding_context()}


@dojo_ratelimit(key="post:username")
@dojo_ratelimit(key=login_password_ratelimit_key)
def password_login(request):
    return PasswordLoginView.as_view(authentication_form=AuthenticationForm)(request)


def next_path(value):
    if value and value.startswith("/") and url_has_allowed_host_and_scheme(value, allowed_hosts=set()):
        return value
    return settings.LOGIN_REDIRECT_URL


def signin_page(request, *, error="", status=200):
    return render(request, "zenvi/login.html", {
        **branding_context(), "okta_only": True, "error": error, "next": next_path(request.GET.get("next")),
    }, status=status)


@never_cache
@require_http_methods(["GET", "POST"])
def company_login(request):
    if settings.ZENVI_AUTH_MODE != "okta":
        return password_login(request)
    if request.method == "POST":
        return signin_page(request, error="Acesse com sua conta corporativa pelo Okta.", status=405)
    if role_of(request.user):
        return redirect(next_path(request.GET.get("next")))
    return signin_page(request)


@never_cache
@require_GET
@dojo_ratelimit(key="ip")
def okta_start(request):
    if settings.ZENVI_AUTH_MODE != "okta":
        raise Http404
    if role_of(request.user):
        return redirect(next_path(request.GET.get("next")))
    transaction = {
        "state": token_urlsafe(32), "nonce": token_urlsafe(32), "verifier": token_urlsafe(48),
        "next": next_path(request.GET.get("next")), "started_at": int(time()),
    }
    try:
        destination = authorize_url(transaction, include_groups=Squad.objects.exclude(okta_group="").exists())
    except OktaError as exc:
        logger.warning("Início de login Okta indisponível: %s", exc)
        return signin_page(request, error="O login corporativo está indisponível no momento.", status=503)
    request.session[SESSION_TRANSACTION_KEY] = transaction
    return redirect(destination)


@never_cache
@require_GET
@dojo_ratelimit(key="ip")
def okta_callback(request):
    if settings.ZENVI_AUTH_MODE != "okta":
        raise Http404
    transaction = request.session.pop(SESSION_TRANSACTION_KEY, None)
    code = request.GET.get("code", "")
    if (
        not isinstance(transaction, dict) or not same_secret(transaction.get("state"), request.GET.get("state"))
        or not 0 <= int(time()) - transaction["started_at"] <= 600
        or not code or len(code) > 4096 or request.GET.get("error")
    ):
        return signin_page(request, error="A autenticação expirou ou foi interrompida. Tente novamente.", status=400)
    try:
        claims = exchange_code(code, transaction)
    except OktaError as exc:
        logger.warning("Retorno do login Okta recusado: %s", exc)
        return signin_page(request, error="Não foi possível validar o login corporativo. Tente novamente.", status=400)
    identity = resolve_okta_identity(settings.ZENVI_OKTA_ISSUER, claims)
    if identity is None or not role_of(identity.user):
        return signin_page(request, error="Esta conta Okta ainda não tem acesso ao painel.", status=403)
    login(request, identity.user, backend=settings.AUTHENTICATION_BACKENDS[0])
    request.session[SESSION_IDENTITY_KEY] = identity.pk
    if identity.managed_by_okta:
        request.session.set_expiry(timezone.now() + timedelta(hours=1))
    return redirect(transaction["next"])


@require_GET
def login_logo(request):
    branding = LoginBranding.objects.filter(pk=1).first()
    if not branding or not branding.logo:
        raise Http404
    return HttpResponse(bytes(branding.logo), content_type="image/png", headers={
        "Cache-Control": "public, max-age=300", "X-Content-Type-Options": "nosniff",
    })
