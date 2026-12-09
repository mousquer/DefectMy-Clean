from django.conf import settings
from django.contrib.auth import logout
from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.http import HttpResponseForbidden
from django.shortcuts import redirect
from django.utils.cache import add_never_cache_headers

from .models import Asset, Membership
from .identity_models import OktaIdentity
from .okta import SESSION_IDENTITY_KEY

Role = Membership.Role
PREVIEW_SESSION_KEY = "zenvi_view_as"
PREVIEW_CONTROL_ROUTES = {"view_as", "view_as_stop"}
NATIVE_ACCOUNT_ROUTES = {"login", "logout", "change_password", "view_profile",
                         "confirm_email_change", "password_reset", "password_reset_done",
                         "password_reset_confirm", "password_reset_complete"}
PUBLIC_NATIVE_ROUTES = NATIVE_ACCOUNT_ROUTES - {"view_profile", "change_password", "logout"}
PUBLIC_LOGIN = {
    "zenvi-login", "zenvi-login-logo", "zenvi-okta-start", "zenvi-okta-callback",
}


def role_of(user):
    if not user.is_authenticated or not user.is_active:
        return None
    if user.is_superuser:
        return "owner"
    membership = getattr(user, "membership", None)
    return membership.role if membership else None


def can_configure(user):
    return role_of(user) in {"owner", Role.ADMIN}


def can_open_findings(user):
    return role_of(user) in {"owner", Role.ADMIN, Role.LEAD, Role.DEV, Role.SRE}


def require_configuration(user):
    if not can_configure(user):
        raise PermissionDenied


def scoped_assets(user, *, include_inactive=False):
    assets = Asset.objects.select_related("product", "squad")
    if not include_inactive:
        assets = assets.filter(inventory_excluded=False, legacy_since__isnull=True)
    role = role_of(user)
    if role in {"owner", Role.ADMIN, Role.MANAGER, Role.SRE}:
        return assets
    if role not in {Role.LEAD, Role.DEV}:
        return assets.none()
    membership = user.membership
    scope = Q(squad__in=membership.squads.all())
    if role == Role.DEV:
        scope |= Q(id__in=membership.assets.values("id"))
        for entry in membership.gitlab_group_prefixes.splitlines():
            connection, delimiter, prefix = entry.strip().partition(":")
            prefix = prefix.strip().strip("/")
            if delimiter and connection.strip() and prefix:
                scope |= Q(connection__name=connection.strip()) & (
                    Q(gitlab_path__startswith=f"{prefix}/") | Q(github_path__istartswith=f"{prefix}/")
                )
    return assets.filter(scope, kind=Asset.Kind.REPOSITORY, discoverable=True)


class CompanyAccessMiddleware:
    """Require an active company account even on upstream API and legacy routes."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if settings.ZENVI_AUTH_MODE == "okta" and request.user.is_authenticated:
            identity = request.session.get(SESSION_IDENTITY_KEY)
            if not identity or not OktaIdentity.objects.filter(
                pk=identity, user_id=request.user.pk, issuer=settings.ZENVI_OKTA_ISSUER,
            ).exists():
                logout(request)
        authenticated_user = request.user
        try:
            response = self.get_response(request)
            if getattr(request, "zenvi_preview", None):
                add_never_cache_headers(response)
            return response
        finally:
            request.user = authenticated_user

    def process_view(self, request, view, view_args, view_kwargs):
        route = request.resolver_match
        if not route.namespace and route.url_name in PUBLIC_LOGIN:
            return None
        if settings.ZENVI_AUTH_MODE == "okta" and (
            route.url_name == "login" or route.url_name in PUBLIC_NATIVE_ROUTES | {"change_password", "forgot_username"}
        ):
            return HttpResponseForbidden("Use o login corporativo pelo Okta.")
        if not route.namespace and route.url_name in {"zenvi-home", "zenvi-canonical", "zenvi-legacy"}:
            return None
        if route.namespace == "zenvi" and route.url_name in PREVIEW_CONTROL_ROUTES:
            if role_of(request.user) != "owner":
                raise PermissionDenied
            return None
        preview_id = request.session.get(PREVIEW_SESSION_KEY)
        if preview_id and role_of(request.user) == "owner":
            membership = Membership.objects.select_related("user").filter(
                pk=preview_id, user__is_active=True, user__is_superuser=False,
            ).first()
            if membership is None:
                request.session.pop(PREVIEW_SESSION_KEY, None)
                return redirect("zenvi:dashboard")
            request.zenvi_preview = membership
            request.user = membership.user
            if route.namespace not in {"zenvi", "zenvi_admin"}:
                raise PermissionDenied
            read_only_search = route.namespace == "zenvi" and route.url_name == "code_search" and request.method == "POST"
            if request.method not in {"GET", "HEAD"} and not read_only_search:
                raise PermissionDenied
        role = role_of(request.user)
        if role == "owner":
            return None
        if not route.namespace and route.url_name in PUBLIC_NATIVE_ROUTES:
            return None
        if not request.user.is_authenticated:
            return redirect_to_login(request.get_full_path(), settings.LOGIN_URL)
        if not route.namespace and route.url_name in NATIVE_ACCOUNT_ROUTES:
            return None
        if settings.ZENVI_AUTH_MODE == "local" and getattr(
            getattr(request.user, "usercontactinfo", None), "force_password_reset", False,
        ):
            return redirect("change_password")
        if route.namespace == "zenvi_admin" and can_configure(request.user):
            return None
        if route.namespace == "zenvi" and role:
            return None
        return HttpResponseForbidden("Acesso restrito a usuários autorizados.")
