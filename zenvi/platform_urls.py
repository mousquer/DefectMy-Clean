from django.conf import settings
from django.http import HttpResponseForbidden, HttpResponsePermanentRedirect
from django.shortcuts import render
from django.urls import include, path, re_path, reverse
from django.views.generic import RedirectView

from dojo.urls import handler400, handler500, urlpatterns as dojo_urls  # noqa: F401

from .admin import site
from .login_views import company_login, login_logo, okta_callback, okta_start

def handler403(request, exception):
    if getattr(request, "zenvi_preview", None):
        return render(request, "zenvi/preview_denied.html", status=403)
    return HttpResponseForbidden("Acesso restrito a usuários autorizados.")


def legacy_zenvi_url(request, tail=None):
    destination = reverse("zenvi:dashboard").rstrip("/") + (tail or "/")
    if query := request.META.get("QUERY_STRING"):
        destination += "?" + query
    return HttpResponsePermanentRedirect(destination, preserve_request=True)


urlpatterns = [
    path("", RedirectView.as_view(pattern_name="zenvi:dashboard"), name="zenvi-home"),
    path("login", company_login, name="zenvi-login"),
    path("login/logo", login_logo, name="zenvi-login-logo"),
    path("login/okta", okta_start, name="zenvi-okta-start"),
    path("login/okta/callback", okta_callback, name="zenvi-okta-callback"),
    path(settings.ZENVI_URL_PREFIX, RedirectView.as_view(pattern_name="zenvi:dashboard"), name="zenvi-canonical"),
    path(f"{settings.ZENVI_URL_PREFIX}/config/", site.urls),
    path(f"{settings.ZENVI_URL_PREFIX}/", include("zenvi.urls")),
    *(
        [re_path(r"^zenvi(?P<tail>/.*)?$", legacy_zenvi_url, name="zenvi-legacy")]
        if settings.ZENVI_URL_PREFIX != "zenvi" else []
    ),
    path("calendar", RedirectView.as_view(pattern_name="zenvi:calendar")),
    path("calendar/engagements", RedirectView.as_view(pattern_name="zenvi:calendar")),
    path("engagement", RedirectView.as_view(url=f"{settings.LOGIN_REDIRECT_URL}avaliacoes/?status=ativa")),
    path("engagement/active", RedirectView.as_view(url=f"{settings.LOGIN_REDIRECT_URL}avaliacoes/?status=ativa")),
    path("engagement/all", RedirectView.as_view(pattern_name="zenvi:assessments")),
    path("engagements_all", RedirectView.as_view(pattern_name="zenvi:assessments")),
    *dojo_urls,
]
