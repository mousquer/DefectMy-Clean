import os
import re
from copy import deepcopy
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

from dojo.settings.settings import *  # noqa: F403

INSTALLED_APPS = (*INSTALLED_APPS, "zenvi")  # noqa: F405
MIDDLEWARE = list(MIDDLEWARE)  # noqa: F405
ZENVI_AUTH_MODE = os.environ.get("ZENVI_AUTH_MODE", "local").strip().lower()
if ZENVI_AUTH_MODE not in {"local", "okta"}:
    raise ImproperlyConfigured("ZENVI_AUTH_MODE precisa ser local ou okta.")
ZENVI_OKTA_ISSUER = os.environ.get("ZENVI_OKTA_ISSUER", "").strip()
ZENVI_OKTA_CLIENT_ID = os.environ.get("ZENVI_OKTA_CLIENT_ID", "").strip()
ZENVI_OKTA_CLIENT_SECRET = os.environ.get("ZENVI_OKTA_CLIENT_SECRET", "")
if ZENVI_AUTH_MODE == "okta":
    CLASSIC_AUTH_ENABLED = False
    REQUIRE_PASSWORD_ON_USER = False
    FORGOT_PASSWORD = False
    FORGOT_USERNAME = False
    API_TOKENS_ENABLED = False
    API_TOKEN_AUTH_ENDPOINT_ENABLED = False
    REST_FRAMEWORK = {  # noqa: F405
        **REST_FRAMEWORK,  # noqa: F405
        "DEFAULT_AUTHENTICATION_CLASSES": ("rest_framework.authentication.SessionAuthentication",),
    }
    AUTHENTICATION_BACKENDS = ("zenvi.login_views.OktaSessionBackend",)
    index = MIDDLEWARE.index("dojo.middleware.LoginRequiredMiddleware")
    MIDDLEWARE[index] = "zenvi.login_views.CompanyLoginRequiredMiddleware"
MIDDLEWARE.insert(
    MIDDLEWARE.index("django.contrib.auth.middleware.AuthenticationMiddleware") + 1,
    "zenvi.access.CompanyAccessMiddleware",
)
ROOT_URLCONF = "zenvi.platform_urls"
LOGIN_URL = "/login"
ZENVI_APP_NAME = os.environ.get("ZENVI_APP_NAME", "DefectMy").strip() or "DefectMy"
ZENVI_URL_PREFIX = os.environ.get("ZENVI_URL_PREFIX", "painel").strip()
if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", ZENVI_URL_PREFIX):
    raise ImproperlyConfigured("ZENVI_URL_PREFIX deve ser um segmento de URL com letras minúsculas, números ou hífens.")
LOGIN_REDIRECT_URL = f"/{ZENVI_URL_PREFIX}/"
TIME_ZONE = os.environ.get("ZENVI_TIME_ZONE", "America/Sao_Paulo")
TEMPLATES = deepcopy(TEMPLATES)  # noqa: F405
TEMPLATES[0]["DIRS"].insert(0, Path(__file__).parent / "overrides")
TEMPLATES[0]["OPTIONS"]["context_processors"].append("zenvi.context_processors.branding")
OS_MESSAGE_ENABLED = False
ZENVI_ALERTS_ENABLED = os.environ.get("ZENVI_ALERTS_ENABLED", "").lower() in {"true", "1", "yes"}
ZENVI_ALERT_FROM = os.environ.get("ZENVI_ALERT_FROM", "")
ZENVI_SMTP_CONFIGURED = os.environ.get("DD_EMAIL_URL", "").startswith(
    ("smtp://", "smtps://", "smtp+tls://", "smtp+ssl://"),
)
ZENVI_HOST_MONITORING = os.environ.get("ZENVI_HOST_MONITORING") == "true"
if ZENVI_HOST_MONITORING:
    CELERY_BEAT_SCHEDULER = "zenvi.host_scheduler:HostBeatScheduler"

CELERY_BEAT_SCHEDULE = {  # noqa: F405
    **CELERY_BEAT_SCHEDULE,  # noqa: F405
    "zenvi-sla-alerts": {"task": "zenvi.tasks.send_sla_alerts", "schedule": 600.0, "options": {"expires": 590}},
    "zenvi-cve-catalog": {"task": "zenvi.tasks.refresh_cves", "schedule": 21600.0, "options": {"expires": 21000}},
    "zenvi-gitlab-batches": {"task": "zenvi.tasks.advance_gitlab_sync", "schedule": 12.0, "options": {"expires": 20}},
    "zenvi-repository-security": {"task": "zenvi.tasks.refresh_repository_security", "schedule": 300.0, "options": {"expires": 295}},
    "zenvi-repository-inventory": {"task": "zenvi.tasks.refresh_repository_evidence", "schedule": 300.0, "options": {"expires": 295}},
}
