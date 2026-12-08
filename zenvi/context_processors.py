from django.conf import settings


def branding(request):
    return {"security_app_name": settings.ZENVI_APP_NAME}
