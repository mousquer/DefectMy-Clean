from urllib.parse import urlsplit

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models


def validate_okta_issuer(value):
    try:
        parsed = urlsplit(value)
        valid = (
            parsed.scheme == "https" and parsed.hostname and parsed.username is None
            and parsed.password is None and not parsed.query and not parsed.fragment
            and parsed.port in (None, 443) and not value.endswith("/")
        )
    except ValueError:
        valid = False
    if not valid:
        raise ValidationError("Informe o issuer HTTPS do Okta, sem barra final.")


class OktaIdentity(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="zenvi_okta")
    issuer = models.URLField(max_length=255, validators=[validate_okta_issuer])
    subject = models.CharField(
        "Identificador do usuário (sub)", max_length=255,
        help_text="Use o sub emitido pelo Okta para a integração OIDC.",
    )

    managed_by_okta = models.BooleanField("Provisionada pelo grupo Okta", default=False)

    class Meta:
        verbose_name = "identidade Okta"
        verbose_name_plural = "identidades Okta"
        constraints = [
            models.UniqueConstraint(fields=("issuer", "subject"), name="zenvi_okta_identity_subject"),
        ]

    def __str__(self):
        return self.user.get_username()


class LoginBranding(models.Model):
    id = models.PositiveSmallIntegerField(primary_key=True, default=1, editable=False)
    logo = models.BinaryField(default=bytes, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "aparência do login"
        verbose_name_plural = "aparência do login"
        constraints = [
            models.CheckConstraint(condition=models.Q(id=1), name="zenvi_login_branding_singleton"),
        ]

    def __str__(self):
        return "Logo da tela de login"
