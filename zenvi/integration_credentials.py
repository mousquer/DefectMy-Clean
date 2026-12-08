import json
import os

from django.conf import settings

from dojo.utils import dojo_crypto_encrypt, prepare_for_view

from .models import ConnectionCredential


CREDENTIAL_FIELDS = {
    "gitlab": {"credential_token": "TOKEN"},
    "github": {"credential_token": "TOKEN"},
    "openasm": {"credential_token": "API_KEY"},
    "movidesk": {"credential_token": "TOKEN"},
    "tenable": {"credential_id": "ACCESS_KEY", "credential_secret": "SECRET_KEY"},
    "vanta": {"credential_id": "CLIENT_ID", "credential_secret": "CLIENT_SECRET"},
    "claude": {"credential_token": "API_KEY"},
    "gemini": {"credential_token": "API_KEY"},
    "datadog": {"credential_id": "API_KEY", "credential_secret": "APPLICATION_KEY"},
    "aws": {"credential_id": "ACCESS_KEY", "credential_secret": "SECRET_KEY", "credential_session": "SESSION_TOKEN"},
    "googlechat": {"credential_token": "WEBHOOK_URL"},
}


def encryption_configured():
    key = getattr(settings, "DB_KEY", "")
    return isinstance(key, str) and len(key.encode("utf-8")) == 32


def write_credentials(connection, values):
    ConnectionCredential.objects.update_or_create(
        connection=connection,
        defaults={"encrypted_values": dojo_crypto_encrypt(json.dumps(values))},
    )


def read_credentials(connection):
    stored = getattr(connection, "web_credentials", None) if connection.pk else None
    if stored is None:
        return None
    values = json.loads(prepare_for_view(stored.encrypted_values))
    if not isinstance(values, dict):
        raise ValueError("Credencial inválida.")
    return values


def configured_credentials(connection):
    saved = read_credentials(connection)
    if saved is not None:
        return saved
    if not connection.secret_name:
        return {}
    return {
        key: value
        for key in CREDENTIAL_FIELDS.get(connection.provider, {}).values()
        if (value := os.environ.get(f"{connection.secret_name}_{key}"))
    }


def masked_credential(value):
    return f"•••••{value[-5:]}" if len(value) > 5 else "•••••"
