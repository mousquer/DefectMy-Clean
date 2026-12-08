import re
from urllib.parse import parse_qs, urlsplit

import requests
from django.core.exceptions import ValidationError

from .providers import IntegrationError, secret


def validate_webhook(value):
    try:
        url = urlsplit(value)
        query = parse_qs(url.query, max_num_fields=4)
        valid = (
            url.scheme == "https"
            and url.hostname == "chat.googleapis.com"
            and url.port in {None, 443}
            and not (url.username or url.password or url.fragment)
            and re.fullmatch(r"/v1/spaces/[A-Za-z0-9_-]+/messages", url.path)
            and set(query) == {"key", "token"}
            and all(len(values) == 1 and values[0].strip() for values in query.values())
        )
    except ValueError:
        valid = False
    if not valid:
        raise ValidationError("Cole a URL do webhook do Google Chat, com a chave e o token do espaço.")


def post_notice(connection, subject, message):
    from .alert_models import AlertDelivery

    status = AlertDelivery.Status
    try:
        url = secret(connection, "WEBHOOK_URL")
        validate_webhook(url)
    except (IntegrationError, ValidationError):
        return status.FAILED, "Webhook do Google Chat ausente ou inválido."
    # Keep text from imported findings from becoming Chat mentions or links with custom labels.
    text = f"{subject}\n\n{message}".translate(str.maketrans("<>", "‹›"))
    try:
        with requests.post(
            url, json={"text": text}, timeout=(5, 15), allow_redirects=False, stream=True,
        ) as response:
            if 200 <= response.status_code < 300:
                return status.SENT, ""
            state = status.FAILED if response.status_code < 500 else status.UNKNOWN
            return state, f"Google Chat retornou HTTP {response.status_code}."
    except requests.RequestException:
        return status.UNKNOWN, "O Google Chat não confirmou a aceitação."
