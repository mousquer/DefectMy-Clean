import base64
import hashlib
import json
from secrets import compare_digest
from urllib.parse import urlencode, urlsplit

import jwt
import requests
from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.urls import reverse

from .identity_models import validate_okta_issuer

SESSION_IDENTITY_KEY = "zenvi.okta.identity"
SESSION_TRANSACTION_KEY = "zenvi.okta.transaction"


class OktaError(Exception):
    pass


def same_secret(expected, actual):
    return isinstance(expected, str) and isinstance(actual, str) and compare_digest(expected.encode(), actual.encode())


def callback_url():
    return settings.SITE_URL.rstrip("/") + reverse("zenvi-okta-callback")


def fetch_json(url, method="GET", **kwargs):
    try:
        with requests.request(
            method, url, allow_redirects=False, timeout=(5, 10), stream=True,
            headers={"Accept": "application/json"}, **kwargs,
        ) as response:
            if not 200 <= response.status_code < 300:
                raise OktaError(f"Okta respondeu HTTP {response.status_code}.")
            data = bytearray()
            for chunk in response.iter_content(65536):
                data.extend(chunk)
                if len(data) > 1024 * 1024:
                    raise OktaError("Resposta do Okta acima do limite.")
            result = json.loads(data)
    except (requests.RequestException, ValueError, UnicodeError) as exc:
        raise OktaError("Resposta inválida ou conexão indisponível no Okta.") from exc
    if not isinstance(result, dict):
        raise OktaError("Formato inesperado na resposta do Okta.")
    return result


def issuer_config():
    issuer = settings.ZENVI_OKTA_ISSUER
    try:
        validate_okta_issuer(issuer)
    except ValidationError as exc:
        raise OktaError("Issuer do Okta ausente ou inválido.") from exc
    site = urlsplit(settings.SITE_URL)
    if not settings.ZENVI_OKTA_CLIENT_ID or not settings.ZENVI_OKTA_CLIENT_SECRET or site.scheme != "https":
        raise OktaError("Configuração do aplicativo Okta incompleta ou URL de retorno sem HTTPS.")
    suffix = hashlib.sha256(issuer.encode()).hexdigest()
    key = f"zenvi:oidc:metadata:{suffix}"
    metadata = cache.get(key)
    if metadata is None:
        metadata = fetch_json(f"{issuer}/.well-known/openid-configuration")
        if metadata.get("issuer") != issuer:
            raise OktaError("Issuer divergente nos metadados do Okta.")
        trusted = urlsplit(issuer)
        for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            uri = metadata.get(name)
            if not isinstance(uri, str):
                raise OktaError("Endpoint ausente nos metadados do Okta.")
            endpoint = urlsplit(uri)
            if (
                endpoint.scheme != trusted.scheme or endpoint.netloc != trusted.netloc
                or not endpoint.path or endpoint.query or endpoint.fragment
            ):
                raise OktaError("Endpoint fora da origem configurada no Okta.")
        cache.set(key, metadata, timeout=900)
    return metadata


def authorize_url(transaction, *, include_groups=False):
    metadata = issuer_config()
    digest = hashlib.sha256(transaction["verifier"].encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    query = urlencode({
        "client_id": settings.ZENVI_OKTA_CLIENT_ID,
        "response_type": "code",
        "response_mode": "query",
        "scope": "openid profile email groups" if include_groups else "openid",
        "redirect_uri": callback_url(),
        "state": transaction["state"],
        "nonce": transaction["nonce"],
        "code_challenge_method": "S256",
        "code_challenge": challenge,
    })
    return f"{metadata['authorization_endpoint']}?{query}"


def signing_key(uri, kid):
    cache_key = "zenvi:oidc:jwks:" + hashlib.sha256(uri.encode()).hexdigest()
    cached = cache.get(cache_key)
    keys = cached if cached is not None else fetch_json(uri)
    for attempt in range(2 if cached is not None else 1):
        matches = [
            key for key in keys.get("keys", [])
            if isinstance(key, dict) and key.get("kid") == kid and key.get("kty") == "RSA"
            and key.get("use", "sig") == "sig" and key.get("alg", "RS256") == "RS256"
        ]
        if len(matches) == 1:
            if cached is None or attempt:
                cache.set(cache_key, keys, timeout=900)
            return jwt.PyJWK.from_dict(matches[0], algorithm="RS256").key
        if cached is not None and attempt == 0:
            keys = fetch_json(uri)
    raise OktaError("Chave de assinatura do Okta não encontrada.")


def verify_token(token, metadata, nonce):
    if not isinstance(token, str) or len(token) > 16384:
        raise OktaError("ID token do Okta ausente ou inválido.")
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise OktaError("Assinatura inesperada no ID token.")
        claims = jwt.decode(
            token, signing_key(metadata["jwks_uri"], header["kid"]), algorithms=["RS256"],
            audience=settings.ZENVI_OKTA_CLIENT_ID, issuer=settings.ZENVI_OKTA_ISSUER,
            options={"require": ["sub", "iss", "aud", "exp", "iat", "nonce"]}, leeway=30,
        )
        if not same_secret(nonce, claims["nonce"]):
            raise OktaError("Nonce divergente no ID token.")
        audience = claims["aud"]
        if ("azp" in claims or isinstance(audience, list) and len(audience) > 1) and (
            claims.get("azp") != settings.ZENVI_OKTA_CLIENT_ID
        ):
            raise OktaError("Cliente não autorizado no ID token.")
        if not claims["sub"] or len(claims["sub"]) > 255:
            raise OktaError("Identidade ausente ou inválida no ID token.")
    except (jwt.PyJWTError, ValueError, TypeError, KeyError) as exc:
        raise OktaError("Não foi possível validar o ID token do Okta.") from exc
    return claims


def exchange_code(code, transaction):
    metadata = issuer_config()
    tokens = fetch_json(
        metadata["token_endpoint"], method="POST",
        auth=(settings.ZENVI_OKTA_CLIENT_ID, settings.ZENVI_OKTA_CLIENT_SECRET),
        data={
            "grant_type": "authorization_code", "code": code, "redirect_uri": callback_url(),
            "code_verifier": transaction["verifier"],
        },
    )
    return verify_token(tokens.get("id_token"), metadata, transaction["nonce"])
