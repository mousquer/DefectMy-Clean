from uuid import uuid4

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import IntegrityError, transaction

from .models import Membership, OktaIdentity, Squad


def _token_text(claims, key, limit):
    value = claims.get(key)
    return value.strip()[:limit] if isinstance(value, str) else ""


def _create_identity(issuer, claims):
    email = _token_text(claims, "email", 254) if claims.get("email_verified") is True else ""
    if email:
        try:
            validate_email(email)
        except ValidationError:
            email = ""
    with transaction.atomic():
        user = get_user_model().objects.create_user(
            username=f"okta-{uuid4().hex}", email=email, password=None,
            first_name=_token_text(claims, "given_name", 150) or _token_text(claims, "name", 150),
            last_name=_token_text(claims, "family_name", 150),
        )
        Membership.objects.create(user=user, role=Membership.Role.DEV)
        return OktaIdentity.objects.create(user=user, issuer=issuer, subject=claims["sub"], managed_by_okta=True)


@transaction.atomic
def resolve_okta_identity(issuer, claims):
    identities = OktaIdentity.objects.filter(issuer=issuer, subject=claims["sub"]).select_related("user")
    identity = identities.select_for_update(of=("self",)).first()
    if identity and not identity.managed_by_okta:
        return identity if identity.user.is_active else None

    groups = claims.get("groups")
    names = {name for name in groups if isinstance(name, str) and 1 <= len(name) <= 255} if isinstance(groups, list) else set()
    squad_ids = list(Squad.objects.filter(okta_group__in=names).values_list("pk", flat=True)) if names else []
    if identity is None:
        if not squad_ids:
            return None
        try:
            identity = _create_identity(issuer, claims)
        except IntegrityError:
            identity = identities.select_for_update(of=("self",)).first()
            if identity is None:
                raise
    if not identity.user.is_active:
        return None
    if not identity.managed_by_okta:
        return identity

    membership = Membership.objects.filter(user=identity.user, role=Membership.Role.DEV).first()
    if membership is None or identity.user.is_superuser:
        return None
    membership.squads.set(squad_ids)
    return identity if squad_ids else None
