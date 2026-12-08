from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError, transaction

from zenvi.access import role_of
from zenvi.identity_models import OktaIdentity


class Command(BaseCommand):
    help = "Vincula uma conta existente do painel ao sub do usuário no Okta configurado."

    def add_arguments(self, parser):
        parser.add_argument("--username", required=True)
        parser.add_argument("--subject", required=True)

    @transaction.atomic
    def handle(self, **options):
        issuer = settings.ZENVI_OKTA_ISSUER
        subject = options["subject"].strip()
        user = get_user_model().objects.select_for_update().filter(username=options["username"]).first()
        if user is None or not role_of(user):
            raise CommandError("Informe um usuário ativo com perfil no painel.")
        existing = OktaIdentity.objects.filter(user=user).first()
        if existing:
            if existing.issuer == issuer and existing.subject == subject:
                self.stdout.write("Identidade já vinculada.")
                return
            raise CommandError("Já existe outra identidade vinculada a este usuário.")
        identity = OktaIdentity(user=user, issuer=issuer, subject=subject)
        try:
            identity.full_clean()
            identity.save()
        except (ValidationError, IntegrityError) as exc:
            raise CommandError("Issuer ou sub inválido, ou identidade já vinculada.") from exc
        self.stdout.write("Identidade Okta vinculada.")
