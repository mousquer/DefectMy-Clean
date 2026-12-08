from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from zenvi.integration_sync import run_sync
from zenvi.providers import IntegrationError


class Command(BaseCommand):
    help = "Sincroniza metadados, relatórios existentes e vínculos externos do painel."

    def add_arguments(self, parser):
        parser.add_argument("--actor", required=True, help="Usuário Super Admin que registra importações.")
        parser.add_argument("--connection", help="Nome de uma conexão específica.")

    def handle(self, *args, **options):
        user = get_user_model().objects.filter(
            username=options["actor"], is_active=True, is_superuser=True,
        ).first()
        if not user:
            raise CommandError("Informe um Super Admin ativo em --actor.")
        try:
            results = run_sync(user, name=options["connection"])
        except IntegrationError as exc:
            raise CommandError(str(exc)) from exc
        if not results:
            raise CommandError("Nenhuma conexão de sincronização ativa encontrada.")
        for name, errors in results.items():
            for error in errors:
                self.stderr.write(f"{name} · {error}")
            if not errors:
                self.stdout.write(f"{name} · Sincronizado")
        if any(results.values()):
            raise CommandError("Há integrações com falhas. Consulte a administração do painel.")
