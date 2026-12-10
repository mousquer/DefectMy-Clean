from django.core.management.base import BaseCommand, CommandError

from zenvi.cve_catalog import refresh_catalog
from zenvi.providers import IntegrationError


class Command(BaseCommand):
    help = "Atualiza o catálogo local com as CVEs modificadas pela NVD na última semana."

    def handle(self, *args, **options):
        try:
            count = refresh_catalog()
        except (IntegrationError, ValueError, KeyError, TypeError) as exc:
            raise CommandError("Não foi possível atualizar o catálogo da NVD.") from exc
        self.stdout.write(f"{count} registros da NVD processados.")
