from django.core.management.base import BaseCommand, CommandError

from zenvi.repository_refresh import refresh_repository_inventory


class Command(BaseCommand):
    help = "Atualiza versões e endpoints dos repositórios já descobertos."

    def add_arguments(self, parser):
        parser.add_argument("--limit", default=30, type=int, help="Quantidade máxima de repositórios a consultar.")

    def handle(self, *args, **options):
        limit = options["limit"]
        if not 1 <= limit <= 600:
            raise CommandError("Use um limite entre 1 e 600.")
        count = refresh_repository_inventory(limit=limit)
        self.stdout.write(f"{count} repositório(s) atualizado(s).")
