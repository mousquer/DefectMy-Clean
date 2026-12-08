from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from zenvi.alert_models import AlertRule
from zenvi.alerts import preview_notices, run_alerts


class Command(BaseCommand):
    help = "Prévia ou envio de avisos de SLA e CVEs críticos."

    def add_arguments(self, parser):
        parser.add_argument("--rule", type=int)
        parser.add_argument("--send", action="store_true", help="Efetua envios. O padrão é mostrar a prévia.")
        parser.add_argument("--retry-failed", action="store_true", help="Repete apenas recusas definitivas da regra.")

    def handle(self, **options):
        rule_id = options["rule"]
        if options["retry_failed"] and not (rule_id and options["send"]):
            raise CommandError("Informe --rule e --send para repetir falhas daquela regra.")
        if options["send"]:
            if not settings.ZENVI_ALERTS_ENABLED:
                raise CommandError("Os avisos externos estão desativados por configuração.")
            self.stdout.write(str(run_alerts(rule_id=rule_id, retry_failed=options["retry_failed"])))
            return
        rules = AlertRule.objects.select_related("squad").filter(pk=rule_id) if rule_id else AlertRule.objects.filter(enabled=True)
        for rule in rules:
            rule.full_clean()
            notices, limited = preview_notices(rule, timezone.localdate())
            suffix = "+" if limited else ""
            self.stdout.write(f"{rule.name} ({rule.pk}) · {len(notices)}{suffix} aviso(s) na prévia.")
