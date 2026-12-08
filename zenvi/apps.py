from django.apps import AppConfig


class ZenviConfig(AppConfig):
    name = "zenvi"

    def ready(self):
        from dojo.tools.factory import PARSERS

        from .secret_reports import SECRET_REPORTS, SafeSecretParser

        for scan_type in SECRET_REPORTS:
            PARSERS[scan_type] = SafeSecretParser(scan_type)
