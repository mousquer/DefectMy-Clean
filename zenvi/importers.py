import json
from collections import defaultdict

from defusedxml.ElementTree import ParseError, fromstring
from defusedxml.common import DefusedXmlException

from dojo.importers.default_importer import DefaultImporter
from dojo.importers.default_reimporter import DefaultReImporter

from .providers import CVE, IntegrationError

GITLAB_CVE_SCAN_TYPES = {"GitLab Dependency Scanning Report", "GitLab SAST Report"}


def reported_cves(scan_type, content):
    if scan_type == "Tenable Scan" and content.lstrip(b"\xef\xbb\xbf \r\n\t").startswith(b"<"):
        result = defaultdict(set)
        try:
            root = fromstring(content)
        except (ParseError, DefusedXmlException, ValueError) as exc:
            raise IntegrationError("O relatório .nessus não pôde ser lido.") from exc
        for item in root.iter("ReportItem"):
            title = item.get("pluginName")
            if title:
                result[('tenable', title)].update(value.upper() for cve in item.findall("cve") if CVE.fullmatch(value := (cve.text or "").strip()))
        return {key: sorted(values) for key, values in result.items()}
    if scan_type not in GITLAB_CVE_SCAN_TYPES:
        return {}
    result = {}
    for item in json.loads(content).get("vulnerabilities", []):
        identifier = item.get("id") or item.get("cve")
        cves = [
            value.upper() for entry in item.get("identifiers", [])
            if isinstance(value := entry.get("value"), str) and CVE.fullmatch(value)
        ]
        if identifier and cves:
            result[identifier] = cves
    return result


class ReportedCveMixin:
    def __init__(self, *, report_cves, **kwargs):
        self.report_cves = report_cves
        super().__init__(**kwargs)

    def group_parsed_findings(self, findings):
        findings = super().group_parsed_findings(findings)
        for finding in findings:
            cves = self.report_cves.get(finding.unique_id_from_tool) or self.report_cves.get(('tenable', finding.title))
            if cves:
                original = [
                    value.upper() if isinstance(value, str) and CVE.fullmatch(value) else value
                    for value in finding.unsaved_vulnerability_ids or []
                ]
                finding.unsaved_vulnerability_ids = list(dict.fromkeys([*original, *cves]))
        return findings


class CompanyImporter(ReportedCveMixin, DefaultImporter):
    pass


class CompanyReImporter(ReportedCveMixin, DefaultReImporter):
    pass
