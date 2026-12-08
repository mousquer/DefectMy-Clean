import json

from dojo.importers.default_importer import DefaultImporter
from dojo.importers.default_reimporter import DefaultReImporter

from .providers import CVE

GITLAB_CVE_SCAN_TYPES = {"GitLab Dependency Scanning Report", "GitLab SAST Report"}


def reported_cves(scan_type, content):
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


class GitLabCveMixin:
    def __init__(self, *, report_cves, **kwargs):
        self.report_cves = report_cves
        super().__init__(**kwargs)

    def group_parsed_findings(self, findings):
        findings = super().group_parsed_findings(findings)
        for finding in findings:
            cves = self.report_cves.get(finding.unique_id_from_tool)
            if cves:
                original = [
                    value.upper() if isinstance(value, str) and CVE.fullmatch(value) else value
                    for value in finding.unsaved_vulnerability_ids or []
                ]
                finding.unsaved_vulnerability_ids = list(dict.fromkeys([*original, *cves]))
        return findings


class CompanyImporter(GitLabCveMixin, DefaultImporter):
    pass


class CompanyReImporter(GitLabCveMixin, DefaultReImporter):
    pass
