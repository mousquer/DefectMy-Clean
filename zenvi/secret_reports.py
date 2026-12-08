import hashlib
import json
import re

from dojo.location.feature import locations_enabled
from dojo.models import Finding
from dojo.tools.locations import LocationData

from .code_search import SECRET_PATTERNS, safe_path
from .providers import MAX_REPORT_BYTES

GITLEAKS = "Gitleaks Scan"
GITLAB_SECRET = "GitLab Secret Detection Report"
TRUFFLEHOG = "Trufflehog Scan"
SECRET_REPORTS = (GITLEAKS, GITLAB_SECRET, TRUFFLEHOG)
SAFE_RULE = re.compile(r"^[\w][\w .-]{0,79}$", re.ASCII)
COMMIT = re.compile(r"^[a-fA-F0-9]{7,64}$")


def report_rows(scan_type, data):
    if scan_type == TRUFFLEHOG:
        for line in data.splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            metadata = row.get("SourceMetadata", {}).get("Data", {})
            if metadata:
                location = next(iter(metadata.values()))
                yield row.get("DetectorName"), location.get("file"), location.get("line"), location.get("commit")
            else:
                yield row.get("reason"), row.get("path"), None, row.get("commitHash")
    elif scan_type == GITLAB_SECRET:
        for row in json.loads(data)["vulnerabilities"]:
            location = row.get("location", {})
            identifiers = row.get("identifiers", [])
            rule = identifiers[0].get("value") if identifiers else ""
            commit = location.get("commit") or {}
            yield rule, location.get("file"), location.get("start_line"), commit.get("sha")
    else:
        items = json.loads(data)
        if items is not None and not isinstance(items, list):
            raise ValueError
        for row in items or []:
            yield (row.get("RuleID", row.get("rule")), row.get("File", row.get("file")),
                   row.get("StartLine", row.get("lineNumber")), row.get("Commit", row.get("commit")))


def normalized_rule(value):
    if isinstance(value, str) and SAFE_RULE.fullmatch(value) and not SECRET_PATTERNS.search(value):
        return value
    return "credencial"


def line_number(value):
    if isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return number if 0 < number <= 2_147_483_647 else None


class SafeSecretParser:
    def __init__(self, scan_type):
        self.scan_type = scan_type

    def get_scan_types(self):
        return [self.scan_type]

    def get_label_for_scan_types(self, scan_type):
        return scan_type

    def get_description_for_scan_types(self, scan_type):
        return "Importa coordenadas de achados de credenciais e descarta os valores detectados."

    def get_findings(self, filename, test):
        data = filename.read(MAX_REPORT_BYTES + 1)
        if len(data) > MAX_REPORT_BYTES:
            raise ValueError("Relatório de segredos acima do limite.")
        findings = {}
        try:
            for rule, path, line, commit in report_rows(self.scan_type, data):
                rule = normalized_rule(rule)
                path = safe_path(path or "")
                line = line_number(line)
                commit = commit if isinstance(commit, str) and COMMIT.fullmatch(commit) else ""
                key = hashlib.sha256(f"{self.scan_type}\0{rule}\0{path}\0{line}\0{commit}".encode()).hexdigest()
                description = "Possível credencial detectada. O relatório foi importado sem o valor nem o trecho bruto."
                if commit:
                    description += f"\nCommit: {commit}"
                finding = Finding(
                    test=test, title=f"Possível vazamento · {rule}", description=description,
                    severity="Critical" if "aws" in rule.casefold() else "High", cwe=798,
                    file_path=path or None, line=line, static_finding=True,
                    unique_id_from_tool=key,
                    mitigation="Revogue ou rotacione a credencial exposta e revise o acesso associado.",
                )
                if locations_enabled() and path:
                    finding.unsaved_locations.append(LocationData.code(file_path=path, line=line))
                findings[key] = finding
        except (AttributeError, KeyError, TypeError, ValueError, UnicodeError) as exc:
            raise ValueError("Formato de relatório de segredos inválido.") from exc
        return list(findings.values())
