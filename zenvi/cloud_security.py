import hashlib
import re
from datetime import UTC, datetime

from django.utils.dateparse import parse_datetime

from .integration_credentials import configured_credentials
from .providers import CVE, DATADOG_SITES, Client, IntegrationError, secret
from .sync_control import check_cancellation


class Datadog(Client):
    def __init__(self, connection):
        site = connection.options["site"]
        if site not in DATADOG_SITES:
            raise IntegrationError("Escolha um site oficial do Datadog.")
        super().__init__(f"https://api.{site}", {
            "DD-API-KEY": secret(connection, "API_KEY"),
            "DD-APPLICATION-KEY": secret(connection, "APPLICATION_KEY"),
        })
        extra_filter = connection.options.get("finding_filter")
        self.finding_filter = f"@status:open ({extra_filter})" if extra_filter else "@status:open"

    def findings(self):
        params = {"filter[query]": self.finding_filter, "page[limit]": 100}
        cursor = None
        for _ in range(1000):
            result, _ = self.json("/api/v2/security/findings", params=params)
            rows = result["data"]
            meta = result.get("meta") or {}
            if meta.get("status") == "timeout":
                raise IntegrationError("O Datadog não concluiu a consulta de achados.")
            if not isinstance(rows, list):
                raise IntegrationError("Resposta de achados do Datadog inválida.")
            yield from rows
            next_cursor = (meta.get("page") or {}).get("after")
            if not rows or not next_cursor:
                return
            if not isinstance(next_cursor, str) or next_cursor == cursor:
                raise IntegrationError("O Datadog devolveu um cursor inválido.")
            cursor = next_cursor
            params["page[cursor]"] = cursor
        raise IntegrationError("Limite de páginas do Datadog atingido.")


def aws_findings(connection):
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError

    credentials = configured_credentials(connection)
    config = Config(connect_timeout=8, read_timeout=30, retries={"max_attempts": 2})
    filters = {
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        "WorkflowStatus": [{"Value": status, "Comparison": "EQUALS"} for status in ("NEW", "NOTIFIED")],
    }
    if account_id := connection.options.get("account_id"):
        filters["AwsAccountId"] = [{"Value": account_id, "Comparison": "EQUALS"}]
    try:
        with boto3.client(
            "securityhub", region_name=connection.options["region"],
            aws_access_key_id=secret(connection, "ACCESS_KEY"), aws_secret_access_key=secret(connection, "SECRET_KEY"),
            aws_session_token=credentials.get("SESSION_TOKEN"), config=config,
        ) as client:
            pages = client.get_paginator("get_findings").paginate(Filters=filters, PaginationConfig={"PageSize": 100})
            for number, page in enumerate(pages, start=1):
                check_cancellation()
                if number > 1000:
                    raise IntegrationError("Limite de páginas do AWS Security Hub atingido.")
                yield from page["Findings"]
    except ClientError as exc:
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        if isinstance(status, int):
            raise IntegrationError(f"O AWS Security Hub recusou a consulta (HTTP {status}).") from exc
        raise IntegrationError("O AWS Security Hub recusou a consulta de achados.") from exc
    except BotoCoreError as exc:
        raise IntegrationError("Falha na leitura do AWS Security Hub. Confira a região e as credenciais.") from exc


def report_finding(identifier, title, description, mitigation, severity, cves, detected):
    severity = (severity or "info").capitalize()
    if severity == "Informational":
        severity = "Info"
    if not identifier or severity not in {"Critical", "High", "Medium", "Low", "Info"}:
        raise IntegrationError("Um achado veio sem identificador ou com severidade inválida.")
    if isinstance(cves, str):
        cves = [cves]
    finding = {
        "unique_id_from_tool": hashlib.sha256(identifier.encode()).hexdigest(),
        "title": title[:511], "description": (description or title)[:4000], "mitigation": mitigation[:2000],
        "severity": severity, "static_finding": False, "dynamic_finding": True,
        "vulnerability_ids": sorted({cve.upper() for cve in cves if isinstance(cve, str) and CVE.fullmatch(cve)}),
    }
    if isinstance(detected, str) and (parsed := parse_datetime(detected)):
        finding["date"] = parsed.date().isoformat()
    elif isinstance(detected, (int, float)):
        try:
            seconds = detected / 1000 if detected > 100_000_000_000 else detected
            finding["date"] = datetime.fromtimestamp(seconds, tz=UTC).date().isoformat()
        except (ValueError, OSError, OverflowError):
            pass
    return finding


def normalize_aws(row):
    recommendation = (row.get("Remediation") or {}).get("Recommendation") or {}
    return report_finding(
        f"{row['ProductArn']}/{row['Id']}", row.get("Title") or "Achado do AWS Security Hub",
        row.get("Description"), recommendation.get("Text") or "",
        (row.get("Severity") or {}).get("Label"), [v.get("Id") for v in row.get("Vulnerabilities") or []],
        row.get("FirstObservedAt") or row.get("CreatedAt"),
    )


def normalize_datadog(row):
    envelope = row["attributes"]
    fields = envelope["attributes"]
    title = fields.get("title") or fields.get("rule_name") or fields.get("name") or "Achado do Datadog"
    identifiers = fields.get("cve_ids") or fields.get("cve_id") or fields.get("cve") or []
    identifiers = [identifiers] if isinstance(identifiers, str) else list(identifiers) if isinstance(identifiers, list) else []
    structured = fields.get("vulnerabilities") or []
    for item in structured if isinstance(structured, list) else []:
        if isinstance(item, dict):
            identifiers.extend(item.get(key) for key in ("cve", "cve_id", "id"))
        elif isinstance(item, str):
            identifiers.append(item)
    for field in ("rule_id", "rule_name"):
        identifiers.extend(re.findall(r"\bCVE-\d{4}-\d{4,}\b", str(fields.get(field) or ""), re.I))
    return report_finding(
        row["id"], title, fields.get("description"), fields.get("remediation") or "",
        fields.get("severity"), identifiers,
        fields.get("first_seen") or envelope.get("timestamp"),
    )
