import logging
import re
from collections import Counter
from datetime import timedelta
from urllib.parse import parse_qs, quote, urlsplit

from requests.utils import parse_header_links

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import F, Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from .code_search import redact_line, safe_path
from .models import Asset, RepositoryAlert
from .providers import CVE, HttpIntegrationError, IntegrationError, origin, validate_connection_options
from .repository_refresh import CLIENTS, current_project

logger = logging.getLogger(__name__)
OPEN_STATES = {"DETECTED", "CONFIRMED", "OPEN"}
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"}
CVE_IN_LABEL = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
GITLAB_QUERY = """
query ProjectSecurityReport($path: ID!, $after: String) {
  project(fullPath: $path) {
    vulnerabilities(first: 60, after: $after) {
      nodes {
        id title state severity reportType detectedAt vulnerabilityPath identifiers { externalId name }
        location {
          ... on VulnerabilityLocationDependencyScanning { file dependency { package { name } version } }
          ... on VulnerabilityLocationContainerScanning { image dependency { package { name } version } }
          ... on VulnerabilityLocationSast { file startLine }
          ... on VulnerabilityLocationSecretDetection { file startLine }
        }
      }
      pageInfo { hasNextPage endCursor }
    }
  }
}
"""


def provider_link(value, base):
    if isinstance(value, str) and value.startswith("/") and not value.startswith("//"):
        value = base + value
    if not isinstance(value, str) or origin(value) != base or len(value) > 650:
        return ""
    parsed = urlsplit(value)
    return parsed._replace(query="", fragment="").geturl()


def gitlab_alert_location(location):
    dependency = location.get("dependency") or {}
    package = dependency.get("package") or {}
    result = {"file": safe_path(location.get("file"))}
    for key, value in (("package", package.get("name")), ("version", dependency.get("version")), ("image", location.get("image"))):
        if isinstance(value, str) and value:
            result[key] = redact_line(value)
    line = str(location.get("startLine") or "")
    if result["file"] and re.fullmatch(r"[1-9][0-9]{0,8}", line):
        result["line"] = int(line)
    return {key: value for key, value in result.items() if value}


def source_alert(key, title, state, severity, scanner, identifiers, url, detected, *, location=None):
    if not isinstance(key, (str, int)) or not key or not isinstance(state, str):
        raise IntegrationError("O provedor retornou um alerta sem ID ou estado.")
    return {
        "external_id": str(key)[:200], "title": redact_line(str(title or "Achado do provedor"))[:360],
        "state": state.upper()[:30], "severity": severity if severity in SEVERITIES else "UNKNOWN",
        "scanner": scanner[:80], "cves": sorted({value.upper() for value in identifiers if isinstance(value, str) and CVE.fullmatch(value)}),
        "url": url, "detected_at": parse_datetime(detected) if isinstance(detected, str) else None,
        "location": location or {},
    }


def gitlab_alerts(client, asset):
    token = client.headers.get("PRIVATE-TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else None
    cursor = None
    for _ in range(100):
        result, _ = client.json("/api/graphql", method="POST", json={
            "query": GITLAB_QUERY, "variables": {"path": asset.gitlab_path, "after": cursor},
        }, timeout=(4, 18), header_overrides=headers)
        if not isinstance(result, dict) or result.get("errors"):
            raise IntegrationError("O GitLab rejeitou a consulta do relatório de vulnerabilidades.")
        project = (result.get("data") or {}).get("project") or {}
        report = project.get("vulnerabilities")
        if not isinstance(report, dict):
            raise IntegrationError("Relatório Ultimate indisponível. Confira read_api e a permissão de visualizar o relatório. Reporter padrão cobre inventário e artefatos permitidos.")
        page, nodes = report.get("pageInfo"), report.get("nodes")
        if not isinstance(nodes, list) or not isinstance(page, dict) or not isinstance(page.get("hasNextPage"), bool):
            raise IntegrationError("O GitLab retornou um relatório incompleto.")
        for item in nodes:
            kind = item["reportType"]
            secret_alert = kind == "SECRET_DETECTION"
            identifiers = [v.get(key) for v in item["identifiers"] for key in ("externalId", "name")]
            yield source_alert(
                item["id"], "Segredo detectado pelo GitLab" if secret_alert else item["title"], item["state"],
                item.get("severity"), kind, identifiers, provider_link(item.get("vulnerabilityPath"), client.base),
                item.get("detectedAt"), location=gitlab_alert_location(item.get("location") or {}),
            )
        if not page["hasNextPage"]:
            return
        next_cursor = page.get("endCursor")
        if not isinstance(next_cursor, str) or not next_cursor or next_cursor == cursor:
            raise IntegrationError("A paginação do relatório GitLab está incompleta.")
        cursor = next_cursor
    raise IntegrationError("O relatório GitLab excedeu o limite de páginas.")


def github_alerts(client, asset, kind):
    route = "dependabot" if kind == "dependabot" else "code-scanning"
    base = f"/repos/{quote(asset.github_path, safe='/')}/{route}/alerts"
    return github_findings(client, base, kind)


def github_findings(client, base, kind):
    params = {"per_page": 60}
    for _ in range(100):
        rows, headers = client.json(base, params=params, timeout=(4, 18))
        if not isinstance(rows, list):
            raise IntegrationError("O GitHub retornou um relatório incompleto.")
        for item in rows:
            if kind == "dependabot":
                advisory = item.get("security_advisory") or {}
                identifiers = [entry.get("value") for entry in advisory.get("identifiers", [])]
                title, severity = advisory.get("summary"), advisory.get("severity")
            else:
                rule = item.get("rule") or {}
                identifiers = [value for tag in rule.get("tags") or [] for value in CVE_IN_LABEL.findall(str(tag))]
                title, severity = rule.get("description") or rule.get("name"), rule.get("security_severity_level") or rule.get("severity")
            yield source_alert(
                item["number"], title, item["state"], str(severity or "").upper(), kind, identifiers,
                provider_link(item.get("html_url"), "https://github.com"), item.get("created_at"),
            )
        links = parse_header_links(headers.get("Link", ""))
        next_link = next((entry.get("url", "") for entry in links if entry.get("rel") == "next"), "")
        if not next_link:
            return
        parsed = urlsplit(next_link)
        if origin(next_link) != client.base or parsed.path.casefold() != base.casefold():
            raise IntegrationError("O GitHub retornou uma próxima página fora do repositório.")
        cursor = {key: values[0] for key, values in parse_qs(parsed.query).items() if key in {"before", "after", "page", "cursor"}}
        if not cursor or all(params.get(key) == value for key, value in cursor.items()):
            raise IntegrationError("A paginação do GitHub está incompleta.")
        params = {"per_page": 60, **cursor}
    raise IntegrationError("O relatório GitHub excedeu o limite de páginas.")


@transaction.atomic
def save_snapshot(asset, source, rows):
    current = Asset.objects.select_for_update().filter(pk=asset.pk, security_checked_at=asset.security_checked_at).first()
    if not current or current.inventory_excluded or not current.discoverable or current.legacy_since:
        return
    findings = RepositoryAlert.objects.filter(asset=asset, source=source)
    seen = {}
    for row in rows:
        seen[row["external_id"]] = row
    # Persist explicit provider states. Entries absent from a complete snapshot no longer count as open.
    findings.exclude(external_id__in=seen).update(present=False)
    RepositoryAlert.objects.bulk_create(
        [RepositoryAlert(asset=asset, source=source, is_open=item["state"] in OPEN_STATES, present=True, **item) for item in seen.values()],
        update_conflicts=True, unique_fields=["asset", "source", "external_id"],
        update_fields=["title", "state", "severity", "scanner", "cves", "location", "url", "detected_at", "is_open", "present"],
    )


def sanitized_error(exc):
    if isinstance(exc, HttpIntegrationError) and exc.status in {401, 403, 404}:
        return f"HTTP {exc.status}. Confira o acesso de leitura do token e se o relatório está habilitado."
    return str(exc)[:220] if isinstance(exc, IntegrationError) else "Resposta ou configuração inválida."


def refresh_security_reports(*, asset_id=None, limit=15):
    now = timezone.now()
    scope = Asset.objects.filter(
        kind=Asset.Kind.REPOSITORY, discoverable=True, inventory_excluded=False, legacy_since__isnull=True,
        connection__enabled=True, connection__provider__in=CLIENTS,
    )
    if asset_id:
        scope = scope.filter(pk=asset_id)
    else:
        scope = scope.filter(Q(security_checked_at__isnull=True) | Q(security_checked_at__lt=now - timedelta(hours=4)))
    assets = scope.select_related("connection__web_credentials").order_by(F("security_checked_at").asc(nulls_first=True), "pk")[:limit]
    refreshed = 0
    for asset in assets:
        if not scope.filter(pk=asset.pk, security_checked_at=asset.security_checked_at).update(security_checked_at=now):
            continue
        asset.security_checked_at = now
        status = dict(asset.security_status)
        sources = ("gitlab",) if asset.gitlab_id else ("dependabot", "code-scanning")
        try:
            validate_connection_options(asset.connection.provider, asset.connection.options)
            client = CLIENTS[asset.connection.provider](asset.connection)
            if not current_project(client, asset):
                raise IntegrationError("O repositório está fora do escopo atual ou invisível ao token.")
        except (IntegrationError, ValidationError, ValueError, KeyError, TypeError) as exc:
            for source in sources:
                status[source] = {**status.get(source, {}), "error": sanitized_error(exc)}
        else:
            for source in sources:
                try:
                    rows = list(gitlab_alerts(client, asset) if source == "gitlab" else github_alerts(client, asset, source))
                    rows = list({item["external_id"]: item for item in rows}.values())
                    save_snapshot(asset, source, rows)
                    counts = Counter(item["severity"] for item in rows if item["state"] in OPEN_STATES)
                    status[source] = {"counts": counts, "success_at": timezone.now().isoformat()}
                except (IntegrationError, ValueError, KeyError, TypeError) as exc:
                    status[source] = {**status.get(source, {}), "error": sanitized_error(exc)}
                    logger.warning("Relatório %s indisponível para o ativo %s.", source, asset.pk)
        refreshed += Asset.objects.filter(pk=asset.pk, security_checked_at=now).update(security_status=status)
    return refreshed
