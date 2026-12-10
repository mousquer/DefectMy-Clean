import logging
from datetime import timedelta
from urllib.parse import quote

from django.core.exceptions import ValidationError
from django.db.models import F, Q
from django.utils import timezone

from .models import Asset, Connection
from .providers import GitHub, GitLab, IntegrationError, gitlab_project_in_scope, validate_connection_options
from .technology_inventory import endpoint_url, gitlab_endpoints, repository_evidence

logger = logging.getLogger(__name__)
CLIENTS = {Connection.Provider.GITLAB: GitLab, Connection.Provider.GITHUB: GitHub}


def current_project(client, asset):
    options = asset.connection.options
    if asset.github_id:
        path = asset.github_path.casefold()
        organization = options.get("organization", "").casefold()
        configured = {item.casefold() for item in options.get("repositories", [])}
        if path not in configured and (not organization or not path.startswith(f"{organization}/")):
            return None
        item, _ = client.json(f"/repos/{quote(asset.github_path, safe='/')}", missing=True, timeout=(4, 12))
        if (
            isinstance(item, dict) and item.get("id") == asset.github_id
            and str(item.get("full_name", "")).casefold() == path and not item.get("archived")
        ):
            return item
    elif asset.gitlab_id and gitlab_project_in_scope(options, asset.gitlab_path):
        path = asset.gitlab_path.casefold()
        if any(path.startswith(f"{group.casefold()}/") for group in options.get("legacy_groups", [])):
            return None
        item, _ = client.json(f"/api/v4/projects/{asset.gitlab_id}", missing=True, timeout=(4, 12))
        if isinstance(item, dict) and item.get("path_with_namespace") == asset.gitlab_path and not item.get("archived"):
            return item
    return None


def update_technology_inventory(client, asset, project):
    github = bool(asset.github_id)
    deployments = []
    if github and (homepage := endpoint_url(project.get("homepage"))):
        deployments.append({"url": homepage, "source": "Página inicial do GitHub"})
    elif not github:
        try:
            deployments = gitlab_endpoints(client, asset.gitlab_id)
        except IntegrationError:
            logger.warning("Ambientes GitLab indisponíveis para o ativo %s.", asset.pk)
            deployments = [row for row in asset.deployment_urls if row.get("source") == "Ambientes GitLab"]
    changes = {}
    if not asset.evidence_at or asset.evidence_commit != asset.commit_sha:
        technologies, declared, deployment = repository_evidence(
            client, asset.github_path if github else asset.gitlab_id, asset.commit_sha or asset.default_branch,
            github=github, with_deployments=True,
        )
        changes = {"technology_evidence": technologies, "evidence_commit": asset.commit_sha, "deployment_evidence": deployment}
    else:
        declared = [row for row in asset.deployment_urls if row.get("source") not in {"Ambientes GitLab", "Página inicial do GitHub"}]
    return Asset.objects.filter(
        pk=asset.pk, commit_sha=asset.commit_sha, evidence_attempted_at=asset.evidence_attempted_at,
        discoverable=True, inventory_excluded=False, legacy_since__isnull=True, connection__enabled=True,
    ).update(
        **changes, deployment_urls=list({(row["url"], row["source"]): row for row in [*deployments, *declared]}.values()),
        evidence_at=timezone.now(),
    )


def refresh_repository_inventory(limit=30):
    now = timezone.now()
    due = Q(evidence_attempted_at__isnull=True) | Q(evidence_attempted_at__lt=now - timedelta(hours=6)) | (
        Q(evidence_attempted_at__lt=now - timedelta(minutes=20)) & ~Q(evidence_commit=F("commit_sha"))
    )
    repos = Asset.objects.filter(
        kind=Asset.Kind.REPOSITORY, discoverable=True, inventory_excluded=False, legacy_since__isnull=True,
        connection__enabled=True, connection__provider__in=CLIENTS,
    ).exclude(default_branch="").filter(due)
    selected = repos.select_related("connection__web_credentials").order_by(
        F("evidence_attempted_at").asc(nulls_first=True), "pk",
    )[:limit]
    clients = {}
    updated = 0
    for asset in selected:
        if not repos.filter(pk=asset.pk, evidence_attempted_at=asset.evidence_attempted_at).update(evidence_attempted_at=now):
            continue
        asset.evidence_attempted_at = now
        try:
            if asset.connection_id not in clients:
                validate_connection_options(asset.connection.provider, asset.connection.options)
                clients[asset.connection_id] = CLIENTS[asset.connection.provider](asset.connection)
            client = clients[asset.connection_id]
            if project := current_project(client, asset):
                updated += update_technology_inventory(client, asset, project)
        except (IntegrationError, ValidationError, KeyError, TypeError, ValueError) as exc:
            logger.warning("Tecnologias ou endpoints indisponíveis para o ativo %s (%s).", asset.pk, type(exc).__name__)
    return updated
