import hashlib
import json
from collections import defaultdict
from pathlib import PurePosixPath
from urllib.parse import quote, urlsplit
from uuid import UUID

from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime

from .models import Asset, Reference, ScanFeed, Squad
from .providers import CVE, MAX_REPORT_BYTES, GitHub, GitLab, HttpIntegrationError, IntegrationError, Movidesk, Tenable, Vanta, gitlab_project_in_scope, https_link
from .sync_control import check_cancellation
from .tenable_inventory import import_network


@transaction.atomic
def import_report(feed_id, user, name, data, *, job_id=None, commit=None, branch=None, scan_date=None, allow_close=True):
    from dojo.importers.services import import_scan, reimport_scan
    from dojo.models import Dojo_User, Engagement
    from dojo.tools.factory import get_choices_sorted
    from .importers import CompanyImporter, CompanyReImporter, reported_cves

    check_cancellation()
    if not data or len(data) > MAX_REPORT_BYTES:
        raise IntegrationError("O relatório deve conter dados e ter no máximo 32 MiB.")
    feed = ScanFeed.objects.select_for_update().get(pk=feed_id)
    if not feed.enabled:
        raise IntegrationError("A fonte de relatórios está desativada.")
    if job_id is not None and feed.last_job_id is not None and job_id <= feed.last_job_id:
        return False
    if feed.scan_type not in {value for value, _label in get_choices_sorted()}:
        raise IntegrationError("Parser desconhecido. Consulte os tipos de scan no DefectDojo.")
    kind = feed.scan_type
    identity = "Tenable Scan v2" if kind == "Tenable Scan" else kind
    digest = hashlib.sha256(identity.encode() + b"\0" + data).hexdigest()
    if digest == feed.last_digest and feed.test_id and job_id is None:
        return False
    asset = feed.asset
    actor = Dojo_User.objects.get(pk=user.pk)
    options = {
        "user": actor, "scan_file": SimpleUploadedFile(name, data), "scan_type": kind,
        "test_title": f"Zenvi / {feed.name}", "close_old_findings": feed.close_missing and allow_close,
        "commit_hash": commit, "branch_tag": branch, "build_id": str(job_id) if job_id else None,
        "scan_date": scan_date or timezone.now(), "deduplication_execution_mode": "sync",
        "report_cves": reported_cves(kind, data),
    }
    if feed.test_id:
        if feed.test.test_type.name != kind:
            raise IntegrationError("Crie uma nova fonte de relatórios para usar outro parser.")
        result = reimport_scan(test=feed.test, reimporter_class=CompanyReImporter, **options)
    else:
        today = timezone.localdate()
        engagement, _ = Engagement.objects.get_or_create(
            product_id=asset.product_id, name=f"Integração Zenvi / {feed.name}",
            defaults={
                "target_start": today, "target_end": today, "lead": actor,
                "engagement_type": "CI/CD", "deduplication_on_engagement": False,
            },
        )
        options["close_old_findings"] = False
        result = import_scan(engagement=engagement, importer_class=CompanyImporter, **options)
    feed.test = result.test
    feed.last_digest = digest
    if job_id is not None:
        feed.last_job_id = job_id
    feed.save(update_fields=["test", "last_digest", "last_job_id"])
    return True


@transaction.atomic
def update_repository(connection, repository_id, metadata, *, squad_id=None, legacy=None):
    from dojo.models import Product, Product_Type

    identifier = {f"{connection.provider}_id": repository_id}
    asset = Asset.objects.select_for_update().filter(connection=connection, **identifier).first()
    if asset is None:
        label = connection.get_provider_display()
        full_path = metadata[f"{connection.provider}_path"]
        product_type, _ = Product_Type.objects.get_or_create(name=f"{label} Zenvi")
        product, _ = Product.objects.get_or_create(
            name=f"{label} {connection.pk}/{repository_id} · {full_path}"[:255],
            defaults={"prod_type": product_type, "description": f"Repositório importado pela integração {label}."},
        )
        asset = Asset(product=product, connection=connection, **identifier)
    for field, value in metadata.items():
        setattr(asset, field, value)
    if legacy is not None:
        asset.legacy_since = (asset.legacy_since or timezone.now()) if legacy else None
    if connection.provider == "gitlab" and (
        asset.squad_id is None or (asset.squad_automatic and not asset.legacy_since)
    ):
        asset.squad_id = squad_id
        asset.squad_automatic = squad_id is not None
    asset.synced_at = timezone.now()
    asset.discoverable = True
    asset.save()
    return asset


def is_legacy_gitlab_path(path, options):
    return any(path.casefold().startswith(f"{group.casefold()}/") for group in options.get("legacy_groups", []))


def gitlab_group_projects(client, group, options, failures):
    prefix = f"{group.casefold()}/"
    legacy_scope = any(
        group.casefold() == legacy.casefold() or group.casefold().startswith(f"{legacy.casefold()}/")
        for legacy in options.get("legacy_groups", [])
    )
    archive_filter = {} if legacy_scope else {"archived": "false"}
    base = f"/api/v4/groups/{quote(group, safe='')}"
    covered = set()
    try:
        for project in client.pages(
            f"{base}/projects", include_subgroups="true", with_shared="false", **archive_filter,
        ):
            path = project["path_with_namespace"]
            if path.casefold().startswith(prefix) and (not project.get("archived") or legacy_scope):
                covered.add(path.rsplit("/", 1)[0].casefold())
                yield project
    except (IntegrationError, KeyError, TypeError, AttributeError, ValueError) as exc:
        failures.append((f"Grupo {group}: {safe_message(exc)}", Q(gitlab_path__istartswith=f"{group}/")))
        return

    try:
        descendants = list(client.pages(f"{base}/descendant_groups", all_available="true"))
    except (IntegrationError, KeyError, TypeError, AttributeError, ValueError) as exc:
        failures.append((f"Subgrupos de {group}: {safe_message(exc)}", Q(gitlab_path__istartswith=f"{group}/")))
        return
    for descendant in descendants:
        path = descendant.get("full_path") if isinstance(descendant, dict) else None
        if not isinstance(path, str) or not path.casefold().startswith(prefix) or path.casefold() in covered:
            continue
        try:
            for project in client.pages(
                f"/api/v4/groups/{quote(path, safe='')}/projects",
                include_subgroups="false", with_shared="false", **archive_filter,
            ):
                namespace = project["path_with_namespace"].rsplit("/", 1)[0]
                if namespace.casefold() == path.casefold() and (not project.get("archived") or legacy_scope):
                    yield project
        except (IntegrationError, KeyError, TypeError, AttributeError, ValueError) as exc:
            failures.append((f"Subgrupo {path}: {safe_message(exc)}", Q(gitlab_path__istartswith=f"{path}/")))


def gitlab_projects(client, options, failures):
    groups = {group.casefold(): group for group in (*options.get("groups", []), *options.get("legacy_groups", []))}
    for group in groups.values():
        yield from gitlab_group_projects(client, group, options, failures)

    for path in options.get("projects", []):
        try:
            project, _ = client.json(f"/api/v4/projects/{quote(path, safe='')}", missing=True)
            if project is not None and not isinstance(project, dict):
                raise IntegrationError("Resposta de projeto inválida.")
            canonical_path = project.get("path_with_namespace") if project else None
            if not isinstance(canonical_path, str) or canonical_path.casefold() != path.casefold():
                failures.append((f"Projeto {path}: não encontrado ou sem acesso para o token.", Q()))
            elif project.get("archived") and not is_legacy_gitlab_path(canonical_path, options):
                failures.append((f"Projeto {path}: arquivado.", Q()))
            else:
                yield project
        except (IntegrationError, ValueError, KeyError, TypeError) as exc:
            failures.append((f"Projeto {path}: {safe_message(exc)}", Q(gitlab_path__iexact=path)))


def sync_gitlab(connection, user):
    client = GitLab(connection)
    seen = set()
    discovered = []
    failures = []
    templates = {report["name"]: report for report in connection.options.get("reports", [])}
    squads = sorted(
        ((f"{group.casefold()}/", squad_id) for group, squad_id in Squad.objects.filter(
            gitlab_connection=connection,
        ).exclude(gitlab_group="").values_list("gitlab_group", "pk")),
        key=lambda item: -len(item[0]),
    )
    for project in gitlab_projects(client, connection.options, failures):
        check_cancellation()
        try:
            identifier = int(project["id"])
            path = project["path_with_namespace"]
        except (KeyError, TypeError, ValueError):
            yield "Projeto GitLab com identificador inválido."
            continue
        if identifier in seen:
            continue
        seen.add(identifier)
        metadata = {
            "gitlab_path": path, "default_branch": project.get("default_branch") or "",
            "web_url": https_link(project.get("web_url")),
        }
        squad_id = next((squad_id for prefix, squad_id in squads if path.casefold().startswith(prefix)), None)
        legacy = is_legacy_gitlab_path(path, connection.options)
        asset = update_repository(connection, identifier, metadata, squad_id=squad_id, legacy=legacy)
        if not legacy and not asset.inventory_excluded:
            discovered.append((project, asset, squad_id))

    unseen = Asset.objects.filter(connection=connection, gitlab_id__isnull=False).exclude(gitlab_id__in=seen)
    for message, retry_scope in failures:
        if retry_scope:
            unseen = unseen.exclude(retry_scope)
        yield message
    check_cancellation()
    unseen.update(discoverable=False)

    for project, asset, squad_id in discovered:
        check_cancellation()
        yield from sync_gitlab_project(client, connection, project, asset, squad_id, templates, user)

    active_ids = {asset.gitlab_id for _, asset, _ in discovered}
    yield from sync_references(connection, client, discovered_project_ids=active_ids)


def propagate_gitlab_error(exc, enabled):
    if enabled and isinstance(exc, HttpIntegrationError) and exc.status in {401, 429, 502, 503, 504}:
        raise exc


def sync_gitlab_project(client, connection, project, asset, squad_id, templates, user, *, retry_http=False):
    identifier, path = asset.gitlab_id, asset.gitlab_path
    try:
        metadata = client.project_metadata(project)
        asset = update_repository(connection, identifier, metadata, squad_id=squad_id)
    except (IntegrationError, ValueError, KeyError, TypeError) as exc:
        propagate_gitlab_error(exc, retry_http)
        yield f"Projeto {path}: metadados incompletos. {safe_message(exc)}"
    if asset.inventory_excluded or asset.legacy_since:
        return
    try:
        asset_feeds = ScanFeed.objects.filter(asset=asset, source=ScanFeed.Source.GITLAB)
        existing = {feed.name: feed for feed in asset_feeds}
        feeds = []
        for feed in existing.values():
            if not feed.enabled:
                continue
            if feed.managed_by_connection:
                template = templates.get(feed.name)
                if not template:
                    continue
                if (feed.external_id, feed.artifact_path) != (template["job"], template["path"]):
                    feed.external_id = template["job"]
                    feed.artifact_path = template["path"]
                    feed.last_job_id = None
                    feed.save(update_fields=["external_id", "artifact_path", "last_job_id"])
            feeds.append(feed)
        wanted = {feed.external_id for feed in feeds}
        wanted.update(template["job"] for name, template in templates.items() if name not in existing)
        if not wanted or not asset.default_branch:
            return
        jobs = client.latest_jobs(asset, wanted)
    except (IntegrationError, ValueError, KeyError, TypeError) as exc:
        propagate_gitlab_error(exc, retry_http)
        Asset.objects.filter(connection=connection, gitlab_id=identifier).exclude(
            gitlab_path=path,
        ).update(discoverable=False)
        yield f"Projeto {path}: {safe_message(exc)}"
        return
    for name, template in templates.items():
        if template["job"] not in jobs or name in existing:
            continue
        feed, created = ScanFeed.objects.get_or_create(
            asset=asset, name=name,
            defaults={
                "connection": connection, "managed_by_connection": True,
                "source": ScanFeed.Source.GITLAB, "category": template["category"],
                "scan_type": template["parser"], "external_id": template["job"],
                "artifact_path": template["path"],
            },
        )
        if created:
            feeds.append(feed)
    for feed in feeds:
        try:
            job = jobs.get(feed.external_id)
            if not job:
                raise IntegrationError("Job ausente nas últimas pipelines concluídas consultadas.")
            if feed.last_job_id and job["id"] <= feed.last_job_id:
                continue
            report = client.artifact(asset, job["id"], feed.artifact_path)
            import_report(
                feed.pk, user, PurePosixPath(feed.artifact_path).name, report,
                job_id=job["id"], commit=job.get("commit", {}).get("id"), branch=asset.default_branch,
                scan_date=parse_datetime(job.get("finished_at") or ""),
            )
        except (IntegrationError, ValidationError, ValueError, KeyError, TypeError) as exc:
            propagate_gitlab_error(exc, retry_http)
            yield f"Fonte {feed.pk}: {safe_message(exc)}"


def sync_github(connection):
    client = GitHub(connection)
    seen = set()
    for repo in client.repositories(connection.options):
        check_cancellation()
        identifier = int(repo["id"])
        if identifier in seen:
            continue
        seen.add(identifier)
        try:
            update_repository(connection, identifier, client.repository_metadata(repo))
        except (IntegrationError, ValueError, KeyError, TypeError) as exc:
            Asset.objects.filter(connection=connection, github_id=identifier).exclude(
                github_path__iexact=repo["full_name"],
            ).update(discoverable=False)
            yield f"Repositório GitHub {identifier}: {safe_message(exc)}"
    check_cancellation()
    Asset.objects.filter(connection=connection, github_id__isnull=False).exclude(github_id__in=seen).update(discoverable=False)


def safe_message(exc):
    return str(exc) if isinstance(exc, IntegrationError) else "Dados, configuração ou relatório inválidos."


def normalize_was(row):
    plugin = row.get("plugin")
    if not isinstance(plugin, dict):
        raise IntegrationError("Achado WAS sem dados válidos de plugin.")
    severity = str(row.get("severity", "")).capitalize()
    if severity not in {"Critical", "High", "Medium", "Low", "Info"}:
        raise IntegrationError("Severidade inesperada no relatório WAS.")
    identifier, title = row.get("finding_id"), plugin.get("name")
    if not isinstance(identifier, str) or not identifier or not isinstance(title, str) or not title:
        raise IntegrationError("Achado WAS sem ID ou nome do plugin.")
    cves = plugin.get("cve") or plugin.get("cves") or []
    cves = [cves] if isinstance(cves, str) else cves
    if not isinstance(cves, list) or any(not isinstance(cve, str) for cve in cves):
        raise IntegrationError("Lista de CVEs inválida no relatório WAS.")
    description = plugin.get("description") or plugin.get("synopsis") or title
    mitigation = plugin.get("solution") or ""
    if not isinstance(description, str) or not isinstance(mitigation, str):
        raise IntegrationError("Campos de texto inválidos no relatório WAS.")
    finding = {
        "title": title,
        "description": description, "mitigation": mitigation,
        "severity": severity, "unique_id_from_tool": identifier,
        "dynamic_finding": True, "static_finding": False,
        "vulnerability_ids": sorted({cve.upper() for cve in cves if CVE.fullmatch(cve)}),
    }
    url = row.get("url")
    if isinstance(url, str) and url.startswith(("https://", "http://")):
        finding["endpoints"] = [url]
    if observed := row.get("first_found"):
        try:
            date = parse_date(observed[:10]) if isinstance(observed, str) else None
        except ValueError:
            date = None
        if date is None:
            raise IntegrationError("Data inválida no relatório WAS.")
        finding["date"] = date.isoformat()
    return finding


def sync_tenable(connection, user):
    client = Tenable(connection)
    feeds = ScanFeed.objects.filter(connection=connection, enabled=True)
    for feed in feeds.filter(source=ScanFeed.Source.NETWORK):
        try:
            if feed.scan_type != "Tenable Scan":
                raise IntegrationError('Configure "Tenable Scan" para relatórios de rede.')
            report = client.network_report(feed.external_id)
            import_network(feed.pk, user, report)
        except (IntegrationError, ValidationError, ValueError, KeyError, TypeError) as exc:
            yield f"Fonte {feed.pk}: {safe_message(exc)}"

    was_by_asset = defaultdict(list)
    for feed in feeds.filter(source=ScanFeed.Source.WAS):
        try:
            if feed.scan_type != "Generic Findings Import":
                raise IntegrationError('Configure "Generic Findings Import" para relatórios WAS.')
            was_by_asset[str(UUID(feed.external_id))].append(feed)
        except (IntegrationError, ValueError) as exc:
            yield f"Fonte {feed.pk}: {safe_message(exc)}"
    if not was_by_asset:
        return
    findings_by_asset = defaultdict(dict)
    invalid_assets = {}
    try:
        for row in client.was_findings():
            asset = row.get("asset")
            if not isinstance(asset, dict):
                raise IntegrationError("A exportação contém um achado sem identificação do ativo.")
            try:
                identifier = str(UUID(asset.get("id") or asset.get("uuid")))
            except (AttributeError, TypeError, ValueError) as exc:
                raise IntegrationError("A exportação contém um achado com UUID de ativo inválido.") from exc
            if identifier not in was_by_asset or identifier in invalid_assets:
                continue
            try:
                finding = normalize_was(row)
            except IntegrationError as exc:
                invalid_assets[identifier] = str(exc)
                continue
            findings_by_asset[identifier][finding["unique_id_from_tool"]] = finding
    except IntegrationError as exc:
        yield f"Tenable WAS: {exc} Os relatórios WAS anteriores foram preservados."
        return

    for identifier, tenant_feeds in was_by_asset.items():
        check_cancellation()
        if identifier in invalid_assets:
            for feed in tenant_feeds:
                yield f"Fonte {feed.pk}: {invalid_assets[identifier]} O relatório anterior foi preservado."
            continue
        findings = findings_by_asset[identifier]
        report = json.dumps({"findings": [findings[key] for key in sorted(findings)]}, sort_keys=True).encode()
        for feed in tenant_feeds:
            try:
                if not findings and feed.close_missing:
                    raise IntegrationError("Exportação sem achados para o UUID WAS. Confirme o ativo antes de encerrar.")
                import_report(feed.pk, user, "tenable-was.json", report, allow_close=False)
            except (IntegrationError, ValidationError, ValueError, KeyError, TypeError) as exc:
                yield f"Fonte {feed.pk}: {safe_message(exc)}"


def sync_references(connection, client=None, *, discovered_project_ids=None, asset_scope=None, retry_http=False):
    clients = {"gitlab": GitLab, "vanta": Vanta, "movidesk": Movidesk}
    client = client or clients[connection.provider](connection)
    expected_kind = {
        "gitlab": Reference.Kind.GITLAB, "vanta": Reference.Kind.VANTA, "movidesk": Reference.Kind.MOVIDESK,
    }[connection.provider]
    references = Reference.objects.filter(connection=connection, kind=expected_kind).exclude(external_id="")
    if asset_scope is not None:
        references = references.filter(Q(asset=asset_scope) | Q(finding__test__engagement__product_id=asset_scope.product_id))
    references = references.select_related("asset", "finding__test__engagement")
    for reference in references:
        check_cancellation()
        try:
            if connection.provider == "gitlab":
                asset = reference.asset
                if asset is None:
                    asset = Asset.objects.filter(product_id=reference.finding.test.engagement.product_id).first()
                if not asset or asset.connection_id != connection.id or not asset.gitlab_id:
                    raise IntegrationError("O vínculo GitLab exige um repositório da mesma conexão.")
                if discovered_project_ids is not None and asset.gitlab_id not in discovered_project_ids:
                    continue
                if not asset.discoverable or not gitlab_project_in_scope(connection.options, asset.gitlab_path):
                    continue
                title, status, link = client.issue(asset, reference.external_id)
            elif connection.provider == "vanta":
                title, status, link = client.risk(reference.external_id)
            else:
                title, status, link = client.ticket(reference.external_id)
            if title:
                reference.title = str(title)[:255]
            if link:
                reference.url = link
            reference.status = str(status or "")[:100]
            reference.checked_at = timezone.now()
            reference.save(update_fields=["title", "url", "status", "checked_at"])
        except (IntegrationError, ValueError, KeyError, TypeError) as exc:
            propagate_gitlab_error(exc, retry_http)
            yield f"Vínculo {reference.pk}: {safe_message(exc)}"

def normalize_openasm(row):
    path = row.get("affectedUrl") or ""
    endpoint = urlsplit(path)
    cves = row.get("cve") or []
    title = row["name"][:511]
    severity = row["severity"].capitalize()
    if severity not in {"Critical", "High", "Medium", "Low", "Info"}:
        raise IntegrationError("Severidade inesperada no OpenASM.")
    finding = {
        "title": title, "description": (row.get("description") or title)[:4000],
        "mitigation": (row.get("solution") or "")[:2000], "severity": severity,
        "static_finding": False, "dynamic_finding": True, "unique_id_from_tool": str(UUID(row["id"])),
        "vulnerability_ids": sorted({cve.upper() for cve in cves if isinstance(cve, str) and CVE.fullmatch(cve)}),
    }
    if endpoint.scheme in {"https", "http"} and endpoint.hostname and not endpoint.username and not endpoint.password:
        finding["endpoints"] = [endpoint._replace(query="", fragment="").geturl()[:750]]
    if row.get("firstDetected"):
        detected = parse_datetime(row["firstDetected"])
        if detected:
            finding["date"] = detected.date().isoformat()
    return finding


@transaction.atomic
def infrastructure_feed(connection, source):
    check_cancellation()
    from dojo.models import Product, Product_Type

    existing = ScanFeed.objects.filter(asset__connection=connection, source=source, name=source).first()
    if existing:
        return existing
    label = connection.get_provider_display()
    product_type, _ = Product_Type.objects.get_or_create(name=label)
    product, _ = Product.objects.get_or_create(
        name=f"{label} {connection.pk} · {connection.name}",
        defaults={"prod_type": product_type, "description": f"Achados importados de {label}."},
    )
    asset, _ = Asset.objects.get_or_create(product=product, defaults={
        "connection": connection, "kind": Asset.Kind.NETWORK,
        "exposure": Asset.Exposure.EXTERNAL if source == ScanFeed.Source.OPENASM else "",
    })
    feed, _ = ScanFeed.objects.get_or_create(asset=asset, name=source, defaults={
        "connection": connection, "source": source, "category": ScanFeed.Category.INFRA,
        "scan_type": "Generic Findings Import",
    })
    return feed


def sync_openasm(connection, user):
    from .openasm import OpenASM

    query = {
        "from": "vulnerabilities",
        "select": ["id", "name", "severity", "description", "solution", "cve", "affectedUrl", "firstDetected"],
        "where": {"field": "isOpen", "op": "eq", "value": "true"},
        "limit": 25,
    }
    return import_infrastructure_findings(
        connection, user, ScanFeed.Source.OPENASM, map(normalize_openasm, OpenASM(connection).query_pages(query)),
    )


def sync_cloud_security(connection, user):
    from .cloud_security import Datadog, aws_findings, normalize_aws, normalize_datadog

    if connection.provider == "aws":
        return import_infrastructure_findings(connection, user, ScanFeed.Source.AWS, map(normalize_aws, aws_findings(connection)))
    return import_infrastructure_findings(
        connection, user, ScanFeed.Source.DATADOG, map(normalize_datadog, Datadog(connection).findings()),
    )


def import_infrastructure_findings(connection, user, source, rows):
    findings = {}
    report_size = 20
    for finding in rows:
        key = finding["unique_id_from_tool"]
        if key not in findings:
            serialized = json.dumps(finding, sort_keys=True)
            report_size += len(serialized) + 1
            if report_size > MAX_REPORT_BYTES:
                raise IntegrationError("O relatório de achados ultrapassa 32 MiB.")
            findings[key] = serialized
    if findings:
        report = ('{"findings":[' + ",".join(findings[key] for key in sorted(findings)) + "]}").encode()
        feed = infrastructure_feed(connection, source)
        if feed.enabled:
            import_report(feed.pk, user, f"{source}.json", report)
    return []
