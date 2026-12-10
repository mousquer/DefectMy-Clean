import hashlib
import json
import logging
import re
from datetime import timedelta
from time import monotonic
from urllib.parse import quote

from billiard.exceptions import SoftTimeLimitExceeded
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from .access import can_configure
from .models import Asset, Connection, Squad
from .providers import GROUP_PATH, GitLab, HttpIntegrationError, IntegrationError, https_link, validate_connection_options
from .sync import is_legacy_gitlab_path, safe_message, sync_gitlab_project, sync_references, update_repository
from .sync_control import SyncCancelled, cancellation_check, check_cancellation

logger = logging.getLogger(__name__)
State = Connection.SyncState
MODE = "gitlab-batches"
PAGE_SIZE = 100
INVENTORY_STEPS = 6
DETAIL_STEPS = 10
SLICE_SECONDS = 28
MAX_RETRIES = 4
MAX_ISSUES = 50
PHASES = {
    "inventory": "Descoberta de grupos e projetos", "details": "Metadados, artefatos do CI e vínculos",
    "finished": "Processamento encerrado",
}


def options_hash(options):
    return hashlib.sha256(json.dumps(options, sort_keys=True).encode()).hexdigest()


def new_batch_progress(connection, actor_id):
    return {
        "mode": MODE, "actor": actor_id, "options_hash": options_hash(connection.options),
        "phase": "inventory", "step": "", "items": [], "started": "", "finished": "",
        "discovered": 0, "processed": 0, "total": 0, "issues": [], "issue_count": 0,
        "inventory_issues": 0, "retries": 0, "defer_until": "", "notice": "",
        "initialized": False, "in_flight": False,
    }


def progress_summary(progress):
    if progress.get("mode") != MODE:
        return {"phase": "", "step": "", "discovered": 0, "processed": 0, "total": 0, "issue_count": 0, "notice": ""}
    return {
        key: progress[key] for key in ("step", "discovered", "processed", "total", "issue_count", "notice")
    } | {"phase": PHASES.get(progress.get("phase"), "")}


def initial_items(options):
    roots = {path.casefold(): path for path in [*options.get("groups", []), *options.get("legacy_groups", [])]}
    work = [[kind, path, 1] for path in roots.values() for kind in ("group", "subgroups")]
    work.extend(["project", path, 1] for path in dict.fromkeys(options.get("projects", [])))
    return work


def checked_page(client, endpoint, page, **params):
    rows, headers = client.json(
        endpoint, params={**params, "page": page, "per_page": PAGE_SIZE}, timeout=(5, 18), max_bytes=4 * 1024 * 1024,
    )
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise IntegrationError("A página do GitLab está incompleta ou tem formato inválido.")
    following = headers.get("X-Next-Page")
    if following is None:
        following = str(page + 1) if 'rel="next"' in headers.get("Link", "") or len(rows) == PAGE_SIZE else ""
    if not following:
        return rows, None
    if not rows or not following.isascii() or not following.isdigit() or not page < int(following) <= 10000:
        raise IntegrationError("A paginação do GitLab retornou um cursor inválido.")
    return rows, int(following)


def record_issue(progress, description):
    progress["issue_count"] += 1
    if progress["phase"] == "inventory":
        progress["inventory_issues"] += 1
    if len(progress["issues"]) < MAX_ISSUES:
        progress["issues"].append(description[:380])


def squad_prefixes(connection):
    return sorted(
        ((f"{path.casefold()}/", identifier) for path, identifier in
         Squad.objects.filter(gitlab_connection=connection).exclude(gitlab_group="").values_list("gitlab_group", "pk")),
        key=lambda pair: -len(pair[0]),
    )


def save_discovered(connection, row, token, squads):
    identifier, path = row["id"], row["path_with_namespace"]
    if type(identifier) is not int or identifier < 1 or not isinstance(path, str) or not GROUP_PATH.fullmatch(path):
        raise IntegrationError("Um projeto GitLab veio sem ID ou caminho válido.")
    legacy = is_legacy_gitlab_path(path, connection.options)
    if row.get("archived") and not legacy:
        return
    if Asset.objects.filter(connection=connection, gitlab_id=identifier, gitlab_seen_token=token).exists():
        return
    squad_id = next((identifier for prefix, identifier in squads if path.casefold().startswith(prefix)), None)
    update_repository(
        connection, identifier, {
            "gitlab_path": path, "default_branch": row.get("default_branch") or "",
            "web_url": https_link(row.get("web_url")), "gitlab_seen_token": token,
        }, squad_id=squad_id, legacy=legacy,
    )


def discover_step(client, connection, progress, token, squads, checkpoint):
    kind, path, page = progress["items"][0]
    progress["step"] = f"{path} · página {page}" if kind != "project" else path
    checkpoint()
    encoded = quote(path, safe="")
    if kind == "project":
        project, _ = client.json(f"/api/v4/projects/{encoded}", missing=True, timeout=(5, 18))
        if not isinstance(project, dict) or str(project.get("path_with_namespace", "")).casefold() != path.casefold():
            raise IntegrationError("Projeto não encontrado ou invisível ao token.")
        save_discovered(connection, project, token, squads)
        progress["items"].pop(0)
        return

    prefix = f"{path.casefold()}/"
    base = f"/api/v4/groups/{encoded}"
    if kind == "subgroups":
        rows, following = checked_page(client, f"{base}/descendant_groups", page, all_available="true")
        for row in rows:
            subgroup = row.get("full_path")
            if not isinstance(subgroup, str) or not GROUP_PATH.fullmatch(subgroup) or not subgroup.casefold().startswith(prefix):
                continue
            covered = Asset.objects.filter(connection=connection, gitlab_seen_token=token,
                                           gitlab_path__iregex=rf"^{re.escape(subgroup)}/[^/]+$").exists()
            if not covered:
                progress["items"].append(["subgroup", subgroup, 1])
    else:
        legacy = is_legacy_gitlab_path(path + "/placeholder", connection.options)
        archive = {} if legacy else {"archived": "false"}
        rows, following = checked_page(
            client, f"{base}/projects", page, include_subgroups="true" if kind == "group" else "false",
            with_shared="false", order_by="id", sort="asc", **archive,
        )
        for row in rows:
            check_cancellation()
            name = row.get("path_with_namespace")
            if not isinstance(name, str) or not GROUP_PATH.fullmatch(name):
                raise IntegrationError("Um projeto GitLab veio sem caminho válido.")
            direct = name.casefold().rsplit("/", 1)[0] == path.casefold()
            if name.casefold().startswith(prefix) and (kind == "group" or direct):
                save_discovered(connection, row, token, squads)
    if following:
        progress["items"][0][2] = following
    else:
        progress["items"].pop(0)


def review_assets(connection, token):
    return Asset.objects.filter(
        connection=connection, gitlab_seen_token=token, discoverable=True, inventory_excluded=False, legacy_since__isnull=True,
    )


def detail_step(client, connection, progress, token, squads, user, checkpoint):
    asset = review_assets(connection, token).exclude(gitlab_detail_token=token).order_by("pk").first()
    if asset is None:
        return False
    progress["step"] = asset.gitlab_path
    checkpoint()
    project = {"id": asset.gitlab_id, "path_with_namespace": asset.gitlab_path, "default_branch": asset.default_branch, "web_url": asset.web_url}
    squad = next((identifier for prefix, identifier in squads if asset.gitlab_path.casefold().startswith(prefix)), None)
    templates = {item["name"]: item for item in connection.options.get("reports", [])}
    for message in sync_gitlab_project(client, connection, project, asset, squad, templates, user, retry_http=True):
        record_issue(progress, message)
    for message in sync_references(connection, client, discovered_project_ids={asset.gitlab_id}, asset_scope=asset, retry_http=True):
        record_issue(progress, message)
    Asset.objects.filter(pk=asset.pk, gitlab_seen_token=token).update(gitlab_detail_token=token)
    progress["processed"] += 1
    return True


def finish_run(query, progress, status, error=""):
    progress.update(phase="finished", finished=timezone.now().isoformat(), notice="", defer_until="", items=[], in_flight=False)
    values = {"sync_state": status, "sync_state_at": timezone.now(), "last_error": error[:240], "sync_progress": progress}
    if status == State.SUCCESS:
        values["last_success"] = timezone.now()
    query.filter(sync_state=State.RUNNING).update(**values)


def retry_later(progress, exc):
    progress["retries"] += 1
    if progress["retries"] > MAX_RETRIES:
        return False
    raw = getattr(exc, "retry_after", None)
    recommended = int(raw) if isinstance(raw, str) and raw.isascii() and raw.isdigit() and len(raw) <= 8 else 0
    delay = max(30 * 2 ** (progress["retries"] - 1), recommended)
    status = getattr(exc, "status", None)
    why = f"GitLab HTTP {status}" if status else "Tempo do lote excedido"
    progress["defer_until"] = (timezone.now() + timedelta(seconds=delay)).isoformat()
    progress["notice"] = f"{why}. Próxima tentativa após {delay} s."
    return True


def run_slice(connection_id, token):
    query = Connection.objects.filter(pk=connection_id, sync_token=token, sync_progress__mode=MODE)
    with transaction.atomic():
        connection = query.select_for_update().filter(sync_state__in=[State.QUEUED, State.RUNNING, State.STOPPING]).first()
        if connection is None:
            return
        progress = connection.sync_progress
        if connection.sync_state == State.STOPPING:
            progress.update(finished=timezone.now().isoformat(), notice="", defer_until="", items=[])
            query.update(sync_state=State.CANCELLED, sync_state_at=timezone.now(), sync_progress=progress)
            return
        if progress["defer_until"] and parse_datetime(progress["defer_until"]) > timezone.now():
            return
        if connection.sync_state == State.QUEUED:
            progress["started"] = timezone.now().isoformat()
            query.update(sync_state=State.RUNNING, sync_state_at=timezone.now(), sync_progress=progress)

    def ensure_running():
        if not query.filter(sync_state=State.RUNNING, enabled=True).exists():
            raise SyncCancelled

    def checkpoint():
        progress["in_flight"] = True
        query.filter(sync_state=State.RUNNING).update(sync_state_at=timezone.now(), sync_progress=progress)

    try:
        if not connection.enabled or options_hash(connection.options) != progress["options_hash"]:
            finish_run(query, progress, State.FAILED, "A configuração mudou durante a execução. Inicie uma nova sincronização.")
            return
        validate_connection_options("gitlab", connection.options)
        user = get_user_model().objects.filter(pk=progress["actor"], is_active=True).first()
        if user is None or not can_configure(user):
            finish_run(query, progress, State.FAILED, "O usuário que iniciou a sincronização perdeu o acesso.")
            return
        if not progress.get("initialized"):
            progress.update(items=initial_items(connection.options), initialized=True)
        if progress.get("in_flight"):
            progress["in_flight"] = False
            if not retry_later(progress, RuntimeError("Worker interrompido")):
                finish_run(query, progress, State.FAILED, f"O worker parou repetidamente em {progress['step']}.")
                return
            progress["notice"] = "O worker parou durante o lote. O processamento será retomado do ponto salvo."
            query.filter(sync_state=State.RUNNING).update(sync_state_at=timezone.now(), sync_progress=progress)
            return
        client = GitLab(connection)
        squads = squad_prefixes(connection)
        progress["defer_until"] = progress["notice"] = ""
        deadline = monotonic() + SLICE_SECONDS
        limit = INVENTORY_STEPS if progress["phase"] == "inventory" else DETAIL_STEPS
        with cancellation_check(ensure_running):
            for _ in range(limit):
                check_cancellation()
                if monotonic() >= deadline:
                    break
                inventory = progress["phase"] == "inventory"
                if inventory and not progress["items"]:
                    if not progress["inventory_issues"]:
                        Asset.objects.filter(connection=connection, gitlab_id__isnull=False).exclude(gitlab_seen_token=token).update(discoverable=False)
                    progress.update(
                        phase="details", discovered=Asset.objects.filter(connection=connection, gitlab_seen_token=token).count(),
                        total=review_assets(connection, token).count(), step="",
                    )
                    break

                try:
                    if inventory:
                        discover_step(client, connection, progress, token, squads, checkpoint)
                    elif not detail_step(client, connection, progress, token, squads, user, checkpoint):
                        issues = progress["issue_count"]
                        status = State.PARTIAL if issues and progress["discovered"] else State.FAILED if issues else State.SUCCESS
                        error = f"{issues} pendência(s). {progress['issues'][0]}" if issues else ""
                        finish_run(query, progress, status, error)
                        return
                except (IntegrationError, ValidationError, ValueError, KeyError, TypeError) as exc:
                    if isinstance(exc, HttpIntegrationError):
                        if exc.status == 401:
                            finish_run(query, progress, State.FAILED, "GitLab HTTP 401. Confira se o token está ativo e foi gravado na conexão.")
                            return
                        if exc.status in {429, 502, 503, 504}:
                            if retry_later(progress, exc):
                                break
                            finish_run(query, progress, State.FAILED, f"GitLab HTTP {exc.status} persistiu após {MAX_RETRIES} tentativas em {progress['step']}.")
                            return
                    record_issue(progress, f"{progress['step']}: {safe_message(exc)}")
                    if inventory:
                        progress["items"].pop(0)
                    else:
                        asset = review_assets(connection, token).filter(gitlab_path=progress["step"]).exclude(gitlab_detail_token=token).first()
                        if asset:
                            Asset.objects.filter(pk=asset.pk).update(gitlab_detail_token=token)
                            progress["processed"] += 1
                progress["retries"] = 0
                progress["in_flight"] = False
                if inventory:
                    progress["discovered"] = Asset.objects.filter(connection=connection, gitlab_seen_token=token).count()
                query.filter(sync_state=State.RUNNING).update(sync_state_at=timezone.now(), sync_progress=progress)
    except SyncCancelled:
        if query.filter(sync_state=State.RUNNING, enabled=False).exists():
            finish_run(query, progress, State.FAILED, "A conexão foi desativada durante a execução.")
        progress.update(finished=timezone.now().isoformat(), notice="", defer_until="", items=[])
        query.filter(sync_state=State.STOPPING).update(sync_state=State.CANCELLED, sync_state_at=timezone.now(), sync_progress=progress)
        return
    except SoftTimeLimitExceeded as exc:
        if not retry_later(progress, exc):
            finish_run(query, progress, State.FAILED, f"O limite de tempo foi atingido repetidamente em {progress['step']}.")
            return
    except (IntegrationError, ValidationError) as exc:
        finish_run(query, progress, State.FAILED, safe_message(exc))
        return
    except Exception:
        logger.exception("Falha no lote GitLab da conexão %s.", connection_id)
        finish_run(query, progress, State.FAILED, f"Erro inesperado em {progress['step'] or 'preparação do lote'}. Consulte o log do worker.")
        return
    progress["in_flight"] = False
    query.filter(sync_state=State.RUNNING).update(sync_state_at=timezone.now(), sync_progress=progress)
