from datetime import timedelta
from uuid import uuid4

from django.core.exceptions import ValidationError
from django.db import connection as database, transaction
from django.db.models import Q
from django.utils import timezone

from .models import Connection
from .providers import IntegrationError, validate_connection_options
from .sync import safe_message, sync_cloud_security, sync_github, sync_gitlab, sync_openasm, sync_references, sync_tenable


SYNC_LOCK = 621748703762
QUEUE_TIMEOUT = timedelta(minutes=30)
RUN_TIMEOUT = timedelta(minutes=20)
State = Connection.SyncState
SYNC_PROVIDERS = ("gitlab", "github", "openasm", "tenable", "vanta", "movidesk", "datadog", "aws")


class SyncBusy(IntegrationError):
    pass


def recent_sync(now):
    return (
        Q(sync_state=State.QUEUED, sync_state_at__gt=now - QUEUE_TIMEOUT)
        | Q(sync_state=State.RUNNING, sync_state_at__gt=now - RUN_TIMEOUT)
    )


def sync_status(connection, now):
    state = connection.sync_state
    error = connection.last_error
    if state in {State.QUEUED, State.RUNNING}:
        timeout = QUEUE_TIMEOUT if state == State.QUEUED else RUN_TIMEOUT
        if connection.sync_state_at and connection.sync_state_at > now - timeout:
            error = ""
        else:
            state = State.FAILED
            error = "A execução parou de responder. Você pode tentar novamente."
    elif not state and error:
        state = State.FAILED
    elif not state and connection.last_success:
        state = State.SUCCESS
    return {
        "state": str(state), "label": State(state).label,
        "active": state in {State.QUEUED, State.RUNNING},
        "error": error,
        "last_success": timezone.localtime(connection.last_success).strftime("%d/%m/%Y %H:%M")
        if connection.last_success else "Sem conclusão registrada",
    }


def enqueue_sync(actor_id, ids):
    from .tasks import synchronize_connections

    now = timezone.now()
    token = uuid4()
    with transaction.atomic():
        pending = Connection.objects.filter(
            enabled=True, provider__in=SYNC_PROVIDERS, pk__in=ids,
        ).exclude(recent_sync(now)).select_for_update().order_by("pk")
        selected = list(pending.values_list("pk", flat=True))
        Connection.objects.filter(pk__in=selected).update(
            sync_state=State.QUEUED, sync_state_at=now, sync_token=token,
        )
    if selected:
        try:
            synchronize_connections.apply_async(
                args=(actor_id, selected), kwargs={"job_token": str(token)}, expires=int(QUEUE_TIMEOUT.total_seconds()),
            )
        except Exception:
            fail_job(token, "Não foi possível enviar a sincronização à fila.", queued_only=True)
            raise
    return selected


def fail_job(token, message, *, queued_only=False):
    states = [State.QUEUED] if queued_only else [State.QUEUED, State.RUNNING]
    Connection.objects.filter(sync_token=token, sync_state__in=states).update(
        sync_state=State.FAILED, sync_state_at=timezone.now(), last_error=message,
    )


def run_sync(user, *, name=None, ids=None, job_token=None):
    if database.vendor != "postgresql":
        raise IntegrationError("A sincronização requer PostgreSQL.")
    with database.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_lock(%s)", [SYNC_LOCK])
        if not cursor.fetchone()[0]:
            raise SyncBusy("Já existe uma sincronização em execução.")
        try:
            return sync_selected(user, name=name, ids=ids, job_token=job_token)
        finally:
            cursor.execute("SELECT pg_advisory_unlock(%s)", [SYNC_LOCK])


def sync_selected(user, *, name, ids, job_token=None):
    handlers = {
        "gitlab": lambda item: sync_gitlab(item, user),
        "github": sync_github,
        "openasm": lambda item: sync_openasm(item, user),
        "tenable": lambda item: sync_tenable(item, user),
        "vanta": sync_references,
        "movidesk": sync_references,
        "datadog": lambda item: sync_cloud_security(item, user),
        "aws": lambda item: sync_cloud_security(item, user),
    }
    connections = Connection.objects.filter(enabled=True, provider__in=SYNC_PROVIDERS).order_by("id")
    if name:
        connections = connections.filter(name=name)
    if ids is not None:
        connections = connections.filter(pk__in=ids)
    if job_token:
        connections = connections.filter(sync_token=job_token, sync_state=State.QUEUED)

    results = {}
    for connection in connections:
        token = job_token or uuid4()
        row = connections.filter(pk=connection.pk)
        now = timezone.now()
        if job_token:
            row = row.filter(sync_state_at__gt=now - QUEUE_TIMEOUT)
        if not row.update(sync_state=State.RUNNING, sync_state_at=now, sync_token=token):
            continue
        errors = []
        try:
            validate_connection_options(connection.provider, connection.options)
            errors.extend(handlers[connection.provider](connection))
        except (IntegrationError, ValidationError, ValueError, KeyError, TypeError) as exc:
            errors.append(safe_message(exc))
        except Exception:
            fail_job(token, "A sincronização foi interrompida. Consulte o log do worker.")
            raise
        updates = {"sync_state_at": timezone.now(), "sync_state": State.FAILED if errors else State.SUCCESS}
        if errors:
            updates["last_error"] = f"{len(errors)} falha(s). {errors[0]}"[:240]
        else:
            updates["last_success"] = updates["sync_state_at"]
            updates["last_error"] = ""
        Connection.objects.filter(pk=connection.pk, sync_token=token, sync_state=State.RUNNING).update(**updates)
        results[connection.name] = errors

    if job_token:
        fail_job(job_token, "A conexão foi desativada ou o prazo da fila terminou.", queued_only=True)
    return results
