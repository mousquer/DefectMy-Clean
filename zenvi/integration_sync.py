from contextlib import contextmanager
from datetime import timedelta
from uuid import UUID, uuid4

from django.core.exceptions import ValidationError
from django.db import connection as database, transaction
from django.db.models import Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from .models import Connection
from .providers import IntegrationError, validate_connection_options
from .sync import safe_message, sync_cloud_security, sync_github, sync_gitlab, sync_openasm, sync_references, sync_tenable
from .sync_control import SyncCancelled, cancellation_check, check_cancellation


SYNC_LOCK = 621748703762
QUEUE_TIMEOUT = timedelta(minutes=30)
RUN_TIMEOUT = timedelta(minutes=20)
State = Connection.SyncState
ACTIVE_STATES = {State.QUEUED, State.RUNNING, State.STOPPING}
CANCELLABLE_STATES = {State.QUEUED, State.RUNNING}
SYNC_PROVIDERS = ("gitlab", "github", "openasm", "tenable", "vanta", "movidesk", "datadog", "aws")


class SyncBusy(IntegrationError):
    pass


def recent_sync(now):
    return (
        Q(sync_state=State.QUEUED, sync_state_at__gt=now - QUEUE_TIMEOUT)
        | Q(sync_state__in=(State.RUNNING, State.STOPPING), sync_state_at__gt=now - RUN_TIMEOUT)
        | Q(sync_state=State.RUNNING, sync_progress__defer_until__gt=now.isoformat())
    )


def sync_status(connection, now):
    from .gitlab_batches import progress_summary

    state = connection.sync_state
    error = connection.last_error
    if state in ACTIVE_STATES:
        timeout = QUEUE_TIMEOUT if state == State.QUEUED else RUN_TIMEOUT
        defer_value = connection.sync_progress.get("defer_until")
        deferred = parse_datetime(defer_value) if defer_value and state == State.RUNNING else None
        if (deferred and deferred > now) or (connection.sync_state_at and connection.sync_state_at > now - timeout):
            error = ""
        else:
            state = State.FAILED
            error = (
                "O worker não confirmou o cancelamento no prazo. Confira o log antes de tentar novamente."
                if connection.sync_state == State.STOPPING
                else "A execução parou de responder. Você pode tentar novamente."
            )
    elif not state and error:
        state = State.FAILED
    elif not state and connection.last_success:
        state = State.SUCCESS
    return {
        "state": str(state), "label": State(state).label,
        "active": state in ACTIVE_STATES,
        "stop_token": str(connection.sync_token) if state in CANCELLABLE_STATES and connection.sync_token else "",
        "error": error,
        "progress": progress_summary(connection.sync_progress),
        "last_success": timezone.localtime(connection.last_success).strftime("%d/%m/%Y %H:%M")
        if connection.last_success else "Sem conclusão registrada",
    }


def enqueue_sync(actor_id, ids):
    from .gitlab_batches import new_batch_progress
    from .tasks import synchronize_connections

    now = timezone.now()
    token = uuid4()
    with transaction.atomic():
        pending = Connection.objects.filter(
            enabled=True, provider__in=SYNC_PROVIDERS, pk__in=ids,
        ).exclude(recent_sync(now)).select_for_update().order_by("pk")
        rows = list(pending)
        selected = [row.pk for row in rows]
        for row in rows:
            progress = new_batch_progress(row, actor_id) if row.provider == Connection.Provider.GITLAB else {}
            Connection.objects.filter(pk=row.pk).update(
                sync_state=State.QUEUED, sync_state_at=now, sync_token=token, sync_progress=progress, last_error="",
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


def request_sync_stop(connection_id, token):
    try:
        token = UUID(token)
    except (TypeError, ValueError):
        return None

    now = timezone.now()
    with transaction.atomic():
        row = Connection.objects.select_for_update().filter(
            pk=connection_id, provider__in=SYNC_PROVIDERS, sync_token=token,
            sync_state__in=CANCELLABLE_STATES,
        ).first()
        if row is None:
            return None
        new_state = State.CANCELLED if row.sync_state == State.QUEUED else State.STOPPING
        Connection.objects.filter(pk=row.pk).update(sync_state=new_state, sync_state_at=now, last_error="")
    return new_state


def fail_job(token, message, *, queued_only=False):
    states = [State.QUEUED] if queued_only else [State.QUEUED, State.RUNNING]
    Connection.objects.filter(sync_token=token, sync_state__in=states).update(
        sync_state=State.FAILED, sync_state_at=timezone.now(), last_error=message,
    )


@contextmanager
def sync_execution_lock():
    if database.vendor != "postgresql":
        raise IntegrationError("A sincronização requer PostgreSQL.")
    with database.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_lock(%s)", [SYNC_LOCK])
        if not cursor.fetchone()[0]:
            raise SyncBusy("Já existe uma sincronização em execução.")
        try:
            yield
        finally:
            cursor.execute("SELECT pg_advisory_unlock(%s)", [SYNC_LOCK])


def run_sync(user, *, name=None, ids=None, job_token=None):
    with sync_execution_lock():
        return sync_selected(user, name=name, ids=ids, job_token=job_token)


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
    cancelled = "Sincronização cancelada a pedido do usuário."
    for connection in connections:
        token = job_token or uuid4()
        row = connections.filter(pk=connection.pk)
        now = timezone.now()
        if job_token:
            row = row.filter(sync_state_at__gt=now - QUEUE_TIMEOUT)
        else:
            row = row.exclude(recent_sync(now))
        if not row.update(sync_state=State.RUNNING, sync_state_at=now, sync_token=token):
            continue

        execution = Connection.objects.filter(pk=connection.pk, sync_token=token)

        def ensure_running():
            if not execution.filter(sync_state=State.RUNNING).exists():
                raise SyncCancelled

        errors = []
        try:
            with cancellation_check(ensure_running):
                check_cancellation()
                validate_connection_options(connection.provider, connection.options)
                errors.extend(handlers[connection.provider](connection))
                check_cancellation()
        except SyncCancelled:
            errors = [cancelled]
        except (IntegrationError, ValidationError, ValueError, KeyError, TypeError) as exc:
            errors.append(safe_message(exc))
        except Exception:
            execution.filter(sync_state=State.STOPPING).update(sync_state=State.CANCELLED, sync_state_at=timezone.now())
            fail_job(token, "A sincronização foi interrompida. Consulte o log do worker.")
            raise
        updates = {"sync_state_at": timezone.now(), "sync_state": State.FAILED if errors else State.SUCCESS}
        if errors:
            updates["last_error"] = f"{len(errors)} falha(s). {errors[0]}"[:240]
        else:
            updates["last_success"] = updates["sync_state_at"]
            updates["last_error"] = ""
        if not execution.filter(sync_state=State.RUNNING).update(**updates):
            execution.filter(sync_state=State.STOPPING).update(sync_state=State.CANCELLED, sync_state_at=timezone.now())
            errors = [cancelled]
        results[connection.name] = errors

    if job_token:
        fail_job(job_token, "A conexão foi desativada ou o prazo da fila terminou.", queued_only=True)
    return results
