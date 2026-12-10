from celery import shared_task


# DefectDojo adds task context before Celery validates the callable signature.
@shared_task(name="zenvi.tasks.send_sla_alerts", ignore_result=True, soft_time_limit=540, time_limit=570)
def send_sla_alerts(**_task_context):
    from .alerts import run_alerts

    run_alerts(max_sends=30)


@shared_task(name="zenvi.tasks.send_manual_alert", ignore_result=True, soft_time_limit=540, time_limit=570)
def send_manual_alert(request_id, squad_id, subject, message, **_task_context):
    from .manual_alerts import send_queued_alert

    send_queued_alert(request_id, squad_id, subject, message)


@shared_task(name="zenvi.tasks.refresh_cves", ignore_result=True, soft_time_limit=480, time_limit=510)
def refresh_cves(**_task_context):
    from .cve_catalog import refresh_catalog

    refresh_catalog()


@shared_task(name="zenvi.tasks.refresh_repository_evidence", ignore_result=True, soft_time_limit=250, time_limit=280)
def refresh_repository_evidence(**_task_context):
    from .repository_refresh import refresh_repository_inventory

    refresh_repository_inventory()


@shared_task(name="zenvi.tasks.refresh_repository_security", ignore_result=True, soft_time_limit=240, time_limit=270)
def refresh_repository_security(asset_id=None, **_task_context):
    from .repository_security import refresh_security_reports

    return refresh_security_reports(asset_id=asset_id)


@shared_task(name="zenvi.tasks.advance_gitlab_sync", ignore_result=True, soft_time_limit=82, time_limit=95)
def advance_gitlab_sync(**_task_context):
    from django.db.models import Q
    from django.utils import timezone

    from .gitlab_batches import MODE, run_slice
    from .integration_sync import QUEUE_TIMEOUT, SyncBusy, sync_execution_lock
    from .models import Connection

    state = Connection.SyncState
    now = timezone.now()
    try:
        with sync_execution_lock():
            runs = Connection.objects.filter(provider="gitlab", sync_progress__mode=MODE, sync_token__isnull=False)
            runs.filter(sync_state=state.QUEUED, sync_state_at__lte=now - QUEUE_TIMEOUT).update(
                sync_state=state.FAILED, sync_state_at=now, last_error="A fila expirou antes de o worker iniciar o GitLab.",
            )
            job = runs.filter(
                Q(sync_state=state.STOPPING)
                | (Q(sync_state__in=[state.QUEUED, state.RUNNING])
                   & (Q(sync_progress__defer_until="") | Q(sync_progress__defer_until__lte=now.isoformat()))),
            ).order_by("sync_state_at", "pk").values_list("pk", "sync_token").first()
            if job:
                run_slice(*job)
    except SyncBusy:
        return


@shared_task(
    name="zenvi.tasks.synchronize_connections", ignore_result=True,
    soft_time_limit=780, time_limit=810,
)
def synchronize_connections(actor_id, ids, job_token=None, **_task_context):
    from django.contrib.auth import get_user_model
    from django.db.models import Q

    from .access import can_configure
    from .gitlab_batches import MODE
    from .integration_sync import SyncBusy, fail_job, run_sync
    from .models import Connection

    user = get_user_model().objects.filter(pk=actor_id, is_active=True).first()
    if user is None or not can_configure(user):
        if job_token:
            fail_job(job_token, "O usuário que solicitou a sincronização perdeu o acesso.")
        return
    if job_token:
        waiting = Connection.objects.filter(pk__in=ids, sync_token=job_token, sync_state=Connection.SyncState.QUEUED)
        # The periodic worker advances GitLab slices even if the initial broker delivery is interrupted.
        ids = list(waiting.filter(Q(sync_progress__mode__isnull=True) | ~Q(sync_progress__mode=MODE)).values_list("pk", flat=True))
        if not ids:
            return
    try:
        if job_token:
            run_sync(user, ids=ids, job_token=job_token)
        else:
            run_sync(user, ids=ids)
    except SyncBusy as exc:
        if synchronize_connections.request.retries >= 30:
            if job_token:
                fail_job(job_token, "A fila aguardou outra execução por tempo demais.")
            return
        raise synchronize_connections.retry(exc=exc, countdown=30, max_retries=30)
