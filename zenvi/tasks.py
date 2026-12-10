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


@shared_task(
    name="zenvi.tasks.synchronize_connections", ignore_result=True,
    soft_time_limit=780, time_limit=810,
)
def synchronize_connections(actor_id, ids, job_token=None, **_task_context):
    from django.contrib.auth import get_user_model

    from .access import can_configure
    from .integration_sync import SyncBusy, fail_job, run_sync
    from .models import Connection

    user = get_user_model().objects.filter(pk=actor_id, is_active=True).first()
    if user is None or not can_configure(user):
        if job_token:
            fail_job(job_token, "O usuário que solicitou a sincronização perdeu o acesso.")
        return
    if job_token and not Connection.objects.filter(
        pk__in=ids, sync_token=job_token, sync_state=Connection.SyncState.QUEUED,
    ).exists():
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
