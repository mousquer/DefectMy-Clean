from celery import shared_task


# DefectDojo adds task context before Celery validates the callable signature.
@shared_task(name="zenvi.tasks.send_sla_alerts", ignore_result=True, soft_time_limit=540, time_limit=570)
def send_sla_alerts(**_task_context):
    from .alerts import run_alerts

    run_alerts(max_sends=30)


@shared_task(
    name="zenvi.tasks.synchronize_connections", ignore_result=True,
    soft_time_limit=780, time_limit=810,
)
def synchronize_connections(actor_id, ids, **_task_context):
    from django.contrib.auth import get_user_model

    from .access import can_configure
    from .integration_sync import SyncBusy, run_sync

    user = get_user_model().objects.filter(pk=actor_id, is_active=True).first()
    if user is None or not can_configure(user):
        return
    try:
        run_sync(user, ids=ids)
    except SyncBusy as exc:
        raise synchronize_connections.retry(exc=exc, countdown=30, max_retries=30)
