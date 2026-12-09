import logging

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import transaction
from django.utils import timezone

from .access import can_configure
from .alert_models import AlertDelivery, AlertRule
from .alerts import send_to_channel, squad_responsibles
from .code_search import redact_line
from .models import Connection

logger = logging.getLogger(__name__)
Channel = AlertDelivery.Channel
Status = AlertDelivery.Status


def manual_project_summary(name, open_count, url, *, repository):
    label = "Projeto" if repository else "Ativo"
    name = " ".join(name.split())
    return (
        "[Segurança] Revisão de vulnerabilidades",
        f"{label}: {name}\nAchados em aberto: {open_count}\n\nVer no painel: {url}",
    )


def manual_chat_destinations(squad_id):
    return Connection.objects.filter(
        enabled=True, provider=Connection.Provider.GOOGLECHAT,
        pk__in=AlertRule.objects.filter(squad_id=squad_id).values("chat_connection_id"),
    ).order_by("name")


def manual_email_destinations(squad):
    addresses = {}
    for person in squad_responsibles(squad):
        address = person.email.strip()
        try:
            validate_email(address)
        except ValidationError:
            continue
        addresses.setdefault(address.casefold(), address)
    return addresses


def fail_manual_queue(request_id, message):
    AlertDelivery.objects.filter(request_id=request_id, status=Status.QUEUED).update(
        status=Status.FAILED, detail=message,
    )


def queue_manual_alert(request_id, actor, asset, finding, destinations, subject, message):
    from .tasks import send_manual_alert

    created_count = 0
    with transaction.atomic():
        for channel, key, destination in destinations:
            _, created = AlertDelivery.objects.get_or_create(
                request_id=request_id, channel=channel, destination_key=key,
                defaults={
                    "requested_by": actor, "asset": asset, "finding": finding,
                    "finding_key": finding.pk if finding else 0,
                    "event": AlertDelivery.MANUAL, "occurrence": timezone.localdate(),
                    "destination": destination, "squad_name": asset.squad.name,
                    "finding_title": (redact_line(finding.title) if finding else str(asset))[:511],
                    "status": Status.QUEUED,
                },
            )
            created_count += created
    if not created_count:
        return False

    def enqueue():
        try:
            send_manual_alert.delay(str(request_id), asset.squad_id, subject, message)
        except Exception:
            logger.warning("Falha ao enfileirar aviso manual %s.", request_id)
            fail_manual_queue(request_id, "Não foi possível enviar o aviso à fila.")

    transaction.on_commit(enqueue)
    return True


def send_queued_alert(request_id, squad_id, subject, message):
    deliveries = AlertDelivery.objects.filter(request_id=request_id, status=Status.QUEUED).select_related(
        "asset__squad", "requested_by",
    ).order_by("pk")
    for delivery in deliveries:
        if not AlertDelivery.objects.filter(pk=delivery.pk, status=Status.QUEUED).update(status=Status.SENDING):
            continue
        status = Status.FAILED
        if not delivery.requested_by or not can_configure(delivery.requested_by):
            detail = "O solicitante perdeu a permissão de envio."
        elif delivery.asset is None or delivery.asset.squad_id != squad_id:
            detail = "O ativo mudou de squad após a confirmação."
        elif delivery.asset.inventory_excluded or delivery.asset.legacy_since:
            detail = "O ativo saiu do inventário monitorado após a confirmação."
        elif delivery.finding_key and not delivery.finding_id:
            detail = "O achado foi removido após a confirmação."
        elif delivery.channel == Channel.EMAIL:
            if not settings.ZENVI_ALERTS_ENABLED or not (
                delivery.destination_key in manual_email_destinations(delivery.asset.squad)
            ):
                detail = "O destinatário deixou de estar autorizado ou o e-mail foi desativado."
            else:
                status, detail = send_to_channel(delivery.channel, delivery.destination, subject, message)
        elif manual_chat_destinations(squad_id).filter(pk=delivery.destination_key).exists():
            status, detail = send_to_channel(
                delivery.channel, delivery.destination, subject, message, chat_connection_id=delivery.destination_key,
            )
        else:
            detail = "O destino do Google Chat deixou de estar vinculado ao squad."
        AlertDelivery.objects.filter(pk=delivery.pk).update(
            status=status, detail=detail, sent_at=timezone.now() if status == Status.SENT else None,
        )
