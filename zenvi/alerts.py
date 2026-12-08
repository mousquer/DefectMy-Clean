import logging
import os
import smtplib
from dataclasses import dataclass
from datetime import date, timedelta
from urllib.parse import urlsplit

import requests
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.core.mail import EmailMessage, get_connection
from django.core.validators import validate_email
from django.db.models import Q
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding
from dojo.vulnerability.queries import (
    finding_ids_with_vulnerability_ids,
    finding_vulnerability_id_strings,
    vulnerability_id_prefetch,
)

from .alert_models import ActionPlan, AlertDelivery, AlertRule
from .dashboards import is_open
from .models import Membership
from .providers import CVE

logger = logging.getLogger(__name__)
TRIGGER = AlertRule.Trigger
STATUS = AlertDelivery.Status
CHANNEL = AlertDelivery.Channel


def finding_cves(finding):
    return sorted({
        value.upper() for value in [finding.cve, *finding_vulnerability_id_strings(finding)]
        if value and CVE.fullmatch(value)
    })


def critical_findings(findings):
    pattern = r"^CVE-[0-9]{4}-[0-9]{4,}$"
    associated = finding_ids_with_vulnerability_ids(pattern, lookup="iregex")
    return findings.filter(severity="Critical").filter(Q(cve__iregex=pattern) | Q(pk__in=associated))


def squad_responsibles(squad):
    users = get_user_model().objects.filter(is_active=True).exclude(email="")
    if squad is None:
        return users.none()
    explicit = users.filter(pk__in=squad.alert_owners.values("pk"))
    if explicit.exists():
        return explicit.order_by("first_name", "username")
    return users.filter(
        membership__squads=squad, membership__role=Membership.Role.LEAD,
    ).order_by("first_name", "username")


def action_assignees(asset):
    users = get_user_model().objects.filter(is_active=True)
    scope = Q(is_superuser=True)
    if asset.squad_id:
        scope |= Q(pk__in=squad_responsibles(asset.squad).values("pk"))
        scope |= Q(membership__squads=asset.squad, membership__role__in=[Membership.Role.LEAD, Membership.Role.DEV])
    return users.filter(scope).distinct().order_by("first_name", "username")


def candidate_findings(rule, today):
    if today < rule.starts_on:
        return Finding.objects.none()
    findings = Finding.objects.filter(
        is_open(), duplicate=False, archived_at__isnull=True,
        test__engagement__product__zenvi_asset__squad=rule.squad,
    )
    severities = AlertRule.Severity.values
    findings = findings.filter(severity__in=severities[severities.index(rule.minimum_severity):])
    if rule.trigger == TRIGGER.CRITICAL:
        findings = critical_findings(findings).filter(created__date__gte=rule.starts_on)
    elif rule.trigger == TRIGGER.FINDING:
        findings = findings.filter(created__date__gte=rule.starts_on)
    elif rule.trigger == TRIGGER.SLA_DUE:
        findings = findings.filter(sla_expiration_date__range=(today, today + timedelta(days=rule.advance_days)))
    else:
        findings = findings.filter(sla_expiration_date__gte=rule.starts_on, sla_expiration_date__lt=today)
    return findings.select_related("test__engagement__product__zenvi_asset__squad").prefetch_related(
        vulnerability_id_prefetch(),
    ).order_by("pk")


@dataclass(frozen=True)
class Notice:
    rule: AlertRule
    finding: Finding
    channel: str
    key: str
    destination: str
    occurrence: date
    subject: str
    message: str

    @property
    def channel_label(self):
        return CHANNEL(self.channel).label


def notices_for(rule, finding, today):
    asset = finding.test.engagement.product.zenvi_asset
    cves = finding_cves(finding)
    occurrence = finding.date if rule.trigger in {TRIGGER.CRITICAL, TRIGGER.FINDING} else finding.sla_expiration_date
    recipients = {}
    plan_users = ActionPlan.objects.filter(finding=finding).exclude(status=ActionPlan.Status.DONE).values("responsible_id")
    plan_owners = action_assignees(asset).filter(pk__in=plan_users)
    for user in [*squad_responsibles(rule.squad), *plan_owners]:
        address = user.email.strip()
        try:
            validate_email(address)
        except ValidationError:
            continue
        recipients[address.casefold()] = (user.get_full_name().strip() or user.username, address)
    values = {
        "squad": rule.squad.name, "ativo": str(asset), "achado": finding.title,
        "severidade": {"Critical": "Crítica", "High": "Alta", "Medium": "Média", "Low": "Baixa"}.get(
            finding.severity, finding.severity,
        ),
        "cves": ", ".join(cves) or "—",
        "prazo": finding.sla_expiration_date.strftime("%d/%m/%Y") if finding.sla_expiration_date else "—",
        "dias": max(0, (today - finding.date).days),
        "evento": rule.get_trigger_display(),
        "link": settings.SITE_URL.rstrip("/") + reverse("zenvi:finding", args=[finding.pk]),
    }

    def render(channel, key, destination, name, email):
        context = {**values, "nome": name, "email": email}
        subject = " ".join(rule.subject.format_map(context).splitlines())[:240]
        body = rule.message.format_map(context)
        return Notice(rule, finding, channel, key, destination, occurrence, subject, body)

    if rule.send_email:
        for key, (name, address) in recipients.items():
            yield render(CHANNEL.EMAIL, key, address, name, address)
    if rule.chat_provider:
        names = ", ".join(dict.fromkeys(name for name, _ in recipients.values())) or rule.squad.name
        yield render(rule.chat_provider, rule.webhook_variable, rule.chat_label, names, "")


def preview_notices(rule, today, *, limit=30):
    results = []
    for finding in candidate_findings(rule, today).iterator(chunk_size=100):
        for notice in notices_for(rule, finding, today):
            results.append(notice)
            if len(results) >= limit:
                return results, True
    return results, False


def permitted_chat_url(channel, url):
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        if (
            parsed.scheme != "https" or parsed.username or parsed.password
            or parsed.port not in (None, 443) or not parsed.path or parsed.fragment
        ):
            return False
    except ValueError:
        return False
    if channel == CHANNEL.SLACK:
        return host in {"hooks.slack.com", "hooks.slack-gov.com"} and parsed.path.startswith("/services/")
    return channel == CHANNEL.TEAMS and host.endswith((".logic.azure.com", ".api.powerplatform.com", ".cloud.microsoft"))


def send_notice(notice):
    if notice.channel == CHANNEL.EMAIL:
        if not settings.ZENVI_ALERT_FROM or not settings.ZENVI_SMTP_CONFIGURED:
            return STATUS.FAILED, "Remetente ou SMTP não configurado."
        try:
            email = EmailMessage(
                notice.subject, notice.message, settings.ZENVI_ALERT_FROM, [notice.destination],
                connection=get_connection(timeout=15),
            )
            if email.send() != 1:
                return STATUS.FAILED, "O serviço de e-mail recusou a mensagem."
        except (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused, smtplib.SMTPAuthenticationError, ValueError):
            return STATUS.FAILED, "O serviço de e-mail recusou o destinatário, o remetente ou a autenticação."
        except (smtplib.SMTPException, OSError):
            return STATUS.UNKNOWN, "O serviço de e-mail não confirmou a aceitação."
        return STATUS.SENT, ""

    url = os.getenv(notice.key, "")
    if not permitted_chat_url(notice.channel, url):
        return STATUS.FAILED, "Webhook ausente ou origem incompatível com o provedor selecionado."
    text = f"{notice.subject}\n\n{notice.message}"
    payload = {"text": text}
    if notice.channel == CHANNEL.SLACK:
        payload.update(mrkdwn=False, unfurl_links=False, unfurl_media=False)
    try:
        with requests.post(url, json=payload, timeout=(5, 15), allow_redirects=False, stream=True) as response:
            if 200 <= response.status_code < 300:
                return STATUS.SENT, ""
            state = STATUS.FAILED if response.status_code < 500 else STATUS.UNKNOWN
            return state, f"Provedor retornou HTTP {response.status_code}."
    except requests.RequestException:
        return STATUS.UNKNOWN, "O provedor de chat não confirmou a aceitação."


def deliver(notice, *, retry_failed=False):
    delivery, created = AlertDelivery.objects.get_or_create(
        rule=notice.rule, finding_key=notice.finding.pk, occurrence=notice.occurrence,
        event=notice.rule.trigger, channel=notice.channel, destination_key=notice.key,
        defaults={
            "finding": notice.finding, "destination": notice.destination,
            "squad_name": notice.rule.squad.name, "finding_title": notice.finding.title,
        },
    )
    if not created:
        if not retry_failed or not AlertDelivery.objects.filter(pk=delivery.pk, status=STATUS.FAILED).update(
            status=STATUS.SENDING, detail="",
        ):
            return None
    status, detail = send_notice(notice)
    AlertDelivery.objects.filter(pk=delivery.pk).update(
        status=status, detail=detail, sent_at=timezone.now() if status == STATUS.SENT else None,
    )
    return status


def run_alerts(*, rule_id=None, retry_failed=False, max_sends=100):
    if not settings.ZENVI_ALERTS_ENABLED:
        return {}
    today = timezone.localdate()
    AlertDelivery.objects.filter(
        status=STATUS.SENDING, created_at__lt=timezone.now() - timedelta(minutes=20),
    ).update(status=STATUS.UNKNOWN, detail="O processo terminou sem confirmação do provedor.")
    rules = AlertRule.objects.filter(enabled=True).select_related("squad")
    if rule_id is not None:
        rules = rules.filter(pk=rule_id)
    counts = {STATUS.SENT: 0, STATUS.FAILED: 0, STATUS.UNKNOWN: 0}
    for rule in rules:
        try:
            rule.full_clean()
        except ValidationError:
            logger.warning("Regra de aviso Zenvi %s inválida.", rule.pk)
            continue
        for finding in candidate_findings(rule, today).iterator(chunk_size=100):
            for notice in notices_for(rule, finding, today):
                status = deliver(notice, retry_failed=retry_failed)
                if status is not None:
                    counts[status] += 1
                    if sum(counts.values()) >= max_sends:
                        return counts
    return counts
