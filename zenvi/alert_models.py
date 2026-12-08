from string import Formatter

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, RegexValidator
from django.db import models
from django.utils import timezone

TEMPLATE_FIELDS = {
    "nome", "email", "squad", "ativo", "achado", "severidade", "cves",
    "prazo", "dias", "evento", "link",
}
DEFAULT_SUBJECT = "[Segurança] {evento} · {ativo}"
DEFAULT_MESSAGE = (
    "Olá, {nome}.\n\n{evento} no ativo {ativo}, squad {squad}.\n"
    "Achado: {achado}\nSeveridade: {severidade}\nCVE: {cves}\n"
    "Prazo de SLA: {prazo}\nDias desde a detecção: {dias}\n\n"
    "Acompanhe a correção em {link}"
)


def validate_alert_template(value):
    try:
        for _, field, spec, conversion in Formatter().parse(value):
            if field is not None and (field not in TEMPLATE_FIELDS or spec or conversion):
                raise ValueError
    except ValueError as exc:
        fields = ", ".join(sorted(TEMPLATE_FIELDS))
        raise ValidationError(f"Use apenas as variáveis disponíveis: {fields}.") from exc


class ActionPlan(models.Model):
    class Status(models.TextChoices):
        PLANNED = "planned", "Planejado"
        IN_PROGRESS = "doing", "Em execução"
        DONE = "done", "Concluído"

    finding = models.ForeignKey("dojo.Finding", on_delete=models.CASCADE, related_name="zenvi_plans")
    title = models.CharField("Título", max_length=160)
    steps = models.TextField("Plano de execução", max_length=6000)
    due_on = models.DateField("Prazo do plano")
    responsible = models.ForeignKey(
        settings.AUTH_USER_MODEL, verbose_name="Responsável", on_delete=models.SET_NULL,
        null=True, related_name="zenvi_assigned_plans",
    )
    status = models.CharField("Status", max_length=12, choices=Status.choices, default=Status.PLANNED)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="+",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    completed_at = models.DateTimeField(null=True, blank=True, editable=False)

    class Meta:
        indexes = [models.Index(fields=("due_on",), name="zenvi_plan_due")]
        ordering = ("due_on", "id")

    def __str__(self):
        return self.title


class AlertRule(models.Model):
    class Trigger(models.TextChoices):
        SLA_DUE = "due", "SLA a vencer"
        SLA_OVERDUE = "overdue", "SLA vencido"
        CRITICAL = "critical", "CVE crítico detectado"
        FINDING = "finding", "Novo achado"

    class Severity(models.TextChoices):
        INFO = "Info", "Informativa"
        LOW = "Low", "Baixa"
        MEDIUM = "Medium", "Média"
        HIGH = "High", "Alta"
        CRITICAL = "Critical", "Crítica"

    class ChatProvider(models.TextChoices):
        SLACK = "slack", "Slack"
        TEAMS = "teams", "Microsoft Teams"

    name = models.CharField("Nome", max_length=100)
    squad = models.ForeignKey("zenvi.Squad", verbose_name="Squad", on_delete=models.PROTECT)
    trigger = models.CharField("Evento", max_length=12, choices=Trigger.choices)
    minimum_severity = models.CharField(
        "Severidade mínima", max_length=10, choices=Severity.choices, default=Severity.INFO,
    )
    starts_on = models.DateField("Considerar eventos desde", default=timezone.localdate)
    advance_days = models.PositiveSmallIntegerField(
        "Antecedência em dias", default=3, validators=[MaxValueValidator(90)],
        help_text="Usada para avisos de SLA a vencer.",
    )
    send_email = models.BooleanField("Enviar e-mail aos responsáveis", default=False)
    chat_connection = models.ForeignKey(
        "zenvi.Connection", verbose_name="Destino no Google Chat", null=True, blank=True, on_delete=models.PROTECT,
        limit_choices_to={"provider": "googlechat"},
    )
    chat_provider = models.CharField("Chat legado", max_length=10, choices=ChatProvider.choices, blank=True)
    chat_label = models.CharField("Nome do destino", max_length=100, blank=True)
    webhook_variable = models.CharField(
        "Variável de ambiente do webhook", max_length=100, blank=True,
        validators=[RegexValidator(r"^ZENVI_CHAT_[A-Z0-9_]+$")],
        help_text="Exemplo: ZENVI_CHAT_PAGAMENTOS. Informe apenas o nome da variável.",
    )
    subject = models.CharField("Assunto", max_length=240, default=DEFAULT_SUBJECT, validators=[validate_alert_template])
    message = models.TextField("Mensagem", max_length=3000, default=DEFAULT_MESSAGE, validators=[validate_alert_template])
    enabled = models.BooleanField("Ativa", default=False)

    class Meta:
        ordering = ("squad__name", "name")
        verbose_name = "regra de aviso"
        verbose_name_plural = "regras de aviso"

    def __str__(self):
        return self.name

    def clean(self):
        if "\n" in self.subject or "\r" in self.subject:
            raise ValidationError({"subject": "Informe o assunto em uma única linha."})
        if self.chat_connection_id and self.chat_connection.provider != "googlechat":
            raise ValidationError({"chat_connection": "Escolha uma conexão do Google Chat."})
        if self.enabled and not (self.send_email or self.chat_connection_id):
            raise ValidationError("Escolha um destino do Google Chat ou marque o envio por e-mail.")


class AlertDelivery(models.Model):
    MANUAL = "manual"

    class Channel(models.TextChoices):
        EMAIL = "email", "E-mail"
        GOOGLECHAT = "googlechat", "Google Chat"
        SLACK = "slack", "Slack"
        TEAMS = "teams", "Microsoft Teams"

    class Status(models.TextChoices):
        QUEUED = "queued", "Na fila"
        SENDING = "sending", "Envio iniciado"
        SENT = "sent", "Aceito pelo provedor"
        FAILED = "failed", "Falha"
        UNKNOWN = "unknown", "Sem confirmação"
        SIMULATED = "simulated", "Simulado"

    rule = models.ForeignKey(AlertRule, null=True, on_delete=models.PROTECT)
    asset = models.ForeignKey("zenvi.Asset", null=True, on_delete=models.SET_NULL)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    request_id = models.UUIDField(null=True, editable=False)
    finding = models.ForeignKey("dojo.Finding", null=True, on_delete=models.SET_NULL, related_name="zenvi_deliveries")
    finding_key = models.PositiveBigIntegerField()
    event = models.CharField(max_length=12, choices=[*AlertRule.Trigger.choices, (MANUAL, "Aviso manual")])
    occurrence = models.DateField()
    channel = models.CharField(max_length=10, choices=Channel.choices)
    destination_key = models.CharField(max_length=254)
    destination = models.CharField(max_length=254)
    squad_name = models.CharField(max_length=120)
    finding_title = models.CharField(max_length=511)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.SENDING)
    created_at = models.DateTimeField(auto_now_add=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    detail = models.CharField(max_length=240, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=("rule", "finding_key", "event", "occurrence", "channel", "destination_key"),
                name="zenvi_unique_alert_delivery",
            ),
            models.UniqueConstraint(
                fields=("request_id", "channel", "destination_key"),
                name="zenvi_unique_manual_delivery",
            ),
        ]
        indexes = [models.Index(fields=("sent_at", "status"), name="zenvi_delivery_sent")]
        ordering = ("-created_at", "-id")
        verbose_name = "entrega de aviso"
        verbose_name_plural = "entregas de avisos"

    def __str__(self):
        return f"AV-{self.pk} · {self.get_channel_display()}"
