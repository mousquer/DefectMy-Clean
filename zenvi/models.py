from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator, URLValidator
from django.db import models
from django.db.models.functions import Lower

from .alert_models import ActionPlan, AlertDelivery, AlertRule  # noqa: F401
from .identity_models import LoginBranding, OktaIdentity  # noqa: F401

https_only = URLValidator(schemes=["https"])


class Squad(models.Model):
    name = models.CharField("Nome", max_length=120, unique=True)
    business_unit = models.CharField("Unidade de negócio (BU)", max_length=120, blank=True)
    tech_lead = models.ForeignKey(settings.AUTH_USER_MODEL, verbose_name="Tech Lead", on_delete=models.SET_NULL,
                                  related_name="+", null=True, blank=True)
    product_manager = models.ForeignKey(settings.AUTH_USER_MODEL, verbose_name="PM", on_delete=models.SET_NULL,
                                        related_name="+", null=True, blank=True)
    product_owner = models.ForeignKey(settings.AUTH_USER_MODEL, verbose_name="PO", on_delete=models.SET_NULL,
                                      related_name="+", null=True, blank=True)
    coordinator = models.ForeignKey(settings.AUTH_USER_MODEL, verbose_name="Coordenador", on_delete=models.SET_NULL,
                                    related_name="+", null=True, blank=True)
    manager = models.ForeignKey(settings.AUTH_USER_MODEL, verbose_name="Gerente", on_delete=models.SET_NULL,
                                related_name="+", null=True, blank=True)
    gitlab_connection = models.ForeignKey("zenvi.Connection", verbose_name="Conexão GitLab", on_delete=models.PROTECT,
                                          related_name="mapped_squads", limit_choices_to={"provider": "gitlab"},
                                          null=True, blank=True)
    gitlab_group = models.CharField("Grupo GitLab", max_length=512, blank=True)
    okta_group = models.CharField("Grupo Okta", max_length=255, blank=True)
    alert_owners = models.ManyToManyField(
        settings.AUTH_USER_MODEL, blank=True, related_name="zenvi_alert_squads",
        verbose_name="Responsáveis pelos avisos",
        help_text="Usuários ativos com e-mail cadastrado. Sem responsáveis definidos, use os líderes do squad.",
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=("okta_group",), condition=~models.Q(okta_group=""),
                                    name="zenvi_unique_okta_squad_group",
                                    violation_error_message="Este grupo Okta já está vinculado a um squad."),
            models.UniqueConstraint(Lower("gitlab_group"), "gitlab_connection", condition=~models.Q(gitlab_group=""),
                                    name="zenvi_unique_gitlab_squad_group",
                                    violation_error_message="Este grupo GitLab já está vinculado a um squad nesta conexão."),
        ]

    def clean(self):
        from .providers import GROUP_PATH

        if bool(self.gitlab_connection_id) != bool(self.gitlab_group):
            raise ValidationError({"gitlab_group": "Informe a conexão e o caminho do grupo GitLab juntos."})
        if self.gitlab_group and (
            not GROUP_PATH.fullmatch(self.gitlab_group)
            or any(part in {".", ".."} for part in self.gitlab_group.split("/"))
        ):
            raise ValidationError({"gitlab_group": "Informe o caminho do grupo, por exemplo empresa/plataforma."})

    def __str__(self):
        return self.name


class Membership(models.Model):
    class Role(models.TextChoices):
        ADMIN = "admin", "Admin"
        MANAGER = "manager", "Gerente"
        LEAD = "lead", "Product Manager / Tech Leader"
        SRE = "sre", "SRE"
        DEV = "dev", "DEV"

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    role = models.CharField("Perfil", max_length=12, choices=Role.choices)
    squads = models.ManyToManyField(Squad, blank=True, verbose_name="Squads")
    gitlab_group_prefixes = models.TextField(
        "Grupos GitLab ou organizações GitHub", blank=True,
        help_text="Um caminho por linha no formato conexão:empresa/produtos ou conexão:organizacao. Exclusivo para DEV.",
    )
    assets = models.ManyToManyField("Asset", blank=True, verbose_name="Repositórios autorizados")

    def __str__(self):
        return str(self.user)


class Connection(models.Model):
    class Provider(models.TextChoices):
        GITLAB = "gitlab", "GitLab"
        GITHUB = "github", "GitHub"
        OPENASM = "openasm", "OpenASM"
        TENABLE = "tenable", "Tenable Cloud"
        VANTA = "vanta", "Vanta"
        MOVIDESK = "movidesk", "Movidesk"
        CLAUDE = "claude", "Claude"
        GEMINI = "gemini", "Gemini"
        DATADOG = "datadog", "Datadog"
        AWS = "aws", "AWS Security Hub"
        GOOGLECHAT = "googlechat", "Google Chat"

    class SyncState(models.TextChoices):
        IDLE = "", "Nunca sincronizada"
        QUEUED = "queued", "Na fila"
        RUNNING = "running", "Sincronizando"
        STOPPING = "stopping", "Parando…"
        CANCELLED = "cancelled", "Cancelada"
        SUCCESS = "success", "Concluída"
        FAILED = "failed", "Falhou"
        PARTIAL = "partial", "Concluída com pendências"

    name = models.SlugField("Nome", max_length=80, unique=True)
    provider = models.CharField("Provedor", max_length=12, choices=Provider.choices)
    enabled = models.BooleanField("Ativa", default=True)
    secret_name = models.CharField(
        "Prefixo legado das variáveis de ambiente", max_length=64, blank=True,
        validators=[RegexValidator(r"^[A-Z][A-Z0-9_]*$")],
    )
    options = models.JSONField("Opções", default=dict, blank=True)
    sync_state = models.CharField(max_length=10, choices=SyncState.choices, blank=True, default="", editable=False)
    sync_state_at = models.DateTimeField(null=True, blank=True, editable=False)
    sync_token = models.UUIDField(null=True, blank=True, editable=False)
    last_success = models.DateTimeField(null=True, blank=True, editable=False)
    last_error = models.CharField(max_length=240, blank=True, editable=False)
    sync_progress = models.JSONField(default=dict, blank=True, editable=False)

    class Meta:
        verbose_name = "conexão"
        verbose_name_plural = "conexões"

    def __str__(self):
        return self.name


class ConnectionCredential(models.Model):
    connection = models.OneToOneField(Connection, on_delete=models.CASCADE, related_name="web_credentials")
    encrypted_values = models.TextField(editable=False)


class IntegrationOrigin(models.Model):
    class Kind(models.TextChoices):
        GITLAB = "gitlab", "GitLab"
        OPENASM = "openasm", "OpenASM"
        ARTIFACT = "artifact", "Armazenamento de artefatos"

    kind = models.CharField("Uso", max_length=10, choices=Kind.choices)
    url = models.URLField("Origem HTTPS", max_length=255, validators=[https_only])

    class Meta:
        verbose_name = "origem autorizada de integração"
        verbose_name_plural = "origens autorizadas de integração"
        constraints = [models.UniqueConstraint(fields=("kind", "url"), name="zenvi_unique_integration_origin")]

    def __str__(self):
        return self.url


class Asset(models.Model):
    class Kind(models.TextChoices):
        REPOSITORY = "repo", "Repositório"
        NETWORK = "network", "Infraestrutura"
        WEB = "web", "Aplicação web"

    class Exposure(models.TextChoices):
        INTERNAL = "internal", "Interno"
        EXTERNAL = "external", "Externo"

    product = models.OneToOneField("dojo.Product", on_delete=models.PROTECT, related_name="zenvi_asset")
    squad = models.ForeignKey(Squad, null=True, blank=True, on_delete=models.SET_NULL)
    squad_automatic = models.BooleanField(default=False, editable=False)
    kind = models.CharField("Tipo", max_length=12, choices=Kind.choices, default=Kind.REPOSITORY)
    exposure = models.CharField("Produto", max_length=10, choices=Exposure.choices, blank=True)
    environments = models.CharField(
        "Ambientes", max_length=160, blank=True,
        help_text="Tags separadas por vírgula, ex. produção, stage, homologação.",
    )
    technologies = models.CharField("Tecnologias", max_length=250, blank=True)
    tags = models.CharField(max_length=250, blank=True)
    connection = models.ForeignKey(Connection, on_delete=models.PROTECT, null=True, blank=True)
    gitlab_id = models.PositiveBigIntegerField(null=True, blank=True)
    gitlab_path = models.CharField(max_length=512, blank=True, db_index=True)
    github_id = models.PositiveBigIntegerField(null=True, blank=True, editable=False)
    github_path = models.CharField(max_length=512, blank=True, db_index=True, editable=False)
    web_url = models.URLField(max_length=650, blank=True, validators=[https_only])
    default_branch = models.CharField(max_length=255, blank=True)
    languages = models.JSONField(default=dict, blank=True, editable=False)
    technology_evidence = models.JSONField(default=list, blank=True, editable=False)
    evidence_commit = models.CharField(max_length=100, blank=True, editable=False)
    deployment_urls = models.JSONField(default=list, blank=True, editable=False)
    published_urls = models.TextField("Endpoints confirmados", blank=True)
    evidence_at = models.DateTimeField(null=True, blank=True, editable=False)
    evidence_attempted_at = models.DateTimeField(null=True, blank=True, editable=False)
    security_checked_at = models.DateTimeField(null=True, blank=True, editable=False, db_index=True)
    security_status = models.JSONField(default=dict, blank=True, editable=False)
    deployment_evidence = models.JSONField(default=list, blank=True, editable=False)
    application_kind = models.CharField(max_length=12, blank=True)
    owners = models.JSONField(default=list, blank=True, editable=False)
    codeowners = models.JSONField(default=list, blank=True, editable=False)
    commit_sha = models.CharField(max_length=100, blank=True, editable=False)
    commit_author = models.CharField(max_length=255, blank=True, editable=False)
    commit_url = models.URLField(max_length=750, blank=True, editable=False)
    commit_at = models.DateTimeField("Último commit", null=True, blank=True, editable=False)
    mr_url = models.URLField(max_length=750, blank=True, editable=False)
    mr_at = models.DateTimeField("Última atividade de MR/PR", null=True, blank=True, editable=False)
    synced_at = models.DateTimeField(null=True, blank=True, editable=False)
    gitlab_seen_token = models.UUIDField(null=True, blank=True, editable=False)
    gitlab_detail_token = models.UUIDField(null=True, blank=True, editable=False)
    discoverable = models.BooleanField(default=True, editable=False)
    inventory_excluded = models.BooleanField("Excluído do inventário", default=False, editable=False)
    legacy_since = models.DateTimeField("Descontinuação observada em", null=True, blank=True, editable=False)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=("connection", "gitlab_id"), name="zenvi_gitlab_project"),
            models.UniqueConstraint(fields=("connection", "github_id"), name="zenvi_github_repository"),
        ]

    @property
    def repository_path(self):
        return self.gitlab_path or self.github_path

    @property
    def repository_name(self):
        return self.repository_path.rsplit("/", 1)[-1] or str(self.product)

    def __str__(self):
        return self.repository_path or str(self.product)


class ScanFeed(models.Model):
    class Source(models.TextChoices):
        GITLAB = "gitlab", "GitLab CI"
        NETWORK = "network", "Tenable Redes"
        WAS = "was", "Tenable WAS"
        OPENASM = "openasm", "OpenASM"
        DATADOG = "datadog", "Datadog"
        AWS = "aws", "AWS Security Hub"
        MANUAL = "manual", "Envio manual"

    class Category(models.TextChoices):
        SCA = "sca", "SCA"
        INFRA = "infra", "Infraestrutura / IaC"
        APP = "app", "Aplicação"
        SCORECARD = "scorecard", "OpenSSF Scorecard"

    asset = models.ForeignKey(Asset, on_delete=models.PROTECT)
    connection = models.ForeignKey(Connection, on_delete=models.PROTECT, null=True, blank=True)
    name = models.SlugField(max_length=80)
    source = models.CharField(max_length=10, choices=Source.choices)
    category = models.CharField(max_length=10, choices=Category.choices)
    scan_type = models.CharField("Parser DefectDojo", max_length=160)
    external_id = models.CharField(
        "Job GitLab ou scan ID Tenable Redes / UUID de asset WAS", max_length=255, blank=True,
    )
    artifact_path = models.CharField("Caminho do artefato GitLab", max_length=400, blank=True)
    close_missing = models.BooleanField("Encerrar ausentes em relatório completo", default=False)
    enabled = models.BooleanField(default=True)
    test = models.OneToOneField("dojo.Test", on_delete=models.SET_NULL, null=True, blank=True, editable=False,
                                related_name="zenvi_feed")
    managed_by_connection = models.BooleanField(default=False, editable=False)
    last_digest = models.CharField(max_length=64, blank=True, editable=False)
    last_job_id = models.PositiveBigIntegerField(null=True, blank=True, editable=False)
    excluded_hosts = models.TextField(blank=True, max_length=30000)
    tenable_hosts = models.JSONField(default=list, blank=True, editable=False)
    tenable_snapshot_at = models.DateTimeField(null=True, blank=True, editable=False)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("asset", "name"), name="zenvi_asset_feed")]

    def __str__(self):
        return f"{self.asset} / {self.name}"


class RepositoryAlert(models.Model):
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE)
    source = models.CharField(max_length=16)
    external_id = models.CharField(max_length=200)
    title = models.CharField(max_length=360)
    state = models.CharField(max_length=30)
    severity = models.CharField(max_length=10)
    scanner = models.CharField(max_length=80)
    cves = models.JSONField(default=list)
    location = models.JSONField(default=dict, blank=True)
    url = models.URLField(max_length=650, blank=True)
    detected_at = models.DateTimeField(null=True, blank=True)
    is_open = models.BooleanField(default=False)
    present = models.BooleanField(default=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=("asset", "source", "external_id"), name="zenvi_repository_alert_identity"),
        ]


class CveRecord(models.Model):
    cve_id = models.CharField(primary_key=True, max_length=32)
    description = models.TextField(blank=True)
    status = models.CharField(max_length=80, blank=True)
    published_at = models.DateTimeField(null=True, blank=True)
    modified_at = models.DateTimeField(db_index=True)
    rules = models.JSONField(default=list, blank=True)


class Reference(models.Model):
    class Kind(models.TextChoices):
        GITLAB = "gitlab", "GitLab Issue / Card"
        VANTA = "vanta", "Risco Vanta"
        MOVIDESK = "movidesk", "Ticket Movidesk"
        SCORECARD = "scorecard", "Scorecard"
        CLAUDE = "claude", "Artefato Claude"
        EXCEL = "excel", "Planilha Excel"
        OTHER = "other", "Outro"

    finding = models.ForeignKey(
        "dojo.Finding", null=True, blank=True, on_delete=models.CASCADE, related_name="zenvi_references",
    )
    asset = models.ForeignKey(Asset, null=True, blank=True, on_delete=models.CASCADE, related_name="references")
    connection = models.ForeignKey(Connection, null=True, blank=True, on_delete=models.PROTECT)
    kind = models.CharField(max_length=12, choices=Kind.choices)
    external_id = models.CharField(max_length=200, blank=True)
    title = models.CharField("Título", max_length=255)
    url = models.URLField(max_length=800, blank=True, validators=[https_only])
    status = models.CharField(max_length=100, blank=True, editable=False)
    checked_at = models.DateTimeField(null=True, blank=True, editable=False)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=(models.Q(finding__isnull=False, asset__isnull=True)
                           | models.Q(finding__isnull=True, asset__isnull=False)),
                name="zenvi_reference_one_parent",
            ),
        ]

    def __str__(self):
        return self.title

    def clean(self):
        providers = {self.Kind.GITLAB: "gitlab", self.Kind.VANTA: "vanta", self.Kind.MOVIDESK: "movidesk"}
        if self.connection_id and self.connection.provider != providers.get(self.kind):
            raise ValidationError("A conexão deve corresponder ao tipo do vínculo.")
        if not self.url and not (self.connection_id and self.external_id):
            raise ValidationError("Informe uma URL ou uma conexão com ID externo.")


class SavedDashboard(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    name = models.CharField(max_length=80)
    filters = models.JSONField(default=dict)
    columns = models.JSONField(default=list)

    class Meta:
        ordering = ("name",)
        constraints = [models.UniqueConstraint(fields=("user", "name"), name="zenvi_user_dashboard")]
