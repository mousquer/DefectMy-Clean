from django import forms
from django.core.exceptions import ValidationError
from django.db import transaction

from .gitlab_evidence import REPORTS
from .integration_credentials import CREDENTIAL_FIELDS, configured_credentials, encryption_configured, masked_credential
from .google_chat import validate_webhook
from .models import Asset, Connection, IntegrationOrigin, ScanFeed
from .providers import DATADOG_SITES, integration_origins, origin, validate_connection_options


PROVIDERS = {
    "gitlab": ("Inventário, commits, MRs, cards e artefatos de pipeline", ("base_url", "groups", "projects", "legacy_groups")),
    "github": ("Inventário, commits, pull requests e linguagens", ("organization", "repositories")),
    "openasm": ("Importação de achados já registrados no OpenASM", ("base_url",)),
    "tenable": ("Relatórios de redes e aplicações web", ()),
    "vanta": ("Status de riscos vinculados", ()),
    "movidesk": ("Status de tickets vinculados", ()),
    "claude": ("Resumos executivos com dados agregados", ("model",)),
    "gemini": ("Resumos executivos com dados agregados", ("model",)),
    "datadog": ("Achados do Datadog Security Monitoring", ("site", "finding_filter")),
    "aws": ("Achados já publicados no AWS Security Hub", ("region", "account_id")),
    "googlechat": ("Avisos de SLA e vulnerabilidades em espaços e conversas", ()),
}

EXTRA_PROVIDERS = {
    "datadog": "Site do Datadog, API Key e Application Key com acesso de leitura aos achados.",
    "aws": "Região do Security Hub e credenciais AWS com a permissão securityhub:GetFindings.",
    "googlechat": "URL do webhook criada em Apps e integrações no destino do Google Chat.",
}

ORIGIN_PROVIDERS = {"gitlab": IntegrationOrigin.Kind.GITLAB, "openasm": IntegrationOrigin.Kind.OPENASM}
ORIGIN_DEFAULTS = {"gitlab": "https://gitlab.com"}
OPTION_LABELS = {
    "base_url": "Endereço HTTPS",
    "groups": "Grupos GitLab",
    "legacy_groups": "Grupos de projetos descontinuados",
    "projects": "Projetos GitLab",
    "organization": "Organização GitHub",
    "repositories": "Repositórios GitHub",
    "model": "Identificador do modelo",
    "site": "Site do Datadog",
    "finding_filter": "Filtro de achados",
    "region": "Região AWS",
    "account_id": "ID da conta AWS",
}
LIST_FIELDS = {"groups", "projects", "repositories", "legacy_groups"}
CREDENTIAL_LABELS = {
    "TOKEN": "Token de acesso",
    "API_KEY": "Chave de API",
    "ACCESS_KEY": "Chave de acesso",
    "SECRET_KEY": "Chave secreta",
    "CLIENT_ID": "Client ID",
    "CLIENT_SECRET": "Client Secret",
    "APPLICATION_KEY": "Application Key",
    "SESSION_TOKEN": "Token da sessão AWS",
    "WEBHOOK_URL": "URL do webhook do Google Chat",
}
VISIBLE_IDENTIFIERS = {"CLIENT_ID"}
OPTIONAL_OPTIONS = {*LIST_FIELDS, "organization", "finding_filter", "account_id"}
OPTIONAL_CREDENTIALS = {"SESSION_TOKEN"}


class ProviderForm(forms.ModelForm):
    class Meta:
        model = Connection
        fields = ("name", "enabled")

    def __init__(self, *args, provider, owner=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.provider = provider
        self.allow_origin = owner and not self.instance.pk and provider in ORIGIN_PROVIDERS
        self.instance.provider = provider
        self.fields["name"].help_text = "Use letras, números, hífen ou sublinhado."
        options = self.instance.options
        for name in PROVIDERS[provider][1]:
            label = OPTION_LABELS[name]
            if name in LIST_FIELDS:
                self.fields[name] = forms.CharField(
                    label=label, required=False, max_length=8000, widget=forms.Textarea(attrs={"rows": 2}),
                    help_text="Um caminho por linha. Inclui subgrupos e conserva só o inventário e o histórico."
                    if name == "legacy_groups" else "Um caminho por linha, sem o endereço do site.",
                    initial="\n".join(options.get(name, [])),
                )
            elif name == "site":
                self.fields[name] = forms.ChoiceField(
                    label=label, choices=[(site, site) for site in DATADOG_SITES],
                    initial=options.get(name, DATADOG_SITES[0]),
                )
            else:
                self.fields[name] = forms.CharField(
                    label=label, max_length=250, required=name not in OPTIONAL_OPTIONS,
                    initial=options.get(name, ORIGIN_DEFAULTS.get(provider) if name == "base_url" else ""),
                    disabled=name == "base_url" and bool(self.instance.pk),
                )
        if provider == "gitlab":
            guided = {
                report["name"]: report for report in options.get("reports", [])
                if isinstance(report, dict) and "name" in report
            }
            for key, label, _, _, artifact in REPORTS:
                report = guided.get(f"gitlab-{key}", {})
                job_label = "Job de dependências do GitLab CI" if key == "sca" else f"Job de {label} do GitLab CI"
                artifact_label = "Arquivo do relatório de dependências" if key == "sca" else f"Arquivo do relatório de {label}"
                self.fields[f"{key}_job"] = forms.CharField(
                    label=job_label, required=False, max_length=255, initial=report.get("job", ""),
                    help_text="Nome exato do job que publica este relatório.",
                )
                self.fields[f"{key}_artifact"] = forms.CharField(
                    label=artifact_label, required=False, max_length=400, initial=report.get("path", ""),
                    widget=forms.TextInput(attrs={"placeholder": artifact}),
                    help_text="Caminho relativo publicado em artifacts:paths.",
                )
            self.fields["security_gate_job"] = forms.CharField(
                label="Job SecurityGate", required=False, max_length=255,
                initial=options.get("security_gate_job", ""),
                help_text="Nome exato do job na pipeline do MR. Usado para consultar o resultado e a permissão de falha.",
            )
        if self.allow_origin:
            self.fields["authorize_origin"] = forms.BooleanField(
                label="Autorizar este endereço HTTPS", required=False,
                help_text="Necessário na primeira conexão com uma instância privada.",
            )
        try:
            self.saved_credentials = configured_credentials(self.instance)
        except (ValueError, TypeError):
            self.saved_credentials = {}
        self.credential_status = {}
        self.credential_fields = CREDENTIAL_FIELDS[provider]
        for name, key in self.credential_fields.items():
            current = self.saved_credentials.get(key)
            visible = key in VISIBLE_IDENTIFIERS
            label = "Access Key ID" if provider == "aws" and key == "ACCESS_KEY" else CREDENTIAL_LABELS[key]
            self.fields[name] = forms.CharField(
                label=label, max_length=8192, required=not current and key not in OPTIONAL_CREDENTIALS,
                widget=forms.TextInput if visible else forms.PasswordInput(attrs={"autocomplete": "new-password"}),
                initial=current if visible else None,
                help_text="Deixe em branco para manter o valor atual." if current and not visible else "",
            )
            if current and not visible:
                self.credential_status[name] = masked_credential(current)

    def clean(self):
        cleaned = super().clean()
        self.options = self.instance.options.copy()
        for name in PROVIDERS[self.provider][1]:
            if name not in cleaned:
                continue
            value = cleaned[name]
            if name in LIST_FIELDS:
                self.options[name] = list(dict.fromkeys(line.strip() for line in value.splitlines() if line.strip()))
            elif name == "base_url":
                self.options[name] = value.rstrip("/")
            else:
                self.options[name] = value
        if self.provider == "gitlab":
            self._clean_gitlab_reports(cleaned)
            if "security_gate_job" in self.data and "security_gate_job" in cleaned:
                self.options["security_gate_job"] = cleaned["security_gate_job"]
        if not self.errors:
            validate_connection_options(self.provider, self.options)
        self.new_origin = None
        if self.provider in ORIGIN_PROVIDERS and self.options.get("base_url"):
            kind = ORIGIN_PROVIDERS[self.provider]
            base = self.options["base_url"]
            if origin(base) == base and base not in integration_origins(kind):
                if self.allow_origin and cleaned.get("authorize_origin"):
                    self.new_origin = (kind, base)
                else:
                    self.add_error("base_url", "O Super Admin precisa autorizar este endereço HTTPS.")
        self.new_credentials = {
            key: cleaned[field] for field, key in self.credential_fields.items() if cleaned.get(field)
        }
        if self.provider == "googlechat" and (webhook := self.new_credentials.get("WEBHOOK_URL")):
            try:
                validate_webhook(webhook)
            except ValidationError as exc:
                self.add_error("credential_token", exc)
                self.new_credentials.pop("WEBHOOK_URL")
        if any(value != self.saved_credentials.get(key) for key, value in self.new_credentials.items()):
            if not encryption_configured():
                raise ValidationError("Configure a chave de criptografia do servidor antes de salvar credenciais.")
        else:
            self.new_credentials = {}
        return cleaned

    def _clean_gitlab_reports(self, cleaned):
        reports = list(self.options.get("reports", []))
        for key, _, parser, _, _ in REPORTS:
            job_field, path_field = f"{key}_job", f"{key}_artifact"
            if job_field not in self.data and path_field not in self.data:
                continue
            job, path = cleaned.get(job_field, ""), cleaned.get(path_field, "")
            if bool(job) != bool(path):
                self.add_error(path_field if job else job_field, "Preencha o job e o caminho juntos.")
                continue
            if path and any(part in {"", ".", ".."} for part in path.split("/")):
                self.add_error(path_field, "Informe um caminho relativo válido.")
                continue
            name = f"gitlab-{key}"
            reports = [report for report in reports if not isinstance(report, dict) or report.get("name") != name]
            if job:
                reports.append({
                    "name": name, "job": job, "path": path, "parser": parser,
                    "category": "sca" if key == "sca" else "app",
                })
        if reports or "reports" in self.options:
            self.options["reports"] = reports

    def save(self, commit=True):
        self.instance.options = self.options
        return super().save(commit=commit)


class ReportSourceForm(forms.ModelForm):
    asset_name = forms.CharField(label="Nome do novo ativo independente", max_length=120, required=False)
    class Meta:
        model = ScanFeed
        fields = ("asset", "asset_name", "name", "category", "scan_type", "external_id", "artifact_path")

    def __init__(self, *args, source, connection=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.source = source
        self.instance.source = source
        self.instance.connection = connection
        self.fields["asset"].label = "Ativo"
        self.fields["name"].label = "Nome da fonte"
        self.fields["category"].label = "Categoria"
        if source in {ScanFeed.Source.MANUAL, ScanFeed.Source.GITLAB}:
            from dojo.tools.factory import get_choices_sorted

            self.fields["scan_type"] = forms.ChoiceField(label="Ferramenta ou formato", choices=get_choices_sorted())
            if source == ScanFeed.Source.GITLAB:
                asset = self.fields["asset"]
                asset.queryset = asset.queryset.filter(connection=connection, gitlab_id__isnull=False, discoverable=True)
                self.fields["external_id"].label = "Nome do job"
                self.fields["external_id"].required = True
                self.fields["artifact_path"].required = True
            else:
                del self.fields["external_id"]
        else:
            self.scan_type = "Tenable Scan" if source == ScanFeed.Source.NETWORK else "Generic Findings Import"
            del self.fields["scan_type"]
            if source == ScanFeed.Source.NETWORK:
                self.fields["external_id"] = forms.IntegerField(label="ID do scan de redes", min_value=1)
            else:
                self.fields["external_id"] = forms.UUIDField(label="UUID do ativo WAS")
        if source != ScanFeed.Source.GITLAB:
            del self.fields["artifact_path"]
        if source in {ScanFeed.Source.NETWORK, ScanFeed.Source.WAS}:
            self.fields["asset"].required = False
            self.fields["asset"].label = "Ativo existente (opcional)"
            self.fields["asset_name"].help_text = "Preencha para cadastrar um alvo Tenable independente de repositório."
        else:
            del self.fields["asset_name"]

    def clean_artifact_path(self):
        value = self.cleaned_data["artifact_path"]
        if any(part in {"", ".", ".."} for part in value.split("/")):
            raise ValidationError("Informe o caminho relativo do artefato na pipeline.")
        return value

    def clean(self):
        cleaned = super().clean()
        asset = cleaned.get("asset")
        name = cleaned.get("name")
        new_name = cleaned.get("asset_name")
        if self.source in {ScanFeed.Source.NETWORK, ScanFeed.Source.WAS} and bool(asset) == bool(new_name):
            self.add_error("asset_name", "Informe um nome para o novo ativo ou escolha um ativo existente.")
        if asset and name and ScanFeed.objects.filter(asset=asset, name=name).exists():
            self.add_error("name", "Já existe uma fonte com esse nome para o ativo.")
        return cleaned

    @transaction.atomic
    def save(self, commit=True):
        if self.source in {ScanFeed.Source.NETWORK, ScanFeed.Source.WAS}:
            self.instance.scan_type = self.scan_type
            self.instance.external_id = str(self.cleaned_data["external_id"])
            if self.instance.asset_id is None:
                self.instance.asset = self.create_tenable_asset()
        return super().save(commit=commit)

    def create_tenable_asset(self):
        from dojo.models import Product, Product_Type

        category, _ = Product_Type.objects.get_or_create(name="Inventário Tenable")
        kind = Asset.Kind.NETWORK if self.source == ScanFeed.Source.NETWORK else Asset.Kind.WEB
        title = self.cleaned_data["asset_name"]
        name = f"{title} · {self.instance.get_source_display()} {self.instance.connection_id}/{self.instance.external_id}"
        product, _ = Product.objects.get_or_create(name=name[:255], defaults={"prod_type": category, "description": title})
        asset, _ = Asset.objects.get_or_create(product=product, defaults={"kind": kind})
        return asset
