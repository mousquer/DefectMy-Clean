from django import forms
from django.core.exceptions import ValidationError

from .integration_credentials import CREDENTIAL_FIELDS, configured_credentials, encryption_configured, masked_credential
from .models import Connection, IntegrationOrigin, ScanFeed
from .providers import integration_origins, origin, validate_connection_options


PROVIDERS = {
    "gitlab": ("Inventário, commits, MRs, cards e artefatos de pipeline", ("base_url", "groups", "projects")),
    "github": ("Inventário, commits, pull requests e linguagens", ("organization", "repositories")),
    "openasm": ("Importação de achados já registrados no OpenASM", ("base_url",)),
    "tenable": ("Relatórios de redes e aplicações web", ()),
    "vanta": ("Status de riscos vinculados", ()),
    "movidesk": ("Status de tickets vinculados", ()),
    "claude": ("Resumos executivos com dados agregados", ("model",)),
    "gemini": ("Resumos executivos com dados agregados", ("model",)),
}

ORIGIN_PROVIDERS = {"gitlab": IntegrationOrigin.Kind.GITLAB, "openasm": IntegrationOrigin.Kind.OPENASM}
ORIGIN_DEFAULTS = {"gitlab": "https://gitlab.com"}
OPTION_LABELS = {
    "base_url": "Endereço HTTPS",
    "groups": "Grupos GitLab",
    "projects": "Projetos GitLab",
    "organization": "Organização GitHub",
    "repositories": "Repositórios GitHub",
    "model": "Identificador do modelo",
}
LIST_FIELDS = {"groups", "projects", "repositories"}
CREDENTIAL_LABELS = {
    "TOKEN": "Token de acesso",
    "API_KEY": "Chave de API",
    "ACCESS_KEY": "Chave de acesso",
    "SECRET_KEY": "Chave secreta",
    "CLIENT_ID": "Client ID",
    "CLIENT_SECRET": "Client Secret",
}
VISIBLE_IDENTIFIERS = {"CLIENT_ID"}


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
                    help_text="Um caminho por linha, sem o endereço do site.",
                    initial="\n".join(options.get(name, [])),
                )
            else:
                self.fields[name] = forms.CharField(
                    label=label, max_length=255, required=name != "organization",
                    initial=options.get(name, ORIGIN_DEFAULTS.get(provider) if name == "base_url" else ""),
                    disabled=name == "base_url" and bool(self.instance.pk),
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
            self.fields[name] = forms.CharField(
                label=CREDENTIAL_LABELS[key], max_length=8192, required=not current,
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
        if any(value != self.saved_credentials.get(key) for key, value in self.new_credentials.items()):
            if not encryption_configured():
                raise ValidationError("Configure a chave de criptografia do servidor antes de salvar credenciais.")
        else:
            self.new_credentials = {}
        return cleaned

    def save(self, commit=True):
        self.instance.options = self.options
        return super().save(commit=commit)


class ReportSourceForm(forms.ModelForm):
    class Meta:
        model = ScanFeed
        fields = ("asset", "name", "category", "scan_type", "external_id", "artifact_path")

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

    def clean_artifact_path(self):
        value = self.cleaned_data["artifact_path"]
        if any(part in {"", ".", ".."} for part in value.split("/")):
            raise ValidationError("Informe o caminho relativo do artefato na pipeline.")
        return value

    def clean(self):
        cleaned = super().clean()
        asset = cleaned.get("asset")
        name = cleaned.get("name")
        if asset and name and ScanFeed.objects.filter(asset=asset, name=name).exists():
            self.add_error("name", "Já existe uma fonte com esse nome para o ativo.")
        return cleaned

    def save(self, commit=True):
        if self.source in {ScanFeed.Source.NETWORK, ScanFeed.Source.WAS}:
            self.instance.scan_type = self.scan_type
            self.instance.external_id = str(self.cleaned_data["external_id"])
        return super().save(commit=commit)
