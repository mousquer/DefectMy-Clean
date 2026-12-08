from io import BytesIO

from django import forms
from django.contrib import admin, messages
from django.conf import settings
from django.contrib.admin import AdminSite
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils.html import format_html
from kombu.exceptions import OperationalError
from PIL import Image, ImageOps, UnidentifiedImageError

from .access import can_configure
from .alert_models import AlertRule
from .identity_models import LoginBranding, OktaIdentity
from .google_chat import validate_webhook
from .integration_credentials import CREDENTIAL_FIELDS, encryption_configured, write_credentials
from .integration_sync import SYNC_PROVIDERS, enqueue_sync
from .models import Asset, Connection, ConnectionCredential, IntegrationOrigin, Membership, Reference, ScanFeed, Squad
from .providers import integration_origins, origin, validate_connection_options


class CompanyAdminSite(AdminSite):
    @property
    def site_header(self):
        return f"{self.site_title} · Administração"

    @property
    def site_title(self):
        return settings.ZENVI_APP_NAME

    @property
    def site_url(self):
        return reverse("zenvi:dashboard")

    def has_permission(self, request):
        return can_configure(request.user)


site = CompanyAdminSite(name="zenvi_admin")


class ConfigurationAdmin(admin.ModelAdmin):
    def has_view_permission(self, request, obj=None):
        return can_configure(request.user)

    def has_add_permission(self, request):
        return can_configure(request.user) and not getattr(request, "zenvi_preview", None)

    def has_change_permission(self, request, obj=None):
        return can_configure(request.user) and not getattr(request, "zenvi_preview", None)

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser and not getattr(request, "zenvi_preview", None)

    def has_module_permission(self, request):
        return can_configure(request.user)


class OwnerAdmin(ConfigurationAdmin):
    def has_view_permission(self, request, obj=None):
        return request.user.is_superuser

    has_change_permission = has_view_permission
    has_add_permission = has_view_permission
    has_module_permission = has_view_permission


class LoginBrandingForm(forms.ModelForm):
    logo_upload = forms.FileField(
        label="Novo logo", required=False, help_text="PNG, JPEG ou WebP, até 5 MB. Fundos transparentes são aceitos.",
    )
    restore_default = forms.BooleanField(label="Remover logo personalizado", required=False)

    class Meta:
        model = LoginBranding
        fields = ()

    def clean_logo_upload(self):
        upload = self.cleaned_data["logo_upload"]
        if not upload:
            return None
        if upload.size > 5 * 1024 * 1024:
            raise ValidationError("O arquivo do logo ultrapassa 5 MB.")
        try:
            with Image.open(upload) as image:
                if image.format not in {"PNG", "JPEG", "WEBP"} or image.width * image.height > 4_000_000:
                    raise ValidationError("Use PNG, JPEG ou WebP com até 4 milhões de pixels.")
                normalized = ImageOps.exif_transpose(image).convert("RGBA")
                normalized.thumbnail((900, 400))
                clean_image = Image.new("RGBA", normalized.size)
                clean_image.paste(normalized)
                result = BytesIO()
                clean_image.save(result, format="PNG", optimize=True)
        except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as exc:
            raise ValidationError("Não foi possível ler o arquivo do logo.") from exc
        if result.tell() > 512 * 1024:
            raise ValidationError("Use um logo mais simples ou com menor resolução.")
        return result.getvalue()

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("logo_upload") and cleaned.get("restore_default"):
            raise ValidationError("Escolha um arquivo ou a restauração do logo padrão.")
        return cleaned

    def save(self, commit=True):
        entity = super().save(commit=False)
        if self.cleaned_data["restore_default"]:
            entity.logo = b""
        elif logo := self.cleaned_data.get("logo_upload"):
            entity.logo = logo
        if commit:
            entity.save()
        return entity


@admin.register(LoginBranding, site=site)
class LoginBrandingAdmin(ConfigurationAdmin):
    form = LoginBrandingForm
    readonly_fields = ("logo_preview",)

    def has_add_permission(self, request):
        return super().has_add_permission(request) and not LoginBranding.objects.exists()

    def has_delete_permission(self, request, obj=None):
        return False

    @admin.display(description="Logo atual")
    def logo_preview(self, obj):
        if obj and obj.logo:
            return format_html(
                '<img style="display:block;max-width:220px;max-height:100px" src="{}?v={}" alt="Logo da empresa">',
                reverse("zenvi-login-logo"), int(obj.updated_at.timestamp() * 1000),
            )
        return "Sem logo personalizado"


@admin.register(OktaIdentity, site=site)
class OktaIdentityAdmin(OwnerAdmin):
    list_display = ("user", "issuer")
    search_fields = ("user__username", "subject")
    raw_id_fields = ("user",)


class ConnectionForm(forms.ModelForm):
    credential_token = forms.CharField(
        label="Token ou chave de API", required=False, max_length=8192, widget=forms.PasswordInput,
        help_text="GitLab, Movidesk, Claude ou Gemini. Deixe em branco para manter o valor cadastrado.",
    )
    credential_id = forms.CharField(
        label="Identificador ou chave de acesso", required=False, max_length=8192, widget=forms.PasswordInput,
        help_text="Client ID do Vanta ou Access Key do Tenable.",
    )
    credential_secret = forms.CharField(
        label="Chave secreta", required=False, max_length=8192, widget=forms.PasswordInput,
        help_text="Client Secret do Vanta ou Secret Key do Tenable.",
    )
    credential_session = forms.CharField(
        label="Token da sessão AWS", required=False, max_length=8192, widget=forms.PasswordInput,
    )
    clear_credentials = forms.BooleanField(label="Remover credenciais salvas neste formulário", required=False)

    class Meta:
        model = Connection
        fields = ("name", "provider", "enabled", "options")

    def clean_options(self):
        options = self.cleaned_data["options"]
        if options is None:
            options = {}
        if not isinstance(options, dict):
            raise ValidationError("As opções devem ser um objeto JSON.")
        provider = self.cleaned_data.get("provider") or self.instance.provider
        validate_connection_options(provider, options)
        if provider == Connection.Provider.GITLAB:
            base = options.get("base_url", "https://gitlab.com").rstrip("/")
            if self.instance.pk and base != (self.instance.options or {}).get("base_url", "https://gitlab.com").rstrip("/"):
                raise ValidationError("Crie outra conexão para mudar o endereço do GitLab.")
            if base not in integration_origins(IntegrationOrigin.Kind.GITLAB):
                raise ValidationError("Peça ao Super Admin para autorizar a origem HTTPS em Origens autorizadas de integração.")
        return options

    def clean(self):
        cleaned = super().clean()
        provider = cleaned.get("provider") or self.instance.provider
        fields = CREDENTIAL_FIELDS.get(provider, {})
        submitted = {
            field for mapping in CREDENTIAL_FIELDS.values() for field in mapping if cleaned.get(field)
        }
        if submitted and cleaned.get("clear_credentials"):
            raise ValidationError("Escolha entre cadastrar novas credenciais ou remover as atuais.")
        required_fields = set(fields) - {"credential_session"}
        if submitted and (not required_fields.issubset(submitted) or submitted - set(fields)):
            raise ValidationError("Preencha somente o token ou o par de chaves solicitado pelo provedor.")
        if provider == Connection.Provider.GOOGLECHAT and "credential_token" in submitted:
            validate_webhook(cleaned["credential_token"])
        if submitted and not encryption_configured():
            raise ValidationError("A chave de criptografia do servidor precisa estar configurada para salvar credenciais.")
        self.new_credentials = {fields[field]: cleaned[field] for field in submitted}
        return cleaned


@admin.register(Connection, site=site)
class ConnectionAdmin(ConfigurationAdmin):
    form = ConnectionForm
    list_display = ("name", "provider", "enabled", "credential_status", "last_success", "last_error")
    readonly_fields = ("credential_status", "last_success", "last_error")
    actions = ("queue_sync",)

    def get_readonly_fields(self, request, obj=None):
        return (*self.readonly_fields, "provider") if obj else self.readonly_fields

    def get_queryset(self, request):
        return super().get_queryset(request).select_related("web_credentials")

    @admin.display(description="Credenciais")
    def credential_status(self, obj):
        if obj and obj.pk:
            if getattr(obj, "web_credentials", None):
                return "Cadastradas no painel"
            if obj.secret_name:
                return "Variáveis de ambiente legadas"
        return "Sem credenciais cadastradas"

    def save_model(self, request, obj, form, change):
        if change:
            obj.save(update_fields=["name", "enabled", "options"])
        else:
            super().save_model(request, obj, form, change)
        if form.cleaned_data.get("clear_credentials"):
            ConnectionCredential.objects.filter(connection=obj).delete()
        elif form.new_credentials:
            write_credentials(obj, form.new_credentials)

    @admin.action(description="Sincronizar conexões selecionadas", permissions=["change"])
    def queue_sync(self, request, queryset):
        ids = list(queryset.filter(enabled=True, provider__in=SYNC_PROVIDERS).values_list("pk", flat=True))
        if not ids:
            self.message_user(request, "Selecione conexões ativas com suporte à sincronização.", messages.WARNING)
            return
        try:
            queued = enqueue_sync(request.user.pk, ids)
        except OperationalError:
            self.message_user(request, "Fila indisponível. Tente novamente.", messages.ERROR)
            return
        if queued:
            self.message_user(request, f"Sincronização solicitada para {len(queued)} conexão(ões).")
        else:
            self.message_user(request, "As conexões selecionadas já estão na fila ou em execução.", messages.INFO)


class IntegrationOriginForm(forms.ModelForm):
    class Meta:
        model = IntegrationOrigin
        fields = ("kind", "url")

    def clean_url(self):
        url = self.cleaned_data["url"].rstrip("/")
        if origin(url) != url:
            raise ValidationError("Informe somente a origem HTTPS, sem caminho, parâmetros ou credenciais.")
        return url


@admin.register(IntegrationOrigin, site=site)
class IntegrationOriginAdmin(OwnerAdmin):
    form = IntegrationOriginForm
    list_display = ("url", "kind")


@admin.register(Asset, site=site)
class AssetAdmin(ConfigurationAdmin):
    list_display = ("__str__", "squad", "kind", "exposure", "environments", "last_commit")
    list_filter = ("kind", "exposure", "squad")
    search_fields = ("gitlab_path", "github_path", "product__name")
    raw_id_fields = ("product",)
    readonly_fields = ("connection", "gitlab_id", "gitlab_path", "default_branch", "synced_at")

    def save_model(self, request, obj, form, change):
        if change and "squad" in form.changed_data:
            obj.squad_automatic = False
        super().save_model(request, obj, form, change)

    @admin.display(description="Último commit", ordering="commit_at")
    def last_commit(self, obj):
        return obj.commit_at


@admin.register(Membership, site=site)
class MembershipAdmin(OwnerAdmin):
    list_display = ("user", "role")
    list_filter = ("role",)
    raw_id_fields = ("user",)
    filter_horizontal = ("squads", "assets")


@admin.register(Squad, site=site)
class SquadAdmin(ConfigurationAdmin):
    search_fields = ("name",)
    filter_horizontal = ("alert_owners",)

    def get_readonly_fields(self, request, obj=None):
        if request.user.is_superuser and not getattr(request, "zenvi_preview", None):
            return ()
        return ("gitlab_connection", "gitlab_group", "okta_group")

    def formfield_for_manytomany(self, db_field, request, **kwargs):
        if db_field.name == "alert_owners":
            kwargs["queryset"] = get_user_model().objects.filter(is_active=True).exclude(email="").order_by("username")
        return super().formfield_for_manytomany(db_field, request, **kwargs)


@admin.register(AlertRule, site=site)
class AlertRuleAdmin(ConfigurationAdmin):
    list_display = ("name", "squad", "trigger", "send_email", "chat_connection", "enabled")
    exclude = ("chat_provider", "chat_label", "webhook_variable")
    list_filter = ("squad", "trigger", "enabled")
    autocomplete_fields = ("squad",)
    search_fields = ("name",)


@admin.register(ScanFeed, site=site)
class ScanFeedAdmin(ConfigurationAdmin):
    list_display = ("name", "asset", "source", "category", "enabled")
    list_filter = ("source", "category", "enabled")
    search_fields = ("name", "asset__gitlab_path", "asset__product__name")
    autocomplete_fields = ("asset",)
    readonly_fields = ("test", "last_job_id", "upload_report")

    @admin.display(description="Importar relatório")
    def upload_report(self, obj):
        if obj.pk:
            return format_html('<a href="{}">Enviar arquivo</a>', reverse("zenvi:upload", args=[obj.pk]))
        return "Salve a configuração do scanner para enviar um relatório."


@admin.register(Reference, site=site)
class ReferenceAdmin(ConfigurationAdmin):
    list_display = ("title", "kind", "status", "checked_at")
    list_filter = ("kind",)
    search_fields = ("title", "external_id")
    raw_id_fields = ("finding",)
    autocomplete_fields = ("asset",)
    readonly_fields = ("status", "checked_at")
