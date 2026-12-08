import json
from hashlib import sha256
from uuid import UUID, uuid4

from django import forms
from django.conf import settings
from django.contrib import messages
from django.core import signing
from django.core.exceptions import PermissionDenied, ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from .access import require_configuration, scoped_assets
from .alert_models import AlertDelivery
from .code_search import redact_line
from .dashboards import findings_for
from .manual_alerts import manual_chat_destinations, manual_email_destinations, queue_manual_alert
from .views import company_context, with_details

CONFIRMATION_SALT = "zenvi.manual-notice"


class ManualAlertForm(forms.Form):
    chat = forms.ModelChoiceField(label="Espaço do Google Chat", queryset=None, required=False)
    email = forms.BooleanField(label="Enviar e-mail aos responsáveis do squad", required=False)
    note = forms.CharField(
        label="Mensagem", required=False, max_length=1500, widget=forms.Textarea(attrs={"rows": 4}),
    )

    def __init__(self, *args, squad, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["chat"].queryset = manual_chat_destinations(squad.pk)
        self.has_chat = self.fields["chat"].queryset.exists()
        self.email_addresses = manual_email_destinations(squad) if (
            settings.ZENVI_ALERTS_ENABLED and settings.ZENVI_SMTP_CONFIGURED and settings.ZENVI_ALERT_FROM
        ) else {}
        self.fields["email"].disabled = not self.email_addresses

    def clean(self):
        cleaned = super().clean()
        if not cleaned.get("chat") and not cleaned.get("email") and not self.errors:
            raise ValidationError("Escolha pelo menos um canal de envio.")
        return cleaned

    def destinations(self):
        destinations = []
        if chat := self.cleaned_data.get("chat"):
            destinations.append((AlertDelivery.Channel.GOOGLECHAT, str(chat.pk), chat.name))
        if self.cleaned_data.get("email"):
            destinations.extend(
                (AlertDelivery.Channel.EMAIL, key, address) for key, address in self.email_addresses.items()
            )
        return destinations


@never_cache
@require_http_methods(["GET", "POST"])
def alert_team(request, asset_id=None, finding_id=None):
    require_configuration(request.user)
    if getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    finding = get_object_or_404(with_details(findings_for(request.user)), pk=finding_id) if finding_id else None
    asset = finding.test.engagement.product.zenvi_asset if finding else get_object_or_404(
        scoped_assets(request.user), pk=asset_id,
    )
    link = reverse("zenvi:finding", args=[finding_id]) if finding else f"{reverse('zenvi:dashboard')}?asset={asset.pk}"
    form = None
    preview = None
    if asset.squad:
        form = ManualAlertForm(request.POST if request.method == "POST" else None, squad=asset.squad)
    if form and request.method == "POST" and form.is_valid():
        subject = " ".join(f"[Segurança] Alerta para {asset}".splitlines())[:240]
        title = redact_line(finding.title) if finding else str(asset)
        notes = form.cleaned_data["note"].replace("\r\n", "\n").replace("\r", "\n")
        message = "\n\n".join(part for part in (
            f"Squad: {asset.squad.name}\n{title}", notes, settings.SITE_URL.rstrip("/") + link,
        ) if part)
        destinations = form.destinations()
        fingerprint = sha256(json.dumps(
            [request.user.pk, asset.pk, asset.squad_id, finding_id, subject, message, destinations],
            ensure_ascii=False, sort_keys=True,
        ).encode()).hexdigest()
        action = request.POST.get("action")
        if action == "confirm":
            try:
                claims = signing.loads(request.POST.get("confirmation", ""), salt=CONFIRMATION_SALT, max_age=900)
                request_id = UUID(claims["request_id"])
                if claims["fingerprint"] != fingerprint:
                    raise ValueError
            except (signing.BadSignature, ValueError, KeyError, TypeError):
                form.add_error(None, "O aviso ou os destinatários mudaram. Gere uma nova prévia.")
            else:
                if queue_manual_alert(request_id, request.user, asset, finding, destinations, subject, message):
                    messages.success(request, "Aviso registrado. Confira o estado no histórico.")
                else:
                    messages.info(request, "Confira a entrega no histórico de avisos.")
                return redirect("zenvi:alert_rules")
        elif action == "preview":
            preview = {
                "destinations": [(AlertDelivery.Channel(channel).label, label) for channel, _, label in destinations],
                "subject": subject, "message": message,
                "confirmation": signing.dumps(
                    {"request_id": str(uuid4()), "fingerprint": fingerprint}, salt=CONFIRMATION_SALT,
                ),
            }
    return render(request, "zenvi/manual_alert.html", {
        **company_context(request), "asset": asset, "form": form, "preview": preview, "back": link,
    })
