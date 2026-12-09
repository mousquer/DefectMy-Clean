from urllib.parse import urlsplit

from django import forms
from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from dojo.decorators import dojo_ratelimit

from .gitlab_evidence import COMMIT_LIMIT, repository_evidence
from .providers import IntegrationError
from .repository_views import repository_scope
from .views import company_context


class EvidenceForm(forms.Form):
    branch = forms.CharField(label="Branch", max_length=255)
    mr = forms.IntegerField(
        label="Número do merge request", min_value=1, max_value=2_147_483_647, required=False,
        help_text="Use o número após ! no GitLab.",
    )

    page = forms.IntegerField(
        label="Página de commits", min_value=1, max_value=1000, initial=1, required=False,
        help_text="Use 1 para os mais recentes e avance para consultar os anteriores.",
    )

    def clean_branch(self):
        branch = self.cleaned_data["branch"]
        if any(character.isspace() or ord(character) < 32 or ord(character) == 127 for character in branch):
            raise ValidationError("Informe o nome da branch em uma única linha.")
        return branch


@never_cache
@require_http_methods(["GET", "POST"])
@dojo_ratelimit(key="user", rate="5/m")
def repository_ci(request, asset_id):
    assets = repository_scope(request).filter(
        gitlab_id__isnull=False, connection__enabled=True, connection__provider="gitlab",
    ).select_related("connection__web_credentials")
    asset = get_object_or_404(assets, pk=asset_id)
    tail = urlsplit(asset.mr_url).path.rstrip("/").rsplit("/", 1)[-1]
    initial = {"branch": asset.default_branch, "mr": tail if tail.isascii() and tail.isdigit() else ""}
    form = EvidenceForm(request.POST if request.method == "POST" else None, initial=initial)
    report = None
    if request.method == "POST" and form.is_valid():
        if getattr(request, "limited", False):
            form.add_error(None, "Limite de consultas atingido. Aguarde um minuto e tente novamente.")
        else:
            try:
                values = form.cleaned_data
                report = repository_evidence(asset, values["branch"], values["mr"], page=values["page"] or 1)
            except IntegrationError as exc:
                form.add_error(None, str(exc))
    return render(request, "zenvi/repository_ci.html", {
        **company_context(request), "asset": asset, "form": form, "report": report, "commit_limit": COMMIT_LIMIT,
    })
