import re

from django import forms
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.shortcuts import render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods

from dojo.decorators import dojo_ratelimit

from .access import scoped_assets
from .code_search import MAX_PROJECTS, SECRET_PATTERNS, redact_line, safe_path, search_projects, source_url
from .dashboards import findings_for, is_open
from .models import Asset
from .providers import integration_origins, origin
from .repository_tree import repository_tree
from .secret_reports import SECRET_REPORTS
from .views import company_context, filter_query

COMMIT_IN_DESCRIPTION = re.compile(r"(?mi)^\*{0,2}commit(?: hash)?:\*{0,2}\s+([a-f0-9]{7,64})\s*$")


def repository_scope(request):
    if not company_context(request)["has_inventory"]:
        raise PermissionDenied
    return scoped_assets(request.user).filter(kind=Asset.Kind.REPOSITORY, discoverable=True)


class BlankOnRender(forms.TextInput):
    def format_value(self, value):
        return None


class CodeSearchForm(forms.Form):
    phrase = forms.CharField(
        label="Trecho de texto", min_length=3, max_length=160,
        widget=BlankOnRender(attrs={"autocomplete": "off", "spellcheck": "false", "placeholder": "Ex.: Secret, Function Nome"}),
    )
    asset = forms.ModelChoiceField(label="Repositório", queryset=Asset.objects.none(), required=False,
                                   empty_label="Repositórios no seu escopo")
    method = forms.ChoiceField(
        label="Modo", choices=[("indexed", "Busca indexada do GitLab"), ("archive", "Busca direta na branch principal")],
    )
    batch = forms.IntegerField(label="Lote", min_value=1, max_value=10000, initial=1, required=False)

    def __init__(self, *args, assets, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["asset"].queryset = assets

    def clean_phrase(self):
        phrase = self.cleaned_data["phrase"]
        if any(ord(character) < 32 or ord(character) == 127 for character in phrase):
            raise forms.ValidationError("Pesquise um trecho em uma única linha.")
        return phrase

    def clean(self):
        values = super().clean()
        if values.get("method") == "archive" and not values.get("asset"):
            self.add_error("asset", "Selecione um repositório para a busca direta.")
        if values.get("method") == "indexed" and SECRET_PATTERNS.search(values.get("phrase", "")):
            self.add_error("phrase", "Para um possível segredo, selecione um repositório e use a busca direta.")
        return values


@never_cache
@require_http_methods(["GET", "POST"])
@dojo_ratelimit(key="user")
def code_search_view(request):
    assets = repository_scope(request).filter(
        connection__provider="gitlab", connection__enabled=True, gitlab_id__isnull=False,
    ).select_related("connection__web_credentials").order_by("gitlab_path", "pk")
    initial = {"asset": request.GET.get("asset"), "batch": 1}
    form = CodeSearchForm(request.POST if request.method == "POST" else None, assets=assets, initial=initial)
    reports = None
    batch_info = None
    total = assets.count()
    if request.method == "POST" and form.is_valid():
        values = form.cleaned_data
        asset = values["asset"]
        batch = values["batch"] or 1
        start = (batch - 1) * MAX_PROJECTS
        selection = [asset] if asset else list(assets[start:start + MAX_PROJECTS])
        if selection:
            reports = list(zip(selection, search_projects(selection, values["phrase"], values["method"]), strict=True))
            if not asset:
                batch_info = (batch, (total + MAX_PROJECTS - 1) // MAX_PROJECTS)
        else:
            form.add_error("batch", "Não há repositórios neste lote.")
    hits = [
        {
            "pk": asset.pk, "gitlab_path": asset.gitlab_path, "github_path": "", "gitlab_id": asset.gitlab_id,
            "connection__options": asset.connection.options, "connection__enabled": True, "discoverable": True,
            "product__name": "", "web_url": asset.web_url, "open_findings": 0, "legacy_since": None,
            "matches": result.matches,
        }
        for asset, result in reports or [] if result.matches
    ]
    return render(request, "zenvi/code_search.html", {
        **company_context(request), "form": form, "searched": reports is not None,
        "folders": repository_tree(hits),
        "issues": [(item, result) for item, result in reports or [] if result.error or result.partial],
        "total": total, "batch_info": batch_info, "batch_size": MAX_PROJECTS,
    })


class LeakFilters(forms.Form):
    asset = forms.ModelChoiceField(label="Repositório", queryset=Asset.objects.none(), required=False)
    scanner = forms.ChoiceField(
        label="Origem", choices=[("", "Todas"), *((item, item) for item in SECRET_REPORTS)], required=False,
    )
    aws = forms.BooleanField(label="Somente AWS", required=False)
    active = forms.BooleanField(label="Somente abertos", required=False)

    def __init__(self, *args, assets, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["asset"].queryset = assets.order_by("gitlab_path", "pk")


def leak_location(finding, asset, trusted_origins):
    path = safe_path(finding.file_path)
    connection = asset.connection
    if not path or not connection or connection.provider != "gitlab" or not isinstance(connection.options, dict):
        return path, ""
    base = connection.options.get("base_url", "https://gitlab.com").rstrip("/")
    if not base or origin(base) != base or base not in trusted_origins:
        return path, ""
    commit = COMMIT_IN_DESCRIPTION.search(finding.description or "")
    ref = commit.group(1) if commit else asset.default_branch
    return path, source_url(base, asset.gitlab_path, ref, path, finding.line)


@require_GET
def leaks(request):
    assets = repository_scope(request)
    findings = findings_for(request.user).filter(
        test__test_type__name__in=SECRET_REPORTS,
        test__engagement__product_id__in=assets.values("product_id"),
    )
    form = LeakFilters(request.GET, assets=assets)
    if form.is_valid():
        data = form.cleaned_data
        if data["asset"]:
            findings = findings.filter(test__engagement__product_id=data["asset"].product_id)
        if data["scanner"]:
            findings = findings.filter(test__test_type__name=data["scanner"])
        if data["aws"]:
            findings = findings.filter(title__icontains="aws")
        if data["active"]:
            findings = findings.filter(is_open())
    else:
        findings = findings.none()
    findings = findings.select_related("test__test_type", "test__engagement__product__zenvi_asset__connection")
    page = Paginator(findings.order_by("-date", "-pk"), 30).get_page(request.GET.get("page"))
    rows = []
    trusted_origins = integration_origins("gitlab")
    for finding in page:
        asset = finding.test.engagement.product.zenvi_asset
        path, link = leak_location(finding, asset, trusted_origins)
        rows.append({
            "id": finding.pk, "title": redact_line(finding.title), "project": str(asset), "path": path,
            "line": finding.line, "link": link, "scanner": finding.test.test_type.name,
            "date": finding.date, "severity": finding.severity, "fixed": finding.is_mitigated,
            "open": finding.active and not (finding.is_mitigated or finding.risk_accepted or finding.false_p or finding.out_of_scope),
        })
    return render(request, "zenvi/leaks.html", {
        **company_context(request), "form": form, "rows": rows, "page": page, "query": filter_query(request),
    })
