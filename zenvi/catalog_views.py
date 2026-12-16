from django import forms
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods

from dojo.decorators import dojo_ratelimit

from .access import can_open_findings, require_configuration
from .code_search import redact_line
from .cve_catalog import candidates, find_record
from .dashboards import findings_for, is_open
from .models import Asset, CveRecord, RepositoryAlert
from .providers import CVE, IntegrationError
from .repository_reporting import repositories_with_cve
from .repository_views import repository_scope
from .technology_inventory import endpoint_url
from .views import company_context, filter_query, finding_display_location


class EndpointForm(forms.Form):
    application_kind = forms.ChoiceField(label="Tipo de aplicação", required=False, choices=(
        ("", "Inferir pelas evidências"), ("frontend", "Frontend"), ("backend", "Backend"), ("fullstack", "Full stack"), ("infra", "Infraestrutura"),
    ))
    exposure = forms.ChoiceField(label="Exposição verificada", required=False, choices=(("", "A verificar"), *Asset.Exposure.choices))
    published_urls = forms.CharField(
        label="Endpoints confirmados", widget=forms.Textarea(attrs={"rows": 5}),
        required=False, max_length=20000, help_text="Uma URL pública por linha. O painel guarda os endereços sem parâmetros de consulta.",
    )

    def clean_published_urls(self):
        urls = []
        for line in self.cleaned_data["published_urls"].splitlines():
            if not line.strip():
                continue
            value = endpoint_url(line.strip())
            if not value:
                raise forms.ValidationError("Informe URLs HTTP ou HTTPS com um domínio público, uma por linha.")
            urls.append(value)
        return "\n".join(dict.fromkeys(urls))


def project_endpoints(asset):
    urls = {}
    for row in asset.deployment_urls:
        if url := endpoint_url(row.get("url")):
            urls.setdefault(url, {**row, "url": url, "confirmed": False})
    for value in asset.published_urls.splitlines():
        if url := endpoint_url(value):
            urls[url] = {"url": url, "source": "Confirmado no painel", "confirmed": True}
    return sorted(urls.values(), key=lambda row: row["url"].casefold())


@never_cache
@require_GET
def endpoints(request):
    scope = repository_scope(request)
    term = request.GET.get("q", "").strip()[:250]
    needle = term.casefold()
    projects = []
    for asset in scope.order_by("gitlab_path", "github_path").iterator(chunk_size=200):
        urls = [item for item in project_endpoints(asset) if not needle or needle in item["url"].casefold()]
        if urls:
            projects.append((asset, urls))
    page = Paginator(projects, 25).get_page(request.GET.get("page"))
    return render(request, "zenvi/endpoints.html", {
        **company_context(request), "page": page, "term": term, "query": filter_query(request),
    })


@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def project_technology(request, asset_id):
    asset = get_object_or_404(repository_scope(request), pk=asset_id)
    context = company_context(request)
    editable = context["configure"] and not getattr(request, "zenvi_preview", None)
    if request.method == "POST" and not editable:
        raise PermissionDenied
    form = EndpointForm(request.POST if request.method == "POST" else None, initial={
        "published_urls": asset.published_urls, "application_kind": asset.application_kind, "exposure": asset.exposure,
    })
    if request.method == "POST" and form.is_valid():
        require_configuration(request.user)
        for field in form.fields:
            if field in request.POST:
                setattr(asset, field, form.cleaned_data[field])
        asset.save(update_fields=list(form.fields))
        messages.success(request, "Classificação e endpoints do projeto salvos.")
        return redirect("zenvi:project_technology", asset_id=asset.pk)
    return render(request, "zenvi/project_technology.html", {
        **context, "asset": asset, "endpoints": project_endpoints(asset), "form": form if editable else None,
        "stale": bool(asset.evidence_at and asset.evidence_commit != asset.commit_sha),
    })


@never_cache
@require_GET
def technologies(request):
    scope = repository_scope(request)
    language_filter = request.GET.get("language", "").strip()[:80]
    version_filter = request.GET.get("version", "").strip()[:80]
    languages = set()
    items = []
    for asset in scope.order_by("gitlab_path", "github_path").iterator(chunk_size=200):
        evidence = {}
        for row in asset.technology_evidence:
            evidence.setdefault(row["language"], []).append(row)
        project_languages = set(asset.languages) | set(evidence) if isinstance(asset.languages, dict) else set(evidence)
        languages.update(project_languages)
        for language in sorted(project_languages, key=str.casefold):
            if language_filter and language.casefold() != language_filter.casefold():
                continue
            technologies = evidence.get(language, [])
            if language == "TypeScript" and not technologies:
                technologies = evidence.get("JavaScript", [])
            if version_filter:
                technologies = [row for row in technologies if version_filter.casefold() in row["version"].casefold()]
                if not technologies:
                    continue
            items.append((language, asset, technologies))
    items.sort(key=lambda item: (item[0].casefold(), item[1].repository_path.casefold()))
    page = Paginator(items, 35).get_page(request.GET.get("page"))
    return render(request, "zenvi/technologies.html", {
        **company_context(request), "page": page, "query": filter_query(request), "language_filter": language_filter,
        "version_filter": version_filter, "languages": sorted(languages, key=str.casefold),
    })


@never_cache
@require_GET
@dojo_ratelimit(key="user")
def cve_lookup(request):
    if not can_open_findings(request.user):
        raise PermissionDenied
    context = company_context(request)
    scope = repository_scope(request) if context["has_inventory"] else Asset.objects.none()
    identifier = request.GET.get("cve", "").strip().upper()[:32]
    record = error = matched_projects = None
    candidate_page = confirmed = external = []
    if identifier:
        if not CVE.fullmatch(identifier):
            error = "Informe um identificador no formato CVE-AAAA-NNNN."
        else:
            try:
                record = find_record(identifier)
            except (IntegrationError, ValueError, KeyError, TypeError):
                error = "A consulta à NVD está indisponível. Os achados importados continuam disponíveis."
            if context["has_inventory"]:
                matched_projects = repositories_with_cve(scope, request.user, identifier).count()
            external = RepositoryAlert.objects.filter(asset_id__in=scope.values("pk"), present=True, cves__contains=[identifier])
            confirmed = findings_for(request.user, {"cve": identifier}).select_related(
                "test__engagement__product__zenvi_asset__squad", "test__zenvi_feed", "test__test_type",
            ).order_by("-date", "pk")
            already_found = confirmed.filter(is_open()).values("test__engagement__product_id")
            projects = scope.exclude(product_id__in=already_found).exclude(pk__in=external.filter(is_open=True).values("asset_id"))
            candidate_page = Paginator(candidates(projects, record), 25).get_page(request.GET.get("page"))
            confirmed = Paginator(confirmed, 30).get_page(request.GET.get("import_page"))
            for finding in confirmed:
                finding.display_title = redact_line(finding.title)
                finding.display_location = finding_display_location(finding)
            external = Paginator(external.select_related("asset__product", "asset__squad").order_by("-is_open", "source", "pk"), 30).get_page(request.GET.get("provider_page"))
    return render(request, "zenvi/cve_catalog.html", {
        **context, "identifier": identifier, "record": record, "error": error,
        "confirmed": confirmed, "external": external, "matched_projects": matched_projects,
        "page": candidate_page, "query": filter_query(request),
        "recent": [] if identifier else CveRecord.objects.order_by("-modified_at", "cve_id")[:30],
    })
