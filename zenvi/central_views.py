from collections import defaultdict
from urllib.parse import urlsplit

from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods
from kombu.exceptions import OperationalError

from .access import can_open_findings
from .catalog_views import project_endpoints
from .dashboards import findings_for, is_open
from .deployment_evidence import git_identity
from .models import Asset, RepositoryAlert, ScanFeed
from .repository_views import repository_scope
from .tasks import refresh_repository_security
from .views import company_context, filter_query

SOURCE_LABELS = {"gitlab": "GitLab Ultimate", "dependabot": "GitHub Dependabot", "code-scanning": "GitHub Code scanning"}
APPLICATION_TYPES = {"frontend": "Frontend", "backend": "Backend", "fullstack": "Full stack", "infra": "Infraestrutura"}


def repository_type(asset):
    if asset.application_kind in APPLICATION_TYPES:
        return asset.application_kind, "Classificação do painel"
    frameworks = {entry["name"] for entry in asset.technology_evidence}
    frontend = bool(frameworks & {"React", "Vue", "Angular", "Next.js"})
    backend = bool(frameworks & {"Django", "Flask", "Express", "NestJS", "ASP.NET Core", "Next.js"})
    if frontend and backend:
        return "fullstack", "Pelos frameworks declarados"
    if frontend or backend:
        return ("frontend" if frontend else "backend"), "Pelos frameworks declarados"
    if asset.deployment_evidence and not asset.technology_evidence and set(asset.languages or {}) <= {"YAML", "HCL", "Shell", "Dockerfile"}:
        return "infra", "Pelos manifestos declarados"
    return "", ""


def endpoint_status(asset, endpoints):
    if asset.exposure == Asset.Exposure.EXTERNAL or any(row.get("confirmed") for row in endpoints):
        return "public"
    if asset.exposure == Asset.Exposure.INTERNAL:
        return "internal"
    return "declared" if endpoints else "unknown"


@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def project_security(request, asset_id):
    asset = get_object_or_404(repository_scope(request), pk=asset_id)
    context = company_context(request)
    can_refresh = context["configure"] and not getattr(request, "zenvi_preview", None)
    if request.method == "POST":
        if not can_refresh:
            raise PermissionDenied
        try:
            refresh_repository_security.apply_async(kwargs={"asset_id": asset.pk}, expires=300)
        except OperationalError:
            messages.error(request, "Fila indisponível. Tente novamente.")
        else:
            messages.success(request, "Atualização do relatório solicitada. Recarregue esta página para conferir.")
        return redirect("zenvi:project_security", asset_id=asset.pk)
    alerts = RepositoryAlert.objects.filter(asset=asset, present=True)
    severity = request.GET.get("severity", "").upper()[:10]
    if severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"}:
        alerts = alerts.filter(severity=severity)
    if request.GET.get("state") != "all":
        alerts = alerts.filter(is_open=True)
    local = findings_for(request.user).filter(test__engagement__product_id=asset.product_id).filter(is_open())
    providers = [
        (SOURCE_LABELS[source], state)
        for source, state in asset.security_status.items() if source in SOURCE_LABELS
    ]
    return render(request, "zenvi/project_security.html", {
        **context, "asset": asset, "can_refresh": can_refresh, "providers": providers,
        "page": Paginator(alerts.order_by("-is_open", "source", "pk"), 30).get_page(request.GET.get("page")),
        "local_count": local.count(), "query": filter_query(request), "show_all": request.GET.get("state") == "all",
    })


@never_cache
@require_GET
def central_dashboard(request):
    if not can_open_findings(request.user):
        raise PermissionDenied
    context = company_context(request)
    scoped = repository_scope(request) if context["has_inventory"] else Asset.objects.none()
    assets = list(scoped.order_by("gitlab_path", "github_path"))
    known = {identity: asset for asset in assets if (identity := git_identity(asset.web_url))}
    argo = defaultdict(list)
    for asset in assets:
        for item in asset.deployment_evidence:
            if target := known.get(item.get("repo")):
                argo[target.pk].append({**item, "asset": asset})
    alerts = RepositoryAlert.objects.filter(asset_id__in=scoped.values("pk"), present=True, is_open=True)
    direct = {
        row["asset_id"]: row["total"] for row in alerts.values("asset_id").annotate(total=Count("pk"))
    }
    local = findings_for(request.user).filter(is_open())
    imports = list(local.values("test__zenvi_feed__source").annotate(total=Count("pk")).order_by("test__zenvi_feed__source"))
    labels = dict(ScanFeed.Source.choices)
    sources = [(labels.get(item["test__zenvi_feed__source"], "Outros relatórios"), item["total"]) for item in imports]
    kind = request.GET.get("kind", "")[:16]
    exposure = request.GET.get("exposure", "")[:16]
    language = request.GET.get("language", "").strip()[:80]
    q = request.GET.get("q", "").strip().casefold()[:160]
    provider = request.GET.get("provider", "")[:10]
    hosts = defaultdict(dict)
    if context["configure"]:
        for feed in ScanFeed.objects.filter(source=ScanFeed.Source.NETWORK, asset__inventory_excluded=False, asset__legacy_since__isnull=True).only("pk", "name", "tenable_hosts"):
            for host in feed.tenable_hosts:
                for key in ("name", "ip", "fqdn"):
                    if name := host.get(key):
                        hosts[name.rstrip(".").casefold()][feed.pk] = feed.name
    rows = []
    for asset in assets:
        endpoints = project_endpoints(asset)
        role, basis = repository_type(asset)
        status = endpoint_status(asset, endpoints)
        projects = asset.languages or {}
        manifests = [item for item in asset.deployment_evidence if not item.get("repo")]
        applications = []
        for item in argo[asset.pk]:
            path = (item.get("path") or "").removeprefix("./").rstrip("/")
            related = [manifest for manifest in manifests if not path or path == "." or manifest["file"].startswith(f"{path}/")]
            applications.append({**item, "related": related})
        if (kind and kind != (role or "unknown")) or (exposure and exposure != status):
            continue
        if provider and provider != ("gitlab" if asset.gitlab_id else "github" if asset.github_id else ""):
            continue
        if language and language.casefold() not in {name.casefold() for name in projects} | {item["language"].casefold() for item in asset.technology_evidence}:
            continue
        if q and q not in asset.repository_path.casefold() and not any(q in item["url"].casefold() for item in endpoints):
            continue
        rows.append({
            "asset": asset, "kind": APPLICATION_TYPES.get(role, "Não classificado"), "basis": basis,
            "exposure": status, "endpoints": endpoints, "alerts": direct.get(asset.pk),
            "manifests": manifests, "argo": applications, "languages": list(projects),
            "tenable": {(feed_id, title) for row in endpoints
                        for feed_id, title in hosts[(urlsplit(row["url"]).hostname or "").casefold()].items()},
        })
    return render(request, "zenvi/central_dashboard.html", {
        **context, "page": Paginator(rows, 25).get_page(request.GET.get("page")), "query": filter_query(request),
        "kinds": APPLICATION_TYPES.items(), "kind": kind, "exposure": exposure, "language": language, "term": q,
        "provider": provider,
        "sources": sources,
    })
