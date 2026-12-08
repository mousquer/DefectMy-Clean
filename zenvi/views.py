from io import BytesIO
from zipfile import BadZipFile, ZipFile

from django import forms
from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, Exists, Max, OuterRef, Q, Subquery
from django.db.models.functions import Coalesce
from django.http import HttpResponse, QueryDict
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST
from openpyxl import Workbook, load_workbook
from openpyxl.utils.exceptions import InvalidFileException

from dojo.models import Test_Import
from dojo.vulnerability.queries import finding_vulnerability_id_strings, vulnerability_id_prefetch

from .access import Role, can_configure, can_open_findings, require_configuration, role_of, scoped_assets
from .code_search import redact_line
from .dashboards import COLUMNS, DEFAULT_COLUMNS, DashboardFilters, dashboard_stats, findings_for, is_open
from .models import Asset, Connection, Reference, SavedDashboard, ScanFeed
from .providers import CVE, MAX_REPORT_BYTES, IntegrationError, summarize
from .secret_reports import SECRET_REPORTS
from .sync import import_report, safe_message

SEVERITIES = {"Critical": "Crítica", "High": "Alta", "Medium": "Média", "Low": "Baixa", "Info": "Informativa"}
METRICS = {
    "open": "Abertas", "critical": "Críticas abertas", "overdue": "SLA vencido",
    "linked": "Críticas com risco vinculado", "fixed": "Corrigidas",
}


def company_context(request):
    role = role_of(request.user)
    return {
        "configure": can_configure(request.user), "owner": role == "owner",
        "has_inventory": role not in {None, Role.MANAGER, Role.SRE},
        "has_calendar": can_open_findings(request.user),
    }


def get_dashboard(request):
    data = request.GET.copy()
    if request.GET.get("panel"):
        panel = get_object_or_404(SavedDashboard, user=request.user, pk=request.GET["panel"])
        data = QueryDict(mutable=True)
        for key, value in panel.filters.items():
            data[key] = value
        data.setlist("columns", panel.columns)
    if not data.getlist("columns"):
        data.setlist("columns", DEFAULT_COLUMNS)
    form = DashboardFilters(data, user=request.user)
    if form.is_valid():
        filters = form.cleaned_data
        columns = filters.get("columns") or DEFAULT_COLUMNS
        return form, findings_for(request.user, filters), columns
    return form, findings_for(request.user).none(), DEFAULT_COLUMNS


def filter_query(request):
    query = request.GET.copy()
    query.pop("page", None)
    return query.urlencode()


def row_date(value):
    if value is None:
        return "—"
    if hasattr(value, "hour"):
        value = timezone.localtime(value) if timezone.is_aware(value) else value
    return value.strftime("%d/%m/%Y")


def cves_for(finding):
    values = [finding.cve, *finding_vulnerability_id_strings(finding)]
    return sorted({value.upper() for value in values if value and CVE.fullmatch(value)})


def with_details(findings):
    return findings.select_related(
        "test__test_type", "test__environment", "test__zenvi_feed",
        "test__engagement__product__zenvi_asset__squad",
    ).prefetch_related(vulnerability_id_prefetch(), "zenvi_references")


def finding_row(finding, columns):
    test = finding.test
    asset = test.engagement.product.zenvi_asset
    feed = getattr(test, "zenvi_feed", None)
    opened = finding.active and not any(
        (finding.is_mitigated, finding.false_p, finding.out_of_scope, finding.risk_accepted),
    )
    age = max(0, (timezone.localdate() - finding.date).days) if opened else "—"
    values = {
        "severity": SEVERITIES.get(finding.severity, finding.severity),
        "cves": ", ".join(cves_for(finding)) or "—",
        "scanner": f"{feed.get_category_display()} · {test.test_type.name}" if feed else test.test_type.name,
        "environment": asset.environments or (test.environment.name if test.environment else "—"),
        "exposure": asset.get_exposure_display() or "—",
        "languages": ", ".join(asset.languages) or "—", "technologies": asset.technologies or "—",
        "updated": row_date(finding.updated), "imported": row_date(finding.last_import),
        "fixed": row_date(finding.mitigated) if finding.is_mitigated else "—",
        "sla": row_date(finding.sla_expiration_date), "age": age,
    }
    references = list(finding.zenvi_references.all())
    values["links"] = " · ".join(reference.title for reference in references) or "—"
    return {
        "id": finding.pk,
        "title": redact_line(finding.title) if test.test_type.name in SECRET_REPORTS else finding.title,
        "asset": str(asset),
        "severity": finding.severity.lower(), "references": references,
        "cells": [(column, values[column]) for column in columns],
    }


@require_GET
def dashboard(request):
    form, findings, columns = get_dashboard(request)
    stats, squads = dashboard_stats(findings)
    executive = request.GET.get("view") == "executivo" or not can_open_findings(request.user)
    details = not executive
    page = None
    rows = []
    if details:
        ordered = with_details(findings).order_by("numerical_severity", "-updated", "-id")
        page = Paginator(ordered, 30).get_page(request.GET.get("page"))
        rows = [finding_row(finding, columns) for finding in page]
    return render(request, "zenvi/dashboard.html", {
        **company_context(request), "form": form, "details": details, "page": page, "rows": rows,
        "columns": [COLUMNS[column] for column in columns], "query": filter_query(request),
        "cards": [(label, stats[key]) for key, label in METRICS.items()], "squads": list(squads),
        "saved": SavedDashboard.objects.filter(user=request.user), "executive": executive,
        "save_values": [(key, value) for key, values in form.data.lists() if key in form.fields for value in values],
        "ai_connections": Connection.objects.filter(enabled=True, provider__in=["claude", "gemini"])
        if can_configure(request.user) else [],
        "panel_name": request.GET.get("panel", ""),
    })


@require_GET
def inventory(request):
    context = company_context(request)
    if not context["has_inventory"]:
        raise PermissionDenied
    assets = scoped_assets(request.user).filter(kind=Asset.Kind.REPOSITORY)
    term = request.GET.get("q", "")[:200]
    if term:
        assets = assets.filter(Q(gitlab_path__icontains=term) | Q(github_path__icontains=term))
    imported = Test_Import.objects.filter(
        test__engagement__product_id=OuterRef("product_id"),
    ).order_by().values("test__engagement__product_id").annotate(latest=Max("created")).values("latest")
    open_findings = findings_for(request.user).filter(
        is_open(), test__engagement__product_id=OuterRef("product_id"),
    ).order_by().values("test__engagement__product_id").annotate(total=Count("pk")).values("total")
    sca_feed = ScanFeed.objects.filter(asset_id=OuterRef("pk"), enabled=True, category=ScanFeed.Category.SCA)
    sca_imports = Test_Import.objects.filter(test__engagement__product_id=OuterRef("product_id")).filter(
        Q(test__zenvi_feed__category=ScanFeed.Category.SCA) | Q(test__test_type__name="GitLab Dependency Scanning Report"),
    ).order_by("-created", "-pk")
    rows = assets.annotate(
        last_import=Subquery(imported), open_findings=Coalesce(Subquery(open_findings), 0),
        has_sca_source=Exists(sca_feed), last_sca=Subquery(sca_imports.values("created")[:1]),
        has_imported_sca=Exists(sca_feed.filter(test_id__isnull=False).exclude(last_digest="")),
        last_sca_commit=Subquery(sca_imports.values("commit_hash")[:1]),
    ).order_by("github_path", "gitlab_path", "id")
    page = Paginator(rows, 30)
    return render(request, "zenvi/inventory.html", {
        **context, "term": term, "page": page.get_page(request.GET.get("page")), "query": filter_query(request),
    })


@require_GET
def finding_detail(request, finding_id):
    if not can_open_findings(request.user):
        raise PermissionDenied
    finding = get_object_or_404(with_details(findings_for(request.user)), pk=finding_id)
    row = finding_row(finding, tuple(COLUMNS))
    return render(request, "zenvi/finding.html", {
        **company_context(request), "finding": finding, "row": row,
        "is_secret_report": finding.test.test_type.name in SECRET_REPORTS,
        "facts": [(COLUMNS[key], value) for key, value in row["cells"] if key != "links"],
        "plans": finding.zenvi_plans.select_related("responsible"),
        "can_plan": role_of(request.user) in {"owner", Role.ADMIN, Role.LEAD},
    })


@require_POST
def save_dashboard(request):
    form = DashboardFilters(request.POST, user=request.user)
    name = request.POST.get("name", "").strip()
    if not name or len(name) > 80 or not form.is_valid():
        messages.error(request, "Informe um nome válido e revise os filtros do painel.")
        return redirect("zenvi:dashboard")
    filters = {
        key: str(request.POST[key]) for key in form.fields if key != "columns" and form.cleaned_data.get(key)
    }
    panel, _ = SavedDashboard.objects.update_or_create(
        user=request.user, name=name, defaults={"filters": filters, "columns": form.cleaned_data.get("columns", [])},
    )
    mode = "&view=executivo" if request.POST.get("view") == "executivo" else ""
    return redirect(f"{reverse('zenvi:dashboard')}?panel={panel.pk}{mode}")


@require_POST
def delete_dashboard(request, dashboard_id):
    get_object_or_404(SavedDashboard, user=request.user, pk=dashboard_id).delete()
    return redirect("zenvi:dashboard")


def spreadsheet_value(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


@require_GET
def export_dashboard(request):
    form, findings, columns = get_dashboard(request)
    if not form.is_valid():
        return HttpResponse("Filtros inválidos.", status=400)
    stats, squads = dashboard_stats(findings)
    workbook = Workbook(write_only=True)
    summary = workbook.create_sheet("Resumo")
    summary.append(["Indicador", "Total"])
    for key, label in METRICS.items():
        summary.append([label, stats[key]])
    squads_sheet = workbook.create_sheet("Squads")
    squads_sheet.append(["Squad", "Abertas", "Críticas", "SLA vencido"])
    for squad in squads:
        squads_sheet.append([spreadsheet_value(squad["squad_name"] or "Sem squad"),
                             squad["total"], squad["critical"], squad["overdue"]])
    if can_open_findings(request.user) and request.GET.get("view") != "executivo":
        if findings.count() > 20000:
            return HttpResponse("Aplique filtros para exportar até 20.000 linhas.", status=400)
        sheet = workbook.create_sheet("Vulnerabilidades")
        sheet.append(["ID", "Vulnerabilidade", "Ativo", *[COLUMNS[key] for key in columns]])
        for finding in with_details(findings).order_by("id").iterator(chunk_size=500):
            row = finding_row(finding, columns)
            values = [value for _, value in row["cells"]]
            if "links" in columns:
                values[list(columns).index("links")] = " · ".join(
                    " ".join(filter(None, (reference.title, reference.url))) for reference in row["references"]
                )
            sheet.append([row["id"], *map(spreadsheet_value, (row["title"], row["asset"], *values))])
    data = BytesIO()
    workbook.save(data)
    response = HttpResponse(
        data.getvalue(), content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    response["Content-Disposition"] = 'attachment; filename="achados.xlsx"'
    return response


class UploadForm(forms.Form):
    file = forms.FileField(label="Arquivo")


@require_http_methods(["GET", "POST"])
def upload_report(request, feed_id):
    require_configuration(request.user)
    feed = get_object_or_404(ScanFeed.objects.select_related("asset"), pk=feed_id, enabled=True)
    form = UploadForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        file = form.cleaned_data["file"]
        try:
            if file.size > MAX_REPORT_BYTES:
                raise IntegrationError("O arquivo ultrapassa 32 MiB.")
            changed = import_report(feed.pk, request.user, file.name, file.read())
        except (IntegrationError, ValidationError, KeyError, TypeError, ValueError) as exc:
            form.add_error("file", safe_message(exc))
        else:
            messages.success(request, "Relatório importado." if changed else "Este conteúdo já foi importado.")
            return redirect("zenvi:dashboard")
    return render(request, "zenvi/upload.html", {
        **company_context(request), "form": form, "title": f"Importar relatório · {feed}",
        "hint": f"Parser selecionado: {feed.scan_type}",
    })


def read_reference_workbook(file):
    if not file.name.lower().endswith(".xlsx") or file.size > 5 * 1024 * 1024:
        raise IntegrationError("Use um arquivo .xlsx de até 5 MiB.")
    with ZipFile(file) as archive:
        if sum(item.file_size for item in archive.infolist()) > 32 * 1024 * 1024:
            raise IntegrationError("A planilha expandida ultrapassa 32 MiB.")
    file.seek(0)
    workbook = load_workbook(file, read_only=True, data_only=True, keep_links=False)
    columns = ("finding_id", "asset_id", "tipo", "titulo", "url", "conexao", "id_externo")
    try:
        rows = workbook.active.iter_rows(max_col=len(columns), values_only=True)
        if next(rows, None) != columns:
            raise IntegrationError("A primeira linha precisa conter os nomes de coluna especificados.")
        references = []
        for number, row in enumerate(rows, 2):
            if number > 5001:
                raise IntegrationError("A planilha pode conter até 5.000 vínculos.")
            if not any(row):
                continue
            finding_id, asset_id, kind, title, url, connection_name, external_id = row
            try:
                connection = Connection.objects.get(name=connection_name) if connection_name else None
                reference = Reference(
                    finding_id=int(finding_id) if finding_id else None, asset_id=int(asset_id) if asset_id else None,
                    kind=kind or "", title=title or "", url=url or "", connection=connection,
                    external_id=str(external_id) if external_id is not None else "",
                )
                reference.full_clean()
                references.append(reference)
            except (ValueError, TypeError, Connection.DoesNotExist, ValidationError) as exc:
                raise IntegrationError(f"Linha {number}: vínculo inválido.") from exc
        return references
    finally:
        workbook.close()


@require_http_methods(["GET", "POST"])
def upload_references(request):
    require_configuration(request.user)
    form = UploadForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        try:
            references = read_reference_workbook(form.cleaned_data["file"])
            with transaction.atomic():
                for reference in references:
                    lookup = {
                        "finding_id": reference.finding_id, "asset_id": reference.asset_id,
                        "kind": reference.kind, "connection_id": reference.connection_id,
                        "external_id": reference.external_id,
                    }
                    if not reference.external_id:
                        lookup["url"] = reference.url
                    existing = Reference.objects.filter(**lookup).order_by("id").first()
                    if existing:
                        Reference.objects.filter(pk=existing.pk).update(title=reference.title, url=reference.url)
                    else:
                        reference.save()
        except (IntegrationError, BadZipFile, InvalidFileException, ValueError, OSError) as exc:
            form.add_error("file", safe_message(exc))
        else:
            messages.success(request, f"{len(references)} vínculo(s) processado(s).")
            return redirect("zenvi:dashboard")
    return render(request, "zenvi/upload.html", {
        **company_context(request), "form": form, "title": "Importar vínculos do Excel",
        "hint": "Colunas: finding_id, asset_id, tipo, titulo, url, conexao, id_externo",
    })


@require_POST
def executive_summary(request):
    require_configuration(request.user)
    provider = get_object_or_404(Connection, enabled=True, provider__in=["claude", "gemini"],
                                 pk=request.POST.get("connection"))
    form, findings, _ = get_dashboard(request)
    if not form.is_valid():
        return HttpResponse("Filtros inválidos.", status=400)
    stats, _ = dashboard_stats(findings)
    stats = {METRICS[key]: stats[key] for key in METRICS}
    try:
        summary = summarize(provider, stats)
    except (IntegrationError, KeyError, TypeError, ValueError) as exc:
        summary = safe_message(exc)
    return render(request, "zenvi/summary.html", {
        **company_context(request), "provider": provider, "summary": summary,
    })
