from django import forms
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods

from .access import Role, require_configuration, role_of, scoped_assets
from .dashboards import findings_for
from .models import Connection, ScanFeed
from .views import company_context, filter_query

TENABLE_SOURCES = (ScanFeed.Source.NETWORK, ScanFeed.Source.WAS)


class TenableScopeForm(forms.ModelForm):
    class Meta:
        model = ScanFeed
        fields = ("enabled", "excluded_hosts")
        labels = {"enabled": "Importar esta fonte", "excluded_hosts": "Excluir hosts da próxima importação"}
        widgets = {"excluded_hosts": forms.Textarea(attrs={"rows": 5})}
        help_texts = {"excluded_hosts": "Informe um IP, hostname ou UUID exato do host por linha."}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.source == ScanFeed.Source.WAS:
            del self.fields["excluded_hosts"]

    def clean_excluded_hosts(self):
        value = self.cleaned_data["excluded_hosts"]
        entries = list(dict.fromkeys(line.strip().casefold() for line in value.splitlines() if line.strip()))
        if len(entries) > 500 or any(len(entry) > 255 or any(char.isspace() for char in entry) for entry in entries):
            raise forms.ValidationError("Informe até 500 hosts exatos, um por linha, sem espaços.")
        return "\n".join(entries)


def tenable_feeds(user):
    role = role_of(user)
    if role not in {"owner", Role.ADMIN, Role.SRE}:
        raise PermissionDenied
    feeds = ScanFeed.objects.filter(
        source__in=TENABLE_SOURCES, asset_id__in=scoped_assets(user).values("pk"),
    ).select_related("asset__product", "connection")
    return feeds.filter(source=ScanFeed.Source.NETWORK) if role == Role.SRE else feeds


@never_cache
@require_GET
def infrastructure(request):
    feeds = tenable_feeds(request.user).order_by("asset__product__name", "name")
    term = request.GET.get("q", "").strip()[:120]
    needle = term.casefold()
    rows = []
    for feed in feeds.iterator(chunk_size=100):
        hosts = [
            host for host in feed.tenable_hosts
            if not needle or needle in f'{host["name"]} {host["ip"]} {" ".join(host["systems"])}'.casefold()
        ]
        if not needle or hosts:
            rows.append((feed, hosts))
    return render(request, "zenvi/tenable_inventory.html", {
        **company_context(request), "page": Paginator(rows, 20).get_page(request.GET.get("page")),
        "query": filter_query(request), "term": term,
    })


@never_cache
@require_GET
def tenable_findings(request, feed_id):
    feed = get_object_or_404(tenable_feeds(request.user), pk=feed_id)
    if feed.test_id:
        findings = findings_for(request.user).filter(test_id=feed.test_id).order_by("-active", "-date", "pk")
    else:
        findings = findings_for(request.user).none()
    return render(request, "zenvi/tenable_findings.html", {
        **company_context(request), "feed": feed, "page": Paginator(findings, 30).get_page(request.GET.get("page")),
        "query": filter_query(request),
    })


@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def tenable_source_settings(request, connection_id, feed_id):
    require_configuration(request.user)
    if getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    feed = get_object_or_404(
        ScanFeed, pk=feed_id, connection_id=connection_id, connection__provider=Connection.Provider.TENABLE,
        source__in=TENABLE_SOURCES,
    )
    form = TenableScopeForm(request.POST if request.method == "POST" else None, instance=feed)
    if request.method == "POST" and form.is_valid():
        ScanFeed.objects.filter(pk=feed.pk).update(**form.cleaned_data)
        messages.success(request, "Escopo de importação salvo. O histórico segue disponível.")
        return redirect("zenvi:connection_edit", connection_id=connection_id)
    return render(request, "zenvi/tenable_source_settings.html", {
        **company_context(request), "feed": feed, "form": form,
    })
