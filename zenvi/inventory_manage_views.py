from django import forms
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from .access import require_configuration, scoped_assets
from .models import Asset, Connection
from .views import company_context, filter_query


class InventoryManagementFilters(forms.Form):
    connection = forms.ModelChoiceField(
        label="Conexão", queryset=Connection.objects.none(), required=False, empty_label="Todas",
    )
    state = forms.ChoiceField(
        label="Situação", required=False,
        choices=(("active", "Monitorados"), ("excluded", "Excluídos"), ("legacy", "Descontinuados"), ("all", "Todos")),
    )
    q = forms.CharField(label="Caminho ou nome", max_length=200, required=False)

    def __init__(self, *args, assets, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["connection"].queryset = Connection.objects.filter(pk__in=assets.values("connection_id")).order_by("name")


@never_cache
@require_http_methods(["GET", "POST"])
def organize_inventory(request):
    require_configuration(request.user)
    if getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    assets = scoped_assets(request.user, include_inactive=True).filter(kind=Asset.Kind.REPOSITORY).select_related("connection")
    query = request.GET.copy()
    query.setdefault("state", "active")
    filters = InventoryManagementFilters(query, assets=assets)
    options = filters.cleaned_data if filters.is_valid() else {}
    if filters.errors:
        assets = assets.none()
    if options.get("connection"):
        assets = assets.filter(connection=options["connection"])
    state = options.get("state") or "active"
    if state == "excluded":
        assets = assets.filter(inventory_excluded=True)
    elif state == "legacy":
        assets = assets.filter(inventory_excluded=False, legacy_since__isnull=False)
    elif state == "active":
        assets = assets.filter(inventory_excluded=False, legacy_since__isnull=True, discoverable=True)
    if term := options.get("q"):
        assets = assets.filter(Q(gitlab_path__icontains=term) | Q(github_path__icontains=term) | Q(product__name__icontains=term))

    if request.method == "POST":
        action = request.POST.get("action")
        whole = request.POST.get("whole_filter") == "on"
        selected = [
            int(value) for value in request.POST.getlist("project")[:30]
            if value.isascii() and value.isdigit() and 0 < len(value) <= 18
        ]
        if action not in {"exclude", "restore"} or (not whole and not selected) or (whole and not options.get("connection")):
            messages.error(request, "Selecione projetos ou escolha uma conexão para aplicar ao filtro inteiro.")
        else:
            excluded = action == "exclude"
            targets = assets if whole else assets.filter(pk__in=selected)
            count = targets.exclude(inventory_excluded=excluded).update(inventory_excluded=excluded)
            messages.success(request, f"{count} projeto(s) {'excluído(s) do inventário' if excluded else 'restaurado(s)'}.")
        target = reverse("zenvi:organize_inventory")
        query.pop("page", None)
        return redirect(f"{target}?{query.urlencode()}")

    page = Paginator(assets.order_by("gitlab_path", "github_path", "pk"), 30).get_page(request.GET.get("page"))
    return render(request, "zenvi/inventory_manage.html", {
        **company_context(request), "form": filters, "page": page,
        "query": filter_query(request), "can_apply_all": bool(options.get("connection")),
    })
