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
from .models import Asset, Connection, Squad
from .providers import GROUP_PATH
from .views import company_context, filter_query


class InventoryManagementFilters(forms.Form):
    connection = forms.ModelChoiceField(
        label="Conexão", queryset=Connection.objects.none(), required=False, empty_label="Todas",
    )
    state = forms.ChoiceField(
        label="Situação", required=False,
        choices=(("all", "Todos"), ("active", "Monitorados"), ("excluded", "Excluídos"), ("legacy", "Descontinuados")),
    )
    gitlab_group = forms.CharField(
        label="Grupo GitLab", max_length=512, required=False,
        widget=forms.TextInput(attrs={"list": "inventory-gitlab-groups", "placeholder": "Nome ou caminho do grupo"}),
    )
    squad = forms.ModelChoiceField(
        label="Squad atual", queryset=Squad.objects.none(), to_field_name="name", required=False,
        widget=forms.TextInput(attrs={"list": "inventory-squad-names", "placeholder": "Nome do squad"}),
    )
    q = forms.CharField(label="Caminho ou nome do projeto", max_length=200, required=False)

    def __init__(self, *args, assets, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["connection"].queryset = Connection.objects.filter(pk__in=assets.values("connection_id")).order_by("name")
        self.fields["squad"].queryset = Squad.objects.order_by("name")

    def clean_gitlab_group(self):
        group = self.cleaned_data["gitlab_group"].strip("/")
        if group and (not GROUP_PATH.fullmatch(group) or any(part in {".", ".."} for part in group.split("/"))):
            raise forms.ValidationError("Informe o nome ou o caminho do grupo GitLab.")
        return group


class SquadAssignment(forms.Form):
    squad_destination = forms.ModelChoiceField(
        label="Squad de destino", queryset=Squad.objects.order_by("name"), to_field_name="name",
        widget=forms.TextInput(attrs={"list": "inventory-squad-names", "placeholder": "Digite ou selecione um squad"}),
    )


def group_paths(assets):
    groups = set()
    for path in assets.exclude(gitlab_path="").values_list("gitlab_path", flat=True).iterator(chunk_size=200):
        parent, _, _ = path.rpartition("/")
        while parent and parent not in groups:
            groups.add(parent)
            parent, _, _ = parent.rpartition("/")
    return sorted(groups, key=str.casefold)


@never_cache
@require_http_methods(["GET", "POST"])
def organize_inventory(request):
    require_configuration(request.user)
    if getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    assets = scoped_assets(request.user, include_inactive=True).filter(kind=Asset.Kind.REPOSITORY).select_related("connection", "product", "squad")
    query = request.GET.copy()
    query.setdefault("state", "all")
    filters = InventoryManagementFilters(query, assets=assets)
    options = filters.cleaned_data if filters.is_valid() else {}
    if filters.errors:
        assets = assets.none()
    if options.get("connection"):
        assets = assets.filter(connection=options["connection"])
    groups = assets
    if group := options.get("gitlab_group"):
        group_scope = Q(gitlab_path__istartswith=f"{group}/")
        if "/" not in group:
            group_scope |= Q(gitlab_path__icontains=f"/{group}/")
        assets = assets.filter(group_scope)
    if options.get("squad"):
        assets = assets.filter(squad=options["squad"])
    state = options.get("state") or "all"
    if state == "excluded":
        assets = assets.filter(inventory_excluded=True)
    elif state == "legacy":
        assets = assets.filter(inventory_excluded=False, legacy_since__isnull=False)
    elif state == "active":
        assets = assets.filter(inventory_excluded=False, legacy_since__isnull=True, discoverable=True)
    if term := options.get("q"):
        assets = assets.filter(Q(gitlab_path__icontains=term) | Q(github_path__icontains=term) | Q(product__name__icontains=term))

    can_apply_all = bool(options.get("connection") or options.get("gitlab_group") or options.get("squad"))
    assignment = SquadAssignment(use_required_attribute=False)
    if request.method == "POST":
        action = request.POST.get("action")
        whole = request.POST.get("whole_filter") == "on"
        selected = [
            int(value) for value in request.POST.getlist("project")[:30]
            if value.isascii() and value.isdigit() and 0 < len(value) <= 18
        ]
        if action not in {"assign_squad", "exclude", "restore"} or (not whole and not selected) or (whole and not can_apply_all):
            messages.error(request, "Selecione projetos ou filtre por conexão, grupo GitLab ou squad para aplicar a todos.")
        else:
            targets = assets if whole else assets.filter(pk__in=selected)
            if action == "assign_squad":
                assignment = SquadAssignment(request.POST)
                if assignment.is_valid():
                    squad = assignment.cleaned_data["squad_destination"]
                    count = targets.exclude(squad=squad, squad_automatic=False).update(squad=squad, squad_automatic=False)
                    messages.success(request, f"{count} projeto(s) atribuído(s) ao squad {squad.name}.")
                else:
                    messages.error(request, "Escolha um squad de destino da lista.")
            else:
                excluded = action == "exclude"
                count = targets.exclude(inventory_excluded=excluded).update(inventory_excluded=excluded)
                messages.success(request, f"{count} projeto(s) {'excluído(s) do inventário' if excluded else 'restaurado(s)'}.")
        target = reverse("zenvi:organize_inventory")
        query.pop("page", None)
        return redirect(f"{target}?{query.urlencode()}")

    page = Paginator(assets.order_by("gitlab_path", "github_path", "pk"), 30).get_page(request.GET.get("page"))
    return render(request, "zenvi/inventory_manage.html", {
        **company_context(request), "form": filters, "page": page,
        "query": filter_query(request), "can_apply_all": can_apply_all, "assignment": assignment,
        "gitlab_groups": group_paths(groups), "squad_names": Squad.objects.order_by("name").values_list("name", flat=True),
    })
