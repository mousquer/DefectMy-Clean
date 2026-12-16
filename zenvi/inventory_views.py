import re
from collections import Counter

from django import forms
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count, Exists, F, Func, OuterRef, Q, Subquery, TextField, Value
from django.db.models.functions import Coalesce, Greatest, Lower, NullIf
from django.shortcuts import render
from django.views.decorators.http import require_GET

from dojo.models import Test_Import

from .access import scoped_assets
from .dashboards import business_unit_choices, findings_for, is_open, sca_scope
from .models import Asset, Connection, RepositoryAlert, ScanFeed, Squad
from .providers import CVE, GROUP_PATH
from .repository_reporting import repositories_with_cve
from .repository_tree import documentation_name, repository_tree
from .views import company_context, filter_query

SORTS = {
    "repository": ("Caminho do repositório", "repository_path", "asc"),
    "findings": ("Vulnerabilidades", "open_findings", "desc"),
    "squad": ("Squad e ambiente", "squad_label", "asc"),
    "language": ("Linguagens", "first_language", "asc"),
    "activity": ("Última atividade", "latest_activity", "desc"),
    "commit": ("Último commit", "commit_at", "desc"),
    "mr": ("Última atividade de MR/PR", "mr_at", "desc"),
    "sca": ("SCA", "sca_findings", "desc"),
    "import": ("Última importação", "last_import", "desc"),
}


class FirstLanguage(Func):
    # The JSON object keys are names. Sorting by the first matches the rendered list.
    template = (
        "(SELECT MIN(lower(name)) FROM jsonb_object_keys("
        "CASE WHEN jsonb_typeof(%(expressions)s)='object' THEN %(expressions)s ELSE '{}'::jsonb END"
        ") AS language(name))"
    )
    output_field = TextField()


class RepositoryFilters(forms.Form):
    business_unit = forms.ChoiceField(label="BU", required=False)
    cve = forms.CharField(label="CVE aberta", max_length=32, required=False)
    has_cve = forms.BooleanField(label="Somente projetos com CVE aberta", required=False)
    group = forms.CharField(label="Grupo ou subgrupo", max_length=512, required=False)
    connection = forms.ModelChoiceField(label="Conexão", queryset=Connection.objects.none(), empty_label="Todas", required=False)
    q = forms.CharField(label="Caminho do repositório", max_length=200, required=False)
    squad = forms.ModelChoiceField(label="Squad", queryset=Squad.objects.none(), empty_label="Todos", required=False)
    environment = forms.ChoiceField(label="Ambiente", required=False)
    language = forms.ChoiceField(label="Linguagem", required=False)
    hide_documentation = forms.BooleanField(label="Ocultar documentação pelo nome", required=False)
    findings = forms.ChoiceField(
        label="Vulnerabilidades", required=False,
        choices=(("", "Todas"), ("open", "Com achados abertos"), ("zero", "Zero achados abertos")),
    )

    def __init__(self, *args, assets, legacy=False, **kwargs):
        super().__init__(*args, **kwargs)
        if legacy:
            self.fields.pop("findings")
            self.fields.pop("cve")
            self.fields.pop("has_cve")
        self.fields["business_unit"].choices = business_unit_choices(assets)
        self.fields["squad"].queryset = Squad.objects.filter(pk__in=assets.values("squad_id")).order_by("name")
        self.fields["connection"].queryset = Connection.objects.filter(pk__in=assets.values("connection_id")).order_by("name")
        environments = {}
        languages = set()
        for envs, keys in assets.values_list("environments", "languages").iterator(chunk_size=200):
            for env in map(str.strip, envs.split(",")):
                if env:
                    environments.setdefault(env.casefold(), env)
            if isinstance(keys, dict):
                languages.update(keys)
        self.fields["environment"].choices = [
            ("", "Todos"), *((key, environments[key]) for key in sorted(environments)),
        ]
        self.fields["language"].choices = [("", "Todas"), *((key, key) for key in sorted(languages, key=str.casefold))]

    def clean_cve(self):
        value = self.cleaned_data["cve"].upper()
        if value and not CVE.fullmatch(value):
            raise forms.ValidationError("Informe uma CVE no formato CVE-AAAA-NNNN.")
        return value

    def clean_group(self):
        path = self.cleaned_data["group"].strip("/")
        if path and path != "~" and not GROUP_PATH.fullmatch(path):
            raise forms.ValidationError("Informe o caminho do grupo ou subgrupo.")
        return path


def namespace_counts(rows, request, mode):
    counts = Counter()
    ungrouped = total = 0
    selected = request.GET.get("group", "").strip("/").casefold()
    for connection, name, gitlab, github in rows.values_list(
        "connection_id", "connection__name", "gitlab_path", "github_path",
    ).iterator(chunk_size=500):
        total += 1
        parent, _, _ = (gitlab or github).rpartition("/")
        if not parent:
            ungrouped += 1
        while parent and (not selected or parent.casefold() == selected or parent.casefold().startswith(f"{selected}/")):
            counts[connection, name, parent] += 1
            parent, _, _ = parent.rpartition("/")
    base = request.GET.copy()
    base.pop("page", None)
    base["view"] = mode
    groups = []
    for (connection, name, path), count in sorted(counts.items(), key=lambda item: (item[0][2].casefold(), str(item[0][1]))):
        link = base.copy()
        link["group"] = path
        if connection:
            link["connection"] = connection
        groups.append({"path": path, "connection": name, "count": count, "url": "?" + link.urlencode()})
    if ungrouped:
        base["group"] = "~"
        groups.append({"path": "Sem grupo", "connection": "", "count": ungrouped, "url": "?" + base.urlencode()})
    return total, len(counts), groups


def sorting(request, key, direction):
    links = {}
    for name, (label, _, initial) in SORTS.items():
        active = name == key
        next_direction = ("asc" if direction == "desc" else "desc") if active else initial
        query = request.GET.copy()
        query.pop("page", None)
        query.setlist("order", [name])
        query.setlist("direction", [next_direction])
        state = "descending" if direction == "desc" else "ascending"
        links[name] = {"label": label, "url": "?" + query.urlencode(), "state": state if active else ""}
    return links


def view_link(request, view):
    query = request.GET.copy()
    query.pop("page", None)
    query["view"] = view
    return "?" + query.urlencode()


@require_GET
def inventory(request):
    context = company_context(request)
    if not context["has_inventory"]:
        raise PermissionDenied
    mode = request.GET.get("view") or ("list" if "order" in request.GET else "tree")
    if mode not in {"list", "tree", "legacy"}:
        mode = "tree"
    assets = scoped_assets(request.user, include_inactive=mode == "legacy").filter(
        kind=Asset.Kind.REPOSITORY, inventory_excluded=False, legacy_since__isnull=mode != "legacy",
    ).select_related("connection")
    if mode != "legacy":
        assets = assets.filter(discoverable=True)
    form = RepositoryFilters(request.GET, assets=assets, legacy=mode == "legacy")
    if form.is_valid():
        options = form.cleaned_data
        if options["connection"]:
            assets = assets.filter(connection=options["connection"])
        if options["group"] == "~":
            assets = assets.exclude(Q(gitlab_path__contains="/") | Q(github_path__contains="/"))
        elif options["group"]:
            prefix = f"{options['group']}/"
            assets = assets.filter(Q(gitlab_path__istartswith=prefix) | Q(github_path__istartswith=prefix))
        if options["q"]:
            term = options["q"]
            assets = assets.filter(Q(gitlab_path__icontains=term) | Q(github_path__icontains=term))
        if options["squad"]:
            assets = assets.filter(squad=options["squad"])
        if options["business_unit"]:
            assets = assets.filter(squad__business_unit__iexact=options["business_unit"])
        if options.get("cve") or options.get("has_cve"):
            assets = repositories_with_cve(assets, request.user, options.get("cve"))
        if options["environment"]:
            value = re.escape(options["environment"])
            assets = assets.filter(environments__iregex=rf"(^|,)\s*{value}\s*(,|$)")
        if options["language"]:
            assets = assets.filter(languages__has_key=options["language"])
    else:
        options = {}
        assets = assets.none()

    imports = Test_Import.objects.filter(test__engagement__product_id=OuterRef("product_id")).order_by("-created", "-pk")
    opened = findings_for(request.user).filter(is_open(), test__engagement__product_id=OuterRef("product_id"))
    counts = opened.order_by().values("test__engagement__product_id").annotate(total=Count("pk"))
    sca_counts = opened.filter(sca_scope()).order_by().values("test__engagement__product_id").annotate(total=Count("pk"))
    feed = ScanFeed.objects.filter(asset_id=OuterRef("pk"), enabled=True, category=ScanFeed.Category.SCA)
    sca_imports = imports.filter(sca_scope("test__"))
    provider_counts = RepositoryAlert.objects.filter(asset_id=OuterRef("pk"), present=True, is_open=True).order_by().values("asset_id").annotate(total=Count("pk"))
    rows = assets.annotate(
        provider_findings=Coalesce(Subquery(provider_counts.values("total")), 0),
        last_import=Subquery(imports.values("created")[:1]),
        open_findings=Coalesce(Subquery(counts.values("total")), 0),
        sca_findings=Coalesce(Subquery(sca_counts.values("total")), 0),
        has_sca_source=Exists(feed), last_sca=Subquery(sca_imports.values("created")[:1]),
        has_imported_sca=Exists(feed.filter(test_id__isnull=False).exclude(last_digest="")),
        last_sca_commit=Subquery(sca_imports.values("commit_hash")[:1]),
        repository_path_order=Lower(Coalesce(NullIf("gitlab_path", Value("")), F("github_path"))),
        squad_label=Lower("squad__name"),
        first_language=FirstLanguage("languages"),
        latest_activity=Greatest("commit_at", "mr_at"),
    )
    if options.get("findings") == "open":
        rows = rows.filter(open_findings__gt=0)
    elif options.get("findings") == "zero":
        rows = rows.filter(open_findings=0)
    if options.get("hide_documentation"):
        hidden = [pk for pk, path, github, product in rows.values_list("pk", "gitlab_path", "github_path", "product__name")
                  if documentation_name((path or github or product).rsplit("/", 1)[-1])]
        rows = rows.exclude(pk__in=hidden)
    total, group_total, groups = namespace_counts(rows, request, mode)
    key = request.GET.get("order", "repository")
    if key not in SORTS:
        key = "repository"
    _, field, initial = SORTS[key]
    direction = request.GET.get("direction", initial)
    if direction not in {"asc", "desc"}:
        direction = initial
    field = "repository_path_order" if field == "repository_path" else field
    sort = F(field).desc(nulls_last=True) if direction == "desc" else F(field).asc(nulls_last=True)
    view_options = {
        "form": form, "mode": mode, "tree_url": view_link(request, "tree"), "list_url": view_link(request, "list"),
        "legacy_url": view_link(request, "legacy"), "order": key, "direction": direction,
        "repository_total": total, "namespace_total": group_total, "query": filter_query(request),
    }
    if mode != "list":
        if total > 120 and not options.get("group"):
            return render(request, "zenvi/inventory.html", {
                **context, **view_options, "group_page": Paginator(groups, 30).get_page(request.GET.get("page")),
            })
        leaves = rows.order_by("repository_path_order", "pk").values(
            "pk", "gitlab_path", "github_path", "gitlab_id", "discoverable", "connection__enabled",
            "connection__options", "web_url", "product__name", "open_findings", "provider_findings", "legacy_since",
            "commit_at", "commit_url", "mr_at", "mr_url", "squad__name", "squad__business_unit",
        )
        tree_page = Paginator(leaves, 50).get_page(request.GET.get("page")) if options.get("group") else None
        folders = repository_tree(tree_page.object_list if tree_page is not None else leaves.iterator(chunk_size=200))
        return render(request, "zenvi/inventory.html", {**context, **view_options, "folders": folders, "page": tree_page})
    page = Paginator(rows.order_by(sort, "repository_path_order", "pk"), 30).get_page(request.GET.get("page"))
    for asset in page:
        asset.display_languages = sorted(asset.languages, key=str.casefold) if isinstance(asset.languages, dict) else []
    return render(request, "zenvi/inventory.html", {
        **context, **view_options, "page": page, "query": filter_query(request),
        "columns": sorting(request, key, direction),
    })
