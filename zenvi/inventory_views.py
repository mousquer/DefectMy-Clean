import re

from django import forms
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count, Exists, F, Func, OuterRef, Q, Subquery, TextField, Value
from django.db.models.functions import Coalesce, Lower, NullIf
from django.shortcuts import render
from django.views.decorators.http import require_GET

from dojo.models import Test_Import

from .access import scoped_assets
from .dashboards import findings_for, is_open, sca_scope
from .models import Asset, ScanFeed, Squad
from .views import company_context, filter_query

SORTS = {
    "repository": ("Caminho do repositório", "repository_path", "asc"),
    "findings": ("Vulnerabilidades", "open_findings", "desc"),
    "squad": ("Squad e ambiente", "squad_label", "asc"),
    "language": ("Linguagens", "first_language", "asc"),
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
    q = forms.CharField(label="Caminho do repositório", max_length=200, required=False)
    squad = forms.ModelChoiceField(label="Squad", queryset=Squad.objects.none(), empty_label="Todos", required=False)
    environment = forms.ChoiceField(label="Ambiente", required=False)
    language = forms.ChoiceField(label="Linguagem", required=False)
    findings = forms.ChoiceField(
        label="Vulnerabilidades", required=False,
        choices=(("", "Todas"), ("open", "Com achados abertos"), ("zero", "Zero achados abertos")),
    )

    def __init__(self, *args, assets, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["squad"].queryset = Squad.objects.filter(pk__in=assets.values("squad_id")).order_by("name")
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


@require_GET
def inventory(request):
    context = company_context(request)
    if not context["has_inventory"]:
        raise PermissionDenied
    assets = scoped_assets(request.user).filter(kind=Asset.Kind.REPOSITORY).select_related("connection")
    form = RepositoryFilters(request.GET, assets=assets)
    if form.is_valid():
        options = form.cleaned_data
        if options["q"]:
            term = options["q"]
            assets = assets.filter(Q(gitlab_path__icontains=term) | Q(github_path__icontains=term))
        if options["squad"]:
            assets = assets.filter(squad=options["squad"])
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
    rows = assets.annotate(
        last_import=Subquery(imports.values("created")[:1]),
        open_findings=Coalesce(Subquery(counts.values("total")), 0),
        sca_findings=Coalesce(Subquery(sca_counts.values("total")), 0),
        has_sca_source=Exists(feed), last_sca=Subquery(sca_imports.values("created")[:1]),
        has_imported_sca=Exists(feed.filter(test_id__isnull=False).exclude(last_digest="")),
        last_sca_commit=Subquery(sca_imports.values("commit_hash")[:1]),
        repository_path_order=Lower(Coalesce(NullIf("gitlab_path", Value("")), F("github_path"))),
        squad_label=Lower("squad__name"),
        first_language=FirstLanguage("languages"),
    )
    if options.get("findings") == "open":
        rows = rows.filter(open_findings__gt=0)
    elif options.get("findings") == "zero":
        rows = rows.filter(open_findings=0)
    key = request.GET.get("order", "repository")
    if key not in SORTS:
        key = "repository"
    _, field, initial = SORTS[key]
    direction = request.GET.get("direction", initial)
    if direction not in {"asc", "desc"}:
        direction = initial
    field = "repository_path_order" if field == "repository_path" else field
    sort = F(field).desc(nulls_last=True) if direction == "desc" else F(field).asc(nulls_last=True)
    page = Paginator(rows.order_by(sort, "repository_path_order", "pk"), 30).get_page(request.GET.get("page"))
    for asset in page:
        asset.display_languages = sorted(asset.languages, key=str.casefold) if isinstance(asset.languages, dict) else []
    return render(request, "zenvi/inventory.html", {
        **context, "form": form, "page": page, "query": filter_query(request),
        "columns": sorting(request, key, direction), "order": key, "direction": direction,
    })
