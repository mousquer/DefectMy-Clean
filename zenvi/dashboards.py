from django import forms
from django.db.models import Count, Exists, F, OuterRef, Q, Subquery
from django.utils import timezone

from dojo.models import Finding, Test_Import
from dojo.vulnerability.queries import finding_ids_with_vulnerability_ids

from .access import Role, role_of, scoped_assets
from .models import Asset, Reference, ScanFeed, Squad

COLUMNS = {
    "severity": "Severidade", "cves": "CVEs", "scanner": "Scanner / SCA",
    "environment": "Ambiente", "exposure": "Tipo de produto", "languages": "Linguagens",
    "technologies": "Tecnologias", "updated": "Atualização", "imported": "Última importação",
    "fixed": "Correção", "sla": "SLA", "age": "Dias abertos", "links": "Vínculos",
}
DEFAULT_COLUMNS = ("severity", "cves", "environment", "sla", "age", "links")


def business_unit_choices(assets):
    units = {}
    names = assets.exclude(squad__business_unit="").filter(squad__isnull=False).order_by(
        "squad__business_unit",
    ).values_list("squad__business_unit", flat=True).distinct()
    for name in names:
        units.setdefault(name.lower(), name)
    return [("", "Todas"), *units.items()]


class DashboardFilters(forms.Form):
    business_unit = forms.ChoiceField(required=False, label="BU")
    squad = forms.ModelChoiceField(queryset=Squad.objects.none(), required=False, label="Squad")
    asset = forms.ModelChoiceField(queryset=Asset.objects.none(), required=False, label="Ativo")
    exposure = forms.ChoiceField(choices=[("", "Todos"), *Asset.Exposure.choices], required=False, label="Tipo de produto")
    environment = forms.CharField(required=False, max_length=80, label="Ambiente")
    technology = forms.CharField(required=False, max_length=80, label="Tecnologia")
    language = forms.CharField(required=False, max_length=80, label="Linguagem")
    tag = forms.CharField(required=False, max_length=80, label="Tag")
    cve = forms.CharField(required=False, max_length=50, label="CVE")
    category = forms.ChoiceField(choices=[("", "Todas"), *ScanFeed.Category.choices], required=False, label="Categoria")
    severity = forms.ChoiceField(
        choices=[("", "Todas"), ("Critical", "Crítica"), ("High", "Alta"), ("Medium", "Média"),
                 ("Low", "Baixa"), ("Info", "Informativa")], required=False, label="Severidade",
    )
    status = forms.ChoiceField(
        choices=[("", "Todos"), ("open", "Abertas"), ("fixed", "Corrigidas"), ("overdue", "SLA vencido")],
        required=False, label="Status",
    )
    updated_from = forms.DateField(required=False, label="Atualizada desde", widget=forms.DateInput(attrs={"type": "date"}))
    imported_from = forms.DateField(required=False, label="Importada desde", widget=forms.DateInput(attrs={"type": "date"}))
    fixed_from = forms.DateField(required=False, label="Corrigida desde", widget=forms.DateInput(attrs={"type": "date"}))
    columns = forms.MultipleChoiceField(choices=list(COLUMNS.items()), required=False, label="Colunas",
                                        widget=forms.CheckboxSelectMultiple)

    def __init__(self, data, *, user):
        super().__init__(data)
        assets = scoped_assets(user)
        self.fields["business_unit"].choices = business_unit_choices(assets)
        role = role_of(user)
        if role == Role.SRE:
            self.fields.pop("asset")
            for field in ("language", "technology", "tag"):
                self.fields.pop(field)
        elif role == Role.MANAGER:
            self.fields.pop("asset")
            self.fields.pop("cve")
            self.fields.pop("columns")
        else:
            self.fields["asset"].queryset = assets.order_by("gitlab_path", "product__name")
        self.fields["squad"].queryset = Squad.objects.filter(
            pk__in=assets.values("squad_id"),
        ).order_by("name")


def is_open():
    return Q(active=True, is_mitigated=False, false_p=False, out_of_scope=False, risk_accepted=False)


def sca_scope(prefix="test__"):
    return Q(**{f"{prefix}zenvi_feed__category": ScanFeed.Category.SCA}) | Q(
        **{f"{prefix}test_type__name": "GitLab Dependency Scanning Report"},
    )


def findings_for(user, filters=None):
    filters = filters or {}
    assets = scoped_assets(user)
    for field in ("squad", "exposure"):
        if filters.get(field):
            assets = assets.filter(**{field: filters[field]})
    if filters.get("asset"):
        assets = assets.filter(pk=filters["asset"].pk)
    if filters.get("business_unit"):
        assets = assets.filter(squad__business_unit__iexact=filters["business_unit"])
    for key, field in {"technology": "technologies", "tag": "tags"}.items():
        if filters.get(key):
            assets = assets.filter(**{f"{field}__icontains": filters[key]})
    if filters.get("language"):
        assets = assets.filter(languages__has_key=filters["language"])

    imported = Test_Import.objects.filter(test_id=OuterRef("test_id")).order_by("-created").values("created")[:1]
    risks = Reference.objects.filter(finding_id=OuterRef("pk"), kind=Reference.Kind.VANTA)
    findings = Finding.objects.filter(
        test__engagement__product_id__in=assets.values("product_id"), duplicate=False, archived_at__isnull=True,
    ).annotate(last_import=Subquery(imported), linked_risk=Exists(risks))
    if role_of(user) == Role.SRE:
        findings = findings.filter(
            Q(test__zenvi_feed__category=ScanFeed.Category.INFRA)
            | Q(test__zenvi_feed__source=ScanFeed.Source.NETWORK)
            | Q(file_path__iendswith=".yaml") | Q(file_path__iendswith=".yml")
            | Q(test__engagement__product__zenvi_asset__kind=Asset.Kind.NETWORK),
        )
    if filters.get("category"):
        category = sca_scope() if filters["category"] == ScanFeed.Category.SCA else Q(
            test__zenvi_feed__category=filters["category"],
        )
        findings = findings.filter(category)
    if filters.get("environment"):
        environment = filters["environment"]
        findings = findings.filter(
            Q(test__environment__name__iexact=environment)
            | Q(test__engagement__product__zenvi_asset__environments__icontains=environment),
        )
    if filters.get("severity"):
        findings = findings.filter(severity=filters["severity"])
    if filters.get("cve"):
        cve = filters["cve"].strip()
        identifiers = finding_ids_with_vulnerability_ids(cve, lookup="iexact")
        findings = findings.filter(Q(cve__iexact=cve) | Q(pk__in=identifiers))
    if filters.get("status") == "open":
        findings = findings.filter(is_open())
    elif filters.get("status") == "fixed":
        findings = findings.filter(is_mitigated=True)
    elif filters.get("status") == "overdue":
        findings = findings.filter(is_open(), sla_expiration_date__lt=timezone.localdate())
    for key, field in {
        "updated_from": "updated", "imported_from": "last_import", "fixed_from": "mitigated",
    }.items():
        if filters.get(key):
            findings = findings.filter(**{f"{field}__date__gte": filters[key]})
    return findings


def dashboard_stats(findings):
    today = timezone.localdate()
    total = findings.aggregate(
        open=Count("pk", filter=is_open()),
        critical=Count("pk", filter=is_open() & Q(severity="Critical")),
        overdue=Count("pk", filter=is_open() & Q(sla_expiration_date__lt=today)),
        linked=Count("pk", filter=is_open() & Q(severity="Critical", linked_risk=True)),
        fixed=Count("pk", filter=Q(is_mitigated=True)),
    )
    squads = findings.filter(is_open()).order_by().values(
        squad_name=F("test__engagement__product__zenvi_asset__squad__name"),
    ).annotate(
        total=Count("pk"),
        critical=Count("pk", filter=Q(severity="Critical")),
        overdue=Count("pk", filter=Q(sla_expiration_date__lt=today)),
    ).order_by("-critical", "-total", "squad_name")
    return total, squads
