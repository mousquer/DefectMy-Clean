from django.db.models import Count, Exists, Min, OuterRef, Q, Value
from django.db.models.functions import Coalesce, Lower

from .access import Role, role_of, scoped_assets
from .dashboards import findings_for, is_open
from .models import Asset, RepositoryAlert
from .providers import CVE


def open_repository_alerts():
    return RepositoryAlert.objects.filter(present=True, is_open=True)


def repository_cve_match(user, identifier=None):
    local = findings_for(user, {"cve": identifier}).filter(is_open(), test__engagement__product_id=OuterRef("product_id"))
    provider = open_repository_alerts().filter(asset_id=OuterRef("pk"))
    if identifier:
        provider = provider.filter(cves__contains=[identifier])
    else:
        local = local.filter(
            Q(cve__iregex=CVE.pattern) | Q(vulnerability_references__vulnerability__vulnerability_id__iregex=CVE.pattern),
        )
        provider = provider.exclude(cves=[])
    return Exists(local) | Exists(provider)


def repositories_with_cve(assets, user, identifier=None):
    return assets.filter(repository_cve_match(user, identifier))


def gitlab_coverage_by_unit(user, filters):
    if role_of(user) == Role.SRE:
        return []
    assets = scoped_assets(user).filter(kind=Asset.Kind.REPOSITORY, discoverable=True, gitlab_id__isnull=False)
    if squad := filters.get("squad"):
        assets = assets.filter(squad=squad)
    if business_unit := filters.get("business_unit"):
        assets = assets.filter(squad__business_unit__iexact=business_unit)
    if asset := filters.get("asset"):
        assets = assets.filter(pk=asset.pk)
    collected = Q(security_status__gitlab__success_at__isnull=False)
    failed = Q(security_status__gitlab__error__isnull=False)
    return list(assets.annotate(
        unit_key=Lower(Coalesce("squad__business_unit", Value(""))),
    ).values("unit_key").order_by("unit_key").annotate(
        business_unit=Min("squad__business_unit"),
        projects=Count("pk"), squads=Count("squad_id", distinct=True),
        with_cve=Count("pk", filter=repository_cve_match(user)),
        checked=Count("pk", filter=collected & ~failed),
        failed=Count("pk", filter=failed),
        pending=Count("pk", filter=~collected & ~failed),
    ))
