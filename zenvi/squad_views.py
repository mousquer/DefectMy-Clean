from django import forms
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods

from .access import require_configuration
from .models import Asset, Squad
from .views import company_context


RESPONSIBLE_FIELDS = ("tech_lead", "product_manager", "product_owner", "coordinator", "manager")


class TeamContactChoice(forms.ModelChoiceField):
    def label_from_instance(self, user):
        return user.get_full_name() or user.get_username()


class SquadForm(forms.ModelForm):
    class Meta:
        model = Squad
        fields = ("name", "business_unit", *RESPONSIBLE_FIELDS, "alert_owners", "gitlab_connection", "gitlab_group", "okta_group")
        help_texts = {
            "gitlab_group": "Caminho do grupo, por exemplo empresa/plataforma. Inclui os subgrupos na próxima sincronização.",
            "okta_group": "Nome exato do grupo enviado no ID token. O primeiro login cria acesso DEV a este squad.",
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        users = get_user_model().objects.filter(is_active=True).order_by("first_name", "last_name", "username")
        for name in RESPONSIBLE_FIELDS:
            self.fields[name] = TeamContactChoice(
                label=Squad._meta.get_field(name).verbose_name, required=False, queryset=users,
            )
        self.fields["alert_owners"].queryset = users.exclude(email="")


@never_cache
@require_GET
def squads(request):
    require_configuration(request.user)
    queryset = Squad.objects.select_related(*RESPONSIBLE_FIELDS, "gitlab_connection").annotate(
        repositories=Count("asset", filter=Q(asset__kind=Asset.Kind.REPOSITORY, asset__discoverable=True)),
    ).order_by("name")
    page = Paginator(queryset, 30).get_page(request.GET.get("page"))
    return render(request, "zenvi/squads.html", {**company_context(request), "page": page})


@never_cache
@require_http_methods(["GET", "POST"])
def squad_edit(request, squad_id=None):
    if not request.user.is_superuser or getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    squad = get_object_or_404(Squad, pk=squad_id) if squad_id else None
    form = SquadForm(request.POST if request.method == "POST" else None, instance=squad)
    if form.is_valid():
        form.save()
        messages.success(request, "Squad salvo.")
        return redirect("zenvi:squads")
    return render(request, "zenvi/squad_form.html", {**company_context(request), "form": form, "squad": squad})
