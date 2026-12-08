from calendar import Calendar
from collections import Counter
from datetime import date, timedelta
from urllib.parse import urlencode

from django import forms
from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods

from dojo.models import Dojo_User, Engagement
from dojo.vulnerability.queries import vulnerability_id_prefetch

from .access import Role, can_configure, can_open_findings, require_configuration, role_of, scoped_assets
from .alert_models import TEMPLATE_FIELDS, ActionPlan, AlertDelivery, AlertRule
from .alerts import action_assignees, critical_findings, finding_cves, preview_notices
from .dashboards import findings_for, is_open
from .models import Asset, Squad
from .views import company_context, filter_query

MONTHS = (
    "janeiro", "fevereiro", "março", "abril", "maio", "junho", "julho", "agosto",
    "setembro", "outubro", "novembro", "dezembro",
)
EVENTS = {"sla": "Prazo de SLA", "critical": "CVE crítico", "sent": "Aviso enviado", "plan": "Plano de ação",
          "simulated": "Aviso simulado"}


def can_edit_plan(user):
    return role_of(user) in {"owner", Role.ADMIN, Role.LEAD}


def calendar_url(day, *, squad=None, event="", selected=False):
    query = {"mes": day.strftime("%Y-%m")}
    if squad is not None:
        query["squad"] = squad
    if event:
        query["tipo"] = event
    if selected:
        query["dia"] = day.isoformat()
    return f"{reverse('zenvi:calendar')}?{urlencode(query)}"


def visible_squads(user):
    if role_of(user) == Role.SRE:
        return Squad.objects.filter(
            pk__in=findings_for(user).values("test__engagement__product__zenvi_asset__squad_id"),
        ).order_by("name")
    return Squad.objects.filter(pk__in=scoped_assets(user).values("squad_id")).order_by("name")


def events_for(user, start, end, squad, kinds):
    scope = findings_for(user, {"squad": squad} if squad else {})
    findings = scope.select_related("test__engagement__product__zenvi_asset__squad")
    if "sla" in kinds:
        deadlines = findings.filter(is_open(), sla_expiration_date__gte=start, sla_expiration_date__lt=end)
        for finding in deadlines.iterator(chunk_size=200):
            yield {
                "date": finding.sla_expiration_date, "kind": "sla", "title": finding.title,
                "url": reverse("zenvi:finding", args=[finding.pk]),
                "details": str(finding.test.engagement.product.zenvi_asset),
            }
    if "critical" in kinds:
        detected = critical_findings(findings).filter(date__gte=start, date__lt=end)
        for finding in detected.prefetch_related(vulnerability_id_prefetch()).iterator(chunk_size=200):
            yield {
                "date": finding.date, "kind": "critical", "title": finding.title,
                "url": reverse("zenvi:finding", args=[finding.pk]),
                "details": ", ".join(finding_cves(finding)),
                "action": reverse("zenvi:plan_create", args=[finding.pk]) if can_edit_plan(user) else "",
            }
    if kinds.intersection({"sent", "simulated"}):
        statuses = []
        if "sent" in kinds:
            statuses.append(AlertDelivery.Status.SENT)
        if "simulated" in kinds:
            statuses.append(AlertDelivery.Status.SIMULATED)
        delivery_scope = Q(finding_id__in=scope.values("pk"))
        if role_of(user) != Role.SRE:
            assets = scoped_assets(user)
            if squad:
                assets = assets.filter(squad=squad)
            delivery_scope |= Q(event=AlertDelivery.MANUAL, finding_key=0, asset_id__in=assets.values("pk"))
        if can_configure(user):
            orphan = Q(finding_id__isnull=True)
            if squad:
                orphan &= Q(rule__squad=squad)
            delivery_scope |= orphan
        deliveries = AlertDelivery.objects.filter(
            delivery_scope, status__in=statuses, sent_at__date__gte=start, sent_at__date__lt=end,
        )
        for delivery in deliveries.iterator(chunk_size=200):
            timestamp = timezone.localtime(delivery.sent_at)
            details = f"AV-{delivery.pk} · {delivery.get_channel_display()} · {timestamp:%H:%M}"
            if can_configure(user):
                details += f" · {delivery.destination}"
            yield {
                "date": timestamp.date(),
                "kind": "sent" if delivery.status == AlertDelivery.Status.SENT else "simulated",
                "title": f"{delivery.get_event_display()} · {delivery.finding_title}",
                "url": reverse("zenvi:finding", args=[delivery.finding_id]) if delivery.finding_id else (
                    f"{reverse('zenvi:dashboard')}?asset={delivery.asset_id}" if delivery.asset_id else ""
                ),
                "details": details,
            }
    if "plan" in kinds:
        plans = ActionPlan.objects.filter(finding_id__in=scope.values("pk"), due_on__gte=start, due_on__lt=end)
        for plan in plans.select_related("responsible").iterator(chunk_size=200):
            name = (plan.responsible.get_full_name() or plan.responsible.username) if plan.responsible else "Sem responsável"
            yield {
                "date": plan.due_on, "kind": "plan", "title": plan.title,
                "url": reverse("zenvi:plan", args=[plan.pk]), "details": f"{plan.get_status_display()} · {name}",
            }


@require_GET
def calendar_view(request):
    if not can_open_findings(request.user):
        raise PermissionDenied
    today = timezone.localdate()
    try:
        start = date.fromisoformat(f"{request.GET.get('mes', today.strftime('%Y-%m'))}-01")
        if not 1900 <= start.year <= 2199:
            raise ValueError
        day = date.fromisoformat(request.GET["dia"]) if "dia" in request.GET else None
    except ValueError as exc:
        raise Http404("Data inválida.") from exc
    closing = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
    if day and not start <= day < closing:
        raise Http404("O dia está fora do mês selecionado.")
    squads = visible_squads(request.user)
    squad = None
    if request.GET.get("squad"):
        squad_id = request.GET["squad"]
        if not squad_id.isascii() or not squad_id.isdigit() or len(squad_id) > 18:
            raise Http404("Squad inválido.")
        squad = get_object_or_404(squads, pk=squad_id)
    kind = request.GET.get("tipo", "")
    if kind and kind not in EVENTS:
        raise Http404("Evento inválido.")
    kinds = {kind} if kind else set(EVENTS)
    events = sorted(events_for(request.user, start, closing, squad, kinds), key=lambda event: (
        event["date"], event["kind"], event["title"].casefold(),
    ))
    counts = {}
    for event in events:
        counts.setdefault(event["date"], Counter())[event["kind"]] += 1
        event["label"] = EVENTS[event["kind"]]
    squad_id = squad.pk if squad else None
    weeks = [
        [
            {
                "date": cell, "in_month": cell.month == start.month,
                "today": cell == today, "selected": cell == day,
                "counts": [(key, EVENTS[key], total) for key, total in counts.get(cell, {}).items()],
                "url": calendar_url(cell, squad=squad_id, event=kind, selected=True),
            }
            for cell in week
        ]
        for week in Calendar().monthdatescalendar(start.year, start.month)
    ]
    page = Paginator([event for event in events if not day or event["date"] == day], 30).get_page(request.GET.get("page"))
    return render(request, "zenvi/calendar.html", {
        **company_context(request), "month_title": f"{MONTHS[start.month - 1].capitalize()} de {start.year}",
        "month": start.strftime("%Y-%m"), "weeks": weeks, "day": day, "page": page,
        "query": filter_query(request), "squads": squads, "selected_squad": squad_id,
        "event_types": EVENTS.items(), "selected_kind": kind,
        "previous": calendar_url(start - timedelta(days=1), squad=squad_id, event=kind) if start > date(1900, 1, 1) else "",
        "next_month": calendar_url(closing, squad=squad_id, event=kind) if closing.year < 2200 else "",
        "today_url": calendar_url(today, squad=squad_id, event=kind),
        "month_url": calendar_url(start, squad=squad_id, event=kind),
    })


@require_GET
def assessments(request):
    if not company_context(request)["has_inventory"]:
        raise PermissionDenied
    allowed = scoped_assets(request.user)
    scope = findings_for(request.user).filter(is_open())
    items = Engagement.objects.filter(
        product_id__in=allowed.values("product_id"), archived_at__isnull=True,
    ).select_related("product__zenvi_asset__squad").annotate(
        open_findings=Count("test__finding", filter=Q(test__finding__in=scope.values("pk"))),
    )
    state = request.GET.get("status", "")
    if state in {"ativa", "encerrada"}:
        items = items.filter(active=state == "ativa")
    page = Paginator(items.order_by("-target_start", "-pk"), 30).get_page(request.GET.get("page"))
    return render(request, "zenvi/assessments.html", {
        **company_context(request), "page": page, "selected_state": state, "query": filter_query(request),
        "can_create": can_edit_plan(request.user),
    })


class AssessmentForm(forms.Form):
    asset = forms.ModelChoiceField(queryset=Asset.objects.none(), label="Ativo")
    name = forms.CharField(label="Nome da avaliação", max_length=150)
    description = forms.CharField(label="Objetivo", required=False, max_length=1500, widget=forms.Textarea(attrs={"rows": 3}))
    start = forms.DateField(label="Início", widget=forms.DateInput(attrs={"type": "date"}))
    end = forms.DateField(label="Fim previsto", widget=forms.DateInput(attrs={"type": "date"}))

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["asset"].queryset = scoped_assets(user).order_by("product__name")

    def clean(self):
        values = super().clean()
        if values.get("start") and values.get("end") and values["end"] < values["start"]:
            self.add_error("end", "O fim previsto deve ser igual ou posterior ao início.")
        return values


@require_http_methods(["GET", "POST"])
def new_assessment(request):
    if not can_edit_plan(request.user):
        raise PermissionDenied
    today = timezone.localdate()
    form = AssessmentForm(
        request.POST if request.method == "POST" else None, user=request.user,
        initial={"start": today, "end": today + timedelta(days=7)},
    )
    if request.method == "POST" and form.is_valid():
        values = form.cleaned_data
        Engagement.objects.create(
            product=values["asset"].product, name=values["name"], description=values["description"],
            target_start=values["start"], target_end=values["end"],
            lead=Dojo_User.objects.get(pk=request.user.pk),
        )
        messages.success(request, "Avaliação criada.")
        return redirect("zenvi:assessments")
    return render(request, "zenvi/new_assessment.html", {**company_context(request), "form": form})


class PlanForm(forms.ModelForm):
    class Meta:
        model = ActionPlan
        fields = ("title", "steps", "responsible", "due_on", "status")
        widgets = {"due_on": forms.DateInput(format="%Y-%m-%d", attrs={"type": "date"}), "steps": forms.Textarea(attrs={"rows": 4})}

    def __init__(self, *args, asset, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["responsible"].queryset = action_assignees(asset)


@require_http_methods(["GET", "POST"])
def action_plan(request, finding_id=None, plan_id=None):
    if not can_open_findings(request.user):
        raise PermissionDenied
    scope = findings_for(request.user)
    plan = None
    if plan_id is not None:
        plan = get_object_or_404(ActionPlan.objects.select_related("responsible"), pk=plan_id, finding_id__in=scope.values("pk"))
        finding_id = plan.finding_id
    finding = get_object_or_404(scope.select_related("test__engagement__product__zenvi_asset"), pk=finding_id)
    editable = can_edit_plan(request.user) and not getattr(request, "zenvi_preview", None)
    if not editable and (plan is None or request.method == "POST"):
        raise PermissionDenied
    form = None
    if editable:
        asset = finding.test.engagement.product.zenvi_asset
        form = PlanForm(
            request.POST if request.method == "POST" else None, instance=plan, asset=asset,
            initial={"due_on": finding.sla_expiration_date or timezone.localdate()},
        )
        if request.method == "POST" and form.is_valid():
            action = form.save(commit=False)
            action.finding = finding
            if not action.pk:
                action.created_by = request.user
            if action.status == ActionPlan.Status.DONE:
                action.completed_at = action.completed_at or timezone.now()
            else:
                action.completed_at = None
            action.save()
            messages.success(request, "Plano de ação salvo.")
            return redirect("zenvi:plan", plan_id=action.pk)
    return render(request, "zenvi/action_plan.html", {
        **company_context(request), "finding": finding, "plan": plan, "form": form,
    })


class AlertRuleForm(forms.ModelForm):
    class Meta:
        model = AlertRule
        fields = ("name", "squad", "trigger", "minimum_severity", "starts_on", "advance_days",
                  "chat_connection", "send_email", "subject", "message", "enabled")
        widgets = {"starts_on": forms.DateInput(format="%Y-%m-%d", attrs={"type": "date"})}


@require_http_methods(["GET", "POST"])
def alert_rule_edit(request, rule_id=None):
    require_configuration(request.user)
    if getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    rule = get_object_or_404(AlertRule, pk=rule_id) if rule_id else None
    data = request.POST if request.method == "POST" else None
    form = AlertRuleForm(data, instance=rule)
    if data is not None and form.is_valid():
        form.save()
        messages.success(request, "Regra de aviso salva.")
        return redirect("zenvi:alert_rules")
    return render(request, "zenvi/alert_rule_form.html", {
        **company_context(request), "form": form, "rule": rule, "fields": sorted(TEMPLATE_FIELDS),
    })


@require_GET
def alert_rules(request):
    require_configuration(request.user)
    query = AlertDelivery.objects.select_related("rule", "requested_by")
    page = Paginator(query, 30).get_page(request.GET.get("page"))
    return render(request, "zenvi/alert_rules.html", {
        **company_context(request), "rules": AlertRule.objects.select_related("squad", "chat_connection"),
        "page": page, "query": filter_query(request), "sending_enabled": settings.ZENVI_ALERTS_ENABLED,
    })


@require_GET
def alert_preview(request, rule_id):
    require_configuration(request.user)
    rule = get_object_or_404(AlertRule.objects.select_related("squad", "chat_connection"), pk=rule_id)
    notices, limited = preview_notices(rule, timezone.localdate())
    return render(request, "zenvi/alert_preview.html", {
        **company_context(request), "rule": rule, "notices": notices, "limited": limited,
        "fields": sorted(TEMPLATE_FIELDS),
    })
