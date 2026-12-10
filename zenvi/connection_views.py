from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Q
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_GET, require_http_methods, require_POST
from kombu.exceptions import OperationalError

from .access import require_configuration
from .alert_models import AlertDelivery
from .connection_forms import EXTRA_PROVIDERS, PROVIDERS, ProviderForm, ReportSourceForm
from .google_chat import post_notice
from .integration_credentials import write_credentials
from .integration_sync import SYNC_PROVIDERS, enqueue_sync, request_sync_stop, sync_status
from .models import Connection, IntegrationOrigin, ScanFeed
from .providers import IntegrationError, Tenable
from .views import company_context


def connections_queryset():
    return Connection.objects.select_related("web_credentials").order_by("provider", "name")


@never_cache
@require_http_methods(["GET", "HEAD"])
def connections(request):
    require_configuration(request.user)
    now = timezone.now()
    rows = [{
        "connection": connection, "status": sync_status(connection, now),
        "can_sync": connection.enabled and connection.provider in SYNC_PROVIDERS,
    } for connection in connections_queryset()]
    return render(request, "zenvi/connections.html", {
        **company_context(request),
        "rows": rows,
        "providers": [(value, label, PROVIDERS[value][0]) for value, label in Connection.Provider.choices
                      if value not in EXTRA_PROVIDERS],
        "extra_providers": [(value, Connection.Provider(value).label, instructions)
                            for value, instructions in EXTRA_PROVIDERS.items()],
        "manual_sources": ScanFeed.objects.filter(source=ScanFeed.Source.MANUAL).select_related("asset__product"),
    })


@sensitive_post_parameters()
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def connection_edit(request, provider=None, connection_id=None):
    require_configuration(request.user)
    if request.method == "POST" and getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    connection = get_object_or_404(connections_queryset(), pk=connection_id) if connection_id else None
    provider = connection.provider if connection else provider
    if provider not in PROVIDERS:
        raise Http404
    label = Connection.Provider(provider).label
    data = request.POST if request.method == "POST" else None
    with transaction.atomic():
        if connection and data is not None:
            connection = get_object_or_404(connections_queryset().select_for_update(of=("self",)), pk=connection_id)
        form = ProviderForm(data, instance=connection, provider=provider, owner=request.user.is_superuser)
        if data is not None and form.is_valid():
            if form.new_origin:
                kind, base = form.new_origin
                IntegrationOrigin.objects.get_or_create(kind=kind, url=base)
            saved = form.save()
            if form.new_credentials:
                write_credentials(saved, {**form.saved_credentials, **form.new_credentials})
            messages.success(request, "Conexão salva.")
            return redirect("zenvi:connection_edit", connection_id=saved.pk)
    return render(request, "zenvi/connection_form.html", {
        **company_context(request),
        "form": form, "connection": connection, "provider_label": label,
        "provider_instructions": EXTRA_PROVIDERS.get(provider, ""),
        "fields": [(field, form.credential_status.get(field.name)) for field in form],
        "can_sync": bool(connection and connection.enabled and connection.provider in SYNC_PROVIDERS),
        "status": sync_status(connection, timezone.now()) if connection else None,
        "sources": ScanFeed.objects.filter(
            Q(connection=connection) | Q(asset__connection=connection, source=ScanFeed.Source.GITLAB),
        ).select_related("asset__product") if connection else ScanFeed.objects.none(),
    })


@never_cache
@require_http_methods(["GET", "HEAD"])
def connection_status(request):
    require_configuration(request.user)
    if getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    now = timezone.now()
    rows = Connection.objects.filter(provider__in=SYNC_PROVIDERS).only(
        "pk", "sync_state", "sync_state_at", "sync_token", "last_success", "last_error", "sync_progress",
    )
    return JsonResponse({"connections": {row.pk: sync_status(row, now) for row in rows}})


@never_cache
@require_GET
def connection_sync_details(request, connection_id):
    require_configuration(request.user)
    connection = get_object_or_404(connections_queryset(), pk=connection_id, provider=Connection.Provider.GITLAB)
    progress = connection.sync_progress
    return render(request, "zenvi/connection_sync_details.html", {
        **company_context(request), "connection": connection, "can_sync": connection.enabled,
        "status": sync_status(connection, timezone.now()), "issues": progress.get("issues", []),
        "started": parse_datetime(progress["started"]) if progress.get("started") else None,
        "finished": parse_datetime(progress["finished"]) if progress.get("finished") else None,
        "inventory_issues": progress.get("inventory_issues", 0),
    })


@never_cache
@require_POST
def connection_sync(request, connection_id):
    require_configuration(request.user)
    if getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    connection = get_object_or_404(Connection, pk=connection_id, enabled=True, provider__in=SYNC_PROVIDERS)
    try:
        queued = enqueue_sync(request.user.pk, [connection.pk])
    except OperationalError:
        messages.error(request, "Fila indisponível. Tente novamente.")
    else:
        if queued:
            messages.success(request, "Sincronização solicitada.")
        else:
            messages.info(request, "Já existe uma sincronização para esta conexão.")
    if request.POST.get("from_list") == "1":
        return redirect("zenvi:connections")
    return redirect("zenvi:connection_edit", connection_id=connection.pk)


@never_cache
@require_POST
def connection_stop(request, connection_id):
    require_configuration(request.user)
    if getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    connection = get_object_or_404(Connection, pk=connection_id, provider__in=SYNC_PROVIDERS)
    state = request_sync_stop(connection.pk, request.POST.get("sync_token", ""))
    if state == Connection.SyncState.STOPPING:
        messages.info(request, "Parada solicitada. O worker encerra no próximo ponto seguro.")
    elif state == Connection.SyncState.CANCELLED:
        messages.success(request, "Sincronização retirada da fila.")
    else:
        messages.info(request, "Essa execução já terminou ou a solicitação de parada já foi registrada.")
    if request.POST.get("from_list") == "1":
        return redirect("zenvi:connections")
    return redirect("zenvi:connection_edit", connection_id=connection.pk)


@never_cache
@require_POST
def test_tenable(request, connection_id):
    require_configuration(request.user)
    if getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    connection = get_object_or_404(connections_queryset(), pk=connection_id, provider=Connection.Provider.TENABLE)
    was = request.POST.get("product") == "was"
    label = "WAS" if was else "Redes"
    try:
        Tenable(connection).test_access(was=was)
    except IntegrationError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, f"Tenable {label} aceitou as chaves para consulta. A exportação pode exigir permissões adicionais.")
    return redirect("zenvi:connection_edit", connection_id=connection.pk)


@never_cache
@require_POST
def connection_chat_test(request, connection_id):
    require_configuration(request.user)
    if getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    connection = get_object_or_404(connections_queryset(), pk=connection_id, provider=Connection.Provider.GOOGLECHAT)
    status, detail = post_notice(
        connection, f"[{settings.ZENVI_APP_NAME}] Teste do Google Chat",
        "Esta é uma mensagem de teste do webhook cadastrado no painel.",
    )
    if status == AlertDelivery.Status.SENT:
        messages.success(request, "O Google Chat aceitou a mensagem de teste. Confira o destino.")
    elif status == AlertDelivery.Status.UNKNOWN:
        messages.warning(request, detail)
    else:
        messages.error(request, detail)
    return redirect("zenvi:connection_edit", connection_id=connection.pk)


@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def report_source(request, source, connection_id=None):
    require_configuration(request.user)
    if getattr(request, "zenvi_preview", None):
        raise PermissionDenied
    if source == ScanFeed.Source.MANUAL and connection_id is None:
        connection = None
    elif source in {ScanFeed.Source.NETWORK, ScanFeed.Source.WAS} and connection_id:
        connection = get_object_or_404(Connection, pk=connection_id, provider=Connection.Provider.TENABLE)
    elif source == ScanFeed.Source.GITLAB and connection_id:
        connection = get_object_or_404(Connection, pk=connection_id, provider=Connection.Provider.GITLAB)
    else:
        raise Http404
    data = request.POST if request.method == "POST" else None
    form = ReportSourceForm(data, source=source, connection=connection)
    if data is not None and form.is_valid():
        feed = form.save()
        messages.success(request, "Fonte de relatórios salva.")
        if connection:
            return redirect("zenvi:connection_edit", connection_id=connection.pk)
        return redirect("zenvi:upload", feed_id=feed.pk)
    return render(request, "zenvi/connection_form.html", {
        **company_context(request),
        "provider_label": ScanFeed.Source(source).label,
        "form": form, "fields": [(field, None) for field in form],
    })
