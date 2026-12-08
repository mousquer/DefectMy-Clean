from django.core.exceptions import ValidationError
from django.db import connection as database
from django.utils import timezone

from .models import Connection
from .providers import IntegrationError, validate_connection_options
from .sync import safe_message, sync_github, sync_gitlab, sync_openasm, sync_references, sync_tenable


SYNC_LOCK = 621748703762
SYNC_PROVIDERS = ("gitlab", "github", "openasm", "tenable", "vanta", "movidesk")


class SyncBusy(IntegrationError):
    pass


def run_sync(user, *, name=None, ids=None):
    if database.vendor != "postgresql":
        raise IntegrationError("A sincronização requer PostgreSQL.")
    with database.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_lock(%s)", [SYNC_LOCK])
        if not cursor.fetchone()[0]:
            raise SyncBusy("Já existe uma sincronização em execução.")
        try:
            return sync_selected(user, name=name, ids=ids)
        finally:
            cursor.execute("SELECT pg_advisory_unlock(%s)", [SYNC_LOCK])


def sync_selected(user, *, name, ids):
    handlers = {
        "gitlab": lambda item: sync_gitlab(item, user),
        "github": sync_github,
        "openasm": lambda item: sync_openasm(item, user),
        "tenable": lambda item: sync_tenable(item, user),
        "vanta": sync_references,
        "movidesk": sync_references,
    }
    connections = Connection.objects.filter(enabled=True, provider__in=SYNC_PROVIDERS).order_by("id")
    if name:
        connections = connections.filter(name=name)
    if ids is not None:
        connections = connections.filter(pk__in=ids)

    results = {}
    for connection in connections:
        errors = []
        try:
            validate_connection_options(connection.provider, connection.options)
            errors.extend(handlers[connection.provider](connection))
        except (IntegrationError, ValidationError, ValueError, KeyError, TypeError) as exc:
            errors.append(safe_message(exc))
        if errors:
            connection.last_error = f"{len(errors)} falha(s). {errors[0]}"[:240]
        else:
            connection.last_success = timezone.now()
            connection.last_error = ""
        connection.save(update_fields=["last_success", "last_error"])
        results[connection.name] = errors
    return results
