import shutil
import socket
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from time import sleep
from urllib.parse import urlsplit

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.http import JsonResponse
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET
from kombu.exceptions import KombuError
from redis import Redis
from redis.backoff import NoBackoff
from redis.exceptions import RedisError
from redis.retry import Retry

from .host_state import service_signals
from .views import company_context

TIMEOUT = 0.65
PROC = Path("/proc")


def cpu_sample():
    with (PROC / "stat").open(encoding="ascii") as stat:
        _, *fields = stat.readline().split()
    times = [int(field) for field in fields[:8]]
    return sum(times), times[3] + times[4]


def cpu_usage():
    total_before, idle_before = cpu_sample()
    sleep(0.25)
    total_after, idle_after = cpu_sample()
    elapsed = total_after - total_before
    if elapsed <= 0:
        return None
    busy = 1 - (idle_after - idle_before) / elapsed
    return round(100 * max(0, min(1, busy)), 1)


def memory_usage():
    wanted = {"MemTotal", "MemAvailable"}
    values = {}
    with (PROC / "meminfo").open(encoding="ascii") as meminfo:
        for line in meminfo:
            key, _, data = line.partition(":")
            if key in wanted:
                values[key] = int(data.split()[0]) * 1024
            if wanted <= values.keys():
                break
    total = values["MemTotal"]
    available = max(0, min(total, values["MemAvailable"]))
    return usage(total - available, total)


def usage(used, total, *, allocatable=None):
    basis = total if allocatable is None else allocatable
    return {"used": used, "total": total, "percent": round(100 * used / basis, 1) if basis else None}


def disk_usage():
    total, used, free = shutil.disk_usage(Path(__file__).resolve().parent)
    return usage(used, total, allocatable=used + free)


def tcp_probe(host, port):
    with socket.create_connection((host, port), timeout=TIMEOUT):
        return True


def nginx_probe(path):
    connection = HTTPConnection("nginx", port=8080, timeout=TIMEOUT)
    try:
        connection.request("GET", path, headers={"Host": urlsplit(settings.SITE_URL).netloc})
        return 200 <= connection.getresponse().status < 400
    finally:
        connection.close()


def broker_probe():
    with Redis(
        host="valkey", socket_connect_timeout=TIMEOUT, socket_timeout=TIMEOUT,
        retry=Retry(NoBackoff(), 0),
    ) as client:
        return client.ping()


def worker_probe():
    from celery import current_app

    options = {
        **(current_app.conf.broker_transport_options or {}),
        "socket_connect_timeout": TIMEOUT, "socket_timeout": TIMEOUT,
        "retry_on_timeout": False, "max_retries": 0,
    }
    with current_app.connection_for_write(connect_timeout=TIMEOUT, transport_options=options) as broker:
        broker.ensure_connection(max_retries=0)
        return bool(current_app.control.ping(connection=broker, timeout=TIMEOUT))


def metric(reader):
    try:
        return reader()
    except (OSError, ValueError, IndexError, KeyError):
        return None


def probe(reader):
    try:
        return bool(reader())
    except (OSError, ValueError, HTTPException, RedisError, KombuError):
        return False


def service(key, state, label):
    return {"key": key, "state": state, "label": label}


def initializer_signal(value):
    if value == "0":
        return service("initializer", "ok", "Concluído · código 0")
    if value == "running":
        return service("initializer", "pending", "Em execução")
    if value and value.isascii() and value.isdecimal() and len(value) <= 3:
        return service("initializer", "error", f"Falhou · código {value}")
    return service("initializer", "unknown", "Sem resultado registrado")


def service_statuses():
    checks = {
        "caddy": lambda: tcp_probe("caddy", 443),
        "nginx": lambda: nginx_probe("/nginx_health"),
        "uwsgi": lambda: nginx_probe("/uwsgi_health"),
        "postgres": lambda: tcp_probe("postgres", 5432),
        "valkey": broker_probe,
        "celeryworker": worker_probe,
    }
    if not settings.ZENVI_HOST_MONITORING:
        return [service(key, "unknown", "Monitoramento indisponível") for key in (*checks, "celerybeat", "initializer")]

    with ThreadPoolExecutor(max_workers=len(checks)) as pool:
        outcomes = list(pool.map(probe, checks.values()))
    services = [
        service(key, "ok" if reachable else "error", "Respondeu" if reachable else "Sem resposta")
        for key, reachable in zip(checks, outcomes, strict=True)
    ]
    try:
        initializer, beat = service_signals()
    except (OSError, ValueError, RedisError):
        initializer, beat = None, None
    services.append(service("celerybeat", "ok" if beat else "unknown", "Sinal recente" if beat else "Sem sinal recente"))
    services.append(initializer_signal(initializer))
    return services


def snapshot():
    return {
        "collected_at": timezone.now().isoformat(),
        "cpu": metric(cpu_usage),
        "memory": metric(memory_usage),
        "disk": metric(disk_usage),
        "services": service_statuses(),
    }


def require_host_access(request):
    if not request.user.is_superuser or getattr(request, "zenvi_preview", None):
        raise PermissionDenied


@never_cache
@require_GET
def host_page(request):
    require_host_access(request)
    return render(request, "zenvi/host.html", company_context(request))


@never_cache
@require_GET
def host_status(request):
    require_host_access(request)
    return JsonResponse(snapshot())
