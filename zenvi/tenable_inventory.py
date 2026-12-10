from defusedxml.ElementTree import fromstring
from xml.etree.ElementTree import tostring

from django.db import transaction
from django.utils import timezone

from .models import ScanFeed
from .sync_control import check_cancellation


def exclusion_keys(values):
    return {line.strip().casefold().rstrip(".") for line in values.splitlines() if line.strip()}


def prepare_network_report(report, excluded):
    root = fromstring(report)
    hosts = {}
    removed = False
    for section in root.findall("Report"):
        for host in section.findall("ReportHost"):
            properties = {
                value.get("name"): (value.text or "").strip()
                for value in host.findall("./HostProperties/tag")
            }
            name = host.get("name") or properties.get("host-ip") or "Host sem nome"
            identifiers = [
                properties.get(key) for key in ("host-ip", "host-fqdn", "hostname", "host-uuid", "tenable-uuid", "asset-uuid")
            ]
            keys = {value.casefold().rstrip(".") for value in (name, *identifiers) if value}
            if excluded & keys:
                section.remove(host)
                removed = True
                continue
            host_key = properties.get("host-ip") or name
            systems = [line.strip()[:200] for line in properties.get("operating-system", "").splitlines() if line.strip()]
            entry = hosts.setdefault(host_key, {"name": name[:200], "ip": properties.get("host-ip", "")[:80], "systems": [], "findings": 0})
            entry["fqdn"] = properties.get("host-fqdn", "")[:200]
            entry["uuid"] = next((properties[key][:80] for key in ("host-uuid", "tenable-uuid", "asset-uuid") if properties.get(key)), "")
            entry["systems"] = sorted(set(entry["systems"] + systems))[:12]
            entry["findings"] += sum(item.get("severity", "0") in {"1", "2", "3", "4"} for item in host.findall("ReportItem"))
    return (tostring(root, encoding="utf-8") if removed else report), list(hosts.values()), removed


@transaction.atomic
def import_network(feed_id, user, report):
    from .sync import import_report

    check_cancellation()
    feed = ScanFeed.objects.select_for_update().get(pk=feed_id)
    if not feed.enabled:
        return
    excluded = exclusion_keys(feed.excluded_hosts)
    payload, hosts, removed = prepare_network_report(report, excluded)
    if hosts or not removed:
        import_report(feed.pk, user, "tenable.nessus", payload, allow_close=not excluded)
    feed.tenable_hosts = hosts
    feed.tenable_snapshot_at = timezone.now()
    feed.save(update_fields=["tenable_hosts", "tenable_snapshot_at"])
