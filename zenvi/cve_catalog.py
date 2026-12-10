import time
from datetime import UTC, timedelta

from django.core.cache import cache
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from packaging.version import InvalidVersion, Version

from .models import CveRecord
from .providers import CVE, Client, IntegrationError

NVD = "https://services.nvd.nist.gov"
NVD_PATH = "/rest/json/cves/2.0"
RUNTIMES = {
    ("python", "python"): "Python", ("nodejs", "node.js"): "Node.js", ("golang", "go"): "Go",
    ("ruby-lang", "ruby"): "Ruby", ("php", "php"): "PHP", ("rust-lang", "rust"): "Rust",
    ("oracle", "jdk"): "Java", ("oracle", "jre"): "Java", ("openjdk", "openjdk"): "Java",
    ("microsoft", ".net"): ".NET", ("microsoft", ".net_core"): ".NET", ("microsoft", "asp.net_core"): "ASP.NET Core",
    ("djangoproject", "django"): "Django", ("palletsprojects", "flask"): "Flask",
    ("vercel", "next.js"): "Next.js", ("expressjs", "express"): "Express", ("facebook", "react"): "React",
}
BOUNDARIES = {
    "versionStartIncluding": lambda seen, bound: seen >= bound,
    "versionStartExcluding": lambda seen, bound: seen > bound,
    "versionEndIncluding": lambda seen, bound: seen <= bound,
    "versionEndExcluding": lambda seen, bound: seen < bound,
}


def applicability(record):
    rules = []
    for configuration in record.get("configurations", []):
        for node in configuration.get("nodes", []):
            if node.get("negate"):
                continue
            for match in node.get("cpeMatch", []):
                fields = match["criteria"].split(":")
                if match.get("vulnerable") is True and len(fields) == 13 and fields[:3] == ["cpe", "2.3", "a"]:
                    name = RUNTIMES.get((fields[3], fields[4]))
                    if name:
                        rules.append({
                            "name": name, "version": fields[5],
                            **{key: match[key] for key in BOUNDARIES if key in match},
                        })
    return rules


def nvd_date(value):
    date = parse_datetime(value)
    return date.replace(tzinfo=UTC) if date is not None and timezone.is_naive(date) else date


def save_record(input_record):
    record = input_record["cve"]
    identifier = record["id"]
    if not CVE.fullmatch(identifier):
        raise IntegrationError("A NVD retornou um identificador de CVE inválido.")
    description = next(
        (entry["value"] for entry in record.get("descriptions", []) if entry.get("lang") == "en"), "",
    )
    defaults = {
        "description": description[:8000], "status": record.get("vulnStatus", "")[:80],
        "published_at": nvd_date(record["published"]),
        "modified_at": nvd_date(record["lastModified"]), "rules": applicability(record),
    }
    if not defaults["modified_at"]:
        raise IntegrationError("A NVD retornou uma CVE sem data de atualização.")
    entry, created = CveRecord.objects.get_or_create(cve_id=identifier, defaults=defaults)
    if not created and entry.modified_at <= defaults["modified_at"]:
        CveRecord.objects.filter(pk=identifier, modified_at__lte=defaults["modified_at"]).update(**defaults)
        entry.refresh_from_db()
    return entry


def nvd_page(params):
    result, _ = Client(NVD).json(NVD_PATH, params=params, timeout=(5, 15))
    if not isinstance(result, dict) or not isinstance(result.get("vulnerabilities"), list):
        raise IntegrationError("A NVD retornou uma página inválida.")
    return result


def refresh_catalog():
    end = timezone.now()
    start = end - timedelta(days=7)
    params = {"lastModStartDate": start.isoformat(timespec="milliseconds"), "lastModEndDate": end.isoformat(timespec="milliseconds")}
    index = 0
    while True:
        data = nvd_page({**params, "resultsPerPage": 500, "startIndex": index})
        entries = data["vulnerabilities"]
        if not isinstance(data.get("totalResults"), int) or (not entries and index < data["totalResults"]):
            raise IntegrationError("A NVD retornou uma lista de CVEs incompleta.")
        for entry in entries:
            save_record(entry)
        index += len(entries)
        if index >= data["totalResults"]:
            return index
        time.sleep(6)


def find_record(identifier):
    record = CveRecord.objects.filter(pk=identifier).first()
    if record or cache.get(f"zenvi:nvd-missing:{identifier}"):
        return record
    data = nvd_page({"cveId": identifier})
    entries = data["vulnerabilities"]
    if not entries:
        cache.set(f"zenvi:nvd-missing:{identifier}", True, 600)
        return None
    if entries[0].get("cve", {}).get("id") != identifier:
        raise IntegrationError("A NVD retornou uma CVE diferente da consultada.")
    return save_record(entries[0])


def version_matches(evidence, rule):
    if not evidence.get("exact"):
        return None
    try:
        version = Version(evidence["version"])
        if rule["version"] not in {"*", "-"}:
            return version == Version(rule["version"])
        if not any(key in rule for key in BOUNDARIES):
            return None
        return all(compare(version, Version(rule[key])) for key, compare in BOUNDARIES.items() if key in rule)
    except InvalidVersion:
        return None


def candidates(assets, record):
    if record is None or record.status.casefold() == "rejected":
        return []
    rules = {}
    for rule in record.rules:
        rules.setdefault(rule["name"], []).append(rule)
    results = []
    for asset in assets:
        for evidence in asset.technology_evidence:
            applicable = rules.get(evidence["name"], [])
            matches = {version_matches(evidence, rule) for rule in applicable}
            if True in matches or None in matches:
                results.append((asset, evidence, True in matches))
    return sorted(results, key=lambda item: (not item[2], item[0].repository_path.casefold(), item[1]["name"]))
