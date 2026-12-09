import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from urllib.parse import quote

from django.utils.dateparse import parse_datetime

from .providers import CVE, GitLab, IntegrationError, gitlab_project_in_scope, https_link

REPORTS = (
    ("sca", "SCA", "GitLab Dependency Scanning Report", "dependency_scanning", "gl-dependency-scanning-report.json"),
    ("sast", "SAST", "GitLab SAST Report", "sast", "gl-sast-report.json"),
    ("secret", "Segredos", "GitLab Secret Detection Report", "secret_detection", "gl-secret-detection-report.json"),
)
SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", re.I)
STATUSES = {
    "success": "Aprovada", "failed": "Falhou", "skipped": "Ignorada", "manual": "Manual",
    "running": "Em execução", "pending": "Pendente", "created": "Criada", "canceled": "Cancelada",
    "waiting_for_resource": "Aguardando runner", "preparing": "Preparando", "scheduled": "Agendada",
}
MERGE_STATUS = {
    "ci_must_pass": "O GitLab exige a aprovação da pipeline",
    "ci_still_running": "A pipeline ainda está em execução",
    "security_policy_violations": "O GitLab indica violação de política de segurança",
    "not_approved": "Faltam aprovações no GitLab",
    "mergeable": "O GitLab indica que o merge está permitido",
}
COMMIT_LIMIT = 5
META_TIMEOUT = (2.5, 4)
META_BYTES = 3 * 1024 * 1024
AUDIT_ARTIFACT_BYTES = 12 * 1024 * 1024


@dataclass
class ReportEvidence:
    status: str
    state: str = "unknown"
    total: int | None = None
    identities: frozenset = field(default_factory=frozenset, repr=False)
    scanner: tuple = ()
    comparable: bool = False
    first: int | None = None
    persistent: int | None = None
    absent: int | None = None


def scan_identity(item, key):
    if key == "sca":
        location = item.get("location")
        if isinstance(location, dict):
            dependency = location.get("dependency") or {}
            package = (dependency.get("package") or {}).get("name") if isinstance(dependency, dict) else None
            path = location.get("file")
            cves = sorted({
                identifier["value"].upper() for identifier in (item.get("identifiers") or [])
                if isinstance(identifier, dict) and isinstance(identifier.get("value"), str)
                and CVE.fullmatch(identifier["value"])
            })
            if isinstance(package, str) and package and isinstance(path, str) and path and cves:
                return hashlib.sha256(json.dumps([package, path, cves], ensure_ascii=False).encode()).hexdigest()
    identifier = item.get("id")
    if isinstance(identifier, str) and 1 <= len(identifier) <= 256:
        return hashlib.sha256(identifier.encode()).hexdigest()
    return None


def parse_evidence(data, key, expected_type):
    try:
        report = json.loads(data)
        scan = report.get("scan") or {}
        status = scan.get("status")
        observed_type = scan.get("type")
        rows = report["vulnerabilities"]
        if not isinstance(rows, list) or (observed_type and observed_type != expected_type):
            raise ValueError
        identities = frozenset(scan_identity(item, key) for item in rows)
        tool = scan.get("scanner") or {}
        analyzer = scan.get("analyzer") or {}
        scanner = tuple(
            value if isinstance(value, str) else ""
            for value in (tool.get("id"), tool.get("version"), analyzer.get("id"), analyzer.get("version"))
        )
    except (AttributeError, KeyError, TypeError, UnicodeError, ValueError, RecursionError):
        return ReportEvidence("Relatório inválido")
    if status and status != "success":
        return ReportEvidence("Relatório incompleto")
    comparable = status == "success" and observed_type == expected_type and bool(scanner[0]) and None not in identities
    note = "Relatório disponível" if comparable else "Relatório disponível · comparação limitada"
    return ReportEvidence(
        note, "ok" if not rows else "findings", len(rows), identities, scanner, comparable,
    )


def compare_consecutive(rows):
    # Compare adjacent commits only, with compatible completed reports on the same branch.
    for older, newer in zip(rows, rows[1:]):
        parents = newer.get("parents")
        if not isinstance(parents, list) or not parents or parents[0] != older["sha"]:
            continue
        for name in older["reports"].keys() & newer["reports"].keys():
            before, after = older["reports"][name], newer["reports"][name]
            if before.comparable and after.comparable and before.scanner == after.scanner:
                after.first = len(after.identities - before.identities)
                after.persistent = len(before.identities & after.identities)
                after.absent = len(before.identities - after.identities)


def json_rows(client, path, **kwargs):
    rows, headers = client.json(path, timeout=META_TIMEOUT, max_bytes=META_BYTES, **kwargs)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise IntegrationError("O GitLab retornou uma lista inválida.")
    return rows, headers


def json_object(client, path, **kwargs):
    data, _ = client.json(path, timeout=META_TIMEOUT, max_bytes=META_BYTES, **kwargs)
    if data is not None and not isinstance(data, dict):
        raise IntegrationError("O GitLab retornou dados inválidos.")
    return data


def report_settings(asset):
    settings = {}
    for row in asset.connection.options.get("reports", []):
        settings.setdefault(row["parser"], (row["job"], row["path"]))
    feeds = asset.scanfeed_set.filter(source="gitlab", enabled=True).order_by("pk")
    for parser, job, path in feeds.values_list("scan_type", "external_id", "artifact_path"):
        if job and path:
            settings.setdefault(parser, (job, path))
    return {
        key: (*settings[parser], scan_type) for key, _, parser, scan_type, _ in REPORTS if parser in settings
    }


def job_list(client, api, pipeline_id, expected_jobs):
    if not expected_jobs:
        return {}, True
    jobs = {}
    for page in range(1, 4):
        rows, headers = json_rows(
            client, f"{api}/pipelines/{pipeline_id}/jobs",
            params={"page": page, "per_page": 100, "include_retried": "false"},
        )
        for row in rows:
            name, identifier = row.get("name"), row.get("id")
            if isinstance(name, str) and name in expected_jobs and valid_id(identifier):
                previous = jobs.get(name)
                if previous is None or identifier > previous["id"]:
                    jobs[name] = row
        if jobs.keys() >= expected_jobs or headers.get("X-Next-Page") == "" or len(rows) < 100:
            return jobs, True
    return jobs, False


def valid_id(value):
    return type(value) is int and 0 < value <= 9_223_372_036_854_775_807


def job_evidence(client, asset, job, path, key, scan_type):
    state = job.get("status")
    if state not in ("success", "failed"):
        return ReportEvidence(state_label(state))
    try:
        data = client.artifact(asset, job["id"], path, timeout=META_TIMEOUT, max_bytes=AUDIT_ARTIFACT_BYTES)
    except IntegrationError:
        return ReportEvidence(f"{STATUSES[state]} · artefato indisponível")
    report = parse_evidence(data, key, scan_type)
    if state == "failed":
        report.status = f"Job falhou · {report.status}"
    return report


def state_label(state):
    return STATUSES.get(state, "Estado desconhecido") if isinstance(state, str) else "Estado desconhecido"


def pipeline_evidence(client, asset, api, pipeline, reports, gate_name):
    found = {
        "pipeline_label": "Nenhuma pipeline visível", "pipeline_url": "",
        "reports": {key: ReportEvidence("Sem pipeline") for key in reports},
        "gate": "Sem pipeline" if gate_name else "Job não configurado", "gate_url": "", "allowed": False,
    }
    if not pipeline:
        return found
    if not valid_id(pipeline.get("id")):
        raise IntegrationError("Pipeline sem identificador válido.")
    found["pipeline_label"] = state_label(pipeline.get("status"))
    found["pipeline_url"] = https_link(pipeline.get("web_url"))
    expected = {job for job, _, _ in reports.values()}
    if gate_name:
        expected.add(gate_name)
    jobs, complete = job_list(client, api, pipeline["id"], expected)
    missing = "Job ausente na pipeline" if complete else "Consulta de jobs incompleta"
    found["reports"] = {
        key: job_evidence(client, asset, jobs[job], path, key, scan_type) if job in jobs else ReportEvidence(missing)
        for key, (job, path, scan_type) in reports.items()
    }
    if gate_name:
        gate = jobs.get(gate_name)
        if gate:
            found.update(
                gate=state_label(gate.get("status")), gate_url=https_link(gate.get("web_url")),
                allowed=gate.get("allow_failure") is True,
            )
        else:
            found["gate"] = missing
    return found


def branch_commit(client, asset, api, branch, commit, reports, gate):
    sha = commit["id"]
    try:
        date = parse_datetime(commit.get("committed_date") or "")
    except (TypeError, ValueError):
        date = None
    row = {"sha": sha, "url": https_link(commit.get("web_url")), "date": date, "parents": commit.get("parent_ids")}
    try:
        pipelines, _ = json_rows(client, f"{api}/pipelines", params={
            "ref": branch, "sha": sha, "order_by": "id", "sort": "desc", "per_page": 1,
        })
        pipeline = next((item for item in pipelines if item.get("sha") == sha and item.get("ref") == branch), None)
        if pipelines and pipeline is None:
            raise IntegrationError("A referência da pipeline não pôde ser confirmada.")
        row.update(pipeline_evidence(client, asset, api, pipeline, reports, gate))
    except IntegrationError as exc:
        row["error"] = str(exc)
        row["reports"] = {}
    return row


def mr_evidence(client, asset, api, iid, reports, gate):
    data = json_object(client, f"{api}/merge_requests/{iid}", missing=True)
    if data is None or data.get("iid") != iid:
        raise IntegrationError("O MR não foi encontrado ou está fora do acesso do token.")
    head_pipeline = data.get("head_pipeline") or {}
    if not isinstance(head_pipeline, dict):
        raise IntegrationError("A pipeline do MR é inválida.")
    pipelines, _ = json_rows(client, f"{api}/merge_requests/{iid}/pipelines", params={"per_page": 20})
    source_sha = data.get("sha")
    linked = [
        pipeline for pipeline in pipelines if valid_id(pipeline.get("id")) and (
            pipeline["id"] == head_pipeline.get("id") or (
                isinstance(source_sha, str) and SHA.fullmatch(source_sha) and pipeline.get("sha") == source_sha
            )
        )
    ]
    pipeline = max(linked, key=lambda item: item["id"], default=None)
    if pipeline and pipeline["id"] == head_pipeline.get("id"):
        pipeline = {**pipeline, **head_pipeline}
    status = data.get("detailed_merge_status")
    row = {
        "iid": iid, "merged": data.get("state") == "merged",
        "source": data.get("source_branch", ""), "target": data.get("target_branch", ""),
        "url": https_link(data.get("web_url")),
        "sha": pipeline.get("sha", "") if pipeline else "",
        "merge_status": MERGE_STATUS.get(status, "") if isinstance(status, str) else "",
    }
    row.update(pipeline_evidence(client, asset, api, pipeline, reports, gate))
    if pipeline is None:
        row["pipeline_label"] = "Sem pipeline do MR confirmada para o SHA atual"
    return row


def repository_evidence(asset, branch, iid, *, page=1):
    client = GitLab(asset.connection)
    api = f"/api/v4/projects/{asset.gitlab_id}"
    project = json_object(client, api)
    path = project.get("path_with_namespace") if project else None
    if path != asset.gitlab_path or not gitlab_project_in_scope(asset.connection.options, asset.gitlab_path):
        raise IntegrationError("O projeto mudou de escopo. Sincronize o inventário antes de consultar.")
    selected = json_object(client, f"{api}/repository/branches/{quote(branch, safe='')}", missing=True)
    if selected is None or selected.get("name") != branch:
        raise IntegrationError("A branch não foi encontrada ou está fora do acesso do token.")
    reports = report_settings(asset)
    gate = asset.connection.options.get("security_gate_job") or ""
    commits, _ = json_rows(client, f"{api}/repository/commits", params={
        "ref_name": branch, "first_parent": "true", "order": "topo", "page": page, "per_page": COMMIT_LIMIT,
    })
    commits = commits[:COMMIT_LIMIT]
    if any(not isinstance(commit.get("id"), str) or not SHA.fullmatch(commit["id"]) for commit in commits):
        raise IntegrationError("O GitLab retornou um commit sem SHA válido.")
    with ThreadPoolExecutor(max_workers=COMMIT_LIMIT + 1) as pool:
        futures = [pool.submit(branch_commit, client, asset, api, branch, commit, reports, gate) for commit in commits]
        merge = pool.submit(mr_evidence, client, asset, api, iid, reports, gate) if iid else None
        rows = [future.result() for future in futures]
        mr = None
        mr_error = ""
        if merge:
            try:
                mr = merge.result()
            except IntegrationError as exc:
                mr_error = str(exc)
    compare_consecutive(rows[::-1])
    for row in [*rows, *([mr] if mr else [])]:
        row["results"] = [
            row["reports"].get(key, ReportEvidence("Job não configurado")) for key, _, _, _, _ in REPORTS
        ]
    return {
        "rows": rows, "mr": mr, "mr_error": mr_error,
        "columns": [label for _, label, _, _, _ in REPORTS],
    }
