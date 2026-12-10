import json
import os
import re
import time
from urllib.parse import quote, urljoin, urlsplit
from uuid import UUID

import requests
from defusedxml.ElementTree import ParseError, fromstring
from defusedxml.common import DefusedXmlException
from django.core.exceptions import ValidationError

from .sync_control import check_cancellation

MAX_REPORT_BYTES = 32 * 1024 * 1024
GROUP_PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
DATADOG_SITES = ("datadoghq.com", "us3.datadoghq.com", "us5.datadoghq.com", "datadoghq.eu", "ap1.datadoghq.com",
                 "ap2.datadoghq.com", "uk1.datadoghq.com", "ddog-gov.com", "us2.ddog-gov.com")


class IntegrationError(Exception):
    """Safe to show in an integration status without credentials or response data."""


class HttpIntegrationError(IntegrationError):
    def __init__(self, status, retry_after=None):
        self.status = status
        self.retry_after = retry_after
        super().__init__(f"Provedor respondeu HTTP {status}.")


class ResponseTooLarge(IntegrationError):
    pass


def secret(connection, name):
    from .integration_credentials import read_credentials

    try:
        credentials = read_credentials(connection)
    except (TypeError, ValueError) as exc:
        raise IntegrationError("Não foi possível ler a credencial cadastrada.") from exc
    if credentials is not None:
        value = credentials.get(name)
        if value:
            return value
        raise IntegrationError("Credencial incompleta. Atualize-a em Administração → Conexões.")
    if connection.secret_name:
        value = os.environ.get(f"{connection.secret_name}_{name}")
        if value:
            return value
    raise IntegrationError("Cadastre a credencial em Administração → Conexões.")


def origin(url):
    try:
        parsed = urlsplit(url)
        if parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password:
            port = parsed.port
            return f"https://{parsed.hostname}{f':{port}' if port and port != 443 else ''}"
    except ValueError:
        pass
    return ""


def https_link(url):
    return url if isinstance(url, str) and origin(url) and len(url) <= 750 else ""


def configured_origins(key, default=""):
    return {entry.strip().rstrip("/") for entry in os.environ.get(key, default).split(",") if entry.strip()}


def integration_origins(kind):
    from .models import IntegrationOrigin

    defaults = {
        IntegrationOrigin.Kind.GITLAB: ("ZENVI_GITLAB_ORIGINS", "https://gitlab.com"),
        IntegrationOrigin.Kind.OPENASM: ("ZENVI_OPENASM_ORIGINS", ""),
        IntegrationOrigin.Kind.ARTIFACT: ("ZENVI_ARTIFACT_ORIGINS", "https://storage.googleapis.com"),
    }
    return configured_origins(*defaults[kind]).union(
        IntegrationOrigin.objects.filter(kind=kind).values_list("url", flat=True),
    )


def gitlab_project_in_scope(options, path):
    path = path.casefold()
    return any(path == project.casefold() for project in options.get("projects", [])) or any(
        path.startswith(f"{group.casefold()}/")
        for group in (*options.get("groups", []), *options.get("legacy_groups", []))
    )


def validate_connection_options(provider, options):
    accepted = {
        "gitlab": {"base_url", "groups", "projects", "legacy_groups", "reports", "security_gate_job"},
        "github": {"organization", "repositories"},
        "openasm": {"base_url"},
        "claude": {"model"},
        "gemini": {"model"},
        "datadog": {"site", "finding_filter"},
        "aws": {"region", "account_id"},
    }
    if set(options) - accepted.get(provider, set()):
        raise ValidationError("Opção desconhecida. Use variáveis de ambiente para os segredos.")
    if provider == "gitlab":
        endpoint = options.get("base_url", "https://gitlab.com")
        if not isinstance(endpoint, str) or origin(endpoint) != endpoint.rstrip("/") or not origin(endpoint):
            raise ValidationError("Informe uma origem HTTPS do GitLab sem caminho.")
        groups = options.get("groups", [])
        projects = options.get("projects", [])
        legacy = options.get("legacy_groups", [])
        if not all(isinstance(value, list) for value in (groups, projects, legacy)) or not (groups or projects or legacy):
            raise ValidationError("Informe pelo menos um grupo ou projeto GitLab.")
        if any(
            not isinstance(path, str) or not GROUP_PATH.fullmatch(path)
            or any(part in {".", ".."} for part in path.split("/"))
            for path in (*groups, *projects, *legacy)
        ) or any("/" not in project for project in projects):
            raise ValidationError("Informe caminhos válidos de grupos e projetos, como empresa/repositorio.")
        gate = options.get("security_gate_job", "")
        if not isinstance(gate, str) or len(gate) > 255 or any(ord(char) < 32 or ord(char) == 127 for char in gate):
            raise ValidationError("Informe um nome válido para o job SecurityGate.")
        reports = options.get("reports", [])
        if not isinstance(reports, list):
            raise ValidationError("Informe uma lista de relatórios GitLab.")
        required = {"name", "job", "path", "parser", "category"}
        for report in reports:
            if (
                not isinstance(report, dict) or set(report) != required
                or any(not isinstance(report[key], str) or not report[key] for key in required)
                or not re.fullmatch(r"[a-z0-9_-]{1,80}", report["name"])
                or len(report["job"]) > 255 or len(report["path"]) > 400 or len(report["parser"]) > 160
                or report["category"] not in {"sca", "infra", "app", "scorecard"}
            ):
                raise ValidationError("Relatório GitLab exige name, job, path, parser e category.")
    if provider == "github":
        organization = options.get("organization", "")
        repositories = options.get("repositories", [])
        if not valid_repository_scope(organization, repositories):
            raise ValidationError("Informe a organização ou repositórios no formato dono/repositorio.")
    if provider == "openasm":
        endpoint = options.get("base_url")
        if not isinstance(endpoint, str) or not origin(endpoint) or origin(endpoint) != endpoint.rstrip("/"):
            raise ValidationError("Informe somente a origem HTTPS do OpenASM, sem caminho.")
    if provider == "datadog":
        if options.get("site") not in DATADOG_SITES:
            raise ValidationError("Escolha o site do Datadog.")
        finding_filter = options.get("finding_filter", "")
        if not isinstance(finding_filter, str) or len(finding_filter) > 250:
            raise ValidationError("Informe um filtro Datadog de até 250 caracteres.")
    if provider == "aws":
        region = options.get("region")
        if not isinstance(region, str) or not re.fullmatch(r"[a-z]{2}(?:-[a-z0-9]+)+-\d+", region):
            raise ValidationError("Informe o código da região AWS, como sa-east-1.")
        account_id = options.get("account_id", "")
        if not isinstance(account_id, str) or (account_id and not re.fullmatch(r"[0-9]{12}", account_id)):
            raise ValidationError("O ID da conta AWS deve ter 12 dígitos.")
    if provider in {"claude", "gemini"}:
        model = options.get("model")
        if not isinstance(model, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]+", model):
            raise ValidationError("Informe o identificador do modelo.")


class Client:
    def __init__(self, base, headers=None):
        self.base = base
        self.headers = headers or {}

    def request(
        self, method, path, *, missing=False, download=False, timeout=(8, 45),
        max_bytes=MAX_REPORT_BYTES, accept="application/json", header_overrides=None, **kwargs,
    ):
        url = self.base + path
        headers = {"Accept": accept, **self.headers, **(header_overrides or {})}
        try:
            for _ in range(4):
                check_cancellation()
                with requests.request(
                    method, url, headers=headers, stream=True, timeout=timeout,
                    allow_redirects=False, **kwargs,
                ) as response:
                    if response.status_code == 404 and missing:
                        return None, response.headers
                    if response.is_redirect and download:
                        destination = urljoin(url, response.headers["Location"])
                        if origin(destination) == origin(url) and origin(url):
                            url = destination
                        elif origin(destination) in integration_origins("artifact"):
                            url = destination
                            headers = {"Accept": "application/octet-stream"}
                        else:
                            raise IntegrationError("Origem do redirecionamento de artefato fora da lista autorizada.")
                        continue
                    if not 200 <= response.status_code < 300:
                        raise HttpIntegrationError(response.status_code, response.headers.get("Retry-After"))
                    content = bytearray()
                    for chunk in response.iter_content(chunk_size=65536):
                        content.extend(chunk)
                        if len(content) > max_bytes:
                            raise ResponseTooLarge("A resposta ultrapassa o limite de tamanho da consulta.")
                    check_cancellation()
                    return bytes(content), response.headers
        except requests.RequestException as exc:
            raise IntegrationError("Falha de rede na integração.") from exc
        raise IntegrationError("Limite de redirecionamentos atingido.")

    def json(self, path, method="GET", **kwargs):
        body, headers = self.request(method, path, **kwargs)
        try:
            return (json.loads(body) if body else None), headers
        except (ValueError, UnicodeError) as exc:
            raise IntegrationError("O provedor retornou uma resposta JSON inválida.") from exc


class GitLab(Client):
    def __init__(self, connection):
        base = connection.options.get("base_url", "https://gitlab.com").rstrip("/")
        if base != origin(base) or base not in integration_origins("gitlab"):
            raise IntegrationError("Origem do GitLab não autorizada pelo Super Admin.")
        super().__init__(base, {"PRIVATE-TOKEN": secret(connection, "TOKEN")})

    def pages(self, path, **params):
        for page in range(1, 10_001):
            rows, headers = self.json(path, params={**params, "page": page, "per_page": 100})
            if not isinstance(rows, list):
                raise IntegrationError("Lista inesperada na API GitLab.")
            yield from rows
            next_page = headers.get("X-Next-Page")
            link = headers.get("Link", "")
            if not rows or next_page == "" or (next_page is None and 'rel="next"' not in link and len(rows) < 100):
                return
        raise IntegrationError("Limite de páginas do GitLab atingido.")

    def project_metadata(self, project):
        api = f"/api/v4/projects/{int(project['id'])}"
        branch = project.get("default_branch") or ""
        commit = {}
        codeowners = set()
        if branch:
            branch_data, _ = self.json(f"{api}/repository/branches/{quote(branch, safe='')}", missing=True)
            commit = (branch_data or {}).get("commit", {})
            for location in ("CODEOWNERS", "docs/CODEOWNERS", ".gitlab/CODEOWNERS"):
                content, _ = self.request(
                    "GET", f"{api}/repository/files/{quote(location, safe='')}/raw",
                    params={"ref": branch}, missing=True,
                )
                if content is not None:
                    for line in content.decode("utf-8", errors="replace").splitlines():
                        rule = re.split(r"\s+#|^\s*#", line, maxsplit=1)[0]
                        tokens = rule.split()
                        candidates = tokens if rule.lstrip().startswith("[") else tokens[1:]
                        codeowners.update(token for token in candidates if token.startswith("@"))
                    break
        languages, _ = self.json(f"{api}/languages")
        merges, _ = self.json(
            f"{api}/merge_requests",
            params={"scope": "all", "order_by": "updated_at", "sort": "desc", "per_page": 1},
            missing=True,
        )
        merge = merges[0] if merges else {}
        owners = sorted(
            member["username"] for member in self.pages(f"{api}/members/all") if member["access_level"] >= 50
        )
        return {
            "default_branch": branch, "commit_sha": commit.get("id", ""),
            "commit_author": (commit.get("author_name") or commit.get("committer_name") or "")[:255],
            "commit_at": commit.get("committed_date"), "commit_url": https_link(commit.get("web_url")),
            "mr_at": merge.get("updated_at"), "mr_url": https_link(merge.get("web_url")),
            "web_url": https_link(project.get("web_url")), "gitlab_path": project["path_with_namespace"],
            "languages": languages or {}, "owners": owners, "codeowners": sorted(codeowners),
        }

    def latest_jobs(self, asset, job_names):
        api = f"/api/v4/projects/{asset.gitlab_id}"
        rows, _ = self.json(
            f"{api}/pipelines", params={
                "ref": asset.default_branch, "per_page": 10,
                "order_by": "id", "sort": "desc",
            },
        )
        wanted = set(job_names)
        found = {}
        completed = [pipeline for pipeline in (rows or []) if pipeline.get("status") in {"success", "failed"}]
        for pipeline in completed[:5]:
            for job in self.pages(f"{api}/pipelines/{int(pipeline['id'])}/jobs", scope="success"):
                if job["name"] in wanted:
                    found[job["name"]] = job
                    wanted.remove(job["name"])
                    if not wanted:
                        return found
        return found

    def artifact(self, asset, job_id, path, **request_options):
        parts = path.split("/")
        if not path or any(part in {"", ".", ".."} for part in parts):
            raise IntegrationError("Caminho do artefato GitLab inválido.")
        route = f"/api/v4/projects/{asset.gitlab_id}/jobs/{int(job_id)}/artifacts/{quote(path, safe='/')}"
        return self.request("GET", route, download=True, **request_options)[0]

    def issue(self, asset, iid):
        data, _ = self.json(f"/api/v4/projects/{asset.gitlab_id}/issues/{int(iid)}")
        return data["title"], data["state"], https_link(data.get("web_url"))


class Tenable(Client):
    def __init__(self, connection):
        access_key = secret(connection, "ACCESS_KEY").strip()
        secret_key = secret(connection, "SECRET_KEY").strip()
        if not access_key or not secret_key or any(ch.isspace() or ch in ";=" for ch in access_key + secret_key):
            raise IntegrationError("As chaves Tenable devem conter apenas o valor, sem espaços ou prefixos.")
        super().__init__("https://cloud.tenable.com", {"X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key};"})

    def request(self, method, path, **options):
        try:
            return super().request(method, path, **options)
        except HttpIntegrationError as exc:
            if exc.status in {401, 403}:
                product = "WAS" if path.startswith("/was/") else "Redes"
                reason = (
                    "verifique se o par de chaves Cloud está ativo e pertence à mesma conta"
                    if exc.status == 401 else "a conta não tem autorização para esta operação ou fonte"
                )
                raise IntegrationError(f"Tenable {product} HTTP {exc.status}: {reason}.") from exc
            raise

    def test_access(self, *, was=False):
        path = "/was/v1/export/vulns/status" if was else "/scans"
        self.request("GET", path, timeout=(4, 12), max_bytes=2 * 1024 * 1024, params=None if was else {"limit": 1})

    def poll(self, path, ready):
        for _ in range(36):
            data, _ = self.json(path)
            status = data.get("status") if isinstance(data, dict) else None
            if not isinstance(status, str) or not status:
                raise IntegrationError("A resposta JSON de status da exportação Tenable é inválida.")
            status = status.lower()
            if status in ready:
                if data.get("chunks_failed") or data.get("chunks_cancelled"):
                    raise IntegrationError("A exportação Tenable tem partes incompletas.")
                return data
            if status in {"failed", "error", "cancelled", "canceled"}:
                raise IntegrationError("A exportação Tenable falhou.")
            time.sleep(5)
        raise IntegrationError("A exportação Tenable não ficou disponível em três minutos.")

    def network_report(self, scan_id):
        path = f"/scans/{int(scan_id)}/export"
        job, _ = self.json(path, method="POST", json={"format": "nessus"})
        try:
            file_id = int(job["file"])
        except (KeyError, TypeError, ValueError) as exc:
            raise IntegrationError("A resposta JSON da exportação de rede veio sem um ID de arquivo válido.") from exc
        self.poll(f"{path}/{file_id}/status", {"ready"})
        report = self.request("GET", f"{path}/{file_id}/download", accept="application/octet-stream")[0]
        try:
            document = fromstring(report)
        except (ParseError, DefusedXmlException, TypeError, ValueError, LookupError) as exc:
            raise IntegrationError("O arquivo .nessus da exportação de rede é inválido ou incompleto.") from exc
        if document.tag != "NessusClientData_v2" or document.find("Report") is None:
            raise IntegrationError("O arquivo .nessus da exportação de rede veio sem a seção de relatório.")
        return report

    def was_findings(self):
        path = "/was/v1/export/vulns"
        data, _ = self.json(
            path, method="POST", json={"include_unlicensed": True, "filters": {"state": ["OPEN", "REOPENED"]}},
        )
        try:
            job = UUID(data["export_uuid"])
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            raise IntegrationError("A resposta JSON do Tenable WAS veio sem um UUID de exportação válido.") from exc
        status = self.poll(f"{path}/{job}/status", {"finished", "completed"})
        chunks = status.get("chunks_available")
        if not isinstance(chunks, list) or any(type(chunk) is not int or chunk < 0 for chunk in chunks):
            raise IntegrationError("A exportação Tenable WAS veio sem uma lista válida de lotes.")
        chunks = dict.fromkeys(chunks)
        if status.get("chunks_available_count", len(chunks)) != len(chunks):
            raise IntegrationError("A lista de lotes do Tenable WAS está incompleta.")
        for chunk_id in chunks:
            try:
                rows, _ = self.json(f"{path}/{job}/chunks/{chunk_id}")
            except IntegrationError as exc:
                raise IntegrationError(f"Lote {chunk_id} do Tenable WAS: {exc}") from exc
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                raise IntegrationError(f"Lote {chunk_id} do Tenable WAS: formato JSON inesperado.")
            yield from rows


class Vanta(Client):
    def __init__(self, connection):
        super().__init__("https://api.vanta.com")
        token, _ = self.json("/oauth/token", method="POST", json={
            "client_id": secret(connection, "CLIENT_ID"), "client_secret": secret(connection, "CLIENT_SECRET"),
            "scope": "vanta-api.all:read", "grant_type": "client_credentials",
        })
        self.headers["Authorization"] = f"Bearer {token['access_token']}"

    def risk(self, identifier):
        risk, _ = self.json(f"/v1/risk-scenarios/{quote(identifier, safe='')}")
        risk = risk.get("results", risk)
        return risk.get("name") or risk.get("title"), risk.get("status") or risk.get("treatmentStatus"), ""


class Movidesk(Client):
    def __init__(self, connection):
        super().__init__("https://api.movidesk.com")
        self.token = secret(connection, "TOKEN")

    def ticket(self, identifier):
        ticket, _ = self.json(
            "/public/v1/tickets", params={"token": self.token, "id": identifier, "$select": "id,subject,status"},
        )
        return ticket.get("subject"), ticket.get("status"), ""


def summarize(connection, statistics):
    instructions = (
        "Em português do Brasil, escreva um resumo executivo curto de gestão de vulnerabilidades. "
        "Use exclusivamente os números informados, sem inventar causas ou prazos. "
        "Destaque criticidade e SLA. Dados agregados: " + json.dumps(statistics)
    )
    model = connection.options["model"]
    if connection.provider == "claude":
        client = Client("https://api.anthropic.com", {
            "x-api-key": secret(connection, "API_KEY"), "anthropic-version": "2023-06-01",
        })
        data, _ = client.json("/v1/messages", method="POST", json={
            "model": model, "max_tokens": 500, "messages": [{"role": "user", "content": instructions}],
        })
        parts = data["content"]
    else:
        client = Client("https://generativelanguage.googleapis.com", {"x-goog-api-key": secret(connection, "API_KEY")})
        data, _ = client.json(f"/v1beta/models/{quote(model, safe='')}:generateContent", method="POST", json={
            "contents": [{"parts": [{"text": instructions}]}], "generationConfig": {"maxOutputTokens": 700},
        })
        parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
    result = "\n".join(part["text"] for part in parts if part.get("text") and not part.get("thought"))
    if not result:
        raise IntegrationError("O provedor não retornou texto para o resumo.")
    return result[:8000]



def valid_repository_scope(organization, repositories):
    return (
        isinstance(organization, str)
        and (not organization or bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", organization)))
        and isinstance(repositories, list) and bool(organization or repositories)
        and all(
            isinstance(path, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+", path)
            and path.split("/")[1] not in {".", ".."}
            for path in repositories
        )
    )


class GitHub(Client):
    def __init__(self, connection):
        super().__init__("https://api.github.com", {
            "Authorization": f"Bearer {secret(connection, 'TOKEN')}",
            "X-GitHub-Api-Version": "2022-11-28",
        })

    def repositories(self, options):
        organization = options.get("organization")
        if organization:
            for page in range(1, 1001):
                rows, headers = self.json(
                    f"/orgs/{quote(organization, safe='')}/repos",
                    params={"page": page, "per_page": 100, "type": "all"},
                )
                if not isinstance(rows, list):
                    raise IntegrationError("Lista inesperada na API GitHub.")
                yield from (
                    repo for repo in rows if not repo.get("archived")
                    and repo["full_name"].split("/", 1)[0].casefold() == organization.casefold()
                )
                if 'rel="next"' not in headers.get("Link", ""):
                    break
            else:
                raise IntegrationError("Limite de páginas do GitHub atingido.")
        for path in options.get("repositories", []):
            repo, _ = self.json(f"/repos/{quote(path, safe='/')}", missing=True)
            if not isinstance(repo, dict) or repo.get("full_name", "").casefold() != path.casefold():
                raise IntegrationError("Repositório GitHub não encontrado no caminho configurado.")
            if repo.get("archived"):
                raise IntegrationError("Um repositório GitHub configurado está arquivado.")
            yield repo

    def repository_metadata(self, repo):
        route = f"/repos/{quote(repo['full_name'], safe='/')}"
        branch = repo.get("default_branch") or ""
        commit = {}
        if branch:
            try:
                rows, _ = self.json(f"{route}/commits", params={"sha": branch, "per_page": 1}, missing=True)
            except IntegrationError as exc:
                if str(exc) != "Provedor respondeu HTTP 409.":
                    raise
                rows = []
            commit = rows[0] if rows else {}
        pulls, _ = self.json(
            f"{route}/pulls", params={"state": "all", "sort": "updated", "direction": "desc", "per_page": 1},
            missing=True,
        )
        pull = pulls[0] if pulls else {}
        languages, _ = self.json(f"{route}/languages")
        owner = (repo.get("owner") or {}).get("login")
        return {
            "github_path": repo["full_name"], "default_branch": branch, "web_url": https_link(repo.get("html_url")),
            "commit_sha": commit.get("sha", ""), "commit_url": https_link(commit.get("html_url")),
            "commit_author": (((commit.get("commit") or {}).get("author") or {}).get("name")
                              or (commit.get("author") or {}).get("login") or "")[:255],
            "commit_at": (commit.get("commit") or {}).get("committer", {}).get("date"),
            "mr_at": pull.get("updated_at"), "mr_url": https_link(pull.get("html_url")),
            "languages": languages or {}, "owners": [owner] if owner else [],
        }
