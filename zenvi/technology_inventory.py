import ipaddress
import json
import re
from itertools import islice
from urllib.parse import quote, urlsplit, urlunsplit

from django.core.exceptions import ValidationError
from django.core.validators import URLValidator

from .code_search import SECRET_PATTERNS, safe_path
from .deployment_evidence import DEPLOY_DIRS, deployment_rows, dotnet_evidence
from .providers import IntegrationError, ResponseTooLarge

TOOL_NAMES = {
    "python": ("Python", "Python"), "node": ("JavaScript", "Node.js"), "nodejs": ("JavaScript", "Node.js"),
    "go": ("Go", "Go"), "golang": ("Go", "Go"), "ruby": ("Ruby", "Ruby"), "java": ("Java", "Java"),
    "dotnet": ("C#", ".NET"), "rust": ("Rust", "Rust"), "php": ("PHP", "PHP"),
}
VERSION_FILES = {
    ".python-version": "python", ".node-version": "node", ".nvmrc": "node", ".ruby-version": "ruby",
    ".java-version": "java", ".php-version": "php",
}
INGRESS_FILES = {"ingress.yaml", "ingress.yml", "routes.yaml", "routes.yml"}
DEPENDENCIES = {
    "requirements.txt": {"django": ("Python", "Django"), "flask": ("Python", "Flask")},
    "package-lock.json": {
        "next": ("JavaScript", "Next.js"), "express": ("JavaScript", "Express"), "react": ("JavaScript", "React"),
        "vue": ("JavaScript", "Vue"), "@angular/core": ("TypeScript", "Angular"), "@nestjs/core": ("TypeScript", "NestJS"),
    },
}
EVIDENCE_FILES = {
    *VERSION_FILES, *INGRESS_FILES, *DEPENDENCIES, ".tool-versions", "go.mod", "package.json", "global.json", "Dockerfile",
    "Directory.Build.props", ".gitlab-ci.yml", "application.yaml", "application.yml", "values.yaml", "kustomization.yaml",
    "argocd.yaml", "argocd.yml", "azure-pipelines.yml", "deployment.yaml", "deployment.yml", "service.yaml", "service.yml",
}
NUMERIC_VERSION = re.compile(r"^v?(\d+(?:\.\d+){0,3})$")
VERSION_TEXT = re.compile(r"^[A-Za-z0-9^~*<>=.!|+, _-]{1,64}$")
FROM_IMAGE = re.compile(r"(?mi)^\s*FROM\s+(?:--platform=\S+\s+)?(?:docker\.io/)?(?:library/)?(python|node|golang|ruby|php):(\d+(?:\.\d+){0,3})(?=[\s@-]|$)")
INGRESS_HOST = re.compile(r"""(?mi)^\s*(?:-\s*)?host:\s*["']?([a-z0-9.-]+)["']?\s*(?:#.*)?$""")
PUBLIC_URL = URLValidator(schemes=["http", "https"])


def endpoint_url(value):
    if not isinstance(value, str) or len(value) > 750 or "\\" in value:
        return ""
    try:
        PUBLIC_URL(value)
        parts = urlsplit(value)
        host, port = parts.hostname, parts.port
        if parts.username or parts.password or not host:
            return ""
        host = host.rstrip(".").encode("idna").decode().lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if "." not in host or host.endswith((".local", ".internal", ".localhost", ".test", ".invalid")):
                return ""
        else:
            if not address.is_global or address.is_multicast:
                return ""
        if SECRET_PATTERNS.search(parts.path):
            return ""
        netloc = f"[{host}]" if ":" in host else host
        if port:
            netloc += f":{port}"
        return urlunsplit((parts.scheme, netloc, parts.path.rstrip("/"), "", ""))
    except (UnicodeError, ValidationError, ValueError):
        return ""


def declared_versions(filename, content):
    if filename in VERSION_FILES:
        return [(VERSION_FILES[filename], value.strip(), False) for value in content.splitlines() if value.strip()][:5]
    if filename == ".tool-versions":
        entries = [line.split("#", 1)[0].split() for line in content.splitlines()[:30]]
        return [(fields[0], version, False) for fields in entries if fields for version in fields[1:][:5]]
    if filename == "go.mod":
        result = [("go", value, True) for value in re.findall(r"(?m)^go\s+(\S+)", content)]
        return result + [("go", value, False) for value in re.findall(r"(?m)^toolchain\s+go(\S+)", content)]
    if filename == "Dockerfile":
        return [(tool, value, False) for tool, value in FROM_IMAGE.findall(content)]
    if filename in {"package.json", "global.json"}:
        try:
            document = json.loads(content)
        except (ValueError, RecursionError):
            return []
        key, field, tool = ("engines", "node", "node") if filename == "package.json" else ("sdk", "version", "dotnet")
        settings = document.get(key) if isinstance(document, dict) else None
        return [(tool, settings.get(field), filename == "package.json")] if isinstance(settings, dict) else []
    return []


def dependency_versions(filename, content):
    supported = DEPENDENCIES.get(filename, {})
    if filename == "requirements.txt":
        entries = re.findall(r"(?mi)^\s*([a-z0-9_-]+)(?:\[[^\]]+\])?\s*==\s*([0-9A-Za-z._+-]+)(?=\s|;|#|$)", content)
    elif filename == "package-lock.json":
        try:
            document = json.loads(content)
        except (ValueError, RecursionError):
            return []
        packages = document.get("packages", {}) if isinstance(document, dict) else {}
        if not isinstance(packages, dict):
            return []
        entries = [
            (name.rsplit("node_modules/", 1)[-1], item.get("version"))
            for name, item in packages.items() if "node_modules/" in name and isinstance(item, dict)
        ]
    else:
        return []
    rows = set()
    for package, version in entries:
        identity = supported.get(package.casefold())
        if identity and isinstance(version, str) and NUMERIC_VERSION.fullmatch(version):
            rows.add((*identity, version))
    return sorted(rows)


def repository_evidence(client, project, branch, *, github=False, with_deployments=False):
    if not branch:
        return ([], [], []) if with_deployments else ([], [])
    if github:
        prefix = "/repos/" + quote(project, safe="/")
        entries, _ = client.json(f"{prefix}/contents", params={"ref": branch}, missing=True, max_bytes=2 * 1024 * 1024)
    else:
        prefix = f"/api/v4/projects/{int(project)}"
        entries = list(islice(client.pages(f"{prefix}/repository/tree", ref=branch), 300))
    entries = entries if isinstance(entries, list) else []
    files = {entry["name"] for entry in entries if isinstance(entry, dict) and isinstance(entry.get("name"), str)
             and (entry["name"] in EVIDENCE_FILES or entry["name"].endswith((".csproj", ".fsproj", ".vbproj")))
             and entry.get("type") == ("file" if github else "blob")}
    if with_deployments and not github:
        directories = [entry["name"] for entry in entries if isinstance(entry, dict)
                       and isinstance(entry.get("name"), str) and entry["name"] in DEPLOY_DIRS and entry.get("type") == "tree"]
        app_dirs = [entry["name"] for entry in entries if isinstance(entry, dict)
                    and isinstance(entry.get("name"), str) and entry["name"] in {"src", "apps"} and entry.get("type") == "tree"]
        for directory in sorted(set(directories + app_dirs))[:5]:
            for child in islice(client.pages(f"{prefix}/repository/tree", ref=branch, path=directory, recursive="true"), 120):
                path = child.get("path") if isinstance(child, dict) else None
                if safe_path(path) and path.startswith(f"{directory}/") and path.endswith((".yaml", ".yml", ".csproj", ".fsproj", ".vbproj", ".props")):
                    files.add(path)
    technologies, endpoints, deployment = [], [], []
    for filename in sorted(files, key=lambda path: ("/" in path, path))[:36]:
        location = quote(filename, safe="/" if github else "")
        path = f"{prefix}/contents/{location}" if github else f"{prefix}/repository/files/{location}/raw"
        try:
            raw, _ = client.request(
                "GET", path, params={"ref": branch}, missing=True, max_bytes=1024 * 1024,
                **({"accept": "application/vnd.github.raw+json"} if github else {}),
            )
        except ResponseTooLarge:
            continue
        if raw is None:
            continue
        content = raw.decode("utf-8-sig", errors="replace")
        for tool, version, declared_range in declared_versions(filename, content):
            if tool not in TOOL_NAMES or not isinstance(version, str) or not VERSION_TEXT.fullmatch(version):
                continue
            language, technology = TOOL_NAMES[tool]
            exact = NUMERIC_VERSION.fullmatch(version)
            technologies.append({
                "language": language, "name": technology, "version": version,
                "exact": bool(exact and exact.group(1).count(".") >= 2 and not declared_range), "source": filename,
            })
        for language, technology, version in dependency_versions(filename, content):
            technologies.append({
                "language": language, "name": technology, "version": version,
                "exact": version.count(".") >= 2, "source": filename,
            })
        technologies.extend(dotnet_evidence(filename, content))
        if with_deployments and filename.endswith((".yaml", ".yml")):
            rows = deployment_rows(content, filename)
            deployment.extend(rows)
            for row in rows:
                for host in row.get("hosts", []):
                    if url := endpoint_url(f"https://{host}"):
                        endpoints.append({"url": url, "source": filename})
        if filename in INGRESS_FILES:
            for host in INGRESS_HOST.findall(content)[:40]:
                if url := endpoint_url(f"https://{host}"):
                    endpoints.append({"url": url, "source": filename})
    result = technologies[:75], endpoints[:100]
    return (*result, deployment[:100]) if with_deployments else result


def gitlab_endpoints(client, project):
    rows, _ = client.json(
        f"/api/v4/projects/{int(project)}/environments",
        params={"states": "available", "per_page": 100}, missing=True, max_bytes=1024 * 1024,
    )
    if rows is not None and not isinstance(rows, list):
        raise IntegrationError("A listagem de ambientes do GitLab é inválida.")
    return [
        {"url": url, "source": "Ambientes GitLab", "environment": str(row.get("name") or "")[:120]}
        for row in rows or [] if isinstance(row, dict) and (url := endpoint_url(row.get("external_url")))
    ]
