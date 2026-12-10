import re
from itertools import islice
from urllib.parse import urlsplit

import yaml
from defusedxml.ElementTree import ParseError, fromstring
from defusedxml.common import DefusedXmlException

from .providers import GROUP_PATH

DEPLOY_DIRS = {"argo", "argocd", ".argocd", "charts", "deploy", "deployment", "gitops", "infra", "k8s", "kubernetes", "manifests"}
WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "CronJob", "Ingress", "HTTPRoute", "Service"}
TARGET = re.compile(r"^(?:net(?:coreapp|standard)?\d+(?:\.\d+)*|v?\d+(?:\.\d+)+)(?:-[a-z0-9.]+)?$", re.I)
DOTNET_IMAGE = re.compile(r"mcr\.microsoft\.com/dotnet/(aspnet|runtime|sdk):v?(\d+(?:\.\d+){0,3})(?=[\s\"'@-]|$)", re.I)
YAML_TARGET = re.compile(r"""(?mi)^\s*(?:TargetFrameworks?|FrameworkTarget|DOTNET_VERSION):\s*["']?([a-z0-9.;-]+)["']?\s*$""")


def short_text(value, limit=130):
    return value[:limit] if isinstance(value, str) else ""


def git_identity(url):
    if not isinstance(url, str) or len(url) > 750:
        return ""
    if url.startswith("git@") and "://" not in url:
        host, sep, path = url[4:].partition(":")
        url = f"ssh://{host}/{path}" if sep else ""
    try:
        parts = urlsplit(url)
        path = parts.path.strip("/").removesuffix(".git")
        if parts.scheme not in {"http", "https", "ssh"} or not parts.hostname or not GROUP_PATH.fullmatch(path):
            return ""
        if parts.password or parts.query or parts.fragment:
            return ""
        return f"{parts.hostname.lower()}/{path.casefold()}"
    except ValueError:
        return ""


def deployment_rows(content, filename):
    try:
        documents = list(islice(yaml.safe_load_all(content), 20))
    except (yaml.YAMLError, RecursionError, ValueError):
        return []
    rows = []
    for doc in documents:
        if not isinstance(doc, dict):
            continue
        kind, meta, spec = doc.get("kind"), doc.get("metadata"), doc.get("spec")
        if not isinstance(kind, str) or not isinstance(meta, dict) or not isinstance(spec, dict):
            continue
        name = short_text(meta.get("name"))
        if not name:
            continue
        if kind == "Application" and str(doc.get("apiVersion", "")).startswith("argoproj.io/"):
            dest = spec.get("destination") or {}
            sources = spec.get("sources") or [spec.get("source")]
            if not isinstance(dest, dict) or not isinstance(sources, list):
                continue
            for source in sources[:12]:
                if not isinstance(source, dict):
                    continue
                repo = git_identity(source.get("repoURL"))
                if repo:
                    rows.append({
                        "kind": "Argo CD Application", "name": name, "file": filename, "repo": repo,
                        "namespace": short_text(dest.get("namespace")), "path": short_text(source.get("path")),
                        "revision": short_text(source.get("targetRevision")), "cluster": short_text(dest.get("name")),
                    })
        elif kind in WORKLOADS and (kind != "Service" or spec.get("type") in {"LoadBalancer", "NodePort"}):
            hosts = spec.get("rules") if kind == "Ingress" else spec.get("hostnames") if kind == "HTTPRoute" else []
            hosts = [str(host.get("host") or "") if isinstance(host, dict) else short_text(host) for host in hosts[:30]] if isinstance(hosts, list) else []
            rows.append({
                "kind": kind, "name": name, "file": filename, "namespace": short_text(meta.get("namespace")), "hosts": hosts,
            })
    return rows


def dotnet_evidence(filename, text):
    targets = []
    name = filename.rsplit("/", 1)[-1].casefold()
    if name.endswith((".csproj", ".fsproj", ".vbproj")) or name == "directory.build.props":
        try:
            root = fromstring(text)
        except (ParseError, DefusedXmlException, ValueError):
            return []
        targets = [
            token.strip()
            for element in root.iter()
            if element.tag.rsplit("}", 1)[-1] in {"TargetFramework", "TargetFrameworks", "TargetFrameworkVersion", "FrameworkTarget"}
            for token in (element.text or "").split(";")
        ]
    elif name.endswith((".yaml", ".yml")):
        targets = [token for match in YAML_TARGET.findall(text) for token in match.split(";")]
    rows = [
        {"language": "F#" if name.endswith(".fsproj") else "Visual Basic .NET" if name.endswith(".vbproj") else "C#", "name": ".NET", "version": target,
         "source": filename, "exact": False, "basis": "Framework alvo"}
        for target in dict.fromkeys(targets) if TARGET.fullmatch(target)
    ]
    for image, version in list(dict.fromkeys(DOTNET_IMAGE.findall(text)))[:12]:
        rows.append({
            "language": "C#", "name": "ASP.NET Core" if image == "aspnet" else ".NET",
            "version": version, "exact": version.count(".") >= 2, "source": filename,
            "basis": "Imagem declarada" if image != "sdk" else "Imagem de SDK declarada",
        })
    return rows[:20]
