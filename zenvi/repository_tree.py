import re
import unicodedata
from dataclasses import dataclass, field

from .providers import origin

DOCUMENTATION_NAMES = {"doc", "docs", "documentacao", "documentacoes", "documentation", "wiki"}


def documentation_name(name):
    text = unicodedata.normalize("NFKD", name.casefold())
    text = "".join(char for char in text if not unicodedata.combining(char))
    words = set(re.findall(r"[a-z0-9]+", text))
    return bool(words & DOCUMENTATION_NAMES)


@dataclass
class Folder:
    name: str
    path: str = ""
    count: int = 0
    open: bool = False
    children: dict = field(default_factory=dict)
    projects: list = field(default_factory=list)
    documentation: list = field(default_factory=list)

    def folders(self):
        return sorted(self.children.values(), key=lambda folder: folder.name.casefold())


def repository_tree(rows, *, hide_documentation=False):
    providers = {}
    for row in rows:
        path = row["gitlab_path"] or row["github_path"]
        if row["gitlab_path"]:
            options = row["connection__options"] or {}
            server = origin(options.get("base_url", "https://gitlab.com")) or "https://gitlab.com"
            key = ("GitLab", server)
        elif row["github_path"]:
            key = ("GitHub", "")
        else:
            key = ("Outros repositórios", "")
        segments = [segment for segment in path.split("/") if segment]
        name = segments[-1] if segments else row["product__name"]
        docs = documentation_name(name)
        if hide_documentation and docs:
            continue

        root = providers.setdefault(key, Folder(key[0], open=True))
        root.count += 1
        folder = root
        for index, segment in enumerate(segments[:-1]):
            folder = folder.children.setdefault(
                segment.casefold(), Folder(segment, path="/".join(segments[:index + 1]), open=index == 0),
            )
            folder.count += 1
        leaf = {
            "pk": row["pk"], "name": name, "path": path, "url": row["web_url"], "open_findings": row["open_findings"],
            "gitlab": row["gitlab_id"] is not None, "legacy_since": row["legacy_since"],
            "provider_findings": row.get("provider_findings", 0),
            "commit_at": row.get("commit_at"), "commit_url": row.get("commit_url"),
            "mr_at": row.get("mr_at"), "mr_url": row.get("mr_url"),
            "team": row.get("squad__name"), "business_unit": row.get("squad__business_unit"),
            "ci": row["gitlab_id"] is not None and row["discoverable"] and row["connection__enabled"],
        }
        if "matches" in row:
            leaf["matches"] = row["matches"]
        if docs:
            folder.documentation.append(leaf)
        else:
            folder.projects.append(leaf)
    gitlab_count = sum(provider == "GitLab" for provider, _ in providers)
    for (provider, server), root in providers.items():
        if provider == "GitLab" and gitlab_count > 1:
            root.name = f"{provider} · {server.removeprefix('https://')}"
    if len(providers) == 1:
        root = next(iter(providers.values()))
        if root.children and not (root.projects or root.documentation):
            return root.folders()
    return sorted(providers.values(), key=lambda folder: folder.name.casefold())
