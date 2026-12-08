import re
import stat
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from io import BytesIO
from urllib.parse import quote
from zipfile import BadZipFile, ZipFile

from .providers import GROUP_PATH, GitLab, IntegrationError, ResponseTooLarge, gitlab_project_in_scope

MAX_PROJECTS = 8
MAX_RESULTS = 25
ARCHIVE_BYTES = 12 * 1024 * 1024
FILE_BYTES = 256 * 1024
TEXT_BYTES = 10 * 1024 * 1024
MASK = "[valor ocultado]"
SECRET_PATTERNS = re.compile(
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{12,}|xox[baprs]-[A-Za-z0-9-]{12,})\b"
    r"|\b(?:secret|token|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key)[A-Za-z_ -]{0,16}"
    r"['\"]?\s*[:=]\s*[^\s]"
    r"|-----\s*(?:BEGIN|END) [A-Z ]*PRIVATE KEY-----"
    r"|\b[A-Za-z0-9+/=_-]{32,}\b|://[^\s/@]+:[^\s/@]+@",
    re.IGNORECASE,
)


def redact_line(line):
    return MASK if SECRET_PATTERNS.search(line) else line[:360]


def safe_path(value):
    if not isinstance(value, str) or not value or len(value) > 1000 or SECRET_PATTERNS.search(value):
        return ""
    if any(ord(character) < 32 or ord(character) == 127 for character in value) or "\\" in value:
        return ""
    if any(part in {"", ".", ".."} for part in value.split("/")) or "://" in value:
        return ""
    return value


def source_url(base, project_path, ref, file_path, line):
    if not GROUP_PATH.fullmatch(project_path) or not safe_path(file_path) or not ref:
        return ""
    url = f"{base}/{quote(project_path, safe='/')}/-/blob/{quote(ref, safe='')}/{quote(file_path, safe='/')}"
    return f"{url}#L{line}" if line else url


@dataclass(frozen=True)
class Match:
    project: str
    file: str
    line: int
    fragment: str
    url: str


@dataclass(frozen=True)
class SearchResult:
    matches: list[Match]
    partial: bool = False
    error: str = ""


def matches_in_text(base, project, ref, path, content, phrase, start, limit):
    needle = re.compile(re.escape(phrase), re.IGNORECASE)
    matches = []
    for number, line in enumerate(content.splitlines(), start):
        hit = needle.search(line)
        if not hit:
            continue
        left = max(0, hit.start() - 100)
        right = min(len(line), hit.end() + 100)
        fragment = MASK if SECRET_PATTERNS.search(line) else (
            ("…" if left else "") + line[left:right] + ("…" if right < len(line) else "")
        )
        matches.append(Match(
            project, path, number, fragment, source_url(base, project, ref, path, number),
        ))
        if len(matches) >= limit:
            break
    return matches


def gitlab_matches(client, asset, ref, phrase):
    rows, headers = client.json(
        f"/api/v4/projects/{asset.gitlab_id}/search",
        params={"scope": "blobs", "search": phrase, "ref": ref, "per_page": 50},
        timeout=(3, 8), max_bytes=2 * 1024 * 1024,
    )
    if not isinstance(rows, list):
        raise IntegrationError("Formato de busca inesperado no GitLab.")
    matches = {}
    for row in rows:
        if not isinstance(row, dict) or str(row.get("project_id")) != str(asset.gitlab_id):
            continue
        path = safe_path(row.get("path") or row.get("filename"))
        snippet = row.get("data")
        start = row.get("startline")
        if not (path and isinstance(snippet, str) and isinstance(start, int) and start >= 1):
            continue
        search_ref = row.get("ref") or ref
        if not isinstance(search_ref, str) or search_ref != ref:
            continue
        for match in matches_in_text(client.base, asset.gitlab_path, ref, path, snippet, phrase, start, MAX_RESULTS):
            matches[(path, match.line)] = match
    return SearchResult(list(matches.values())[:MAX_RESULTS], len(matches) > MAX_RESULTS or bool(headers.get("X-Next-Page")))


def archive_matches(client, asset, ref, phrase):
    raw, _ = client.request(
        "GET", f"/api/v4/projects/{asset.gitlab_id}/repository/archive.zip",
        params={"sha": ref, "include_lfs_blobs": "false"}, timeout=(3, 12), max_bytes=ARCHIVE_BYTES,
    )
    matches = []
    remaining = TEXT_BYTES
    partial = False
    try:
        with ZipFile(BytesIO(raw)) as archive:
            for member in archive.infolist():
                _, _, relative = member.filename.partition("/")
                path = safe_path(relative)
                if not path or member.is_dir() or stat.S_ISLNK(member.external_attr >> 16):
                    continue
                if member.file_size > FILE_BYTES:
                    partial = True
                    continue
                if member.file_size > remaining or len(matches) >= MAX_RESULTS:
                    partial = True
                    break
                remaining -= member.file_size
                with archive.open(member) as blob:
                    content = blob.read(FILE_BYTES + 1)
                if b"\0" in content or len(content) > FILE_BYTES:
                    continue
                try:
                    text = content.decode("utf-8-sig")
                except UnicodeDecodeError:
                    continue
                matches.extend(matches_in_text(
                    client.base, asset.gitlab_path, ref, path, text, phrase, 1, MAX_RESULTS - len(matches),
                ))
    except (BadZipFile, NotImplementedError, RuntimeError, OSError) as exc:
        raise IntegrationError("Não foi possível ler o arquivo do repositório.") from exc
    return SearchResult(matches, partial or len(matches) >= MAX_RESULTS)


def search_project(client, asset, phrase, method):
    try:
        project, _ = client.json(
            f"/api/v4/projects/{asset.gitlab_id}", timeout=(3, 7), max_bytes=512 * 1024,
        )
        current_path = project.get("path_with_namespace", "") if isinstance(project, dict) else ""
        if current_path != asset.gitlab_path or not gitlab_project_in_scope(asset.connection.options, current_path):
            raise IntegrationError("O projeto mudou de escopo. Sincronize o inventário antes de pesquisar.")
        ref = project.get("default_branch")
        if not isinstance(ref, str) or not ref:
            raise IntegrationError("O repositório ainda não tem uma branch principal.")
        if method == "archive":
            try:
                return archive_matches(client, asset, ref, phrase)
            except ResponseTooLarge as exc:
                raise IntegrationError("O arquivo ZIP excedeu 12 MiB. Use a busca indexada do GitLab para este projeto.") from exc
        return gitlab_matches(client, asset, ref, phrase)
    except IntegrationError as exc:
        return SearchResult([], error=str(exc))


def search_projects(assets, phrase, method):
    # Resolve connection permissions and decrypt credentials before starting network threads.
    clients = {}
    for asset in assets:
        if asset.connection_id not in clients:
            try:
                clients[asset.connection_id] = GitLab(asset.connection)
            except IntegrationError as exc:
                clients[asset.connection_id] = SearchResult([], error=str(exc))

    def lookup(asset):
        client = clients[asset.connection_id]
        if isinstance(client, SearchResult):
            return client
        return search_project(client, asset, phrase, method)

    with ThreadPoolExecutor(max_workers=MAX_PROJECTS) as executor:
        return list(executor.map(lookup, assets))
