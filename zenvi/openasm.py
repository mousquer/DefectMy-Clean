import json
from time import monotonic
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

import requests
from urllib3.exceptions import HTTPError

from .providers import IntegrationError, integration_origins, origin, secret
from .sync_control import check_cancellation


class OpenASM:
    """Read pre-existing findings using the workspace-scoped MCP key."""

    def __init__(self, connection):
        self.base = connection.options["base_url"].rstrip("/")
        if self.base != origin(self.base) or self.base not in integration_origins("openasm"):
            raise IntegrationError("Origem do OpenASM não autorizada pelo Super Admin.")
        self.headers = {"x-oasm-api-key": secret(connection, "API_KEY"), "Accept-Encoding": "identity"}

    def query_pages(self, query):
        check_cancellation()
        try:
            with requests.Session() as session:
                session.headers.update(self.headers)
                with session.get(
                    self.base + "/api/mcp", headers={"Accept": "text/event-stream"},
                    stream=True, timeout=(8, 30), allow_redirects=False,
                ) as stream:
                    if stream.status_code != 200 or "text/event-stream" not in stream.headers.get("Content-Type", ""):
                        raise IntegrationError(f"API MCP do OpenASM indisponível (HTTP {stream.status_code}).")
                    endpoint = urlsplit(self._receive(stream, endpoint=True))
                    params = parse_qs(endpoint.query)
                    try:
                        session_id = str(UUID(params["sessionId"][0]))
                    except (KeyError, ValueError, IndexError) as exc:
                        raise IntegrationError("Identificador de sessão MCP inválido.") from exc
                    if endpoint.netloc or endpoint.scheme or endpoint.path != "/api/mcp/message":
                        raise IntegrationError("Endpoint MCP inesperado.")
                    message_url = self.base + "/api/mcp/message"
                    self._send(session, message_url, session_id, "initialize", {
                        "protocolVersion": "2024-11-05", "capabilities": {},
                        "clientInfo": {"name": "DefectMy", "version": "1"},
                    }, request_id=1)
                    self._receive(stream, request_id=1)
                    self._send(session, message_url, session_id, "notifications/initialized", {})
                    yield from self._findings_pages(session, message_url, session_id, stream, query)
        except (requests.RequestException, HTTPError, OSError) as exc:
            raise IntegrationError("Falha de rede na leitura do OpenASM.") from exc

    @staticmethod
    def _send(session, url, session_id, method, params, *, request_id=None):
        check_cancellation()
        payload = {"jsonrpc": "2.0", "method": method, "params": params}
        if request_id is not None:
            payload["id"] = request_id
        with session.post(
            url, params={"sessionId": session_id}, json=payload, allow_redirects=False, stream=True, timeout=(8, 30),
        ) as response:
            if not 200 <= response.status_code < 300:
                raise IntegrationError(f"Sessão MCP do OpenASM respondeu HTTP {response.status_code}.")

    @staticmethod
    def _receive(stream, *, endpoint=False, request_id=None):
        event = ""
        parts = []
        limit = 2 * 1024 * 1024
        received = 0
        deadline = monotonic() + 40
        for _ in range(3000):
            raw = stream.raw.readline(limit + 1)
            received += len(raw)
            if not raw or received > limit or monotonic() > deadline:
                break
            line = raw.rstrip(b"\r\n")
            if line.startswith(b"event:"):
                event = line[6:].strip().decode("ascii", errors="replace")
            elif line.startswith(b"data:"):
                parts.append(line[5:].lstrip())
            elif not line:
                data = b"\n".join(parts)
                parts.clear()
                if endpoint and event == "endpoint":
                    return data.decode("ascii")
                if not endpoint and data:
                    message = json.loads(data)
                    if message.get("id") == request_id:
                        if message.get("error") or message.get("result", {}).get("isError"):
                            raise IntegrationError("O OpenASM recusou a consulta de achados.")
                        return message["result"]
                event = ""
        raise IntegrationError("Resposta MCP do OpenASM incompleta ou acima do limite.")


    def _findings_pages(self, session, url, session_id, stream, query):
        cursor = None
        for request_id in range(2, 1002):
            page_query = {**query, **({"cursor": cursor} if cursor else {})}
            self._send(session, url, session_id, "tools/call", {
                "name": "query_attack_surface", "arguments": {"queries": {"findings": page_query}},
            }, request_id=request_id)
            result = self._receive(stream, request_id=request_id)
            content = result.get("content")
            if not isinstance(content, list) or not content or not isinstance(content[0], dict):
                raise IntegrationError("O OpenASM devolveu uma resposta sem conteúdo de achados.")
            document = json.loads(content[0]["text"])
            if not isinstance(document, dict) or document.get("error"):
                raise IntegrationError("A versão do OpenASM não aceitou a consulta de vulnerabilidades.")
            page = document["data"]["findings"]
            rows = page["rows"]
            next_cursor = page.get("nextCursor")
            if not isinstance(rows, list) or (next_cursor and not isinstance(next_cursor, str)):
                raise IntegrationError("Formato inesperado na página de achados do OpenASM.")
            yield from rows
            if not next_cursor:
                if page.get("truncated"):
                    raise IntegrationError("A listagem OpenASM foi truncada.")
                return
            if next_cursor == cursor:
                raise IntegrationError("A paginação do OpenASM retornou a mesma página.")
            cursor = next_cursor
        raise IntegrationError("Limite de páginas do OpenASM atingido.")
