"""Minimal stdlib Streamable HTTP MCP client for CompMaster inside WAA.

Talks JSON-RPC 2.0 to ``cm_mcp serve --transport http`` (typically reached
through a VM-side loopback relay at ``http://{vm_ip}:38451/mcp``).

Only the Python standard library is used so the module runs unchanged in
WAA's Python 3.9/3.10 client container.
"""

from __future__ import annotations

import json
import os
import socket
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

__all__ = ["McpHttpClient", "McpHttpError", "McpTransport"]

# transport(method, url, headers, body, timeout) -> (status, headers, body)
McpTransport = Callable[[str, str, Dict[str, str], Optional[bytes], float], Tuple[int, Dict[str, str], bytes]]

_TRANSIENT_HTTP_STATUS = frozenset({502, 503, 504})
_TRANSIENT_EXC = (
    urllib.error.URLError,
    ConnectionError,
    TimeoutError,
    socket.timeout,
    OSError,
)


class McpHttpError(RuntimeError):
    """Raised for transport, HTTP or JSON-RPC protocol failures."""

    def __init__(self, message: str, *, status: Optional[int] = None, body: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.body = body


def _urllib_transport(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: Optional[bytes],
    timeout: float,
) -> Tuple[int, Dict[str, str], bytes]:
    req = urllib.request.Request(url=url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            hdrs = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            return int(resp.status), hdrs, raw
    except urllib.error.HTTPError as exc:
        raw = b""
        try:
            raw = exc.read()
        except Exception:
            pass
        hdrs = {str(k).lower(): str(v) for k, v in (exc.headers or {}).items()}
        return int(exc.code), hdrs, raw


def _normalize_headers(headers: Any) -> Dict[str, str]:
    if not isinstance(headers, dict):
        try:
            headers = dict(headers)
        except Exception:
            return {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


class McpHttpClient:
    """Tiny Streamable HTTP MCP client with session tracking and retries."""

    def __init__(
        self,
        *,
        emulator_ip: str = "127.0.0.1",
        port: int = 38451,
        token: Optional[str] = None,
        timeout_s: float = 30.0,
        retries: int = 2,
        retry_backoff_s: float = 0.35,
        transport: Optional[McpTransport] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
        auto_initialize: bool = True,
    ) -> None:
        host = str(emulator_ip or "127.0.0.1").strip()
        if host.startswith("http://"):
            host = host[len("http://") :]
        elif host.startswith("https://"):
            host = host[len("https://") :]
        host = host.strip("/")
        # Allow callers to pass "host:port" in emulator_ip for convenience.
        if ":" in host and host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
            host, port_part = host.rsplit(":", 1)
            if port == 38451:
                port = int(port_part)
        self.emulator_ip = host
        self.port = int(port)
        self.base_url = f"http://{self.emulator_ip}:{self.port}"
        self.mcp_url = f"{self.base_url}/mcp"
        self.health_url = f"{self.base_url}/health"

        resolved_token = token
        if not resolved_token:
            resolved_token = (
                os.environ.get("CM_WAA_MCP_TOKEN")
                or os.environ.get("CM_HTTP_TOKEN")
                or os.environ.get("CU_MCP_HTTP_TOKEN")
                or ""
            )
        self.token = resolved_token.strip()
        self.timeout_s = float(timeout_s)
        self.retries = max(0, int(retries))
        self.retry_backoff_s = max(0.0, float(retry_backoff_s))
        self.auto_initialize = bool(auto_initialize)
        self._transport: McpTransport = transport or _urllib_transport
        self._sleep = sleep_fn or time.sleep

        self.session_id: Optional[str] = None
        self.initialized = False
        self.server_info: Dict[str, Any] = {}
        self.instructions: str = ""
        self._next_id = 0

    # ------------------------------------------------------------------
    # Low-level HTTP
    # ------------------------------------------------------------------
    def _headers(self, *, include_session: bool = True, json_content: bool = False) -> Dict[str, str]:
        headers: Dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": "compmaster-waa-agent/3.0.1",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if json_content:
            headers["Content-Type"] = "application/json"
        if include_session and self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        return headers

    def _request(
        self,
        method: str,
        url: str,
        *,
        payload: Optional[Dict[str, Any]] = None,
        include_session: bool = True,
        allow_empty_body: bool = False,
    ) -> Tuple[int, Dict[str, str], Any]:
        headers = self._headers(include_session=include_session, json_content=payload is not None)
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8") if payload is not None else None

        attempts = self.retries + 1
        last_error: Optional[BaseException] = None
        for attempt in range(attempts):
            try:
                status, raw_headers, raw_body = self._transport(method, url, headers, body, self.timeout_s)
            except _TRANSIENT_EXC as exc:
                last_error = exc
                if attempt + 1 < attempts:
                    self._sleep(self.retry_backoff_s * (2 ** attempt))
                    continue
                raise McpHttpError(f"MCP transport failed ({method} {url}): {exc}") from exc

            if int(status) in _TRANSIENT_HTTP_STATUS and attempt + 1 < attempts:
                self._sleep(self.retry_backoff_s * (2 ** attempt))
                continue

            parsed: Any = None
            if raw_body:
                try:
                    parsed = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    parsed = raw_body.decode("utf-8", errors="replace")

            if status >= 400:
                detail = parsed if isinstance(parsed, (dict, list)) else str(parsed or "")
                raise McpHttpError(
                    f"MCP HTTP {status} for {method} {url}: {detail}",
                    status=status,
                    body=parsed,
                )
            if parsed is None and not allow_empty_body:
                raise McpHttpError(f"MCP empty response for {method} {url}", status=status)
            return status, _normalize_headers(raw_headers), parsed

        raise McpHttpError(f"MCP transport failed after retries: {last_error}")

    def _next_request_id(self) -> int:
        self._next_id += 1
        return self._next_id

    def _post_jsonrpc(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        notification: bool = False,
        include_session: bool = True,
    ) -> Any:
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if not notification:
            payload["id"] = self._next_request_id()
        if params is not None:
            payload["params"] = params

        status, headers, parsed = self._request(
            "POST",
            self.mcp_url,
            payload=payload,
            include_session=include_session,
            allow_empty_body=notification,
        )
        if notification:
            return None
        if isinstance(parsed, dict) and parsed.get("error") is not None:
            err = parsed.get("error")
            raise McpHttpError(f"MCP JSON-RPC error for {method}: {err}", status=status, body=err)
        if isinstance(parsed, dict) and "result" in parsed:
            return parsed["result"]
        # Some servers may return a bare result object.
        return parsed

    # ------------------------------------------------------------------
    # Public MCP operations
    # ------------------------------------------------------------------
    def initialize(self) -> Dict[str, Any]:
        """Perform MCP ``initialize`` and capture the ``Mcp-Session-Id`` header."""
        self.session_id = None
        self.initialized = False
        params = {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "compmaster-waa-agent", "version": "3.0.1"},
        }
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_request_id(),
            "method": "initialize",
            "params": params,
        }
        status, headers, parsed = self._request(
            "POST",
            self.mcp_url,
            payload=payload,
            include_session=False,
            allow_empty_body=False,
        )
        if isinstance(parsed, dict) and parsed.get("error") is not None:
            raise McpHttpError(f"MCP initialize error: {parsed.get('error')}", status=status, body=parsed.get("error"))
        result = parsed.get("result") if isinstance(parsed, dict) and "result" in parsed else parsed
        if not isinstance(result, dict):
            raise McpHttpError(f"MCP initialize returned invalid result: {result!r}", status=status, body=parsed)

        sid = headers.get("mcp-session-id") or headers.get("mcp_session_id")
        if sid:
            self.session_id = sid.strip()
        self.server_info = result.get("serverInfo") if isinstance(result.get("serverInfo"), dict) else {}
        self.instructions = str(result.get("instructions") or "")
        self.initialized = True

        # Best-effort initialized notification; servers reply 202 with no body.
        try:
            self._post_jsonrpc("notifications/initialized", {}, notification=True, include_session=True)
        except Exception:
            pass
        return result

    def ensure_initialized(self) -> None:
        if not self.initialized and self.auto_initialize:
            self.initialize()

    def tools_list(self) -> List[Dict[str, Any]]:
        self.ensure_initialized()
        result = self._post_jsonrpc("tools/list", {})
        if isinstance(result, dict):
            tools = result.get("tools")
            if isinstance(tools, list):
                return tools
        return []

    # Convenience alias matching common MCP client naming.
    list_tools = tools_list

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Call an MCP tool.

        Returns a structured dict::

            {"result_obj": <MCP CallToolResult or error dict>,
             "is_error": bool,
             "elapsed_ms": float,
             "text": <concatenated text content>}

        Transport / HTTP failures raise :class:`McpHttpError`.
        """
        t0 = time.perf_counter()
        try:
            self.ensure_initialized()
            result = self._post_jsonrpc(
                "tools/call",
                {"name": str(name), "arguments": dict(arguments or {})},
            )
        except McpHttpError as exc:
            # Expired/unknown session: re-initialize once and retry the call.
            if exc.status == 404 and self.session_id and self.auto_initialize:
                self.initialize()
                result = self._post_jsonrpc(
                    "tools/call",
                    {"name": str(name), "arguments": dict(arguments or {})},
                )
                return self._format_call_result(result, t0)
            raise

        return self._format_call_result(result, t0)

    @staticmethod
    def _format_call_result(result: Any, t0: float) -> Dict[str, Any]:
        result_obj = result if isinstance(result, (dict, list)) else {"raw": result}
        is_error = False
        text = ""
        if isinstance(result_obj, dict):
            is_error = bool(result_obj.get("isError")) or bool(result_obj.get("is_error"))
            content = result_obj.get("content")
            if isinstance(content, list):
                parts: List[str] = []
                for item in content:
                    if isinstance(item, dict) and item.get("type") == "text":
                        parts.append(str(item.get("text") or ""))
                    elif isinstance(item, str):
                        parts.append(item)
                text = "\n".join(parts)
            if not text and result_obj.get("error") is not None:
                err = result_obj.get("error")
                text = err.get("message") if isinstance(err, dict) else str(err)
                is_error = True
            if not text:
                text = json.dumps(result_obj, ensure_ascii=False)
        elif isinstance(result_obj, list):
            text = json.dumps(result_obj, ensure_ascii=False)
        else:
            text = str(result_obj)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "result_obj": result_obj,
            "is_error": is_error,
            "elapsed_ms": round(elapsed_ms, 3),
            "text": text,
        }

    # ------------------------------------------------------------------
    # Readiness helper
    # ------------------------------------------------------------------
    def wait_until_ready(self, timeout_s: float = 30.0, poll_interval_s: float = 0.5) -> bool:
        """Wait for ``GET /health`` (falling back to MCP ``initialize``)."""
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        interval = max(0.05, float(poll_interval_s))
        while True:
            try:
                status, _headers, parsed = self._request(
                    "GET",
                    self.health_url,
                    include_session=False,
                )
                if status == 200 and (not isinstance(parsed, dict) or parsed.get("ok", True)):
                    return True
            except Exception:
                pass

            try:
                self.initialize()
                return True
            except Exception:
                pass

            if time.monotonic() >= deadline:
                return False
            self._sleep(interval)

    def close(self) -> None:
        """Best-effort session termination (DELETE /mcp)."""
        if not self.session_id:
            return
        try:
            self._request("DELETE", self.mcp_url, include_session=True, allow_empty_body=True)
        except Exception:
            pass
        finally:
            self.session_id = None
            self.initialized = False
