"""Localhost-only Streamable HTTP JSON-RPC transport for Tray Apps, SDKs, & local agents."""

from __future__ import annotations

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import secrets
import sys
import threading
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from cm_mcp import SERVER_INFO, lifecycle
from cm_mcp.logging_utils import get_logger, log_exception
from cm_mcp.paths import get_env
from cm_mcp.protocol import McpServer, make_error

logger = get_logger(__name__)

_ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024  # 2 MB
_ACTIVE_SESSIONS_CAP = 256


def _extract_mcp_session_id(headers: Any) -> str:
    return (headers.get("Mcp-Session-Id") or headers.get("mcp-session-id") or "").strip()


def is_allowed_origin(origin: Optional[str]) -> bool:
    """Reject non-localhost browser origins to prevent DNS rebinding / CSRF."""
    if not origin:
        return True
    try:
        parsed = urlparse(origin.strip())
        host = (parsed.hostname or "").lower()
        return host in _ALLOWED_LOOPBACK_HOSTS
    except (ValueError, TypeError, AttributeError):
        return False


def _valid_port_text(port_text: str) -> bool:
    if not port_text or not port_text.isascii() or not port_text.isdigit():
        return False
    port = int(port_text)
    return 1 <= port <= 65535


def is_allowed_host(host_header: Optional[str]) -> bool:
    """Validate the HTTP Host header against loopback hosts (DNS rebinding defense).

    Missing/empty/malformed headers fail closed. Accepts only 127.0.0.1, localhost
    and ::1, optionally with a port (IPv6 literals must be bracketed, e.g. [::1]:38451).
    """
    if host_header is None:
        return False
    raw = str(host_header).strip()
    if not raw:
        return False
    if raw == "::1":
        return True
    if any(ch.isspace() for ch in raw) or any(ch in raw for ch in (",", "/", "\\", "@")):
        return False
    host = raw
    if raw.startswith("["):
        end = raw.find("]")
        if end <= 1:
            return False
        host = raw[1:end]
        rest = raw[end + 1 :]
        if rest:
            if not rest.startswith(":") or not _valid_port_text(rest[1:]):
                return False
        if ":" not in host:
            return False
    else:
        if raw.count(":") > 1:
            return False
        if ":" in raw:
            host, port_text = raw.rsplit(":", 1)
            if not _valid_port_text(port_text):
                return False
    return host.lower() in _ALLOWED_LOOPBACK_HOSTS


def create_local_http_server(
    server: McpServer,
    state_dir: Path,
    host: str = "127.0.0.1",
    port: int = 38451,
    token: Optional[str] = None,
) -> Tuple[ThreadingHTTPServer, str]:
    norm_host = (host or "127.0.0.1").strip().lower()
    if norm_host not in _ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback HTTP bind host '{host}'. Only localhost/127.0.0.1 allowed.")

    eff_token = token or get_env("CM_HTTP_TOKEN", "CU_MCP_HTTP_TOKEN") or secrets.token_urlsafe(32)
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    token_path = state_dir / "mcp_http.token"
    try:
        token_path.write_text(eff_token, encoding="utf-8")
    except OSError as exc:
        log_exception(
            logger,
            "Failed to persist local HTTP token file; HTTP clients must use the in-memory token",
            exc,
            level=logging.WARNING,
        )

    _active_sessions: List[str] = []
    _sessions_lock = threading.Lock()

    def _register_session() -> str:
        sid = secrets.token_urlsafe(24)
        with _sessions_lock:
            _active_sessions.append(sid)
            if len(_active_sessions) > _ACTIVE_SESSIONS_CAP:
                del _active_sessions[0 : len(_active_sessions) - _ACTIVE_SESSIONS_CAP]
        return sid

    def _has_session(sid: str) -> bool:
        if not sid:
            return False
        with _sessions_lock:
            return sid in _active_sessions

    def _revoke_session(sid: str) -> bool:
        if not sid:
            return False
        with _sessions_lock:
            try:
                _active_sessions.remove(sid)
                return True
            except ValueError:
                return False

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status_code: int, obj: Any, extra_headers: Optional[Dict[str, str]] = None) -> None:
            raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            for hk, hv in (extra_headers or {}).items():
                self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(raw)

        def _check_host(self) -> bool:
            if not is_allowed_host(self.headers.get("Host")):
                self._send_json(403, {"ok": False, "error": "FORBIDDEN_HOST"})
                return False
            return True

        def _check_origin_and_auth(self, require_auth: bool = True) -> bool:
            if not self._check_host():
                return False
            origin = self.headers.get("Origin")
            if not is_allowed_origin(origin):
                self._send_json(403, {"ok": False, "error": "FORBIDDEN_ORIGIN"})
                return False
            if require_auth:
                auth = self.headers.get("Authorization") or ""
                expected = f"Bearer {eff_token}"
                if not hmac.compare_digest(auth, expected):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return False
            return True

        def do_GET(self) -> None:
            if not self._check_host():
                return
            path = self.path.split("?", 1)[0].rstrip("/") or "/"
            if path == "/health":
                if not self._check_origin_and_auth(require_auth=False):
                    return
                self._send_json(200, {"ok": True, "serverInfo": SERVER_INFO, "pid": os.getpid()})
                return
            if path == "/mcp":
                self._send_json(
                    405,
                    {"ok": False, "error": "METHOD_NOT_ALLOWED"},
                    extra_headers={"Allow": "POST, DELETE"},
                )
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

        def do_DELETE(self) -> None:
            if not self._check_host():
                return
            path = self.path.split("?", 1)[0].rstrip("/") or "/"
            if path != "/mcp":
                self._send_json(404, {"ok": False, "error": "NOT_FOUND"})
                return
            if not self._check_origin_and_auth(require_auth=True):
                return
            sid = _extract_mcp_session_id(self.headers)
            if not sid:
                self._send_json(400, {"ok": False, "error": "MISSING_SESSION_ID"})
                return
            if not _revoke_session(sid):
                self._send_json(404, {"ok": False, "error": "SESSION_NOT_FOUND"})
                return
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def do_POST(self) -> None:
            if not self._check_host():
                return
            if self.path.split("?", 1)[0].rstrip("/") != "/mcp":
                self._send_json(404, {"ok": False, "error": "NOT_FOUND"})
                return
            if not self._check_origin_and_auth(require_auth=True):
                return
            try:
                clen = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._send_json(400, make_error(None, -32700, "Invalid Content-Length"))
                return
            if clen <= 0 or clen > _MAX_HTTP_BODY_BYTES:
                self._send_json(400, make_error(None, -32600, "Invalid request body size"))
                return
            body = self.rfile.read(clen)
            try:
                msg = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, make_error(None, -32700, f"Parse error: {exc}"))
                return

            if isinstance(msg, list):
                if not msg or any(not isinstance(item, dict) for item in msg):
                    self._send_json(400, make_error(None, -32600, "Invalid Request"))
                    return
                has_init = any(str(item.get("method") or "") == "initialize" for item in msg)
                in_sid = _extract_mcp_session_id(self.headers)
                if in_sid and not has_init and not _has_session(in_sid):
                    self._send_json(404, {"ok": False, "error": "SESSION_NOT_FOUND"})
                    return
                resps = []
                extra_hdrs: Dict[str, str] = {}
                for item in msg:
                    r = server.handle_request(item)
                    if r is not None:
                        resps.append(r)
                    if str(item.get("method") or "") == "initialize":
                        extra_hdrs["Mcp-Session-Id"] = _register_session()
                if not resps:
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    for hk, hv in extra_hdrs.items():
                        self.send_header(hk, hv)
                    self.end_headers()
                    return
                self._send_json(200, resps, extra_headers=extra_hdrs or None)
                return

            if not isinstance(msg, dict):
                self._send_json(400, make_error(None, -32600, "Invalid Request"))
                return
            method = str(msg.get("method") or "")
            in_sid = _extract_mcp_session_id(self.headers)
            if in_sid and method != "initialize" and not _has_session(in_sid):
                self._send_json(404, {"ok": False, "error": "SESSION_NOT_FOUND"})
                return
            resp = server.handle_request(msg)
            extra_hdrs = {}
            if method == "initialize":
                extra_hdrs["Mcp-Session-Id"] = _register_session()
            if resp is None:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                for hk, hv in extra_hdrs.items():
                    self.send_header(hk, hv)
                self.end_headers()
                return
            self._send_json(200, resp, extra_headers=extra_hdrs or None)

    httpd = ThreadingHTTPServer((norm_host, int(port)), _Handler)
    return httpd, eff_token


def serve_http(
    server: McpServer,
    state_dir: Optional[Path] = None,
    host: str = "127.0.0.1",
    port: int = 38451,
    token: Optional[str] = None,
    keep_daemon: bool = False,
) -> int:
    lifecycle.set_keep_daemon(keep_daemon)
    if state_dir is None:
        state_dir, _ = server.backend.ensure_ready(False)
    sd = Path(state_dir)
    lifecycle.register_client_lease(sd, client_name="http_local")

    httpd, eff_token = create_local_http_server(server, sd, host=host, port=port, token=token)
    actual_port = httpd.server_address[1]
    sys.stderr.write(
        f"[cm_mcp] Streamable HTTP listening on http://{host}:{actual_port}/mcp "
        f"(token saved to {sd / 'mcp_http.token'})\n"
    )
    sys.stderr.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.debug("Streamable HTTP server interrupted; shutting down cleanly.")
    finally:
        httpd.server_close()
        lifecycle.unregister_client_lease(sd, os.getpid())
        lifecycle.shutdown_if_owned(keep_daemon=keep_daemon)
    return 0
