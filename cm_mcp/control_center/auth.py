"""Authentication, session cookie, CSRF and Host/Origin checks for Control Center."""

from __future__ import annotations

from http.cookies import CookieError, SimpleCookie
import hmac
import json
import logging
import secrets
from typing import TYPE_CHECKING, Any, Dict, Optional
from urllib.parse import parse_qs

import cm_mcp.control_center as cc
from cm_mcp.logging_utils import get_logger, log_exception
from cm_mcp.transports.http_local import is_allowed_host, is_allowed_origin
from .common import (
    CONTROL_CENTER_INFO_FILE,
    DEFAULT_UI_LANGUAGE,
    _MAX_BODY_BYTES,
    ControlCenterContext,
)

logger = get_logger(__name__)


class AuthMixin:
    """HTTP auth/cookie/CSRF helpers mixed into the Control Center handler."""

    ctx: ControlCenterContext

    if TYPE_CHECKING:  # attributes/methods supplied by BaseHTTPRequestHandler at runtime
        headers: Any
        rfile: Any
        wfile: Any

        def send_response(self, code: int, message: Optional[str] = None) -> None: ...

        def send_header(self, keyword: str, value: str) -> None: ...

        def end_headers(self) -> None: ...

    def _send_json(self, code: int, obj: Any) -> None:
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _drain_body(self) -> None:
        try:
            clen = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            return
        if 0 < clen <= _MAX_BODY_BYTES:
            try:
                self.rfile.read(clen)
            except (OSError, ValueError) as exc:
                log_exception(logger, "Failed to drain rejected HTTP request body", exc)

    def _has_valid_session_cookie(self) -> bool:
        raw_cookie = self.headers.get("Cookie") or ""
        if not raw_cookie:
            return False
        c = SimpleCookie()
        try:
            c.load(raw_cookie)
        except (CookieError, ValueError, TypeError):
            return False
        morsel = c.get("cm_cc_session")
        if morsel is None:
            return False
        return hmac.compare_digest((morsel.value or "").strip(), self.ctx.session_token)

    def _check_origin(self) -> bool:
        if not is_allowed_host(self.headers.get("Host")):
            self._drain_body()
            self._send_json(403, {"ok": False, "error": "FORBIDDEN_HOST"})
            return False
        if not is_allowed_origin(self.headers.get("Origin")):
            self._drain_body()
            self._send_json(403, {"ok": False, "error": "FORBIDDEN_ORIGIN"})
            return False
        return True

    def _has_valid_tray_auth(self) -> bool:
        tray_hdr = (self.headers.get("X-CM-TRAY-AUTH") or "").strip()
        return bool(tray_hdr) and hmac.compare_digest(tray_hdr, self.ctx.token)

    def _check_csrf(self) -> bool:
        if self._has_valid_tray_auth():
            return True
        hdr = (self.headers.get("X-CM-CSRF") or "").strip()
        if self._has_valid_session_cookie() and hmac.compare_digest(hdr, self.ctx.token):
            return True
        self._drain_body()
        self._send_json(403, {"ok": False, "error": "INVALID_CSRF"})
        return False

    def _read_json_body(self) -> Dict[str, Any]:
        try:
            clen = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            return {}
        if clen <= 0 or clen > _MAX_BODY_BYTES:
            return {}
        raw = self.rfile.read(clen)
        try:
            parsed = json.loads(raw.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else {}
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
            return {}


def handle_auth_get(self: Any, parsed_url: Any, path: str) -> bool:
    """Handle ``/auth`` bootstrap redirect and ``/`` landing/UI page."""
    if path == "/auth":
        qs = parse_qs(parsed_url.query)
        cand = (qs.get("token") or [""])[0].strip()
        with self.ctx.bootstrap_lock:
            cur_tok = str(self.ctx.bootstrap_state["token"] or "")
            if not cand or not cur_tok or not hmac.compare_digest(cand, cur_tok):
                self._send_json(403, {"ok": False, "error": "INVALID_BOOTSTRAP_TOKEN"})
                return True
            next_tok = secrets.token_urlsafe(24)
            self.ctx.bootstrap_state["token"] = next_tok
            base_meta = self.ctx.bootstrap_state.get("meta")
            if isinstance(base_meta, dict):
                try:
                    updated_meta = {
                        **base_meta,
                        "bootstrapToken": next_tok,
                        "authUrl": f"{base_meta['url']}/auth?token={next_tok}",
                    }
                    (self.ctx.sd / CONTROL_CENTER_INFO_FILE).write_text(
                        json.dumps(updated_meta, indent=2), encoding="utf-8"
                    )
                except OSError as exc:
                    log_exception(
                        logger,
                        "Failed to persist rotated bootstrap auth metadata",
                        exc,
                        level=logging.WARNING,
                    )
        next_tab = (qs.get("next") or [""])[0].strip().lower()
        tab_targets = {
            "overview": "/#overview",
            "activity": "/#activity",
            "apps": "/#apps",
            "skills": "/#skills",
            "settings": "/#settings",
        }
        redirect_loc = tab_targets.get(next_tab, "/")
        self.send_response(302)
        self.send_header(
            "Set-Cookie",
            f"cm_cc_session={self.ctx.session_token}; HttpOnly; SameSite=Strict; Path=/",
        )
        self.send_header("Location", redirect_loc)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        return True
    if path == "/":
        if self._has_valid_session_cookie():
            body_bytes = self.ctx.auth_html_bytes
        else:
            locked_lang = cc.read_ui_settings(self.ctx.sd).get("language", DEFAULT_UI_LANGUAGE)
            body_bytes = cc._render_locked_control_center_html(locked_lang).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body_bytes)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body_bytes)
        return True
    return False
