"""Control Center HTTP server factory, lifecycle helpers and entrypoints."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse
import urllib.request

import cm_mcp.control_center as cc
from cm_mcp.logging_utils import get_logger, log_exception
from .auth import AuthMixin, handle_auth_get
from .common import (
    CONTROL_CENTER_INFO_FILE,
    DEFAULT_CONTROL_CENTER_PORT,
    ControlCenterContext,
)
from .routes import dispatch_get, dispatch_post

logger = get_logger(__name__)


class _ExclusiveThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError as exc:
                log_exception(
                    logger,
                    "Failed to set SO_EXCLUSIVEADDRUSE on Control Center socket",
                    exc,
                    level=logging.WARNING,
                )
        super().server_bind()


def create_control_center_server(
    state_dir: Path,
    port: int = DEFAULT_CONTROL_CENTER_PORT,
    csrf_token: Optional[str] = None,
) -> Tuple[ThreadingHTTPServer, Dict[str, Any]]:
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    token = csrf_token or secrets.token_urlsafe(24)
    bootstrap_token = secrets.token_urlsafe(24)
    bootstrap_lock = threading.Lock()
    bootstrap_state: Dict[str, Any] = {"token": bootstrap_token, "meta": None}
    session_token = secrets.token_urlsafe(24)
    auth_html_bytes = cc._render_control_center_html(token).encode("utf-8")
    ctx = ControlCenterContext(
        sd=sd,
        token=token,
        bootstrap_state=bootstrap_state,
        bootstrap_lock=bootstrap_lock,
        session_token=session_token,
        auth_html_bytes=auth_html_bytes,
    )

    class _Handler(AuthMixin, BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if not self._check_origin():
                return
            parsed_url = urlparse(self.path)
            path = parsed_url.path.rstrip("/") or "/"
            if handle_auth_get(self, parsed_url, path):
                return
            if dispatch_get(self, parsed_url, path):
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

        def do_POST(self) -> None:
            if not self._check_origin():
                return
            path = self.path.split("?", 1)[0].rstrip("/")
            # v3 settings/clients/updater endpoints distinguish unauthenticated
            # requests (401) from authenticated requests missing a valid CSRF
            # token (403). Legacy endpoints keep their historical 403 behavior.
            if (
                path == "/api/settings/ui"
                or path.startswith("/api/clients/")
                or path.startswith("/api/updates/")
            ):
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._drain_body()
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
            if not self._check_csrf():
                return
            body = self._read_json_body()
            audit = cc.WormAuditLog(ctx.sd)
            if dispatch_post(self, path, body, audit):
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

    _Handler.ctx = ctx  # type: ignore[attr-defined]
    try:
        httpd = _ExclusiveThreadingHTTPServer(("127.0.0.1", int(port)), _Handler)
    except OSError:
        httpd = _ExclusiveThreadingHTTPServer(("127.0.0.1", 0), _Handler)

    actual_port = httpd.server_address[1]
    base_url = f"http://127.0.0.1:{actual_port}"
    meta = {
        "ok": True,
        "url": base_url,
        "authUrl": f"{base_url}/auth?token={bootstrap_token}",
        "port": actual_port,
        "pid": os.getpid(),
        "csrfToken": token,
        "bootstrapToken": bootstrap_token,
        "stateDir": str(sd),
        "startedAt": time.time(),
    }
    info_path = sd / CONTROL_CENTER_INFO_FILE
    bootstrap_state["meta"] = meta
    try:
        info_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    except OSError as exc:
        log_exception(
            logger,
            "Failed to persist Control Center metadata file",
            exc,
            level=logging.WARNING,
        )
    return httpd, meta


def read_live_control_center(state_dir: Path, timeout_s: float = 0.4) -> Optional[Dict[str, Any]]:
    info_path = Path(state_dir) / CONTROL_CENTER_INFO_FILE
    if not info_path.exists():
        return None
    try:
        meta = json.loads(info_path.read_text(encoding="utf-8-sig"))
        url = str(meta.get("url") or "").rstrip("/")
        if not url.startswith("http://127.0.0.1:"):
            return None
        with urllib.request.urlopen(f"{url}/api/health", timeout=timeout_s) as resp:  # noqa: S310 - loopback health URL only
            if resp.status == 200:
                body = json.loads(resp.read().decode("utf-8"))
                expected_pid = meta.get("pid")
                if expected_pid is not None and body.get("pid") != expected_pid:
                    return None
                return meta
    except Exception:  # noqa: BLE001 - liveness probe failure means not running
        return None
    return None


def ensure_control_center_process(
    state_dir: Path,
    root_dir: Path = cc.ROOT_DIR,
    port: int = DEFAULT_CONTROL_CENTER_PORT,
    startup_timeout_s: float = 3.0,
) -> Optional[Dict[str, Any]]:
    sd = Path(state_dir)
    live = cc.read_live_control_center(sd)
    if live is not None:
        return live

    env = dict(os.environ)
    env["CM_STATE_DIR"] = str(sd)
    env["PYTHONPATH"] = f"{root_dir}{os.pathsep}{env.get('PYTHONPATH', '')}".rstrip(os.pathsep)
    cmd = [sys.executable, "-m", "cm_mcp", "control-center", "--state-dir", str(sd), "--port", str(port), "--no-tray"]
    creationflags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    try:
        subprocess.Popen(
            cmd,
            cwd=str(root_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    except Exception:  # noqa: BLE001 - spawn failure reported as unavailable
        return None

    deadline = time.time() + max(0.5, startup_timeout_s)
    while time.time() < deadline:
        live = cc.read_live_control_center(sd, timeout_s=0.25)
        if live is not None:
            return live
        time.sleep(0.08)
    return None


def _start_update_check_thread(state_dir: Path) -> Optional[threading.Thread]:
    """Opt-in background updater check. Does nothing unless autoCheckUpdates is True."""
    try:
        settings = cc.read_ui_settings(state_dir)
    except Exception:  # noqa: BLE001 - background check is optional
        return None
    if settings.get("autoCheckUpdates") is not True:
        return None

    def _loop() -> None:
        while True:
            try:
                current = cc.read_ui_settings(state_dir)
                if current.get("autoCheckUpdates") is True:
                    try:
                        cc.check_for_updates(
                            Path(state_dir),
                            cc.ROOT_DIR,
                            cc.__version__,
                            force=False,
                            max_age_seconds=86400,
                        )
                    except Exception as exc:  # noqa: BLE001 - background thread must stay alive
                        log_exception(
                            logger,
                            "Background update check failed",
                            exc,
                            level=logging.WARNING,
                        )
            except Exception as exc:  # noqa: BLE001 - background thread must stay alive
                log_exception(
                    logger,
                    "Background update-check loop iteration failed",
                    exc,
                    level=logging.WARNING,
                )
            time.sleep(3600)

    thread = threading.Thread(target=_loop, name="cm-update-checker", daemon=True)
    thread.start()
    return thread


def serve_control_center(
    state_dir: Path,
    port: int = DEFAULT_CONTROL_CENTER_PORT,
    start_tray: bool = False,
) -> int:
    sd = Path(state_dir)
    httpd, meta = cc.create_control_center_server(sd, port=port)
    cc._start_update_check_thread(sd)
    if sys.stderr is not None:
        try:
            sys.stderr.write(f"[cm_mcp] Control Center listening on {meta['url']}\n")
            sys.stderr.flush()
        except (OSError, ValueError, AttributeError) as exc:
            log_exception(logger, "Failed to write Control Center startup banner", exc)
    if start_tray and not cc.lifecycle.is_tray_disabled():
        tray_exe = cc.lifecycle.get_tray_path(cc.ROOT_DIR)
        if tray_exe.exists():
            cmd = [
                str(tray_exe),
                "--state-dir",
                str(sd),
                "--url",
                str(meta.get("url") or ""),
                "--stay-open",
            ]
            try:
                subprocess.Popen(
                    cmd,
                    cwd=str(cc.ROOT_DIR),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=0x08000000 if os.name == "nt" else 0,  # CREATE_NO_WINDOW
                )
            except (OSError, ValueError) as exc:
                log_exception(
                    logger,
                    "Failed to launch CmTray subprocess",
                    exc,
                    level=logging.WARNING,
                )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.debug("Control Center server interrupted; shutting down cleanly.")
    finally:
        httpd.server_close()
        info_path = sd / CONTROL_CENTER_INFO_FILE
        try:
            if info_path.exists():
                cur = json.loads(info_path.read_text(encoding="utf-8-sig"))
                if cur.get("pid") == os.getpid():
                    info_path.unlink(missing_ok=True)
        except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            log_exception(logger, "Failed to remove Control Center metadata on shutdown", exc)
    return 0
