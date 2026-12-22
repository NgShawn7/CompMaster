"""GET routes for the system domain of the Control Center HTTP API."""
from __future__ import annotations
from typing import Any, Dict
import cm_mcp.control_center as cc


def handle_get(self, path: str, parsed_url: Any) -> bool:
    sd = self.ctx.sd
    # Late-bound aliases through cm_mcp.control_center keep monkeypatch hooks working.
    ROOT_DIR = cc.ROOT_DIR
    _ui_settings_payload = cc._ui_settings_payload
    collect_system_diagnostics = cc.collect_system_diagnostics
    get_autostart_status = cc.get_autostart_status

    if path == "/api/system":
        if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
            self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
            return True
        self._send_json(200, collect_system_diagnostics(sd))
        return True

    if path == "/api/settings/autostart":
        if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
            self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
            return True
        self._send_json(200, get_autostart_status(ROOT_DIR))
        return True

    if path == "/api/settings/ui":
        if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
            self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
            return True
        payload = _ui_settings_payload(sd)
        self._send_json(200, {"ok": True, **payload})
        return True

    return False

def handle_post(self, path: str, body: Dict[str, Any], audit: Any) -> bool:
    sd = self.ctx.sd
    # Late-bound aliases through cm_mcp.control_center keep monkeypatch hooks working.
    DEFAULT_CONTROL_CENTER_PORT = cc.DEFAULT_CONTROL_CENTER_PORT
    DEFAULT_UI_LANGUAGE = cc.DEFAULT_UI_LANGUAGE
    ROOT_DIR = cc.ROOT_DIR
    SUPPORTED_LANGUAGES = cc.SUPPORTED_LANGUAGES
    _is_supported_language_input = cc._is_supported_language_input
    normalize_language = cc.normalize_language
    set_autostart = cc.set_autostart
    write_ui_settings = cc.write_ui_settings

    if path == "/api/settings/autostart":
        raw_enabled = body.get("enabled")
        if not isinstance(raw_enabled, bool):
            self._send_json(
                400,
                {
                    "ok": False,
                    "status": "INVALID_AUTOSTART_REQUEST",
                    "error": "enabled must be a boolean.",
                },
            )
            return True
        enabled = bool(raw_enabled)
        port_val = DEFAULT_CONTROL_CENTER_PORT
        if body.get("port") is not None:
            try:
                port_val = int(body.get("port"))
            except (TypeError, ValueError):
                self._send_json(
                    400,
                    {
                        "ok": False,
                        "status": "INVALID_AUTOSTART_PORT",
                        "error": "port must be an integer.",
                    },
                )
                return True
            if port_val < 1 or port_val > 65535:
                self._send_json(
                    400,
                    {
                        "ok": False,
                        "status": "INVALID_AUTOSTART_PORT",
                        "error": "port must be between 1 and 65535.",
                    },
                )
                return True
        is_tray = self._has_valid_tray_auth()
        actor = "tray_ui" if is_tray else "control_center_ui"
        res = set_autostart(enabled, ROOT_DIR, port=port_val)
        audit.append(
            "L2",
            actor,
            "system",
            "set_autostart",
            str(res.get("status") or "UNKNOWN"),
            {"enabled": enabled, "port": port_val, "ok": bool(res.get("ok"))},
        )
        self._send_json(200 if res.get("ok") else 409, res)
        return True

    if path == "/api/settings/ui":
        raw_lang = body.get("language")
        if not _is_supported_language_input(raw_lang):
            self._send_json(
                400,
                {
                    "ok": False,
                    "error": "INVALID_LANGUAGE",
                    "status": "INVALID_LANGUAGE",
                    "detail": "language must be one of en, vi, zh.",
                },
            )
            return True
        lang = normalize_language(raw_lang, DEFAULT_UI_LANGUAGE)
        if lang not in SUPPORTED_LANGUAGES:
            self._send_json(
                400,
                {
                    "ok": False,
                    "error": "INVALID_LANGUAGE",
                    "status": "INVALID_LANGUAGE",
                },
            )
            return True
        is_tray = self._has_valid_tray_auth()
        actor = "tray_ui" if is_tray else "control_center_ui"
        saved = write_ui_settings(sd, language=lang)
        audit.append(
            "L0",
            actor,
            "ui_settings",
            "set_ui_language",
            "OK",
            {"language": saved["language"]},
        )
        self._send_json(
            200,
            {
                "ok": True,
                "language": saved["language"],
                "supportedLanguages": list(SUPPORTED_LANGUAGES),
                "autoCheckUpdates": bool(saved["autoCheckUpdates"]),
                "autoApplyUpdates": bool(saved["autoApplyUpdates"]),
            },
        )
        return True

    return False
