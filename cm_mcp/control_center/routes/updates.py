"""GET routes for the updates domain of the Control Center HTTP API."""
from __future__ import annotations
from typing import Any, Dict
import cm_mcp.control_center as cc


def handle_get(self, path: str, parsed_url: Any) -> bool:
    sd = self.ctx.sd
    # Late-bound aliases through cm_mcp.control_center keep monkeypatch hooks working.
    _safe_update_status = cc._safe_update_status

    if path == "/api/updates/status":
        if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
            self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
            return True
        self._send_json(200, _safe_update_status(sd))
        return True

    return False

def handle_post(self, path: str, body: Dict[str, Any], audit: Any) -> bool:
    sd = self.ctx.sd
    # Late-bound aliases through cm_mcp.control_center keep monkeypatch hooks working.
    DEFAULT_CONTROL_CENTER_PORT = cc.DEFAULT_CONTROL_CENTER_PORT
    ROOT_DIR = cc.ROOT_DIR
    SUPPORTED_LANGUAGES = cc.SUPPORTED_LANGUAGES
    __version__ = cc.__version__
    apply_staged_update = cc.apply_staged_update
    check_for_updates = cc.check_for_updates
    detect_install_kind = cc.detect_install_kind
    download_and_verify_release = cc.download_and_verify_release
    has_system_profile = cc.has_system_profile
    read_ui_settings = cc.read_ui_settings
    write_ui_settings = cc.write_ui_settings

    if path == "/api/updates/check":
        is_tray = self._has_valid_tray_auth()
        actor = "tray_ui" if is_tray else "control_center_ui"
        try:
            res = check_for_updates(sd, ROOT_DIR, __version__, force=True)
            if not isinstance(res, dict):
                res = {"ok": False, "status": "CHECK_FAILED", "error": "Invalid updater response."}
        except Exception as exc:
            res = {"ok": False, "status": "CHECK_FAILED", "error": str(exc)[:240]}
        audit.append(
            "L0",
            actor,
            "updater",
            "check_updates",
            str(res.get("status") or ("OK" if res.get("ok") else "CHECK_FAILED")),
            {
                "updateAvailable": bool(res.get("updateAvailable")),
                "latestTag": res.get("latestTag"),
            },
        )
        self._send_json(200, res)
        return True

    if path == "/api/updates/config":
        raw_auto_check = body.get("autoCheckUpdates")
        raw_auto_apply = body.get("autoApplyUpdates")
        if raw_auto_check is not None and not isinstance(raw_auto_check, bool):
            self._send_json(
                400,
                {
                    "ok": False,
                    "error": "INVALID_UPDATE_CONFIG",
                    "status": "INVALID_UPDATE_CONFIG",
                    "detail": "autoCheckUpdates must be a boolean.",
                },
            )
            return True
        if raw_auto_apply is not None and not isinstance(raw_auto_apply, bool):
            self._send_json(
                400,
                {
                    "ok": False,
                    "error": "INVALID_UPDATE_CONFIG",
                    "status": "INVALID_UPDATE_CONFIG",
                    "detail": "autoApplyUpdates must be a boolean.",
                },
            )
            return True
        is_tray = self._has_valid_tray_auth()
        actor = "tray_ui" if is_tray else "control_center_ui"
        current = read_ui_settings(sd)
        next_auto_check = (
            current["autoCheckUpdates"] if raw_auto_check is None else bool(raw_auto_check)
        )
        next_auto_apply = (
            current["autoApplyUpdates"] if raw_auto_apply is None else bool(raw_auto_apply)
        )
        if raw_auto_apply is True:
            if has_system_profile():
                audit.append(
                    "L1",
                    actor,
                    "ui_settings",
                    "update_config",
                    "SYSTEM_PROFILE_LOCKED",
                    {"autoApplyUpdates": True},
                )
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "status": "SYSTEM_PROFILE_LOCKED",
                        "error": "SYSTEM_PROFILE_LOCKED",
                        "detail": "A system-wide ProgramData policy profile locks self-update.",
                        **current,
                    },
                )
                return True
            try:
                kind = detect_install_kind(ROOT_DIR)
            except Exception:
                kind = "mcp_zip"
            if kind == "git":
                audit.append(
                    "L1",
                    actor,
                    "ui_settings",
                    "update_config",
                    "GIT_CHECKOUT_PROTECTED",
                    {"autoApplyUpdates": True},
                )
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "status": "GIT_CHECKOUT_PROTECTED",
                        "error": "GIT_CHECKOUT_PROTECTED",
                        "detail": "Git checkouts are updated with git pull; auto-apply is disabled.",
                        **current,
                    },
                )
                return True
        saved = write_ui_settings(
            sd,
            auto_check_updates=next_auto_check,
            auto_apply_updates=next_auto_apply,
        )
        audit.append(
            "L1",
            actor,
            "ui_settings",
            "update_config",
            "OK",
            {
                "autoCheckUpdates": bool(saved["autoCheckUpdates"]),
                "autoApplyUpdates": bool(saved["autoApplyUpdates"]),
            },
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

    if path == "/api/updates/apply":
        is_tray = self._has_valid_tray_auth()
        actor = "tray_ui" if is_tray else "control_center_ui"
        if body.get("confirmed") is not True:
            self._send_json(
                400,
                {
                    "ok": False,
                    "error": "CONFIRMATION_REQUIRED",
                    "status": "CONFIRMATION_REQUIRED",
                    "detail": "Set confirmed=true after reviewing the update.",
                },
            )
            return True
        if has_system_profile():
            audit.append(
                "L2",
                actor,
                "updater",
                "apply_update",
                "SYSTEM_PROFILE_LOCKED",
                {"ok": False},
            )
            self._send_json(
                409,
                {
                    "ok": False,
                    "status": "SYSTEM_PROFILE_LOCKED",
                    "error": "SYSTEM_PROFILE_LOCKED",
                    "detail": "A system-wide ProgramData policy profile locks self-update.",
                },
            )
            return True
        try:
            kind = detect_install_kind(ROOT_DIR)
        except Exception:
            kind = "mcp_zip"
        if kind == "git":
            audit.append(
                "L2",
                actor,
                "updater",
                "apply_update",
                "GIT_CHECKOUT_PROTECTED",
                {"ok": False},
            )
            self._send_json(
                409,
                {
                    "ok": False,
                    "status": "GIT_CHECKOUT_PROTECTED",
                    "error": "GIT_CHECKOUT_PROTECTED",
                    "detail": "Git checkouts are updated with git pull; in-place self-update is disabled.",
                },
            )
            return True

        version_override = body.get("version")
        try:
            info = check_for_updates(sd, ROOT_DIR, __version__, force=True)
            if not isinstance(info, dict):
                info = {"ok": False, "status": "CHECK_FAILED"}
        except Exception as exc:
            info = {"ok": False, "status": "CHECK_FAILED", "error": str(exc)[:240]}
        if not info.get("ok"):
            audit.append(
                "L2",
                actor,
                "updater",
                "apply_update",
                str(info.get("status") or "CHECK_FAILED"),
                {"ok": False},
            )
            self._send_json(502, info)
            return True
        ver_norm = str(
            version_override
            or info.get("latestVersion")
            or str(info.get("latestTag") or "").lstrip("vV")
            or ""
        ).strip().lstrip("vV")
        if not ver_norm:
            audit.append("L2", actor, "updater", "apply_update", "NO_RELEASE_FOUND", {"ok": False})
            self._send_json(409, {"ok": False, "status": "NO_RELEASE_FOUND"})
            return True
        staging_payload = sd / "updates" / "staging" / f"v{ver_norm}" / "payload"
        if not staging_payload.is_dir():
            try:
                dl = download_and_verify_release(sd, ROOT_DIR, info)
                if not isinstance(dl, dict):
                    dl = {"ok": False, "status": "DOWNLOAD_FAILED"}
            except Exception as exc:
                dl = {"ok": False, "status": "DOWNLOAD_FAILED", "detail": str(exc)[:240]}
            if not dl.get("ok"):
                audit.append(
                    "L2",
                    actor,
                    "updater",
                    "apply_update",
                    str(dl.get("status") or "DOWNLOAD_FAILED"),
                    {"ok": False, "version": ver_norm},
                )
                status_code = 409 if str(dl.get("status") or "") in {
                    "CHECKSUM_MISMATCH",
                    "CHECKSUM_MISSING",
                    "ZIP_VALIDATION_FAILED",
                    "UNSAFE_DOWNLOAD_URL",
                    "ASSET_NOT_FOUND",
                    "CHECKSUMS_NOT_FOUND",
                    "SIZE_LIMIT_EXCEEDED",
                } else 502
                self._send_json(status_code, dl)
                return True
        port_raw = body.get("port")
        try:
            port_val = int(port_raw) if port_raw is not None else DEFAULT_CONTROL_CENTER_PORT
        except (TypeError, ValueError):
            port_val = DEFAULT_CONTROL_CENTER_PORT
        try:
            res = apply_staged_update(
                sd,
                ROOT_DIR,
                ver_norm,
                dry_run=False,
                port=port_val,
            )
            if not isinstance(res, dict):
                res = {"ok": False, "status": "APPLY_FAILED"}
        except Exception as exc:
            res = {"ok": False, "status": "APPLY_FAILED", "detail": str(exc)[:240]}
        audit.append(
            "L2",
            actor,
            "updater",
            "apply_update",
            str(res.get("status") or ("OK" if res.get("ok") else "FAILED")),
            {"ok": bool(res.get("ok")), "version": ver_norm},
        )
        self._send_json(200 if res.get("ok") else 409, res)
        return True

    return False
