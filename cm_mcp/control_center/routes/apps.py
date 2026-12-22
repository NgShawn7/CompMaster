"""GET routes for the apps domain of the Control Center HTTP API."""
from __future__ import annotations
from typing import Any, Dict
import cm_mcp.control_center as cc


def handle_get(self, path: str, parsed_url: Any) -> bool:
    sd = self.ctx.sd
    # Late-bound aliases through cm_mcp.control_center keep monkeypatch hooks working.
    collect_app_consent_state = cc.collect_app_consent_state

    if path == "/api/apps":
        if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
            self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
            return True
        self._send_json(200, collect_app_consent_state(sd))
        return True

    return False

def handle_post(self, path: str, body: Dict[str, Any], audit: Any) -> bool:
    sd = self.ctx.sd
    # Late-bound aliases through cm_mcp.control_center keep monkeypatch hooks working.
    app_consent = cc.app_consent
    cm = cc.cm

    if path == "/api/apps/consent":
        decision = str(body.get("decision") or "").strip().lower()
        scope = str(body.get("scope") or "").strip().lower()
        if decision not in {"allow", "deny"}:
            self._send_json(
                400,
                {
                    "ok": False,
                    "status": "INVALID_CONSENT_DECISION",
                    "detail": f"decision must be 'allow' or 'deny' (got '{decision}').",
                },
            )
            return True
        if scope not in {"session", "persistent"}:
            self._send_json(
                400,
                {
                    "ok": False,
                    "status": "INVALID_CONSENT_SCOPE",
                    "detail": f"scope must be 'session' or 'persistent' (got '{scope}').",
                },
            )
            return True
        is_tray = self._has_valid_tray_auth()
        granted_by = "tray" if is_tray else "control_center"
        actor = "tray_ui" if is_tray else "control_center_ui"
        request_id = str(body.get("requestId") or "").strip() or None
        hwnd = str(body.get("hwnd") or "").strip() or None
        try:
            pid_val = int(body.get("pid") or 0)
        except (TypeError, ValueError):
            pid_val = 0
        raw_exe = body.get("exePath") if body.get("exePath") is not None else body.get("exe")
        exe_path = str(raw_exe).strip() if raw_exe is not None else ""
        res = app_consent.decide_consent(
            sd,
            request_id=request_id,
            hwnd=hwnd,
            pid=pid_val,
            exe_path=exe_path or None,
            decision=decision,
            scope=scope,
            granted_by=granted_by,
            ipc_caller=cm._try_ipc,
        )
        audit.append(
            "L2",
            actor,
            "app_consent",
            "app_consent",
            str(res.get("status") or "UNKNOWN"),
            {
                "requestId": request_id,
                "pid": pid_val,
                "decision": decision,
                "scope": scope,
                "grantedBy": granted_by,
                "ok": bool(res.get("ok")),
                "detail": str(res.get("detail") or "")[:240],
            },
        )
        self._send_json(200 if res.get("ok") else 409, res)
        return True

    if path == "/api/apps/revoke":
        is_tray = self._has_valid_tray_auth()
        actor = "tray_ui" if is_tray else "control_center_ui"
        grant_id = str(body.get("grantId") or "").strip() or None
        exe = str(body.get("exe") or "").strip() or None
        aumid = str(body.get("aumid") or "").strip() or None
        publisher = str(body.get("publisher") or "").strip() or None
        all_session = bool(body.get("allSession", False))
        clear_pending = bool(body.get("clearPending", False))
        res = app_consent.revoke_consent(
            sd,
            grant_id=grant_id,
            exe=exe,
            aumid=aumid,
            publisher=publisher,
            all_session=all_session,
            clear_pending=clear_pending,
            ipc_caller=cm._try_ipc,
        )
        try:
            removed_count = int(res.get("removedCount") or 0)
        except (TypeError, ValueError):
            removed_count = 0
        audit.append(
            "L1",
            actor,
            "app_consent",
            "revoke_app",
            str(res.get("status") or "UNKNOWN"),
            {
                "grantId": grant_id,
                "exe": exe,
                "aumid": aumid,
                "publisher": publisher,
                "allSession": all_session,
                "clearPending": clear_pending,
                "removedCount": removed_count,
                "ok": bool(res.get("ok")),
            },
        )
        self._send_json(200 if res.get("ok") else 409, res)
        return True

    return False
