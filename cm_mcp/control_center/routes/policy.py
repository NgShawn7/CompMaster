"""HTTP routes for the policy domain of the Control Center HTTP API."""
from __future__ import annotations
from typing import Any, Dict
import cm_mcp.control_center as cc


def handle_post(self, path: str, body: Dict[str, Any], audit: Any) -> bool:
    sd = self.ctx.sd
    # Late-bound aliases through cm_mcp.control_center keep monkeypatch hooks working.
    clear_paused_for_human = cc.clear_paused_for_human
    json = cc.json
    log_exception = cc.log_exception
    logger = cc.logger
    logging = cc.logging
    time = cc.time
    update_local_app_rules = cc.update_local_app_rules
    update_local_input_gap = cc.update_local_input_gap
    write_local_policy_profile = cc.write_local_policy_profile

    if path == "/api/mode":
        mode = str(body.get("mode") or "strict").strip().lower()
        if mode not in {"strict", "turbo", "unrestricted"}:
            self._send_json(400, {"ok": False, "error": "INVALID_MODE"})
            return True
        auto_min = body.get("autoRevertMinutes")
        if mode == "unrestricted" and auto_min is None:
            auto_min = 30
        revert_reboot = bool(body.get("revertOnReboot", True))
        res = write_local_policy_profile(
            sd,
            mode,
            auto_revert_minutes=int(auto_min) if auto_min else None,
            revert_on_reboot=revert_reboot,
        )
        audit.append(
            "L2" if mode in {"turbo", "unrestricted"} else "L1",
            "control_center_ui",
            "system",
            "set_profile",
            res.get("status", "UNKNOWN"),
            {"mode": mode, "autoRevertMinutes": auto_min, "revertOnReboot": revert_reboot},
        )
        self._send_json(200 if res.get("ok") else 409, res)
        return True

    if path == "/api/kill":
        payload = json.dumps({"source": "control_center", "reason": "USER_DASHBOARD_KILL", "ts": time.time()}, separators=(",", ":"))
        (sd / "KILL_SWITCH").write_text(payload, encoding="utf-8")
        audit.append("L1", "control_center_ui", "system", "kill", "KILL_SWITCH_ACTIVE", {})
        self._send_json(200, {"ok": True, "status": "KILL_SWITCH_ACTIVE"})
        return True

    if path == "/api/resume":
        kf = sd / "KILL_SWITCH"
        if kf.exists():
            is_guard_latch = False
            try:
                kraw = kf.read_text(encoding="utf-8-sig").strip()
                kobj = json.loads(kraw) if kraw.startswith("{") else {}
                is_guard_latch = str(kobj.get("source") or "").strip().lower() in {"guard", "watchdog"}
            except Exception:
                is_guard_latch = False
            confirm_guard = bool(body.get("confirmGuardReset", False)) or bool(
                body.get("confirmWatchdogReset", False)
            )
            if is_guard_latch and not confirm_guard:
                audit.append("L2", "control_center_ui", "system", "resume_kill", "GUARD_LATCH_LOCKED", {})
                self._send_json(
                    409,
                    {
                        "ok": False,
                        "status": "GUARD_LATCH_LOCKED",
                        "error": "CmGuard emergency latch requires explicit confirmGuardReset=true (legacy confirmWatchdogReset=true accepted).",
                    },
                )
                return True
            try:
                kf.unlink()
            except OSError as exc:
                log_exception(
                    logger,
                    "Failed to delete KILL_SWITCH file during resume",
                    exc,
                    level=logging.WARNING,
                )
        clear_paused_for_human(sd)
        audit.append("L1", "control_center_ui", "system", "resume_kill", "RESUMED", {"via": "control_center_ui"})
        self._send_json(200, {"ok": True, "status": "RESUMED"})
        return True

    if path == "/api/policy/input-gap":
        is_tray = self._has_valid_tray_auth()
        actor = "tray_ui" if is_tray else "control_center_ui"
        try:
            res = update_local_input_gap(sd, body)
        except Exception as exc:
            res = {
                "ok": False,
                "status": "INPUT_GAP_UPDATE_FAILED",
                "detail": str(exc),
            }
        audit.append(
            "L1",
            actor,
            "policy_profile",
            "update_input_gap",
            str(res.get("status") or "UNKNOWN"),
            {
                "ok": bool(res.get("ok")),
                "status": str(res.get("status") or "UNKNOWN"),
                "requestedFields": sorted(body.keys()),
            },
        )
        self._send_json(200 if res.get("ok") else 409, res)
        return True

    if path == "/api/policy/app-rules":
        is_tray = self._has_valid_tray_auth()
        actor = "tray_ui" if is_tray else "control_center_ui"
        try:
            res = update_local_app_rules(sd, body)
        except Exception as exc:
            res = {
                "ok": False,
                "status": "APP_RULES_UPDATE_FAILED",
                "detail": str(exc),
            }
        profile_res = res.get("policyProfile") if isinstance(res.get("policyProfile"), dict) else {}
        ar_res = profile_res.get("appRules") if isinstance(profile_res.get("appRules"), dict) else {}
        audit.append(
            "L2",
            actor,
            "policy_profile",
            "update_app_rules",
            str(res.get("status") or "UNKNOWN"),
            {
                "ok": bool(res.get("ok")),
                "status": str(res.get("status") or "UNKNOWN"),
                "defaultAppAccess": str(ar_res.get("defaultAppAccess") or ""),
                "ruleCount": len(ar_res.get("rules") or []) if isinstance(ar_res.get("rules"), list) else 0,
            },
        )
        self._send_json(200 if res.get("ok") else 409, res)
        return True

    return False
