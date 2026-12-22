"""HTTP routes for the clients domain of the Control Center HTTP API."""
from __future__ import annotations
from typing import Any, Dict
import cm_mcp.control_center as cc


def handle_post(self, path: str, body: Dict[str, Any], audit: Any) -> bool:
    # Late-bound aliases through cm_mcp.control_center keep monkeypatch hooks working.
    ALL_CLIENT_NAMES = cc.ALL_CLIENT_NAMES
    _sanitize_doctor_summary = cc._sanitize_doctor_summary
    install_clients = cc.install_clients
    run_doctor = cc.run_doctor
    sync_skills = cc.sync_skills
    uninstall_clients = cc.uninstall_clients

    if path == "/api/clients/sync-skills":
        raw_client = body.get("client")
        client_arg: Any = "configured"
        if raw_client is not None and str(raw_client).strip() != "":
            client = str(raw_client).strip().lower()
            if client not in ALL_CLIENT_NAMES:
                self._send_json(
                    400,
                    {
                        "ok": False,
                        "error": "INVALID_CLIENT",
                        "status": "INVALID_CLIENT",
                        "detail": f"Unknown client '{client}'.",
                        "supportedClients": list(ALL_CLIENT_NAMES),
                    },
                )
                return True
            client_arg = [client]
        is_tray = self._has_valid_tray_auth()
        actor = "tray_ui" if is_tray else "control_center_ui"
        try:
            sync_res = sync_skills(client_arg)
            if not isinstance(sync_res, dict):
                sync_res = {"ok": False, "status": "INVALID_RESULT"}
        except Exception as exc:
            sync_res = {
                "ok": False,
                "status": "SKILL_SYNC_FAILED",
                "detail": str(exc)[:240],
            }
        ok = bool(sync_res.get("ok", False))
        target = "configured" if client_arg == "configured" else ",".join(client_arg)
        audit.append(
            "L1",
            actor,
            target,
            "sync_mcp_skills",
            "SYNCED" if ok else str(sync_res.get("status") or "FAILED"),
            {"ok": ok},
        )
        try:
            refreshed = _sanitize_doctor_summary(run_doctor()).get("clients", [])
        except Exception:
            refreshed = []
        self._send_json(
            200 if ok else 500,
            {"ok": ok, "sync": sync_res, "clients": refreshed},
        )
        return True

    if path in {"/api/clients/install", "/api/clients/uninstall"}:
        client = str(body.get("client") or "").strip().lower()
        if client not in ALL_CLIENT_NAMES:
            self._send_json(
                400,
                {
                    "ok": False,
                    "error": "INVALID_CLIENT",
                    "status": "INVALID_CLIENT",
                    "detail": f"Unknown client '{client}'.",
                    "supportedClients": list(ALL_CLIENT_NAMES),
                },
            )
            return True
        is_tray = self._has_valid_tray_auth()
        actor = "tray_ui" if is_tray else "control_center_ui"
        is_install = path == "/api/clients/install"
        action = "install_mcp_client" if is_install else "uninstall_mcp_client"
        try:
            if is_install:
                if "syncSkill" in body:
                    res = install_clients(
                        [client], sync_skill=bool(body.get("syncSkill", True))
                    )
                else:
                    res = install_clients([client])
            else:
                if "removeSkill" in body:
                    res = uninstall_clients(
                        [client], remove_skill=bool(body.get("removeSkill", True))
                    )
                else:
                    res = uninstall_clients([client])
            if not isinstance(res, dict):
                res = {"ok": False, "status": "INVALID_RESULT"}
        except Exception as exc:
            res = {"ok": False, "status": "CLIENT_UPDATE_FAILED", "detail": str(exc)[:240]}
        ok = bool(res.get("ok", False))
        client_info = {}
        if isinstance(res.get("clients"), dict):
            maybe = res["clients"].get(client)
            if isinstance(maybe, dict):
                client_info = maybe
        audit_status = str(
            client_info.get("status")
            or ("OK" if ok else str(res.get("status") or "FAILED"))
        )
        audit.append("L2", actor, client, action, audit_status, {"ok": ok})
        try:
            refreshed = _sanitize_doctor_summary(run_doctor()).get("clients", [])
        except Exception:
            refreshed = []
        status_word = (
            ("INSTALLED" if ok else "INSTALL_FAILED")
            if is_install
            else ("UNINSTALLED" if ok else "UNINSTALL_FAILED")
        )
        self._send_json(
            200 if ok else 500,
            {
                "ok": ok,
                "status": status_word,
                "client": client,
                "result": res,
                "clients": refreshed,
            },
        )
        return True

    return False
