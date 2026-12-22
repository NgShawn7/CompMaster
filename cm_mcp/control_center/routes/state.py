"""GET routes for the state domain of the Control Center HTTP API."""
from __future__ import annotations
from typing import Any, Dict
import cm_mcp.control_center as cc


def handle_get(self, path: str, parsed_url: Any) -> bool:
    sd = self.ctx.sd
    # Late-bound aliases through cm_mcp.control_center keep monkeypatch hooks working.
    WormAuditLog = cc.WormAuditLog
    __version__ = cc.__version__
    collect_control_center_state = cc.collect_control_center_state
    json = cc.json
    os = cc.os
    summarize_metrics = cc.summarize_metrics
    time = cc.time

    if path == "/api/health":
        self._send_json(200, {"ok": True, "version": __version__, "pid": os.getpid(), "stateDir": str(sd)})
        return True

    if path == "/api/state":
        if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
            self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
            return True
        self._send_json(200, collect_control_center_state(sd))
        return True

    if path == "/api/audit/export":
        if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
            self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
            return True
        try:
            audit_rows = WormAuditLog(sd).list_recent(limit=500)
        except Exception:
            audit_rows = []
        try:
            metrics_summary = summarize_metrics(sd, limit=80)
            telemetry = {
                "totalCalls": int(metrics_summary.get("totalCalls") or 0),
                "totalInputTokens": int(metrics_summary.get("totalInputTokens") or 0),
                "totalOutputTokens": int(metrics_summary.get("totalOutputTokens") or 0),
                "totalImageTokens": int(metrics_summary.get("totalImageTokens") or 0),
                "totalTokens": int(metrics_summary.get("totalTokens") or 0),
                "totalSavedTokensEst": int(metrics_summary.get("totalSavedTokensEst") or 0),
                "savingsPct": float(metrics_summary.get("savingsPct") or 0.0),
                "byTool": metrics_summary.get("byTool") or {},
            }
        except Exception:
            telemetry = {}
        export_payload = {
            "ok": True,
            "version": __version__,
            "exportedAt": time.time(),
            "stateDir": str(sd),
            "audit": audit_rows,
            "telemetry": telemetry,
        }
        raw = (json.dumps(export_payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="compmaster-audit.json"')
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)
        return True

    return False

def handle_post(self, path: str, body: Dict[str, Any], audit: Any) -> bool:
    sd = self.ctx.sd
    # Late-bound aliases through cm_mcp.control_center keep monkeypatch hooks working.
    reset_metrics = cc.reset_metrics

    if path == "/api/metrics/reset":
        res = reset_metrics(sd)
        audit.append("L1", "control_center_ui", "metrics", "reset", "METRICS_RESET", {})
        self._send_json(200, res)
        return True

    return False
