"""Control Center dashboard state aggregation helpers."""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any, Dict, List

import cm_mcp.control_center as cc
from cm_mcp.logging_utils import get_logger, log_exception

logger = get_logger(__name__)


def _build_unified_log(metrics: Dict[str, Any], audit_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []

    for ev in metrics.get("recentEvents") or []:
        ts_ms = int(ev.get("tsMs") or 0)
        items.append(
            {
                "tsMs": ts_ms,
                "kind": "tool",
                "level": "",
                "source": str(ev.get("source") or "mcp"),
                "tool": str(ev.get("tool") or ""),
                "target": "",
                "status": str(ev.get("status") or ("OK" if ev.get("ok") else "ERROR")),
                "ok": bool(ev.get("ok", True)),
                "elapsedMs": float(ev.get("elapsedMs") or 0.0),
                "totalTokens": int(ev.get("totalTokens") or 0),
                "savedTokensEst": int(ev.get("savedTokensEst") or 0),
                "imageTokens": int(ev.get("imageTokens") or 0),
                "detail": "",
            }
        )

    for row in audit_rows or []:
        ts_ms = int(round(float(row.get("ts") or 0.0) * 1000))
        lvl = str(row.get("level") or "L0")
        status = str(row.get("status") or "OK")
        is_blocked = any(k in status.upper() for k in ("DENIED", "HALTED", "KILLED", "LOCKED", "ERROR", "VIOLATION"))
        det = row.get("details")
        det_str = json.dumps(det, ensure_ascii=False) if isinstance(det, dict) and det else ""
        if len(det_str) > 120:
            det_str = det_str[:117] + "..."
        items.append(
            {
                "tsMs": ts_ms,
                "kind": "policy",
                "level": lvl,
                "source": str(row.get("actor") or "audit"),
                "tool": str(row.get("action") or ""),
                "target": str(row.get("target") or ""),
                "status": status,
                "ok": not is_blocked,
                "elapsedMs": 0.0,
                "totalTokens": 0,
                "savedTokensEst": 0,
                "imageTokens": 0,
                "detail": det_str,
            }
        )

    items.sort(key=lambda x: x["tsMs"], reverse=True)
    return items[:120]


def _summarize_trace_steps(steps: List[Dict[str, Any]], limit: int = 8) -> List[str]:
    out: List[str] = []
    for st in (steps or [])[:limit]:
        loc = st.get("locator") or {}
        target = str(loc.get("name") or loc.get("automationId") or loc.get("controlType") or "target")
        act = str(st.get("action") or "invoke")
        val = st.get("val")
        if val is not None and val != "":
            out.append(f"{act}({target}={str(val)[:28]})")
        else:
            out.append(f"{act}({target})")
    if len(steps or []) > limit:
        out.append(f"+{len(steps) - limit} bước")
    return out


def collect_control_center_state(state_dir: Path) -> Dict[str, Any]:
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    ping_res = cc.lifecycle._ping_daemon(sd, timeout_s=0.35)
    profile = cc.load_policy_profile(sd)
    try:
        autostart_enabled = bool(cc.get_autostart_status(cc.ROOT_DIR).get("enabled"))
    except Exception:  # noqa: BLE001 - state collection must stay available
        autostart_enabled = False
    kf = sd / "KILL_SWITCH"
    kill_info: Any = None
    if kf.exists():
        raw_k = kf.read_text(encoding="utf-8-sig").strip()
        try:
            kill_info = json.loads(raw_k)
        except Exception:  # noqa: BLE001 - legacy/non-JSON kill switch marker
            kill_info = {"source": "legacy", "raw": raw_k}

    guard_pid_f = sd / "guard.pid"
    legacy_guard_pid_f = sd / "watchdog.pid"
    dm_pid_f = sd / "daemon.pid"
    guard_pid = None
    dm_pid = None
    try:
        if guard_pid_f.exists():
            guard_pid = int(guard_pid_f.read_text(encoding="utf-8-sig").strip())
        elif legacy_guard_pid_f.exists():
            guard_pid = int(legacy_guard_pid_f.read_text(encoding="utf-8-sig").strip())
    except (OSError, ValueError) as exc:
        log_exception(logger, "Failed to read guard pid file", exc)
    try:
        if dm_pid_f.exists():
            dm_pid = int(dm_pid_f.read_text(encoding="utf-8-sig").strip())
    except (OSError, ValueError) as exc:
        log_exception(logger, "Failed to read daemon pid file", exc)

    live_leases = cc.lifecycle.list_live_client_leases(sd, prune_dead=True)
    metrics = cc.summarize_metrics(sd, limit=80)
    try:
        audit_recent = cc.WormAuditLog(sd).list_recent(limit=60)
    except Exception:  # noqa: BLE001 - audit diagnostics are best effort
        audit_recent = []

    try:
        st_studio = cc.collect_skill_studio_state(sd)
        skill_summary = {
            "recordingActive": bool(st_studio.get("recordingActive")),
            "activeTraceLabel": str((st_studio.get("activeTrace") or {}).get("label") or ""),
            "activeTraceSteps": int((st_studio.get("activeTrace") or {}).get("stepCount") or 0),
            "readyCandidatesCount": len(st_studio.get("candidates") or []),
            "skillCount": len(st_studio.get("skills") or []),
        }
    except Exception:  # noqa: BLE001 - skill diagnostics are best effort
        skill_summary = {
            "recordingActive": False,
            "activeTraceLabel": "",
            "activeTraceSteps": 0,
            "readyCandidatesCount": 0,
            "skillCount": 0,
        }

    try:
        apps_state = cc.collect_app_consent_state(sd, use_ipc=ping_res is not None)
        app_rules = apps_state.get("appRules") if isinstance(apps_state.get("appRules"), dict) else {}
        grants_list = apps_state.get("grants") if isinstance(apps_state.get("grants"), list) else []
        pending_list = apps_state.get("pending") if isinstance(apps_state.get("pending"), list) else []
        app_consent_summary = {
            "defaultAppAccess": str((app_rules or {}).get("defaultAppAccess") or "allow"),
            "pendingCount": len(pending_list),
            "activeGrantsCount": len(grants_list),
            "consentTampered": bool(apps_state.get("consentTampered")),
            "pendingRequestIds": [
                str(p.get("requestId") or "")
                for p in pending_list
                if isinstance(p, dict) and p.get("requestId")
            ],
            "systemLocked": bool(cc.get_system_profile_path().exists()),
        }
    except Exception:  # noqa: BLE001 - app consent diagnostics are best effort
        app_consent_summary = {
            "defaultAppAccess": str(((profile or {}).get("appRules") or {}).get("defaultAppAccess") or "allow"),
            "pendingCount": 0,
            "activeGrantsCount": 0,
            "consentTampered": False,
            "pendingRequestIds": [],
            "systemLocked": bool(cc.get_system_profile_path().exists()),
        }

    return {
        "ok": True,
        "version": cc.__version__,
        "tsMs": int(time.time() * 1000),
        "stateDir": str(sd),
        "daemonRunning": ping_res is not None,
        "daemonInfo": ping_res,
        "guardPid": guard_pid,
        "daemonPid": dm_pid,
        "activeClients": len(live_leases),
        "clients": live_leases,
        "policyProfile": profile,
        "killSwitchActive": kf.exists(),
        "killSwitch": kill_info,
        "pausedForHuman": cc.get_paused_for_human(sd),
        "metrics": metrics,
        "auditRecent": audit_recent,
        "unifiedLog": _build_unified_log(metrics, audit_recent),
        "skillSummary": skill_summary,
        "appConsentSummary": app_consent_summary,
        "autostartEnabled": autostart_enabled,
        "uiSettings": cc._ui_settings_payload(sd),
        "updates": cc._safe_update_status(sd),
    }
