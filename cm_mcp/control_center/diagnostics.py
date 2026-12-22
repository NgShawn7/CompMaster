"""Read-only skill, app-consent, system and WORM diagnostics for Control Center."""

from __future__ import annotations

from collections import defaultdict
import json
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Tuple

import cm_mcp.control_center as cc
from cm_mcp.logging_utils import get_logger, log_exception

logger = get_logger(__name__)


def collect_skill_studio_state(state_dir: Path) -> Dict[str, Any]:
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    rec = cc.TraceRecorder(sd)
    store = cc.SkillStore(sd)

    active_raw = rec._read_active()
    active_info: Optional[Dict[str, Any]] = None
    if isinstance(active_raw, dict):
        act_steps = active_raw.get("steps") or []
        active_info = {
            "traceId": str(active_raw.get("traceId") or ""),
            "label": str(active_raw.get("label") or ""),
            "explicit": bool(active_raw.get("explicit", False)),
            "stepCount": len(act_steps),
            "targetWindow": active_raw.get("targetWindow") or {},
            "startedAt": float(active_raw.get("startedAt") or 0.0),
            "updatedAt": float(active_raw.get("updatedAt") or 0.0),
            "stepsPreview": cc._summarize_trace_steps(act_steps),
        }

    all_traces = rec.list_traces(include_active=True)
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    trace_summaries: List[Dict[str, Any]] = []
    for tr in all_traces:
        sig = cc.extract_structural_signature(tr)
        groups[sig].append(tr)
        st_list = tr.get("steps") or []
        trace_summaries.append(
            {
                "traceId": str(tr.get("traceId") or ""),
                "label": str(tr.get("label") or ""),
                "explicit": bool(tr.get("explicit", False)),
                "signature": sig,
                "stepCount": len(st_list),
                "targetWindow": tr.get("targetWindow") or {},
                "updatedAt": float(tr.get("updatedAt") or 0.0),
                "stepsPreview": cc._summarize_trace_steps(st_list),
            }
        )
    trace_summaries.sort(key=lambda x: x["updatedAt"], reverse=True)

    candidates: List[Dict[str, Any]] = []
    for sig, grp in sorted(groups.items(), key=lambda kv: len(kv[1]), reverse=True):
        if len(grp) < 2:
            continue
        rep = grp[-1]
        label_slug = "".join(ch if (ch.isalnum() or ch in "_-") else "_" for ch in str(rep.get("label") or "").strip())
        label_slug = label_slug.strip("_-")[:32]
        suggested_id = label_slug if (label_slug and label_slug[0].isalnum()) else f"skill_{sig[:8]}"
        candidates.append(
            {
                "signature": sig,
                "suggestedSkillId": suggested_id,
                "traceCount": len(grp),
                "traceIds": [str(t.get("traceId") or "") for t in grp if t.get("traceId")],
                "stepCount": len(rep.get("steps") or []),
                "targetWindow": rep.get("targetWindow") or {},
                "stepsPreview": cc._summarize_trace_steps(rep.get("steps") or []),
            }
        )

    skills = store.list_skills()
    return {
        "ok": True,
        "tsMs": int(time.time() * 1000),
        "activeTrace": active_info,
        "recordingActive": bool(active_info and active_info.get("explicit")),
        "traces": trace_summaries[:30],
        "candidates": candidates,
        "skills": skills,
    }


def collect_app_consent_state(state_dir: Path, *, use_ipc: Optional[bool] = None) -> Dict[str, Any]:
    sd = Path(state_dir)
    if use_ipc is None:
        use_ipc = cc.lifecycle._ping_daemon(sd, timeout_s=0.25) is not None
    ipc_fn = (
        (lambda s, cmd, payload: cc.cm._try_ipc(s, cmd, payload, timeout_s=0.6))
        if use_ipc
        else None
    )
    raw = cc.app_consent.list_apps_state(sd, ipc_caller=ipc_fn)
    if not isinstance(raw, dict):
        raw = {}
    app_rules = raw.get("appRules")
    grants = raw.get("grants")
    pending = raw.get("pending")
    return {
        "ok": bool(raw.get("ok", False)),
        "status": str(raw.get("status") or "UNKNOWN"),
        "consentTampered": bool(raw.get("consentTampered")),
        "appRules": app_rules if isinstance(app_rules, dict) else {},
        "grants": grants if isinstance(grants, list) else [],
        "pending": pending if isinstance(pending, list) else [],
        "systemLocked": bool(cc.get_system_profile_path().exists()),
    }


def _collect_pip_diagnostics(state_dir: Path) -> Dict[str, Any]:
    path = Path(state_dir) / "pip_session.json"
    empty = {"active": False, "mode": None, "allowedWindowCount": 0}
    if not path.exists():
        return empty
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        log_exception(logger, "Failed to read PiP session diagnostics", exc)
        return dict(empty)
    if not isinstance(data, dict):
        return dict(empty)
    allowed = data.get("allowedWindows")
    return {
        "active": bool(data.get("active", False)),
        "mode": str(data.get("mode") or "") or None,
        "allowedWindowCount": len(allowed) if isinstance(allowed, list) else 0,
    }


def _collect_worm_status(state_dir: Path) -> Dict[str, Any]:
    try:
        db_path = Path(state_dir) / "audit_worm.sqlite"
        if not db_path.exists():
            return {"ok": True, "count": 0}
        res = cc.WormAuditLog(state_dir).verify_chain()
        if not isinstance(res, dict):
            return {"ok": False, "count": 0}
        try:
            count = int(res.get("entries") or 0)
        except (TypeError, ValueError):
            count = 0
        out: Dict[str, Any] = {"ok": bool(res.get("ok")), "count": count}
        if not out["ok"] and res.get("error"):
            out["error"] = str(res.get("error"))
        return out
    except Exception as exc:  # noqa: BLE001 - diagnostics must not crash the UI
        return {"ok": False, "count": 0, "error": str(exc)}


def _sanitize_doctor_summary(raw: Any) -> Dict[str, Any]:
    data = raw if isinstance(raw, dict) else {}
    bins = data.get("binaries") if isinstance(data.get("binaries"), dict) else {}
    chrome = data.get("chromeNativeHost") if isinstance(data.get("chromeNativeHost"), dict) else {}
    grounding = data.get("groundingVlm") if isinstance(data.get("groundingVlm"), dict) else {}
    raw_clients = data.get("clients")
    if isinstance(raw_clients, dict):
        clients_raw = raw_clients
    elif isinstance(raw_clients, list):
        clients_raw = {
            str(item.get("name")): item
            for item in raw_clients
            if isinstance(item, dict) and item.get("name")
        }
    else:
        clients_raw = {}
    merged_names = sorted({*clients_raw.keys(), *cc.ALL_CLIENT_NAMES})
    clients: List[Dict[str, Any]] = []
    for name in merged_names:
        info = clients_raw.get(name) if isinstance(clients_raw.get(name), dict) else {}
        meta = cc.CLIENT_DISPLAY_META.get(name, {})
        detected_raw = info.get("detected")
        detected = detected_raw if isinstance(detected_raw, bool) else bool(info.get("configExists"))
        configured_raw = info.get("configured")
        configured = configured_raw if isinstance(configured_raw, bool) else False
        skill_sync_info = info.get("skillSync") if isinstance(info.get("skillSync"), dict) else {}
        if skill_sync_info:
            skill_supported = bool(skill_sync_info.get("supported", False))
            skill_status = str(skill_sync_info.get("status") or "unsupported")
        elif "skillSupported" in info or "skillStatus" in info:
            skill_supported = bool(info.get("skillSupported", False))
            skill_status = str(info.get("skillStatus") or "unsupported")
        else:
            skill_supported = False
            skill_status = "unsupported"
        clients.append(
            {
                "name": str(name),
                "displayName": str(info.get("displayName") or meta.get("displayName") or name),
                "format": str(info.get("format") or meta.get("format") or "json"),
                "category": str(info.get("category") or meta.get("category") or "cli"),
                "detected": detected,
                "configured": configured,
                "configExists": bool(info.get("configExists")),
                "skillSupported": skill_supported,
                "skillStatus": skill_status,
            }
        )
    return {
        "ok": bool(data.get("ok")),
        "binaries": {
            "cmEngineExists": bool(bins.get("cmEngineExists")),
            "cmGuardExists": bool(bins.get("cmGuardExists")),
            "cmTrayExists": bool(bins.get("cmTrayExists")),
        },
        "daemonRunning": bool(data.get("daemonRunning")),
        "killSwitchActive": bool(data.get("killSwitchActive")),
        "chromeNativeHost": {
            "supported": bool(chrome.get("supported", False)),
            "registered": bool(chrome.get("registered", False)),
            "manifestExists": bool(chrome.get("manifestExists", False)),
        },
        "groundingVlm": {
            "configured": bool(grounding.get("configured", False)),
            "model": grounding.get("model"),
            "endpointHost": grounding.get("endpointHost"),
            "loopbackOnly": bool(grounding.get("loopbackOnly", True)),
            "allowRemote": bool(grounding.get("allowRemote", False)),
        },
        "clients": clients,
    }


def _summarize_skill_status(doctor_summary: Dict[str, Any]) -> Tuple[bool, str]:
    clients = doctor_summary.get("clients")
    if not isinstance(clients, list):
        return False, "unsupported"
    supported = [
        c for c in clients
        if isinstance(c, dict) and bool(c.get("skillSupported"))
    ]
    if not supported:
        return False, "unsupported"
    preferred = next((c for c in supported if c.get("configured")), None) or supported[0]
    return True, str(preferred.get("skillStatus") or "unsupported")


def _summarize_binary_integrity(raw: Any) -> Dict[str, Any]:
    data = raw if isinstance(raw, dict) else {}
    low = data.get("lowIntegrityBinaries")
    low_list = [str(p) for p in low] if isinstance(low, list) else []
    return {
        "supported": bool(data.get("supported", False)),
        "ok": bool(data.get("ok", True)),
        "lowIntegrityBinaries": low_list,
        "remediation": str(data.get("remediation") or ""),
    }


def collect_system_diagnostics(state_dir: Path) -> Dict[str, Any]:
    """Read-only system diagnostics with no secrets, tokens or private keys exposed."""
    sd = Path(state_dir)
    try:
        autostart_info = cc.get_autostart_status(cc.ROOT_DIR)
    except Exception as exc:  # noqa: BLE001 - diagnostics must not crash the UI
        autostart_info = {
            "ok": False,
            "supported": False,
            "enabled": False,
            "command": None,
            "detail": str(exc),
        }
    try:
        doctor_raw = cc.run_doctor()
    except Exception:  # noqa: BLE001 - diagnostics must not crash the UI
        doctor_raw = {}
    doctor_summary = _sanitize_doctor_summary(doctor_raw)
    skill_supported, skill_status = _summarize_skill_status(doctor_summary)
    return {
        "ok": True,
        "version": cc.__version__,
        "tsMs": int(time.time() * 1000),
        "stateDir": str(sd),
        "systemLocked": bool(cc.get_system_profile_path().exists()),
        "autostart": autostart_info,
        "doctor": doctor_summary,
        "skillSupported": skill_supported,
        "skillStatus": skill_status,
        "binaryIntegrity": _summarize_binary_integrity(
            doctor_raw.get("binaryIntegrity") if isinstance(doctor_raw, dict) else None
        ),
        "pip": _collect_pip_diagnostics(sd),
        "wormStatus": _collect_worm_status(sd),
        "uiSettings": cc._ui_settings_payload(sd),
        "updates": cc._safe_update_status(sd),
    }
