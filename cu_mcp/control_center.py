"""Single-Page Live Local Control Center web app & localhost API (`cu_mcp.control_center`)."""

from __future__ import annotations

from collections import defaultdict
import hmac
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse
import urllib.request

from cu_mcp import __version__, lifecycle
from cu_mcp.autostart import get_autostart_status, set_autostart
from cu_mcp.paths import ROOT_DIR, ensure_sys_paths
from cu_mcp.setup_clients import run_doctor
from cu_mcp.transports.http_local import is_allowed_origin

ensure_sys_paths()

from audit_worm import WormAuditLog  # noqa: E402
from daemon.skill_compiler import (  # noqa: E402
    SkillCompilationError,
    SkillStore,
    SkillTamperedError,
    TraceRecorder,
    compile_skill_from_traces,
    export_skill_pack,
    extract_structural_signature,
    import_skill_pack,
    inspect_skill_pack,
    mine_compilable_skills,
    validate_skill_id,
)
from daemon.tier1_browser.human_takeover import clear_paused_for_human, get_paused_for_human  # noqa: E402
from policy_profile import (  # noqa: E402
    get_system_profile_path,
    load_policy_profile,
    update_local_app_rules,
    update_local_input_gap,
    write_local_policy_profile,
)
from token_telemetry import reset_metrics, summarize_metrics  # noqa: E402
import app_consent  # noqa: E402
import cu  # noqa: E402

DEFAULT_CONTROL_CENTER_PORT = 38452
CONTROL_CENTER_INFO_FILE = "control_center.json"
_MAX_BODY_BYTES = 256 * 1024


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


def collect_skill_studio_state(state_dir: Path) -> Dict[str, Any]:
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    rec = TraceRecorder(sd)
    store = SkillStore(sd)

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
            "stepsPreview": _summarize_trace_steps(act_steps),
        }

    all_traces = rec.list_traces(include_active=True)
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    trace_summaries: List[Dict[str, Any]] = []
    for tr in all_traces:
        sig = extract_structural_signature(tr)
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
                "stepsPreview": _summarize_trace_steps(st_list),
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
                "stepsPreview": _summarize_trace_steps(rep.get("steps") or []),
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


def collect_app_consent_state(state_dir: Path) -> Dict[str, Any]:
    sd = Path(state_dir)
    raw = app_consent.list_apps_state(sd, ipc_caller=cu._try_ipc)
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
        "systemLocked": bool(get_system_profile_path().exists()),
    }


def _collect_pip_diagnostics(state_dir: Path) -> Dict[str, Any]:
    path = Path(state_dir) / "pip_session.json"
    empty = {"active": False, "mode": None, "allowedWindowCount": 0}
    if not path.exists():
        return empty
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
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
        res = WormAuditLog(state_dir).verify_chain()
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
    except Exception as exc:
        return {"ok": False, "count": 0, "error": str(exc)}


def _sanitize_doctor_summary(raw: Any) -> Dict[str, Any]:
    data = raw if isinstance(raw, dict) else {}
    bins = data.get("binaries") if isinstance(data.get("binaries"), dict) else {}
    chrome = data.get("chromeNativeHost") if isinstance(data.get("chromeNativeHost"), dict) else {}
    grounding = data.get("groundingVlm") if isinstance(data.get("groundingVlm"), dict) else {}
    clients_raw = data.get("clients") if isinstance(data.get("clients"), dict) else {}
    clients = [
        {"name": str(name), "configExists": bool(info.get("configExists"))}
        for name, info in sorted(clients_raw.items())
        if isinstance(info, dict)
    ]
    return {
        "ok": bool(data.get("ok")),
        "binaries": {
            "cuEngineExists": bool(bins.get("cuEngineExists")),
            "cuWatchdogExists": bool(bins.get("cuWatchdogExists")),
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


def collect_system_diagnostics(state_dir: Path) -> Dict[str, Any]:
    """Read-only system diagnostics with no secrets, tokens or private keys exposed."""
    sd = Path(state_dir)
    try:
        autostart_info = get_autostart_status(ROOT_DIR)
    except Exception as exc:
        autostart_info = {
            "ok": False,
            "supported": False,
            "enabled": False,
            "command": None,
            "detail": str(exc),
        }
    try:
        doctor_raw = run_doctor()
    except Exception:
        doctor_raw = {}
    return {
        "ok": True,
        "version": __version__,
        "tsMs": int(time.time() * 1000),
        "stateDir": str(sd),
        "systemLocked": bool(get_system_profile_path().exists()),
        "autostart": autostart_info,
        "doctor": _sanitize_doctor_summary(doctor_raw),
        "pip": _collect_pip_diagnostics(sd),
        "wormStatus": _collect_worm_status(sd),
    }


def collect_control_center_state(state_dir: Path) -> Dict[str, Any]:
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    ping_res = lifecycle._ping_daemon(sd, timeout_s=0.35)
    profile = load_policy_profile(sd)
    try:
        autostart_enabled = bool(get_autostart_status(ROOT_DIR).get("enabled"))
    except Exception:
        autostart_enabled = False
    kf = sd / "KILL_SWITCH"
    kill_info: Any = None
    if kf.exists():
        raw_k = kf.read_text(encoding="utf-8-sig").strip()
        try:
            kill_info = json.loads(raw_k)
        except Exception:
            kill_info = {"source": "legacy", "raw": raw_k}

    wd_pid_f = sd / "watchdog.pid"
    dm_pid_f = sd / "daemon.pid"
    wd_pid = None
    dm_pid = None
    try:
        if wd_pid_f.exists():
            wd_pid = int(wd_pid_f.read_text(encoding="utf-8-sig").strip())
    except Exception:
        pass
    try:
        if dm_pid_f.exists():
            dm_pid = int(dm_pid_f.read_text(encoding="utf-8-sig").strip())
    except Exception:
        pass

    live_leases = lifecycle.list_live_client_leases(sd, prune_dead=True)
    metrics = summarize_metrics(sd, limit=80)
    try:
        audit_recent = WormAuditLog(sd).list_recent(limit=60)
    except Exception:
        audit_recent = []

    try:
        st_studio = collect_skill_studio_state(sd)
        skill_summary = {
            "recordingActive": bool(st_studio.get("recordingActive")),
            "activeTraceLabel": str((st_studio.get("activeTrace") or {}).get("label") or ""),
            "activeTraceSteps": int((st_studio.get("activeTrace") or {}).get("stepCount") or 0),
            "readyCandidatesCount": len(st_studio.get("candidates") or []),
            "skillCount": len(st_studio.get("skills") or []),
        }
    except Exception:
        skill_summary = {
            "recordingActive": False,
            "activeTraceLabel": "",
            "activeTraceSteps": 0,
            "readyCandidatesCount": 0,
            "skillCount": 0,
        }

    try:
        apps_state = collect_app_consent_state(sd)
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
            "systemLocked": bool(get_system_profile_path().exists()),
        }
    except Exception:
        app_consent_summary = {
            "defaultAppAccess": str(((profile or {}).get("appRules") or {}).get("defaultAppAccess") or "allow"),
            "pendingCount": 0,
            "activeGrantsCount": 0,
            "consentTampered": False,
            "pendingRequestIds": [],
            "systemLocked": bool(get_system_profile_path().exists()),
        }

    return {
        "ok": True,
        "version": __version__,
        "tsMs": int(time.time() * 1000),
        "stateDir": str(sd),
        "daemonRunning": ping_res is not None,
        "daemonInfo": ping_res,
        "watchdogPid": wd_pid,
        "daemonPid": dm_pid,
        "activeClients": len(live_leases),
        "clients": live_leases,
        "policyProfile": profile,
        "killSwitchActive": kf.exists(),
        "killSwitch": kill_info,
        "pausedForHuman": get_paused_for_human(sd),
        "metrics": metrics,
        "auditRecent": audit_recent,
        "unifiedLog": _build_unified_log(metrics, audit_recent),
        "skillSummary": skill_summary,
        "appConsentSummary": app_consent_summary,
        "autostartEnabled": autostart_enabled,
    }


def _render_control_center_html(csrf_token: str) -> str:
    return r"""<!DOCTYPE html>
<html lang="vi" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CompMaster — Bảng điều khiển cục bộ</title>
<script>
(function () {
  try {
    var t = localStorage.getItem('cu_cc_theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (e) {}
})();
</script>
<style>
  :root, [data-theme="dark"] {
    --bg:#09090b; --surface:#111113; --elevated:#18181b; --border:#27272a; --border-subtle:#1f1f23;
    --text:#fafafa; --text-secondary:#a1a1aa; --muted:#71717a; --accent:#fafafa; --accent-fg:#09090b;
    --ok:#10b981; --ok-soft:rgba(16,185,129,0.14); --ok-fg:#34d399;
    --warn:#f59e0b; --warn-soft:rgba(245,158,11,0.14); --warn-fg:#fbbf24;
    --danger:#f43f5e; --danger-soft:rgba(244,63,94,0.14); --danger-fg:#fb7185;
    --hover:#1c1c20; --overlay:rgba(0,0,0,0.64); --shadow:0 12px 32px rgba(0,0,0,0.4);
    --font:"Inter", "Segoe UI Variable", system-ui, -apple-system, sans-serif;
    --mono:"JetBrains Mono", "Cascadia Mono", Consolas, monospace;
  }
  [data-theme="light"] {
    --bg:#fafafa; --surface:#ffffff; --elevated:#f4f4f5; --border:#e4e4e7; --border-subtle:#f1f1f4;
    --text:#09090b; --text-secondary:#52525b; --muted:#71717a; --accent:#18181b; --accent-fg:#fafafa;
    --ok:#10b981; --ok-soft:rgba(16,185,129,0.12); --ok-fg:#047857;
    --warn:#f59e0b; --warn-soft:rgba(245,158,11,0.14); --warn-fg:#b45309;
    --danger:#f43f5e; --danger-soft:rgba(244,63,94,0.10); --danger-fg:#be123c;
    --hover:#f4f4f5; --overlay:rgba(9,9,11,0.40); --shadow:0 12px 32px rgba(9,9,11,0.10);
    --font:"Inter", "Segoe UI Variable", system-ui, -apple-system, sans-serif;
    --mono:"JetBrains Mono", "Cascadia Mono", Consolas, monospace;
  }
  * { box-sizing:border-box; }
  html, body { height:100%; }
  body {
    margin:0; background:var(--bg); color:var(--text); font-family:var(--font); font-size:13px; line-height:1.5;
    -webkit-font-smoothing:antialiased;
  }
  h1, h2, h3 { letter-spacing:-0.02em; }
  button, input, select, textarea { font-family:inherit; }
  :focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
  .ico { width:16px; height:16px; flex:none; display:inline-block; vertical-align:middle; }
  .mono { font-family:var(--mono); font-variant-numeric:tabular-nums; }
  .break { word-break:break-all; }
  .muted-text { color:var(--muted); font-size:12px; }
  .mt-12 { margin-top:12px; }
  .mb-16 { margin-bottom:16px; }

  .sidebar {
    position:fixed; top:0; left:0; bottom:0; width:236px; z-index:40; display:flex; flex-direction:column;
    background:var(--surface); border-right:1px solid var(--border);
    transition:transform 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .sidebar-head {
    height:56px; padding:0 16px; display:flex; align-items:center; justify-content:space-between;
    border-bottom:1px solid var(--border-subtle); flex:none;
  }
  .brand { display:flex; align-items:center; gap:12px; min-width:0; }
  .brand-mark { display:flex; align-items:center; justify-content:center; color:var(--text); flex:none; }
  .brand-name { font-size:14px; font-weight:600; letter-spacing:-0.02em; line-height:1.2; }
  .brand-sub { font-size:11px; color:var(--muted); margin-top:4px; line-height:1.2; }
  .nav { padding:12px 8px; display:flex; flex-direction:column; gap:4px; flex:1; overflow-y:auto; }
  .nav-item {
    display:flex; align-items:center; gap:12px; width:100%; padding:8px 12px; border-radius:8px;
    border:none; background:transparent; color:var(--text-secondary); font-size:13px; font-weight:500;
    cursor:pointer; text-align:left; transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .nav-item:hover { background:var(--hover); color:var(--text); }
  .nav-item.active { background:var(--elevated); color:var(--text); }
  .nav-ico { width:16px; height:16px; flex:none; }
  .nav-label { flex:1; min-width:0; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .nav-badge {
    display:none; align-items:center; justify-content:center; min-width:20px; height:20px; padding:0 4px;
    box-sizing:border-box;
    border-radius:999px; font-size:11px; font-weight:600; background:var(--elevated); color:var(--text-secondary);
    border:1px solid var(--border); font-variant-numeric:tabular-nums;
  }
  .nav-badge.show { display:inline-flex; }
  .nav-badge.alert { background:var(--warn-soft); color:var(--warn-fg); border-color:rgba(245,158,11,0.3); }
  .nav-rec-dot {
    display:none; width:8px; height:8px; border-radius:50%; background:var(--danger); flex:none;
    animation:pulse 1.4s ease-in-out infinite;
  }
  .nav-rec-dot.show { display:inline-block; }
  .sidebar-foot {
    padding:12px 16px; border-top:1px solid var(--border-subtle); display:flex; flex-direction:column; gap:8px; flex:none;
    font-size:11px; color:var(--muted);
  }
  .foot-row { display:flex; align-items:center; gap:8px; min-width:0; }
  .foot-dot { width:8px; height:8px; border-radius:50%; background:var(--muted); flex:none; }
  .foot-dot.ok { background:var(--ok); }
  .foot-dot.warn { background:var(--warn); }
  .foot-dot.off { background:var(--border); }
  .foot-val { margin-left:auto; color:var(--text-secondary); font-family:var(--mono); font-size:11px; white-space:nowrap; }
  .foot-version { padding-top:4px; border-top:1px solid var(--border-subtle); display:flex; justify-content:space-between; gap:8px; }
  .icon-btn {
    display:inline-flex; align-items:center; justify-content:center; width:32px; height:32px; padding:0; flex:none;
    border:1px solid var(--border); border-radius:8px; background:var(--surface); color:var(--text-secondary);
    cursor:pointer; transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .icon-btn:hover { background:var(--hover); color:var(--text); }
  .mobile-only { display:none; }

  .scrim {
    display:none; position:fixed; inset:0; background:var(--overlay); z-index:35;
  }
  .scrim.open { display:block; }
  .main { margin-left:236px; min-width:0; min-height:100vh; }
  .topbar {
    position:sticky; top:0; z-index:30; height:56px; padding:0 24px; display:flex; align-items:center;
    justify-content:space-between; gap:16px; background:var(--bg); border-bottom:1px solid var(--border);
  }
  .topbar-left { display:flex; align-items:center; gap:12px; min-width:0; }
  .view-title { font-size:14px; font-weight:600; letter-spacing:-0.02em; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .topbar-right { display:flex; align-items:center; gap:8px; flex:none; }
  .seg {
    display:inline-flex; align-items:center; gap:4px; padding:4px; border:1px solid var(--border);
    border-radius:8px; background:var(--surface);
  }
  .seg button {
    display:inline-flex; align-items:center; justify-content:center; height:28px; padding:0 12px; border:none;
    border-radius:6px; background:transparent; color:var(--text-secondary); font-size:12px; font-weight:500;
    cursor:pointer; white-space:nowrap; transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .seg button:hover { color:var(--text); }
  .seg button.active { background:var(--accent); color:var(--accent-fg); }
  .countdown {
    display:none; align-items:center; height:32px; padding:0 12px; border-radius:999px; font-size:12px;
    color:var(--danger-fg); background:var(--danger-soft); border:1px solid rgba(244,63,94,0.25);
    font-family:var(--mono); font-variant-numeric:tabular-nums; white-space:nowrap;
  }
  .countdown.show { display:inline-flex; }
  .btn {
    display:inline-flex; align-items:center; justify-content:center; gap:8px; height:32px; padding:0 12px;
    border-radius:8px; border:1px solid var(--border); background:var(--surface); color:var(--text);
    font-size:12px; font-weight:500; white-space:nowrap; cursor:pointer;
    transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .btn:hover { background:var(--hover); }
  .btn:disabled { opacity:0.45; cursor:not-allowed; }
  .btn:disabled:hover { background:var(--surface); }
  .btn-primary { background:var(--accent); color:var(--accent-fg); border-color:transparent; }
  .btn-primary:hover { background:var(--accent); opacity:0.9; }
  .btn-primary:disabled:hover { background:var(--accent); }
  .btn-danger { background:var(--danger); color:#ffffff; border-color:transparent; }
  .btn-danger:hover { background:var(--danger); opacity:0.9; }
  .btn-ok { background:var(--ok); color:#ffffff; border-color:transparent; }
  .btn-ok:hover { background:var(--ok); opacity:0.9; }
  .btn-ghost { border-color:transparent; background:transparent; color:var(--text-secondary); }
  .btn-ghost:hover { background:var(--hover); color:var(--text); }
  .btn-danger-ghost { border-color:transparent; background:transparent; color:var(--danger-fg); }
  .btn-danger-ghost:hover { background:var(--danger-soft); color:var(--danger-fg); }
  .btn-sm { height:28px; padding:0 8px; font-size:11px; gap:4px; }
  .kbd-hint {
    display:inline-flex; align-items:center; height:20px; padding:0 4px; border-radius:4px; border:1px solid var(--border);
    font-size:10px; color:var(--muted); font-family:var(--mono);
  }

  .banner {
    display:none; padding:12px 24px; align-items:flex-start; gap:12px; font-size:13px;
    border-bottom:1px solid var(--border);
  }
  .banner.show { display:flex; }
  .banner .ico { margin-top:4px; }
  .banner.warn-turbo { background:var(--warn-soft); color:var(--warn-fg); border-bottom-color:rgba(245,158,11,0.25); }
  .banner.warn-unrestricted { background:var(--danger-soft); color:var(--danger-fg); border-bottom-color:rgba(244,63,94,0.25); }
  .banner.warn-killed { background:var(--danger-soft); color:var(--danger-fg); border-bottom-color:rgba(244,63,94,0.25); }

  .page { max-width:1280px; margin:0 auto; padding:24px; }
  .view { display:none; }
  .view.active { display:block; }
  .card {
    background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:20px;
  }
  .card-head {
    display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-bottom:16px;
  }
  .card-title {
    margin:0; font-size:13px; font-weight:600; letter-spacing:-0.02em; display:flex; align-items:center;
    gap:8px; flex-wrap:wrap;
  }
  .card-desc { margin:0 0 16px; color:var(--text-secondary); font-size:12px; }
  .count-label { color:var(--muted); font-size:12px; font-weight:400; }

  .status-strip { display:grid; grid-template-columns:repeat(5, minmax(0, 1fr)); gap:12px; margin-bottom:24px; }
  .status-tile {
    display:flex; align-items:center; gap:12px; padding:12px; border:1px solid var(--border);
    border-radius:8px; background:var(--surface); min-width:0;
  }
  .status-dot { width:8px; height:8px; border-radius:50%; background:var(--muted); flex:none; }
  .status-dot.ok { background:var(--ok); }
  .status-dot.warn { background:var(--warn); }
  .status-dot.danger { background:var(--danger); }
  .status-dot.off { background:var(--border); }
  .status-body { min-width:0; }
  .status-label { font-size:11px; color:var(--muted); line-height:1.3; }
  .status-value { font-size:12px; font-weight:500; margin-top:4px; line-height:1.3; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }

  .kpi-grid { display:grid; grid-template-columns:repeat(4, minmax(0, 1fr)); gap:12px; margin-bottom:24px; }
  .kpi-card { padding:16px; }
  .kpi-label { font-size:12px; color:var(--text-secondary); }
  .kpi-value {
    margin-top:8px; font-size:24px; font-weight:600; letter-spacing:-0.02em; line-height:1.2;
    font-family:var(--mono); font-variant-numeric:tabular-nums;
  }
  .kpi-sub { margin-top:4px; font-size:11px; color:var(--muted); }
  .grid-2 { display:grid; grid-template-columns:minmax(0, 2fr) minmax(0, 1fr); gap:12px; margin-bottom:24px; }

  .toolbar { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  .toolbar-right { display:flex; align-items:center; gap:8px; margin-left:auto; flex-wrap:wrap; }
  .chips { display:inline-flex; align-items:center; gap:4px; flex-wrap:wrap; }
  .chip {
    height:28px; padding:0 12px; border-radius:999px; border:1px solid var(--border); background:transparent;
    color:var(--text-secondary); font-size:11px; font-weight:500; cursor:pointer;
    transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .chip:hover { background:var(--hover); color:var(--text); }
  .chip.active { background:var(--elevated); color:var(--text); border-color:var(--border); }
  .input {
    height:32px; padding:0 8px; border-radius:8px; border:1px solid var(--border); background:var(--bg);
    color:var(--text); font-size:12px; min-width:0; transition:border-color 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .input::placeholder { color:var(--muted); }
  .input:focus { border-color:var(--accent); outline:none; }
  .input:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
  .input:disabled { opacity:0.5; cursor:not-allowed; }
  select.input { padding-right:24px; }
  textarea.input { height:auto; min-height:120px; padding:8px; resize:vertical; font-family:var(--mono); font-size:12px; }
  .search-input { min-width:240px; }

  .table-wrap { overflow-x:auto; border:1px solid var(--border-subtle); border-radius:8px; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th {
    text-align:left; padding:8px 12px; font-size:11px; font-weight:500; color:var(--muted);
    border-bottom:1px solid var(--border); white-space:nowrap; background:var(--surface);
  }
  td { padding:8px 12px; border-bottom:1px solid var(--border-subtle); vertical-align:middle; }
  tbody tr:last-child td { border-bottom:none; }
  td.num, th.num { text-align:right; font-variant-numeric:tabular-nums; }
  td.time-cell { white-space:nowrap; color:var(--muted); }
  tr.clickable { cursor:pointer; transition:background 0.15s cubic-bezier(0.4, 0, 0.2, 1); }
  tr.clickable:hover, tr.clickable:focus-visible { background:var(--hover); }
  tr.detail-row td { background:var(--bg); padding:12px; }
  .detail-grid { display:grid; grid-template-columns:repeat(3, minmax(0, 1fr)); gap:12px; }
  .detail-item { min-width:0; }
  .detail-label { font-size:11px; color:var(--muted); margin-bottom:4px; }
  .detail-value { font-size:12px; color:var(--text); word-break:break-word; }

  .badge {
    display:inline-flex; align-items:center; gap:4px; padding:4px 8px; border-radius:999px; font-size:11px;
    font-weight:500; border:1px solid transparent; white-space:nowrap; line-height:1.4;
  }
  .badge-neutral { background:var(--elevated); color:var(--text-secondary); border-color:var(--border); }
  .badge-ok { background:var(--ok-soft); color:var(--ok-fg); border-color:rgba(16,185,129,0.25); }
  .badge-warn { background:var(--warn-soft); color:var(--warn-fg); border-color:rgba(245,158,11,0.25); }
  .badge-danger { background:var(--danger-soft); color:var(--danger-fg); border-color:rgba(244,63,94,0.25); }

  .canvas-box { min-height:200px; }
  .empty-state { padding:32px 12px; text-align:center; color:var(--muted); font-size:12px; }
  .tl-grid { stroke:var(--border-subtle); stroke-width:1; stroke-dasharray:2 4; }
  .tl-axis { fill:var(--muted); font-size:10px; font-family:var(--mono); }
  .tl-used { fill:var(--text); opacity:0.82; }
  .tl-saved { fill:var(--muted); opacity:0.35; }
  .tl-legend { display:flex; align-items:center; gap:12px; font-size:11px; color:var(--muted); }
  .tl-legend-item { display:inline-flex; align-items:center; gap:4px; }
  .tl-swatch { width:8px; height:8px; border-radius:2px; display:inline-block; }
  .tl-swatch.used { background:var(--text); opacity:0.82; }
  .tl-swatch.saved { background:var(--muted); opacity:0.35; }
  .bar-row { margin-bottom:12px; }
  .bar-row:last-child { margin-bottom:0; }
  .bar-head { display:flex; justify-content:space-between; align-items:center; gap:8px; font-size:12px; margin-bottom:4px; }
  .bar-name { font-weight:500; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .bar-track { height:4px; background:var(--border-subtle); border-radius:999px; overflow:hidden; }
  .bar-fill { height:100%; background:var(--text); opacity:0.82; border-radius:999px; }

  .callout {
    display:flex; align-items:flex-start; gap:8px; padding:12px; border-radius:8px; font-size:12px;
    border:1px solid var(--border); background:var(--elevated); color:var(--text-secondary); margin-bottom:16px;
  }
  .callout.danger { background:var(--danger-soft); color:var(--danger-fg); border-color:rgba(244,63,94,0.25); }
  .callout.warn { background:var(--warn-soft); color:var(--warn-fg); border-color:rgba(245,158,11,0.25); }
  .callout.info { background:var(--elevated); color:var(--text-secondary); border-color:var(--border); }
  .callout .ico { margin-top:4px; }

  .form-grid { display:grid; grid-template-columns:repeat(2, minmax(0, 1fr)); gap:12px; margin-bottom:16px; }
  .form-grid-4 { display:grid; grid-template-columns:repeat(4, minmax(0, 1fr)); gap:12px; margin-top:16px; margin-bottom:16px; }
  .field { display:flex; flex-direction:column; gap:4px; min-width:0; }
  .field-label { font-size:12px; color:var(--text-secondary); }
  .field .input { width:100%; }
  .switch-list { display:flex; flex-direction:column; gap:12px; margin-bottom:16px; }
  .switch { position:relative; display:inline-flex; align-items:center; gap:12px; cursor:pointer; font-size:12px; color:var(--text); }
  .switch input { position:absolute; opacity:0; width:0; height:0; }
  .switch-track {
    position:relative; width:36px; height:20px; border-radius:999px; background:var(--border); flex:none;
    transition:background 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .switch-track::after {
    content:""; position:absolute; top:2px; left:2px; width:16px; height:16px; border-radius:50%;
    background:var(--surface); transition:transform 0.15s cubic-bezier(0.4, 0, 0.2, 1), background 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .switch input:checked + .switch-track { background:var(--accent); }
  .switch input:checked + .switch-track::after { transform:translateX(16px); background:var(--accent-fg); }
  .switch input:focus-visible + .switch-track { outline:2px solid var(--accent); outline-offset:2px; }
  .switch input:disabled + .switch-track { opacity:0.45; }
  .form-actions { display:flex; justify-content:flex-end; gap:8px; margin-top:16px; }

  .setting-row { display:flex; align-items:center; justify-content:space-between; gap:16px; padding:12px 0; border-bottom:1px solid var(--border-subtle); }
  .setting-row:last-child { border-bottom:none; }
  .setting-title { font-size:12px; font-weight:500; }
  .setting-desc { font-size:11px; color:var(--muted); margin-top:4px; }
  .kv { display:flex; align-items:flex-start; gap:12px; padding:8px 0; border-top:1px solid var(--border-subtle); }
  .kv-label { width:140px; flex:none; font-size:11px; color:var(--muted); }
  .kv-val { font-size:12px; min-width:0; flex:1; }
  .diag-grid { display:grid; grid-template-columns:repeat(3, minmax(0, 1fr)); gap:12px; margin-bottom:16px; }
  .diag-item { border:1px solid var(--border-subtle); border-radius:8px; padding:12px; min-width:0; }
  .diag-label { font-size:11px; color:var(--muted); margin-bottom:8px; }
  .diag-value { font-size:12px; font-weight:500; margin-bottom:4px; }
  .diag-sub { font-size:11px; color:var(--muted); word-break:break-word; }

  .cand-card { border:1px solid var(--border-subtle); border-radius:8px; padding:12px; margin-bottom:12px; }
  .cand-card:last-child { margin-bottom:0; }
  .cand-row { display:flex; align-items:flex-start; justify-content:space-between; gap:12px; flex-wrap:wrap; }
  .cand-info { min-width:0; flex:1; }
  .cand-title { display:flex; align-items:center; gap:8px; flex-wrap:wrap; font-size:12px; }
  .cand-actions { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  .step-chips { display:flex; flex-wrap:wrap; gap:4px; margin-top:8px; }
  .step-chip {
    font-size:11px; background:var(--bg); border:1px solid var(--border-subtle); color:var(--text-secondary);
    padding:4px 8px; border-radius:6px; font-family:var(--mono);
  }

  .modal-backdrop {
    display:none; position:fixed; inset:0; z-index:80; background:var(--overlay); backdrop-filter:blur(4px);
    align-items:flex-start; justify-content:center; padding:12vh 16px 24px; overflow-y:auto;
  }
  .modal-backdrop.open { display:flex; }
  .modal {
    width:100%; max-width:440px; background:var(--surface); border:1px solid var(--border); border-radius:12px;
    padding:20px; box-shadow:var(--shadow);
  }
  .modal-lg { max-width:720px; }
  .modal-title { margin:0 0 8px; font-size:15px; font-weight:600; }
  .modal-text { margin:0 0 16px; color:var(--text-secondary); font-size:12px; line-height:1.6; }
  .modal-actions { display:flex; justify-content:flex-end; gap:8px; margin-top:20px; flex-wrap:wrap; }
  .modal-close-row { display:flex; justify-content:space-between; align-items:flex-start; gap:12px; margin-bottom:8px; }
  .modal-close-row .modal-title { margin:0; }
  .file-input { font-size:12px; color:var(--text-secondary); }
  .preview-box {
    margin-top:12px; border:1px solid var(--border-subtle); border-radius:8px; padding:12px;
    max-height:320px; overflow-y:auto; background:var(--bg);
  }
  .err-box {
    margin-top:12px; padding:12px; border-radius:8px; font-size:12px; background:var(--danger-soft);
    border:1px solid rgba(244,63,94,0.25); color:var(--danger-fg);
  }

  .palette { width:100%; max-width:520px; background:var(--surface); border:1px solid var(--border); border-radius:12px; box-shadow:var(--shadow); overflow:hidden; }
  .palette-input-wrap { display:flex; align-items:center; gap:12px; padding:12px 16px; border-bottom:1px solid var(--border-subtle); color:var(--muted); }
  .palette-input { flex:1; border:none; background:transparent; color:var(--text); font-size:13px; outline:none; height:24px; }
  .palette-list { max-height:360px; overflow-y:auto; padding:8px; display:flex; flex-direction:column; gap:4px; }
  .palette-item {
    display:flex; align-items:center; justify-content:space-between; gap:12px; width:100%; padding:8px 12px;
    border:none; border-radius:8px; background:transparent; color:var(--text); font-size:12px; cursor:pointer; text-align:left;
    transition:background 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .palette-item:hover, .palette-item.active { background:var(--hover); }
  .palette-item-left { display:flex; align-items:center; gap:12px; min-width:0; }
  .palette-item-label { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .palette-item-hint { font-size:11px; color:var(--muted); flex:none; }
  .palette-empty { padding:24px 12px; text-align:center; color:var(--muted); font-size:12px; }

  .toast {
    position:fixed; right:24px; bottom:24px; z-index:100; max-width:360px; padding:12px 16px; border-radius:8px;
    background:var(--surface); border:1px solid var(--border); color:var(--text); font-size:12px;
    box-shadow:var(--shadow); opacity:0; transform:translateY(8px); pointer-events:none;
    transition:opacity 0.15s cubic-bezier(0.4, 0, 0.2, 1), transform 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .toast.show { opacity:1; transform:translateY(0); }
  .toast.error { border-color:rgba(244,63,94,0.4); color:var(--danger-fg); }

  .skeleton {
    background:var(--elevated); border-radius:4px; color:transparent !important; animation:pulse 1.6s ease-in-out infinite;
    min-height:12px; display:inline-block; width:100%;
  }
  .skeleton-block { height:16px; margin-bottom:8px; border-radius:8px; }
  @keyframes pulse { 0%, 100% { opacity:1; } 50% { opacity:0.45; } }

  [data-theme="dark"] .theme-sun { display:none; }
  [data-theme="light"] .theme-moon { display:none; }

  @media (max-width: 1120px) {
    .kpi-grid { grid-template-columns:repeat(2, minmax(0, 1fr)); }
    .status-strip { grid-template-columns:repeat(3, minmax(0, 1fr)); }
    .diag-grid { grid-template-columns:repeat(2, minmax(0, 1fr)); }
  }
  @media (max-width: 960px) {
    .sidebar { transform:translateX(-100%); box-shadow:var(--shadow); }
    .sidebar.open { transform:translateX(0); }
    .mobile-only { display:inline-flex; }
    .main { margin-left:0; }
    .topbar { padding:0 16px; }
    .page { padding:16px; }
    .banner { padding:12px 16px; }
    .grid-2 { grid-template-columns:1fr; }
  }
  @media (max-width: 720px) {
    .view-title { display:none; }
    .kbd-hint { display:none; }
    .seg button { padding:0 8px; font-size:11px; }
    .status-strip { grid-template-columns:repeat(2, minmax(0, 1fr)); }
    .form-grid, .form-grid-4 { grid-template-columns:1fr; }
    .detail-grid { grid-template-columns:1fr; }
    .diag-grid { grid-template-columns:1fr; }
    .kv { flex-direction:column; gap:4px; }
    .kv-label { width:auto; }
  }
  @media (max-width: 560px) {
    .kpi-grid { grid-template-columns:1fr; }
    .kill-label { display:none; }
    .topbar { gap:8px; padding:0 12px; }
    .topbar-right { gap:4px; }
    .countdown { padding:0 8px; font-size:11px; }
    #viewTitle { display:none; }
  }
</style>
</head>
<body>
<div id="scrim" class="scrim"></div>
<aside id="sidebar" class="sidebar" aria-label="Điều hướng chính">
  <div class="sidebar-head">
    <div class="brand">
      <span class="brand-mark" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 20 20" fill="none" xmlns="http://www.w3.org/2000/svg">
          <rect x="1.5" y="1.5" width="17" height="17" rx="4" stroke="currentColor" stroke-width="1.5"/>
          <path d="M12.5 7A4 4 0 1 0 12.5 13" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>
        </svg>
      </span>
      <div>
        <div class="brand-name">CompMaster</div>
        <div class="brand-sub">Bảng điều khiển cục bộ</div>
      </div>
    </div>
  </div>
  <nav class="nav" aria-label="Các mục">
    <button type="button" class="nav-item active" data-view="overview" aria-current="page">
      <svg class="nav-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>
      <span class="nav-label">Tổng quan</span>
    </button>
    <button type="button" class="nav-item" data-view="activity">
      <svg class="nav-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>
      <span class="nav-label">Nhật ký &amp; Kiểm toán</span>
    </button>
    <button type="button" class="nav-item" data-view="apps">
      <svg class="nav-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>
      <span class="nav-label">Quyền ứng dụng</span>
      <span id="navAppsBadge" class="nav-badge alert">0</span>
    </button>
    <button type="button" class="nav-item" data-view="skills">
      <svg class="nav-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
      <span class="nav-label">Kịch bản tự động</span>
      <span id="navRecDot" class="nav-rec-dot" aria-hidden="true"></span>
      <span id="navSkillsBadge" class="nav-badge">0</span>
    </button>
    <button type="button" class="nav-item" data-view="settings">
      <svg class="nav-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>
      <span class="nav-label">Cài đặt hệ thống</span>
    </button>
  </nav>
  <div class="sidebar-foot">
    <div class="foot-row">
      <span id="footEngineDot" class="foot-dot off"></span>
      <span>Engine</span>
      <span id="footEngineVal" class="foot-val">...</span>
    </div>
    <div class="foot-row">
      <span id="footWatchdogDot" class="foot-dot off"></span>
      <span>Watchdog</span>
      <span id="footWatchdogVal" class="foot-val">...</span>
    </div>
    <div class="foot-version">
      <span>Phiên bản</span>
      <span id="footVersion" class="mono">...</span>
    </div>
  </div>
</aside>

<div class="main">
  <header class="topbar">
    <div class="topbar-left">
      <button type="button" id="btnMenu" class="icon-btn mobile-only" aria-label="Mở điều hướng" aria-expanded="false">
        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
      </button>
      <div id="viewTitle" class="view-title">Tổng quan</div>
    </div>
    <div class="topbar-right">
      <div class="seg seg-mode" role="group" aria-label="Chế độ bảo vệ">
        <button type="button" data-mode="strict" aria-pressed="true">Tiêu chuẩn</button>
        <button type="button" data-mode="turbo" aria-pressed="false">Nhanh</button>
        <button type="button" data-mode="unrestricted" aria-pressed="false">Mở rộng</button>
      </div>
      <span id="countdownPill" class="countdown"></span>
      <button type="button" id="btnKill" class="btn btn-danger">
        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg>
        <span id="killLabel" class="kill-label">Tạm dừng khẩn cấp</span>
      </button>
      <button type="button" id="btnPalette" class="btn btn-ghost" aria-label="Mở bảng lệnh nhanh">
        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 3a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3 3 3 0 0 0 3-3 3 3 0 0 0-3-3H6a3 3 0 0 0-3 3 3 3 0 0 0 3 3 3 3 0 0 0 3-3V6a3 3 0 0 0-3-3 3 3 0 0 0-3 3 3 3 0 0 0 3 3h12a3 3 0 0 0 3-3 3 3 0 0 0-3-3z"/></svg>
        <span class="kbd-hint">Ctrl K</span>
      </button>
      <button type="button" id="btnTheme" class="icon-btn" aria-label="Chuyển giao diện Tối hoặc Sáng">
        <svg class="ico theme-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="4"/><line x1="12" y1="20" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="6.34" y2="6.34"/><line x1="17.66" y1="17.66" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="4" y2="12"/><line x1="20" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="6.34" y2="17.66"/><line x1="17.66" y1="6.34" x2="19.07" y2="4.93"/></svg>
        <svg class="ico theme-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>
      </button>
    </div>
  </header>

  <div id="modeBanner" class="banner" role="status">
    <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
    <span id="modeBannerText"></span>
  </div>

  <main class="page">
    <section id="view-overview" class="view active" data-view="overview">
      <div id="statusStrip" class="status-strip"></div>
      <div class="kpi-grid">
        <div class="card kpi-card">
          <div class="kpi-label">Tổng yêu cầu</div>
          <div id="kpiCalls" class="kpi-value skeleton">0</div>
          <div class="kpi-sub">Lệnh đã được ghi nhận</div>
        </div>
        <div class="card kpi-card">
          <div class="kpi-label">Token đã dùng</div>
          <div id="kpiUsed" class="kpi-value skeleton">0</div>
          <div id="kpiInOut" class="kpi-sub">Vào 0 · Ra 0</div>
        </div>
        <div class="card kpi-card">
          <div class="kpi-label">Tiết kiệm ước tính</div>
          <div id="kpiSaved" class="kpi-value skeleton">0</div>
          <div id="kpiSavedPct" class="kpi-sub">0% so với 1080p full-screen</div>
        </div>
        <div class="card kpi-card">
          <div class="kpi-label">Độ trễ trung bình</div>
          <div id="kpiLatency" class="kpi-value skeleton">0 ms</div>
          <div id="kpiImg" class="kpi-sub">Ảnh gửi model: 0 tok</div>
        </div>
      </div>
      <div class="grid-2">
        <div class="card">
          <div class="card-head">
            <h2 class="card-title">Dòng thời gian token</h2>
            <div class="tl-legend">
              <span class="tl-legend-item"><span class="tl-swatch used"></span>Đã dùng</span>
              <span class="tl-legend-item"><span class="tl-swatch saved"></span>Tiết kiệm</span>
            </div>
          </div>
          <div id="timelineBox" class="canvas-box"><div class="skeleton skeleton-block" style="height:200px;"></div></div>
        </div>
        <div class="card">
          <div class="card-head"><h2 class="card-title">Phân bổ theo công cụ</h2></div>
          <div id="toolBars"><div class="skeleton skeleton-block" style="height:160px;"></div></div>
        </div>
      </div>
      <div class="card">
        <div class="card-head">
          <h2 class="card-title">Hoạt động gần đây</h2>
          <button type="button" id="btnViewAllLog" class="btn btn-sm btn-ghost">Xem toàn bộ nhật ký</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Thời gian</th><th>Loại</th><th>Hành động / Công cụ</th><th>Cấp</th><th>Trạng thái</th><th class="num">Token</th>
              </tr>
            </thead>
            <tbody id="recentBody"><tr><td colspan="6"><div class="skeleton skeleton-block"></div></td></tr></tbody>
          </table>
        </div>
      </div>
    </section>

    <section id="view-activity" class="view" data-view="activity">
      <div class="card">
        <div class="card-head">
          <h2 class="card-title">Nhật ký &amp; Kiểm toán</h2>
          <span id="wormBadge" class="badge badge-neutral">Đang kiểm tra chuỗi WORM</span>
        </div>
        <div class="toolbar mb-16">
          <input id="logSearch" class="input search-input" type="search" placeholder="Tìm theo công cụ, mục tiêu, cấp..." aria-label="Tìm trong nhật ký" />
          <div class="chips" role="group" aria-label="Bộ lọc nhật ký">
            <button type="button" class="chip active" data-filter="all">Tất cả</button>
            <button type="button" class="chip" data-filter="policy">Bảo mật L0–L3</button>
            <button type="button" class="chip" data-filter="blocked">Bị chặn</button>
            <button type="button" class="chip" data-filter="tool">Công cụ</button>
          </div>
          <div class="toolbar-right">
            <button type="button" id="btnExportAudit" class="btn btn-sm">Xuất JSON</button>
            <button type="button" id="btnResetMetrics" class="btn btn-sm">Xóa bộ đếm token</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Thời gian</th><th>Loại</th><th>Hành động / Công cụ</th><th>Cấp</th><th>Trạng thái</th>
                <th class="num">Độ trễ</th><th class="num">Token</th><th class="num">Tiết kiệm</th>
              </tr>
            </thead>
            <tbody id="logBody"><tr><td colspan="8"><div class="skeleton skeleton-block"></div></td></tr></tbody>
          </table>
        </div>
      </div>
    </section>

    <section id="view-apps" class="view" data-view="apps">
      <div id="appsTamperBanner" class="callout danger" style="display:none;"></div>
      <div class="card mb-16">
        <div class="card-head"><h2 class="card-title">Chính sách quyền ứng dụng</h2></div>
        <div id="appsLockedNotice" class="callout warn" style="display:none;">
          <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
          <span>Cấu hình đang bị khóa bởi chính sách hệ thống. Các thay đổi cục bộ tạm thời không khả dụng.</span>
        </div>
        <div class="form-grid">
          <label class="field">
            <span class="field-label">Quyền mặc định</span>
            <select id="appDefaultAccess" class="input">
              <option value="allow">Cho phép mặc định (allow)</option>
              <option value="prompt">Hỏi trước khi dùng (prompt)</option>
              <option value="deny">Từ chối mặc định (deny)</option>
            </select>
          </label>
        </div>
        <div class="switch-list">
          <label class="switch">
            <input type="checkbox" id="chkAllowPersistent" />
            <span class="switch-track"></span>
            <span>Cho phép ghi nhớ lâu dài</span>
          </label>
          <label class="switch">
            <input type="checkbox" id="chkAllowUnsigned" />
            <span class="switch-track"></span>
            <span>Cho phép ghi nhớ ứng dụng chưa ký</span>
          </label>
          <label class="switch">
            <input type="checkbox" id="chkRequireInteractive" />
            <span class="switch-track"></span>
            <span>Bắt buộc duyệt trực tiếp trên giao diện</span>
          </label>
        </div>
        <div class="form-actions">
          <button type="button" id="btnSaveAppPolicy" class="btn btn-primary">Lưu chính sách</button>
        </div>
      </div>

      <div class="card mb-16">
        <div class="card-head">
          <h2 class="card-title">Yêu cầu chờ duyệt <span id="appsPendingCount" class="count-label">0 yêu cầu</span></h2>
        </div>
        <div id="appsPendingBox"></div>
      </div>

      <div class="card mb-16">
        <div class="card-head">
          <h2 class="card-title">Quyền đang hoạt động <span id="appsGrantCount" class="count-label">0 quyền</span></h2>
          <div class="toolbar">
            <button type="button" id="btnRevokeAll" class="btn btn-sm">Thu hồi tất cả phiên</button>
            <button type="button" id="btnRefreshApps" class="btn btn-sm">Làm mới</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Ứng dụng / Nhà phát hành / Đường dẫn</th><th>Phạm vi</th><th>Quyết định</th><th>Nguồn duyệt</th><th>Thời điểm</th><th>Thao tác</th>
              </tr>
            </thead>
            <tbody id="appsGrantsBody"><tr><td colspan="6"><div class="skeleton skeleton-block"></div></td></tr></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2 class="card-title">Quy tắc ứng dụng <span id="appsRulesCount" class="count-label">0 quy tắc</span></h2>
          <button type="button" id="btnAddRule" class="btn btn-sm btn-primary">Thêm quy tắc</button>
        </div>
        <div id="appsRulesBox"></div>
      </div>
    </section>

    <section id="view-skills" class="view" data-view="skills">
      <div class="card mb-16">
        <div class="card-head">
          <h2 class="card-title">Ghi &amp; tổng hợp kịch bản</h2>
          <div class="toolbar">
            <button type="button" id="btnMineSkills" class="btn btn-sm">Tự động tổng hợp</button>
            <button type="button" id="btnOpenImport" class="btn btn-sm">Nhập tệp (.cuskill.json)</button>
          </div>
        </div>
        <div class="toolbar">
          <input id="recLabelInput" class="input search-input" type="text" placeholder="Tên tác vụ (ví dụ: invoice_submit)" aria-label="Tên tác vụ cần ghi" />
          <button type="button" id="btnRecToggle" class="btn btn-primary">Bắt đầu ghi</button>
          <span id="recStatusTxt" class="muted-text">Chưa ghi. Nhập tên tác vụ, bấm Bắt đầu ghi, chạy tác vụ hai lần rồi chọn Biên dịch.</span>
        </div>
        <div id="activeTraceBox" class="mt-12"></div>
      </div>
      <div class="card mb-16">
        <div class="card-head">
          <h2 class="card-title">Ứng viên có thể biên dịch <span id="candCountLbl" class="count-label">0 ứng viên</span></h2>
        </div>
        <div id="candidatesBox"><div class="skeleton skeleton-block" style="height:64px;"></div></div>
      </div>
      <div class="card">
        <div class="card-head">
          <h2 class="card-title">Kịch bản đã lưu <span id="skillCountLbl" class="count-label">0 kịch bản</span></h2>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Mã kịch bản</th><th>Mô tả</th><th>Tham số</th><th class="num">Bước</th><th>Bảo mật</th><th class="num">Lượt chạy</th><th>Thao tác</th>
              </tr>
            </thead>
            <tbody id="skillsBody"><tr><td colspan="7"><div class="skeleton skeleton-block"></div></td></tr></tbody>
          </table>
        </div>
      </div>
    </section>

    <section id="view-settings" class="view" data-view="settings">
      <div class="card mb-16">
        <div class="card-head"><h2 class="card-title">Khởi động cùng Windows</h2></div>
        <div class="setting-row">
          <div>
            <div class="setting-title">Tự khởi động cùng Windows</div>
            <div class="setting-desc">Mở bảng điều khiển và khay hệ thống mỗi khi đăng nhập Windows.</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="chkAutostart" aria-label="Tự khởi động cùng Windows" />
            <span class="switch-track"></span>
          </label>
        </div>
        <div class="mt-12">
          <div class="kv">
            <span class="kv-label">Khóa đăng ký</span>
            <span id="autostartRegPath" class="kv-val mono break">HKCU\Software\Microsoft\Windows\CurrentVersion\Run</span>
          </div>
          <div class="kv">
            <span class="kv-label">Lệnh khởi chạy</span>
            <span id="autostartCommand" class="kv-val mono break">—</span>
          </div>
        </div>
        <div id="autostartNotice" class="muted-text mt-12"></div>
      </div>

      <div class="card mb-16">
        <div class="card-head"><h2 class="card-title">Tạm nhường thao tác người dùng</h2></div>
        <p class="card-desc">Tạm dừng thao tác tự động khi bạn đang dùng chuột hoặc bàn phím, rồi tiếp tục sau khi người dùng ngừng thao tác.</p>
        <div id="inputGapLockedNotice" class="callout warn" style="display:none;">
          <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
          <span>Cấu hình đang bị khóa bởi chính sách hệ thống. Các thay đổi cục bộ tạm thời không khả dụng.</span>
        </div>
        <label class="switch">
          <input type="checkbox" id="igEnabled" />
          <span class="switch-track"></span>
          <span>Bật tạm nhường thao tác người dùng</span>
        </label>
        <div class="form-grid-4">
          <label class="field">
            <span class="field-label">Chờ yên lặng khi kích hoạt (ms)</span>
            <input type="number" id="igActivateQuietMs" class="input mono" min="50" max="10000" step="50" />
          </label>
          <label class="field">
            <span class="field-label">Chờ tối đa khi kích hoạt (ms)</span>
            <input type="number" id="igActivateMaxWaitMs" class="input mono" min="50" max="15000" step="50" />
          </label>
          <label class="field">
            <span class="field-label">Chờ yên lặng khi nhập liệu (ms)</span>
            <input type="number" id="igInputQuietMs" class="input mono" min="50" max="10000" step="50" />
          </label>
          <label class="field">
            <span class="field-label">Chờ tối đa khi nhập liệu (ms)</span>
            <input type="number" id="igInputMaxWaitMs" class="input mono" min="50" max="15000" step="50" />
          </label>
        </div>
        <div class="form-actions">
          <button type="button" id="btnSaveInputGap" class="btn btn-primary">Lưu cấu hình</button>
        </div>
      </div>

      <div class="card mb-16">
        <div class="card-head"><h2 class="card-title">Hiển thị</h2></div>
        <div class="setting-row">
          <div>
            <div class="setting-title">Giao diện</div>
            <div class="setting-desc">Chọn tông màu Tối hoặc Sáng cho bảng điều khiển.</div>
          </div>
          <div class="seg" role="group" aria-label="Giao diện">
            <button type="button" id="themeDark" data-theme-choice="dark" aria-pressed="true">Tối</button>
            <button type="button" id="themeLight" data-theme-choice="light" aria-pressed="false">Sáng</button>
          </div>
        </div>
        <div class="setting-row">
          <div>
            <div class="setting-title">Viền báo trạng thái</div>
            <div class="setting-desc">Điều khiển từ khay hệ thống (CuTray) trong mục Viền báo trạng thái.</div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2 class="card-title">Chẩn đoán &amp; Kết nối</h2>
          <button type="button" id="btnRefreshSystem" class="btn btn-sm">Làm mới</button>
        </div>
        <div id="diagBox"><div class="skeleton skeleton-block" style="height:120px;"></div></div>
      </div>
    </section>
  </main>
</div>

<div id="unresModal" class="modal-backdrop" aria-hidden="true">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="unresModalTitle">
    <h3 id="unresModalTitle" class="modal-title">Bật chế độ Mở rộng?</h3>
    <p class="modal-text">AI sẽ thực hiện thao tác mà không hỏi xác nhận và có thể truy cập các mục nhạy cảm. Phanh tạm dừng khẩn cấp Win+Alt+K và nút Tạm dừng khẩn cấp vẫn luôn hoạt động.</p>
    <div class="field mb-16">
      <label class="field-label" for="unresDuration">Thời gian tự động trở về Tiêu chuẩn</label>
      <select id="unresDuration" class="input">
        <option value="15">15 phút</option>
        <option value="30" selected>30 phút</option>
        <option value="60">60 phút</option>
        <option value="0">Không tự động trở về</option>
      </select>
    </div>
    <label class="switch">
      <input type="checkbox" id="chkRevertReboot" checked />
      <span class="switch-track"></span>
      <span>Tự động trở về Tiêu chuẩn khi khởi động lại máy</span>
    </label>
    <div class="modal-actions">
      <button type="button" class="btn" data-close="unresModal">Hủy</button>
      <button type="button" id="btnConfirmUnres" class="btn btn-danger">Bật chế độ Mở rộng</button>
    </div>
  </div>
</div>

<div id="watchdogModal" class="modal-backdrop" aria-hidden="true">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="watchdogModalTitle">
    <h3 id="watchdogModalTitle" class="modal-title">Tiếp tục hoạt động?</h3>
    <p class="modal-text">CuWatchdog đã kích hoạt tạm dừng khẩn cấp. Hãy xác nhận môi trường hiện tại đã an toàn trước khi mở khóa và tiếp tục hoạt động.</p>
    <div class="modal-actions">
      <button type="button" class="btn" data-close="watchdogModal">Hủy</button>
      <button type="button" id="btnConfirmWatchdog" class="btn btn-primary">Xác nhận tiếp tục</button>
    </div>
  </div>
</div>

<div id="ruleModal" class="modal-backdrop" aria-hidden="true">
  <div class="modal modal-lg" role="dialog" aria-modal="true" aria-labelledby="ruleModalTitle">
    <div class="modal-close-row">
      <h3 id="ruleModalTitle" class="modal-title">Thêm quy tắc ứng dụng</h3>
      <button type="button" class="icon-btn" data-close="ruleModal" aria-label="Đóng">
        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <p class="modal-text">Điền ít nhất một tiêu chí khớp. Quy tắc áp dụng cho các yêu cầu quyền và hành động khởi chạy ứng dụng.</p>
    <div class="form-grid">
      <label class="field">
        <span class="field-label">Mã quy tắc (không bắt buộc)</span>
        <input type="text" id="ruleId" class="input" placeholder="ví dụ: office_word" />
      </label>
      <label class="field">
        <span class="field-label">Tệp thực thi</span>
        <input type="text" id="ruleExe" class="input" placeholder="ví dụ: WINWORD.EXE" />
      </label>
      <label class="field">
        <span class="field-label">Nhà phát hành</span>
        <input type="text" id="rulePublisher" class="input" placeholder="Tên nhà phát hành đã ký" />
      </label>
      <label class="field">
        <span class="field-label">Tên sản phẩm</span>
        <input type="text" id="ruleProduct" class="input" placeholder="Tên sản phẩm" />
      </label>
      <label class="field">
        <span class="field-label">AUMID</span>
        <input type="text" id="ruleAumid" class="input" placeholder="Application User Model ID" />
      </label>
      <label class="field">
        <span class="field-label">SHA-256</span>
        <input type="text" id="ruleSha256" class="input mono" placeholder="Băm SHA-256 đầy đủ" />
      </label>
      <label class="field">
        <span class="field-label">Quyền truy cập</span>
        <select id="ruleAccess" class="input">
          <option value="allow">Cho phép</option>
          <option value="prompt" selected>Hỏi trước</option>
          <option value="deny">Từ chối</option>
        </select>
      </label>
      <label class="field">
        <span class="field-label">Quyền khởi chạy</span>
        <select id="ruleLaunch" class="input">
          <option value="default" selected>Mặc định</option>
          <option value="allow">Cho phép</option>
          <option value="block">Chặn</option>
        </select>
      </label>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close="ruleModal">Hủy</button>
      <button type="button" id="btnSaveRule" class="btn btn-primary">Lưu quy tắc</button>
    </div>
  </div>
</div>

<div id="importModal" class="modal-backdrop" aria-hidden="true">
  <div class="modal modal-lg" role="dialog" aria-modal="true" aria-labelledby="importModalTitle">
    <div class="modal-close-row">
      <h3 id="importModalTitle" class="modal-title">Nhập tệp kịch bản (.cuskill.json)</h3>
      <button type="button" class="icon-btn" data-close="importModal" aria-label="Đóng">
        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <p class="modal-text">Mọi gói kịch bản bên ngoài đều được quét tĩnh theo chuẩn Strict L3 và tự tính lại cấp L2 cục bộ trước khi ký lại bằng session.key của máy này. Các bước L2 sẽ yêu cầu duyệt khi chạy, các bước L3 bị từ chối.</p>
    <div class="toolbar mb-16">
      <input type="file" id="packFileInp" class="file-input" accept=".json,.cuskill.json" aria-label="Chọn tệp kịch bản" />
      <input type="text" id="importSkillIdInp" class="input" placeholder="Đổi mã kịch bản (không bắt buộc)" />
      <label class="switch">
        <input type="checkbox" id="chkOverwriteSkill" />
        <span class="switch-track"></span>
        <span>Ghi đè nếu trùng mã</span>
      </label>
    </div>
    <textarea id="packJsonInp" class="input" placeholder="Chọn tệp .cuskill.json hoặc dán nội dung JSON vào đây..."></textarea>
    <div id="importErrorBox" class="err-box" style="display:none;"></div>
    <div id="importPreviewBox" class="preview-box" style="display:none;"></div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close="importModal">Đóng</button>
      <button type="button" id="btnPreviewImport" class="btn btn-primary">Quét an toàn &amp; Xem trước</button>
      <button type="button" id="btnConfirmImport" class="btn btn-ok" disabled>Xác nhận L2 &amp; Ký cục bộ</button>
    </div>
  </div>
</div>

<div id="paletteModal" class="modal-backdrop" aria-hidden="true">
  <div class="palette" role="dialog" aria-modal="true" aria-label="Bảng lệnh nhanh">
    <div class="palette-input-wrap">
      <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
      <input id="paletteInput" class="palette-input" type="text" placeholder="Tìm mục hoặc thao tác nhanh..." aria-label="Tìm lệnh nhanh" />
    </div>
    <div id="paletteList" class="palette-list"></div>
  </div>
</div>

<div id="toast" class="toast" role="status" aria-live="polite"></div>

<script>
window.__CU_CSRF__ = __CSRF_JSON__;
(function () {
  'use strict';

  var ICON_PLAY = '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="6 4 20 12 6 20 6 4"/></svg>';
  var ICON_PAUSE = '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg>';
  var ICONS = {
    overview: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>',
    activity: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>',
    apps: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>',
    skills: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>',
    settings: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>',
    sun: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="4"/><line x1="12" y1="20" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="6.34" y2="6.34"/><line x1="17.66" y1="17.66" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="4" y2="12"/><line x1="20" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="6.34" y2="17.66"/><line x1="17.66" y1="6.34" x2="19.07" y2="4.93"/></svg>',
    download: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
    refresh: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>',
    power: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/></svg>'
  };

  var VIEWS = {
    overview: { title: 'Tổng quan', hash: '#overview' },
    activity: { title: 'Nhật ký & Kiểm toán', hash: '#activity' },
    apps: { title: 'Quyền ứng dụng', hash: '#apps' },
    skills: { title: 'Kịch bản tự động', hash: '#skills' },
    settings: { title: 'Cài đặt hệ thống', hash: '#settings' }
  };

  var lastState = null;
  var lastSkillState = null;
  var lastAppsState = null;
  var lastSystemState = null;
  var activeView = 'overview';
  var activeFilter = 'all';
  var expandedLogKey = null;
  var pendingImport = null;
  var appPolicyDirty = false;
  var inputGapDirty = false;
  var candInputVals = {};
  var paletteItems = [];
  var paletteIndex = 0;
  var toastTimer = null;

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (m) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m];
    });
  }
  function fmtNum(n) { return Number(n || 0).toLocaleString('en-US'); }
  function fmtTime(ms) {
    if (!ms) return '-';
    try { return new Date(Number(ms)).toLocaleTimeString('vi-VN', { hour12: false }); } catch (e) { return '-'; }
  }
  function fmtCountdown(sec) {
    if (sec == null || sec < 0) return '';
    var m = Math.floor(sec / 60), s = Math.floor(sec % 60);
    return String(m).padStart(2, '0') + ':' + String(s).padStart(2, '0');
  }
  function showToast(msg, isError) {
    var t = $('toast');
    if (!t) return;
    t.textContent = String(msg || '');
    t.className = 'toast show' + (isError ? ' error' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.className = 'toast'; }, 2800);
  }

  function applyTheme(theme) {
    var t = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', t);
    try { localStorage.setItem('cu_cc_theme', t); } catch (e) {}
    var bd = $('themeDark'), bl = $('themeLight');
    if (bd && bl) {
      bd.classList.toggle('active', t === 'dark');
      bl.classList.toggle('active', t === 'light');
      bd.setAttribute('aria-pressed', t === 'dark' ? 'true' : 'false');
      bl.setAttribute('aria-pressed', t === 'light' ? 'true' : 'false');
    }
  }
  function toggleTheme() {
    applyTheme(document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light');
  }

  function openModal(id) {
    var m = $(id);
    if (!m) return;
    m.classList.add('open');
    m.setAttribute('aria-hidden', 'false');
  }
  function closeModal(id) {
    var m = $(id);
    if (!m) return;
    m.classList.remove('open');
    m.setAttribute('aria-hidden', 'true');
  }
  function closeAllModals() {
    var nodes = document.querySelectorAll('.modal-backdrop.open');
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].classList.remove('open');
      nodes[i].setAttribute('aria-hidden', 'true');
    }
  }
  function openSidebar() {
    var sb = $('sidebar'), sc = $('scrim');
    if (sb) sb.classList.add('open');
    if (sc) sc.classList.add('open');
    var b = $('btnMenu');
    if (b) b.setAttribute('aria-expanded', 'true');
  }
  function closeSidebar() {
    var sb = $('sidebar'), sc = $('scrim');
    if (sb) sb.classList.remove('open');
    if (sc) sc.classList.remove('open');
    var b = $('btnMenu');
    if (b) b.setAttribute('aria-expanded', 'false');
  }

  async function apiPost(path, body, opts) {
    opts = opts || {};
    var data = { ok: false };
    try {
      var res = await fetch(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CU-CSRF': window.__CU_CSRF__ },
        body: JSON.stringify(body || {})
      });
      var parsed = null;
      try { parsed = await res.json(); } catch (e) { parsed = null; }
      data = parsed && typeof parsed === 'object' ? parsed : {};
      if (!res.ok || data.ok === false) {
        var msg = data.detail || data.error || data.status || ('HTTP ' + res.status);
        showToast('Không thực hiện được: ' + msg, true);
      }
    } catch (e) {
      data = { ok: false, error: 'NETWORK_ERROR' };
      showToast('Không kết nối được máy chủ cục bộ.', true);
    }
    if (opts.refreshState !== false) await fetchState();
    return data;
  }

  async function fetchState() {
    try {
      var res = await fetch('/api/state', { cache: 'no-store' });
      if (res.ok) renderState(await res.json());
    } catch (e) {}
  }
  async function fetchApps() {
    try {
      var res = await fetch('/api/apps', { cache: 'no-store' });
      if (res.ok) renderApps(await res.json());
    } catch (e) {}
  }
  async function fetchSkills() {
    try {
      var res = await fetch('/api/skills', { cache: 'no-store' });
      if (res.ok) renderSkillStudio(await res.json());
    } catch (e) {}
  }
  async function fetchSystem() {
    try {
      var res = await fetch('/api/system', { cache: 'no-store' });
      if (res.ok) {
        lastSystemState = await res.json();
        renderSystem();
        renderStatusStrip();
        renderInputGapSettings();
      }
    } catch (e) {}
  }

  function normalizeView(raw) {
    var v = String(raw || '');
    if (v.charAt(0) === '#') v = v.slice(1);
    v = v.toLowerCase();
    if (v === 'monitor' || v === 'overview' || !v) return 'overview';
    if (v === 'activity' || v === 'apps' || v === 'skills' || v === 'settings') return v;
    return 'overview';
  }
  function setView(view, opts) {
    opts = opts || {};
    var v = normalizeView(view);
    activeView = v;
    var sections = document.querySelectorAll('.view');
    for (var i = 0; i < sections.length; i++) sections[i].classList.toggle('active', sections[i].dataset.view === v);
    var navs = document.querySelectorAll('.nav-item[data-view]');
    for (var j = 0; j < navs.length; j++) {
      var on = navs[j].dataset.view === v;
      navs[j].classList.toggle('active', on);
      if (on) navs[j].setAttribute('aria-current', 'page'); else navs[j].removeAttribute('aria-current');
    }
    $('viewTitle').textContent = VIEWS[v].title;
    if (!opts.skipHash) {
      var target = VIEWS[v].hash;
      if (window.location.hash !== target) {
        try { history.replaceState(null, '', target); } catch (e) { window.location.hash = target; }
      }
    }
    closeSidebar();
    if (v === 'apps') fetchApps();
    if (v === 'skills') fetchSkills();
    if (v === 'settings') { fetchSystem(); renderInputGapSettings(); }
  }

  function renderTimeline(events) {
    var box = $('timelineBox');
    var slice = (events || []).slice(-40);
    if (!slice.length) {
      box.innerHTML = '<div class="empty-state">Chưa có dữ liệu lệnh nào được ghi nhận.</div>';
      return;
    }
    var w = 760, h = 200, pl = 48, pr = 12, pt = 12, pb = 24;
    var pw = w - pl - pr, ph = h - pt - pb;
    var maxV = 100;
    for (var k = 0; k < slice.length; k++) {
      var ev0 = slice[k] || {};
      var tot0 = Math.max(0, Number(ev0.totalTokens) || 0);
      var sav0 = Math.max(0, Number(ev0.savedTokensEst) || 0);
      if (tot0 + sav0 > maxV) maxV = tot0 + sav0;
    }
    var slot = pw / slice.length;
    var bw = Math.max(4, Math.min(20, slot * 0.68));
    var svg = '<svg viewBox="0 0 760 200" role="img" aria-label="Dòng thời gian token" style="width:100%;height:auto;display:block;">';
    var fracs = [0, 0.25, 0.5, 0.75, 1];
    for (var f = 0; f < fracs.length; f++) {
      var y = pt + ph * (1 - fracs[f]);
      svg += '<line class="tl-grid" x1="' + pl + '" y1="' + y.toFixed(1) + '" x2="' + (w - pr) + '" y2="' + y.toFixed(1) + '"></line>';
      svg += '<text class="tl-axis" x="' + (pl - 8) + '" y="' + (y + 4).toFixed(1) + '" text-anchor="end">' + esc(fmtNum(Math.round(maxV * fracs[f]))) + '</text>';
    }
    for (var i = 0; i < slice.length; i++) {
      var ev = slice[i] || {};
      var tot = Math.max(0, Number(ev.totalTokens) || 0);
      var sav = Math.max(0, Number(ev.savedTokensEst) || 0);
      var x = pl + i * slot + (slot - bw) / 2;
      var ht = (tot / maxV) * ph;
      var hs = (sav / maxV) * ph;
      var yt = pt + ph - ht;
      var ys = yt - hs;
      svg += '<rect class="tl-saved" x="' + x.toFixed(1) + '" y="' + ys.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(0, hs).toFixed(1) + '" rx="2"><title>' + esc(ev.tool || '') + ' · Tiết kiệm ' + esc(fmtNum(sav)) + '</title></rect>';
      svg += '<rect class="tl-used" x="' + x.toFixed(1) + '" y="' + yt.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(1, ht).toFixed(1) + '" rx="2"><title>' + esc(ev.tool || '') + ' · Đã dùng ' + esc(fmtNum(tot)) + '</title></rect>';
    }
    svg += '</svg>';
    box.innerHTML = svg;
  }

  function renderToolBars(byTool) {
    var box = $('toolBars');
    var entries = Object.keys(byTool || {}).map(function (name) {
      var d = byTool[name] || {};
      return { name: name, tok: Math.max(0, Number(d.totalTokens) || 0), calls: Math.max(0, Number(d.calls) || 0) };
    }).sort(function (a, b) { return b.tok - a.tok; });
    if (!entries.length) {
      box.innerHTML = '<div class="empty-state">Chưa có thống kê công cụ.</div>';
      return;
    }
    var maxT = 1;
    for (var i = 0; i < entries.length; i++) if (entries[i].tok > maxT) maxT = entries[i].tok;
    box.innerHTML = entries.slice(0, 8).map(function (e) {
      var pct = Math.max(4, Math.min(100, Math.round((e.tok / maxT) * 100)));
      return '<div class="bar-row"><div class="bar-head"><span class="bar-name">' + esc(e.name) + ' <span class="muted-text">(' + esc(fmtNum(e.calls)) + ' lần)</span></span><span class="mono muted-text">' + esc(fmtNum(e.tok)) + ' tok</span></div><div class="bar-track"><div class="bar-fill" style="width:' + pct + '%"></div></div></div>';
    }).join('');
  }

  function levelBadge(level) {
    var lv = String(level || '');
    if (!lv) return '-';
    var cls = lv === 'L3' ? 'badge-danger' : (lv === 'L2' ? 'badge-warn' : 'badge-neutral');
    return '<span class="badge ' + cls + '">' + esc(lv) + '</span>';
  }
  function statusBadge(ok, status) {
    return '<span class="badge ' + (ok ? 'badge-ok' : 'badge-danger') + '">' + esc(status || (ok ? 'OK' : 'LỖI')) + '</span>';
  }
  function kindLabel(kind) {
    return kind === 'policy' ? 'Bảo mật' : 'Công cụ';
  }

  function renderRecent() {
    var tbody = $('recentBody');
    if (!lastState) return;
    var rows = (lastState.unifiedLog || []).slice(0, 8);
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="6"><div class="empty-state">Chưa có hoạt động nào được ghi nhận.</div></td></tr>';
      return;
    }
    tbody.innerHTML = rows.map(function (r) {
      var targetTxt = r.target ? ' <span class="muted-text">' + esc(r.target) + '</span>' : '';
      return '<tr>' +
        '<td class="time-cell mono">' + esc(fmtTime(r.tsMs)) + '</td>' +
        '<td>' + esc(kindLabel(r.kind)) + '</td>' +
        '<td><strong>' + esc(r.tool || '-') + '</strong>' + targetTxt + '</td>' +
        '<td>' + levelBadge(r.level) + '</td>' +
        '<td>' + statusBadge(!!r.ok, r.status) + '</td>' +
        '<td class="num mono">' + (r.totalTokens ? esc(fmtNum(r.totalTokens)) : '-') + '</td>' +
        '</tr>';
    }).join('');
  }

  function logRowKey(r, idx) {
    return String(r.tsMs || 0) + '|' + String(r.kind || '') + '|' + String(r.tool || '') + '|' + String(idx);
  }
  function renderLogDetail(r) {
    var elapsed = r.elapsedMs ? Number(r.elapsedMs).toFixed(1) + ' ms' : '-';
    return '<div class="detail-grid">' +
      '<div class="detail-item"><div class="detail-label">Nguồn</div><div class="detail-value mono">' + esc(r.source || '-') + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">Mục tiêu</div><div class="detail-value mono break">' + esc(r.target || '-') + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">Chi tiết</div><div class="detail-value break">' + esc(r.detail || '-') + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">Độ trễ</div><div class="detail-value mono">' + esc(elapsed) + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">Tổng token</div><div class="detail-value mono">' + esc(r.totalTokens ? fmtNum(r.totalTokens) : '0') + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">Tiết kiệm ước tính</div><div class="detail-value mono">' + esc(r.savedTokensEst ? fmtNum(r.savedTokensEst) : '0') + '</div></div>' +
      '</div>';
  }
  function renderActivityTable() {
    if (!lastState) return;
    var input = $('logSearch');
    var q = (input ? input.value : '').trim().toLowerCase();
    var rows = (lastState.unifiedLog || []).filter(function (item) {
      if (activeFilter === 'policy' && item.kind !== 'policy') return false;
      if (activeFilter === 'tool' && item.kind === 'policy') return false;
      if (activeFilter === 'blocked' && item.ok) return false;
      if (q) {
        var hay = [item.tool, item.target, item.level, item.status, item.detail, item.source].join(' ').toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
    var tbody = $('logBody');
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="8"><div class="empty-state">Không có bản ghi phù hợp.</div></td></tr>';
      return;
    }
    var html = '';
    rows.slice(0, 100).forEach(function (r, idx) {
      var key = logRowKey(r, idx);
      var expanded = expandedLogKey === key;
      var targetTxt = r.target ? ' <span class="muted-text">' + esc(r.target) + '</span>' : '';
      html += '<tr class="clickable" tabindex="0" data-log-key="' + esc(key) + '" aria-expanded="' + (expanded ? 'true' : 'false') + '">' +
        '<td class="time-cell mono">' + esc(fmtTime(r.tsMs)) + '</td>' +
        '<td>' + esc(kindLabel(r.kind)) + '</td>' +
        '<td><strong>' + esc(r.tool || '-') + '</strong>' + targetTxt + '</td>' +
        '<td>' + levelBadge(r.level) + '</td>' +
        '<td>' + statusBadge(!!r.ok, r.status) + '</td>' +
        '<td class="num mono">' + (r.elapsedMs ? esc(Number(r.elapsedMs).toFixed(1)) + ' ms' : '-') + '</td>' +
        '<td class="num mono">' + (r.totalTokens ? esc(fmtNum(r.totalTokens)) : '-') + '</td>' +
        '<td class="num mono">' + (r.savedTokensEst ? '+' + esc(fmtNum(r.savedTokensEst)) : '-') + '</td>' +
        '</tr>';
      if (expanded) html += '<tr class="detail-row"><td colspan="8">' + renderLogDetail(r) + '</td></tr>';
    });
    tbody.innerHTML = html;
    var trs = tbody.querySelectorAll('tr[data-log-key]');
    for (var i = 0; i < trs.length; i++) {
      (function (tr) {
        var activate = function () {
          var k = tr.getAttribute('data-log-key') || '';
          expandedLogKey = (expandedLogKey === k) ? null : k;
          renderActivityTable();
        };
        tr.addEventListener('click', activate);
        tr.addEventListener('keydown', function (ev) {
          if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); activate(); }
        });
      })(trs[i]);
    }
  }

  function isSystemLocked() {
    if (lastSystemState && typeof lastSystemState.systemLocked === 'boolean') return lastSystemState.systemLocked;
    if (lastState && lastState.appConsentSummary && typeof lastState.appConsentSummary.systemLocked === 'boolean') return lastState.appConsentSummary.systemLocked;
    return false;
  }

  function renderStatusStrip() {
    var box = $('statusStrip');
    if (!box) return;
    if (!lastState) {
      box.innerHTML = '<div class="status-tile"><span class="skeleton skeleton-block" style="height:16px;"></span></div>'.repeat(5);
      return;
    }
    var s = lastState;
    var pip = lastSystemState && lastSystemState.pip ? lastSystemState.pip : null;
    var pipTxt = pip ? (pip.active ? ('Đang bật' + (pip.mode ? ' · ' + pip.mode : '')) : 'Đang tắt') : 'Đang kiểm tra';
    var pipDot = pip ? (pip.active ? 'ok' : 'off') : 'off';
    var tiles = [
      { label: 'Engine', value: s.daemonRunning ? ('Đang chạy' + (s.daemonPid ? ' · PID ' + s.daemonPid : '')) : 'Chờ lệnh', dot: s.daemonRunning ? 'ok' : 'off' },
      { label: 'Watchdog', value: s.watchdogPid ? ('PID ' + s.watchdogPid) : 'Sẵn sàng', dot: s.watchdogPid ? 'ok' : 'off' },
      { label: 'Client kết nối', value: String(Number(s.activeClients || 0)), dot: Number(s.activeClients || 0) > 0 ? 'ok' : 'off' },
      { label: 'Tự khởi động', value: s.autostartEnabled ? 'Đang bật' : 'Đang tắt', dot: s.autostartEnabled ? 'ok' : 'off' },
      { label: 'PiP', value: pipTxt, dot: pipDot }
    ];
    box.innerHTML = tiles.map(function (t) {
      return '<div class="status-tile"><span class="status-dot ' + t.dot + '"></span><div class="status-body"><div class="status-label">' + esc(t.label) + '</div><div class="status-value">' + esc(t.value) + '</div></div></div>';
    }).join('');
  }

  function renderState(s) {
    lastState = s;
    var prof = s.policyProfile || { mode: 'strict' };
    var mode = prof.mode || 'strict';
    var killed = !!s.killSwitchActive;
    var paused = killed || !!s.pausedForHuman;

    var modeButtons = document.querySelectorAll('.seg-mode button[data-mode]');
    for (var i = 0; i < modeButtons.length; i++) {
      var active = !paused && modeButtons[i].dataset.mode === mode;
      modeButtons[i].classList.toggle('active', active);
      modeButtons[i].setAttribute('aria-pressed', active ? 'true' : 'false');
    }

    var cd = $('countdownPill');
    if (mode === 'unrestricted' && prof.remainingSeconds != null) {
      cd.textContent = 'Tự trở về sau ' + fmtCountdown(prof.remainingSeconds);
      cd.classList.add('show');
    } else {
      cd.textContent = '';
      cd.classList.remove('show');
    }

    var killBtn = $('btnKill');
    if (paused) {
      killBtn.className = 'btn btn-ok';
      killBtn.innerHTML = ICON_PLAY + '<span id="killLabel" class="kill-label">Tiếp tục hoạt động</span>';
      killBtn.setAttribute('aria-label', 'Tiếp tục hoạt động');
    } else {
      killBtn.className = 'btn btn-danger';
      killBtn.innerHTML = ICON_PAUSE + '<span id="killLabel" class="kill-label">Tạm dừng khẩn cấp</span>';
      killBtn.setAttribute('aria-label', 'Tạm dừng khẩn cấp');
    }

    var banner = $('modeBanner');
    var bannerText = $('modeBannerText');
    if (killed) {
      banner.className = 'banner show warn-killed';
      bannerText.textContent = 'Hệ thống đang tạm dừng khẩn cấp — Toàn bộ thao tác tự động đã được khóa.';
    } else if (mode === 'unrestricted') {
      banner.className = 'banner show warn-unrestricted';
      bannerText.textContent = 'Chế độ Mở rộng đang bật — Toàn quyền tạm thời, tự trở về Tiêu chuẩn khi hết hạn hoặc khởi động lại.';
    } else if (mode === 'turbo') {
      banner.className = 'banner show warn-turbo';
      bannerText.textContent = 'Chế độ Nhanh đang bật — Tự động duyệt thao tác L2, vẫn giữ bảo vệ L3 và mật khẩu.';
    } else {
      banner.className = 'banner';
      bannerText.textContent = '';
    }

    var footEngineDot = $('footEngineDot'), footEngineVal = $('footEngineVal');
    footEngineDot.className = 'foot-dot ' + (s.daemonRunning ? 'ok' : 'off');
    footEngineVal.textContent = s.daemonRunning ? 'Đang chạy' : 'Chờ lệnh';
    var footWatchdogDot = $('footWatchdogDot'), footWatchdogVal = $('footWatchdogVal');
    footWatchdogDot.className = 'foot-dot ' + (s.watchdogPid ? 'ok' : 'off');
    footWatchdogVal.textContent = s.watchdogPid ? ('PID ' + s.watchdogPid) : 'Sẵn sàng';
    $('footVersion').textContent = 'v' + String(s.version || '');

    renderStatusStrip();

    var m = s.metrics || {};
    var kpiCalls = $('kpiCalls'), kpiUsed = $('kpiUsed'), kpiSaved = $('kpiSaved'), kpiLatency = $('kpiLatency');
    kpiCalls.classList.remove('skeleton');
    kpiUsed.classList.remove('skeleton');
    kpiSaved.classList.remove('skeleton');
    kpiLatency.classList.remove('skeleton');
    kpiCalls.textContent = fmtNum(m.totalCalls);
    kpiUsed.textContent = fmtNum(m.totalTokens);
    $('kpiInOut').textContent = 'Vào ' + fmtNum(m.totalInputTokens) + ' · Ra ' + fmtNum(m.totalOutputTokens);
    kpiSaved.textContent = fmtNum(m.totalSavedTokensEst);
    $('kpiSavedPct').textContent = (Number(m.savingsPct) || 0).toFixed(1) + '% so với 1080p full-screen';
    var sumCalls = 0, sumMs = 0;
    var byTool = m.byTool || {};
    Object.keys(byTool).forEach(function (k) {
      var bt = byTool[k] || {};
      var calls = Number(bt.calls) || 0;
      sumCalls += calls;
      sumMs += calls * (Number(bt.avgElapsedMs) || 0);
    });
    var avgMs = sumCalls > 0 ? (sumMs / sumCalls) : 0;
    kpiLatency.textContent = avgMs.toFixed(1) + ' ms';
    $('kpiImg').textContent = 'Ảnh gửi model: ' + fmtNum(m.totalImageTokens) + ' tok';

    renderTimeline(m.recentEvents || []);
    renderToolBars(byTool);
    renderRecent();
    renderActivityTable();

    var ss = s.skillSummary || {};
    $('navRecDot').classList.toggle('show', !!ss.recordingActive);
    var skillBadge = $('navSkillsBadge');
    var skillCount = Number(ss.skillCount || 0);
    skillBadge.textContent = String(skillCount);
    skillBadge.classList.add('show');

    var ac = s.appConsentSummary || {};
    var pendingApps = Number(ac.pendingCount || 0);
    var appsBadge = $('navAppsBadge');
    appsBadge.textContent = String(pendingApps);
    appsBadge.classList.toggle('show', pendingApps > 0);

    renderInputGapSettings();
  }

  function verifyBadge(ident) {
    var id = (ident && typeof ident === 'object') ? ident : {};
    if (id.signed === true) {
      var src = String(id.signatureSource || 'embedded').toLowerCase();
      var lbl = src === 'catalog' ? 'Đã ký · Catalog' : 'Đã ký · Embedded';
      return '<span class="badge badge-ok">' + lbl + '</span>';
    }
    return '<span class="badge badge-neutral">Chưa ký</span>';
  }

  function applyAppsPolicyLock(systemLocked) {
    var ids = ['appDefaultAccess', 'chkAllowPersistent', 'chkAllowUnsigned', 'chkRequireInteractive', 'btnSaveAppPolicy'];
    ids.forEach(function (id) {
      var el = $(id);
      if (el) el.disabled = !!systemLocked;
    });
    $('appsLockedNotice').style.display = systemLocked ? 'flex' : 'none';
    var addBtn = $('btnAddRule');
    if (addBtn) addBtn.disabled = !!systemLocked;
    var saveRuleBtn = $('btnSaveRule');
    if (saveRuleBtn) saveRuleBtn.disabled = !!systemLocked;
  }

  function renderApps(st) {
    lastAppsState = st || {};
    var rules = (st && st.appRules && typeof st.appRules === 'object') ? st.appRules : {};
    var allowPersistent = rules.allowPersistentApproval !== false;
    var allowUnsigned = rules.allowUnsignedPersistent === true;
    var requireInteractive = rules.requireInteractiveConsent === true;
    var defAccess = String(rules.defaultAppAccess || 'allow');
    var systemLocked = !!(st && st.systemLocked);
    var statusTxt = String((st && st.status) || 'UNKNOWN');

    var tamper = $('appsTamperBanner');
    if (st && st.consentTampered === true) {
      tamper.textContent = 'Dữ liệu quyền ứng dụng không vượt qua kiểm tra toàn vẹn (' + statusTxt + '). Hãy xem lại trước khi tiếp tục.';
      tamper.style.display = 'flex';
    } else {
      tamper.textContent = '';
      tamper.style.display = 'none';
    }

    if (!appPolicyDirty) {
      $('appDefaultAccess').value = defAccess;
      $('chkAllowPersistent').checked = allowPersistent;
      $('chkAllowUnsigned').checked = allowUnsigned;
      $('chkRequireInteractive').checked = requireInteractive;
    }
    applyAppsPolicyLock(systemLocked);

    var pending = (st && Array.isArray(st.pending)) ? st.pending : [];
    $('appsPendingCount').textContent = pending.length + ' yêu cầu';
    var pendingBox = $('appsPendingBox');
    if (!pending.length) {
      pendingBox.innerHTML = '<div class="empty-state">Không có yêu cầu quyền ứng dụng nào đang chờ duyệt.</div>';
    } else {
      pendingBox.innerHTML = pending.map(function (p, idx) {
        var item = (p && typeof p === 'object') ? p : {};
        var ident = (item.identity && typeof item.identity === 'object') ? item.identity : {};
        var displayName = String(ident.displayName || ident.processName || 'Ứng dụng');
        var signed = ident.signed === true;
        var publisher = String(ident.publisher || 'Chưa ký số');
        var exePath = String(ident.exePath || ident.normalizedExePath || '-');
        var aumid = String(ident.aumid || '').trim();
        var shaShort = String(ident.sha256 || '').slice(0, 16) || '-';
        var action = String(item.action || '-');
        var requestedAt = String(item.requestedAtUtc || '-');
        var persistentDisabled = !allowPersistent || (!signed && !aumid && !allowUnsigned);
        var persistTip = 'Ghi nhớ quyền cho ứng dụng này.';
        if (!allowPersistent) {
          persistTip = 'Không thể ghi nhớ: chính sách allowPersistentApproval đang tắt.';
        } else if (!signed && !aumid && !allowUnsigned) {
          persistTip = 'Không thể ghi nhớ: ứng dụng chưa ký và không có AUMID (allowUnsignedPersistent đang tắt).';
        }
        return '<div class="cand-card">' +
          '<div class="cand-row">' +
            '<div class="cand-info">' +
              '<div class="cand-title"><strong>' + esc(displayName) + '</strong> ' + verifyBadge(ident) +
              '<span class="muted-text">' + esc(publisher) + '</span></div>' +
            '</div>' +
            '<div class="cand-actions">' +
              '<button type="button" class="btn btn-sm" data-pending-idx="' + idx + '" data-decision="deny" data-scope="session">Từ chối</button>' +
              '<button type="button" class="btn btn-sm btn-primary" data-pending-idx="' + idx + '" data-decision="allow" data-scope="session">Cho phép phiên này</button>' +
              '<button type="button" class="btn btn-sm btn-ok" data-pending-idx="' + idx + '" data-decision="allow" data-scope="persistent" ' + (persistentDisabled ? 'disabled ' : '') + 'title="' + esc(persistTip) + '">Ghi nhớ</button>' +
            '</div>' +
          '</div>' +
          '<div class="muted-text mt-12" style="line-height:1.7;">' +
            '<div>Nhà phát hành: <strong>' + esc(publisher) + '</strong> · SHA-256: <span class="mono">' + esc(shaShort) + '</span></div>' +
            '<div>Đường dẫn: <span class="mono break">' + esc(exePath) + '</span></div>' +
            '<div>AUMID: <span class="mono break">' + esc(aumid || '-') + '</span></div>' +
            '<div>Hành động: ' + esc(action) + ' · Yêu cầu lúc: <span class="mono">' + esc(requestedAt) + '</span></div>' +
          '</div>' +
        '</div>';
      }).join('');
      var pbtns = pendingBox.querySelectorAll('button[data-pending-idx]');
      for (var i = 0; i < pbtns.length; i++) {
        (function (btn) {
          btn.addEventListener('click', function () {
            submitAppConsent(Number(btn.dataset.pendingIdx), String(btn.dataset.decision || ''), String(btn.dataset.scope || ''));
          });
        })(pbtns[i]);
      }
    }

    var grants = (st && Array.isArray(st.grants)) ? st.grants : [];
    $('appsGrantCount').textContent = grants.length + ' quyền';
    var grantsBody = $('appsGrantsBody');
    if (!grants.length) {
      grantsBody.innerHTML = '<tr><td colspan="6"><div class="empty-state">Chưa có quyền ứng dụng nào được ghi nhận.</div></td></tr>';
    } else {
      grantsBody.innerHTML = grants.map(function (g, idx) {
        var grant = (g && typeof g === 'object') ? g : {};
        var ident = (grant.identity && typeof grant.identity === 'object') ? grant.identity : {};
        var displayName = String(ident.displayName || ident.processName || 'Ứng dụng');
        var publisher = String(ident.publisher || 'Chưa ký số');
        var exePath = String(ident.exePath || ident.normalizedExePath || '-');
        var scope = String(grant.scope || '');
        var decision = String(grant.decision || '');
        var grantedBy = String(grant.grantedBy || '-');
        var createdAt = String(grant.createdAtUtc || '-');
        var scopeCls = scope === 'persistent' ? 'badge-warn' : 'badge-neutral';
        var decCls = decision === 'deny' ? 'badge-danger' : 'badge-ok';
        return '<tr>' +
          '<td><strong>' + esc(displayName) + '</strong><div class="muted-text">' + esc(publisher) + '</div><div class="muted-text mono break">' + esc(exePath) + '</div></td>' +
          '<td><span class="badge ' + scopeCls + '">' + esc(scope) + '</span></td>' +
          '<td><span class="badge ' + decCls + '">' + esc(decision) + '</span></td>' +
          '<td>' + esc(grantedBy) + '</td>' +
          '<td class="time-cell mono">' + esc(createdAt) + '</td>' +
          '<td><button type="button" class="btn btn-sm" data-grant-idx="' + idx + '">Thu hồi</button></td>' +
        '</tr>';
      }).join('');
      var gbtns = grantsBody.querySelectorAll('button[data-grant-idx]');
      for (var j = 0; j < gbtns.length; j++) {
        (function (btn) {
          btn.addEventListener('click', function () { revokeGrant(Number(btn.dataset.grantIdx)); });
        })(gbtns[j]);
      }
    }

    var ruleList = (Array.isArray(rules.rules)) ? rules.rules : [];
    $('appsRulesCount').textContent = ruleList.length + ' quy tắc';
    var rulesBox = $('appsRulesBox');
    if (!ruleList.length) {
      rulesBox.innerHTML = '<div class="empty-state">Chưa có quy tắc ứng dụng nào. Chọn Thêm quy tắc để tạo quy tắc mới.</div>';
    } else {
      var rowsHtml = ruleList.map(function (rule, idx) {
        var r = (rule && typeof rule === 'object') ? rule : {};
        var match = (r.match && typeof r.match === 'object') ? r.match : {};
        var parts = [];
        if (match.exe) parts.push('exe: ' + match.exe);
        if (match.publisher) parts.push('publisher: ' + match.publisher);
        if (match.product) parts.push('product: ' + match.product);
        if (match.aumid) parts.push('aumid: ' + match.aumid);
        if (match.sha256) parts.push('sha256: ' + String(match.sha256).slice(0, 16));
        var matchTxt = parts.length ? parts.join(' · ') : '-';
        var access = String(r.access || 'prompt');
        var accessCls = access === 'allow' ? 'badge-ok' : (access === 'deny' ? 'badge-danger' : 'badge-warn');
        var accessLbl = access === 'allow' ? 'Cho phép' : (access === 'deny' ? 'Từ chối' : 'Hỏi trước');
        var launchCls = 'badge-neutral', launchLbl = 'Mặc định';
        if (r.launch === true) { launchCls = 'badge-ok'; launchLbl = 'Cho phép'; }
        else if (r.launch === false) { launchCls = 'badge-danger'; launchLbl = 'Chặn'; }
        return '<tr>' +
          '<td class="mono">' + esc(r.id || '-') + '</td>' +
          '<td class="mono break">' + esc(matchTxt) + '</td>' +
          '<td><span class="badge ' + accessCls + '">' + esc(accessLbl) + '</span></td>' +
          '<td><span class="badge ' + launchCls + '">' + esc(launchLbl) + '</span></td>' +
          '<td><button type="button" class="btn btn-sm btn-danger-ghost" data-rule-idx="' + idx + '" ' + (systemLocked ? 'disabled' : '') + '>Xóa</button></td>' +
        '</tr>';
      }).join('');
      rulesBox.innerHTML = '<div class="table-wrap"><table><thead><tr><th>Mã</th><th>Tiêu chí khớp</th><th>Quyền</th><th>Khởi chạy</th><th>Thao tác</th></tr></thead><tbody>' + rowsHtml + '</tbody></table></div>';
      var rbtns = rulesBox.querySelectorAll('button[data-rule-idx]');
      for (var q = 0; q < rbtns.length; q++) {
        (function (btn) {
          btn.addEventListener('click', function () { deleteRule(Number(btn.dataset.ruleIdx)); });
        })(rbtns[q]);
      }
    }
  }

  async function submitAppConsent(idx, decision, scope) {
    var st = lastAppsState || {};
    var pending = (st && Array.isArray(st.pending)) ? st.pending : [];
    var p = pending[idx];
    if (!p || typeof p !== 'object') return;
    var ident = (p.identity && typeof p.identity === 'object') ? p.identity : {};
    var payload = {
      requestId: String(p.requestId || ''),
      hwnd: String(p.hwnd || ''),
      pid: Number(p.pid || 0),
      exePath: String(ident.exePath || ident.normalizedExePath || ''),
      decision: String(decision || ''),
      scope: String(scope || '')
    };
    var d = await apiPost('/api/apps/consent', payload);
    if (d && d.ok) {
      var lbl = decision === 'deny' ? 'Đã từ chối yêu cầu.' : (scope === 'persistent' ? 'Đã ghi nhớ quyền cho ứng dụng.' : 'Đã cho phép cho phiên này.');
      showToast(lbl);
    }
    await fetchApps();
  }

  async function revokeGrant(idx) {
    var st = lastAppsState || {};
    var grants = (st && Array.isArray(st.grants)) ? st.grants : [];
    var g = grants[idx];
    if (!g || typeof g !== 'object') return;
    var ident = (g.identity && typeof g.identity === 'object') ? g.identity : {};
    var payload = {
      grantId: String(g.grantId || ''),
      exe: String(ident.exePath || ident.normalizedExePath || ''),
      aumid: String(ident.aumid || ''),
      publisher: String(ident.publisher || ''),
      allSession: false,
      clearPending: false
    };
    var d = await apiPost('/api/apps/revoke', payload);
    if (d && d.ok) showToast('Đã thu hồi quyền (' + String(Number(d.removedCount || 0)) + ' bản ghi).');
    await fetchApps();
  }

  async function revokeAllSession() {
    if (!window.confirm('Thu hồi toàn bộ quyền tạm thời của phiên hiện tại?')) return;
    var d = await apiPost('/api/apps/revoke', { allSession: true, clearPending: false });
    if (d && d.ok) showToast('Đã thu hồi ' + String(Number(d.removedCount || 0)) + ' quyền phiên.');
    await fetchApps();
  }

  async function saveAppPolicy() {
    if (isSystemLocked()) return;
    var payload = {
      defaultAppAccess: $('appDefaultAccess').value,
      allowPersistentApproval: $('chkAllowPersistent').checked,
      allowUnsignedPersistent: $('chkAllowUnsigned').checked,
      requireInteractiveConsent: $('chkRequireInteractive').checked
    };
    var d = await apiPost('/api/policy/app-rules', payload);
    if (d && d.ok) {
      appPolicyDirty = false;
      showToast('Đã lưu chính sách quyền ứng dụng.');
    }
    await fetchApps();
  }

  function openRuleModal() {
    if (isSystemLocked()) return;
    ['ruleId', 'ruleExe', 'rulePublisher', 'ruleProduct', 'ruleAumid', 'ruleSha256'].forEach(function (id) { $(id).value = ''; });
    $('ruleAccess').value = 'prompt';
    $('ruleLaunch').value = 'default';
    var saveBtn = $('btnSaveRule');
    if (saveBtn) saveBtn.disabled = isSystemLocked();
    openModal('ruleModal');
  }
  async function saveNewRule() {
    if (isSystemLocked()) return;
    var exe = $('ruleExe').value.trim();
    var publisher = $('rulePublisher').value.trim();
    var product = $('ruleProduct').value.trim();
    var aumid = $('ruleAumid').value.trim();
    var sha256 = $('ruleSha256').value.trim().toLowerCase();
    if (!exe && !publisher && !product && !aumid && !sha256) {
      showToast('Cần nhập ít nhất một tiêu chí khớp cho quy tắc.', true);
      return;
    }
    var rules = (lastAppsState && lastAppsState.appRules && Array.isArray(lastAppsState.appRules.rules)) ? lastAppsState.appRules.rules : [];
    var nextRules = rules.map(function (rule) {
      var r = (rule && typeof rule === 'object') ? rule : {};
      var mt = (r.match && typeof r.match === 'object') ? r.match : {};
      return {
        id: r.id || null,
        match: {
          aumid: mt.aumid || null,
          exe: mt.exe || null,
          publisher: mt.publisher || null,
          product: mt.product || null,
          sha256: mt.sha256 ? String(mt.sha256).toLowerCase() : null
        },
        access: String(r.access || 'prompt'),
        launch: (typeof r.launch === 'boolean') ? r.launch : null
      };
    });
    var launchSel = $('ruleLaunch').value;
    var launch = launchSel === 'allow' ? true : (launchSel === 'block' ? false : null);
    nextRules.push({
      id: $('ruleId').value.trim() || null,
      match: {
        aumid: aumid || null,
        exe: exe || null,
        publisher: publisher || null,
        product: product || null,
        sha256: sha256 || null
      },
      access: $('ruleAccess').value,
      launch: launch
    });
    var d = await apiPost('/api/policy/app-rules', { rules: nextRules });
    if (d && d.ok) {
      appPolicyDirty = false;
      closeModal('ruleModal');
      showToast('Đã thêm quy tắc ứng dụng.');
    }
    await fetchApps();
  }
  async function deleteRule(idx) {
    if (isSystemLocked()) return;
    var rules = (lastAppsState && lastAppsState.appRules && Array.isArray(lastAppsState.appRules.rules)) ? lastAppsState.appRules.rules : [];
    if (!rules[idx]) return;
    if (!window.confirm('Xóa quy tắc ứng dụng này?')) return;
    var nextRules = [];
    for (var i = 0; i < rules.length; i++) {
      if (i === idx) continue;
      var r = rules[i] || {};
      var mt = (r.match && typeof r.match === 'object') ? r.match : {};
      nextRules.push({
        id: r.id || null,
        match: {
          aumid: mt.aumid || null,
          exe: mt.exe || null,
          publisher: mt.publisher || null,
          product: mt.product || null,
          sha256: mt.sha256 ? String(mt.sha256).toLowerCase() : null
        },
        access: String(r.access || 'prompt'),
        launch: (typeof r.launch === 'boolean') ? r.launch : null
      });
    }
    var d = await apiPost('/api/policy/app-rules', { rules: nextRules });
    if (d && d.ok) {
      appPolicyDirty = false;
      showToast('Đã xóa quy tắc ứng dụng.');
    }
    await fetchApps();
  }

  function renderSkillStudio(st) {
    lastSkillState = st || {};
    var s = lastSkillState;
    var recOn = !!s.recordingActive;
    var act = s.activeTrace;
    var btn = $('btnRecToggle');
    var txt = $('recStatusTxt');
    var actBox = $('activeTraceBox');
    if (recOn) {
      btn.className = 'btn btn-danger';
      btn.textContent = 'Dừng ghi';
      var actLabel = act ? String(act.label || act.traceId || '') : '';
      var stepCount = act ? Number(act.stepCount || 0) : 0;
      txt.textContent = 'Đang ghi: ' + actLabel + ' (' + stepCount + ' bước)';
      txt.style.color = 'var(--danger-fg)';
    } else {
      btn.className = 'btn btn-primary';
      btn.textContent = 'Bắt đầu ghi';
      txt.textContent = 'Chưa ghi. Nhập tên tác vụ, bấm Bắt đầu ghi, chạy tác vụ hai lần rồi chọn Biên dịch.';
      txt.style.color = '';
    }
    if (act && Array.isArray(act.stepsPreview) && act.stepsPreview.length) {
      actBox.innerHTML = '<div class="step-chips">' + act.stepsPreview.map(function (p) { return '<span class="step-chip">' + esc(p) + '</span>'; }).join('') + '</div>';
    } else {
      actBox.innerHTML = '';
    }

    var cands = Array.isArray(s.candidates) ? s.candidates : [];
    $('candCountLbl').textContent = cands.length + ' ứng viên';
    var cBox = $('candidatesBox');
    if (!cands.length) {
      cBox.innerHTML = '<div class="empty-state">Chưa có nhóm từ hai bản ghi tương thích. Hãy ghi nhận hoặc chạy tác vụ ít nhất hai lần để tự suy luận tham số.</div>';
    } else {
      cBox.innerHTML = cands.map(function (c, idx) {
        var win = c.targetWindow || {};
        var winLbl = [win.processName, win.title].filter(Boolean).join(' · ') || 'desktop';
        var chips = (c.stepsPreview || []).map(function (p) { return '<span class="step-chip">' + esc(p) + '</span>'; }).join('');
        var sig = String(c.signature || '');
        var val = Object.prototype.hasOwnProperty.call(candInputVals, sig) ? candInputVals[sig] : String(c.suggestedSkillId || '');
        return '<div class="cand-card">' +
          '<div class="cand-row">' +
            '<div class="cand-info">' +
              '<div class="cand-title"><strong>' + esc(winLbl) + '</strong>' +
                '<span class="badge badge-ok">' + esc(Number(c.traceCount) || 0) + ' bản ghi · ' + esc(Number(c.stepCount) || 0) + ' bước</span></div>' +
              '<div class="step-chips">' + chips + '</div>' +
            '</div>' +
            '<div class="cand-actions">' +
              '<input type="text" class="input" data-candidate-sig="' + esc(sig) + '" value="' + esc(val) + '" aria-label="Mã kịch bản" />' +
              '<button type="button" class="btn btn-sm btn-primary" data-candidate-idx="' + idx + '">Biên dịch</button>' +
            '</div>' +
          '</div>' +
        '</div>';
      }).join('');
      var inputs = cBox.querySelectorAll('input[data-candidate-sig]');
      for (var i = 0; i < inputs.length; i++) {
        (function (inp) {
          inp.addEventListener('input', function () { candInputVals[inp.dataset.candidateSig] = inp.value; });
        })(inputs[i]);
      }
      var cbtns = cBox.querySelectorAll('button[data-candidate-idx]');
      for (var j = 0; j < cbtns.length; j++) {
        (function (b) {
          b.addEventListener('click', function () { compileCandidate(Number(b.dataset.candidateIdx)); });
        })(cbtns[j]);
      }
    }

    var skills = Array.isArray(s.skills) ? s.skills : [];
    $('skillCountLbl').textContent = skills.length + ' kịch bản';
    var tbody = $('skillsBody');
    if (!skills.length) {
      tbody.innerHTML = '<tr><td colspan="7"><div class="empty-state">Chưa có kịch bản nào được biên dịch hoặc nhập.</div></td></tr>';
    } else {
      tbody.innerHTML = skills.map(function (sk) {
        var slots = (sk.slots || []).map(function (x) { return '$' + x; }).join(', ') || '-';
        var hmacBadge = sk.hmacValid ? '<span class="badge badge-ok">HMAC hợp lệ</span>' : '<span class="badge badge-danger">Sai chữ ký</span>';
        var lvlBadge = sk.requiresApproval ? ' <span class="badge badge-warn">L2</span>' : ' <span class="badge badge-neutral">L1</span>';
        var stObj = sk.stats || {};
        var runs = Number(stObj.runs || 0);
        var avgTxt = stObj.avgStepMs ? ' · ' + Number(stObj.avgStepMs).toFixed(0) + ' ms' : '';
        var sid = String(sk.skillId || '');
        return '<tr>' +
          '<td class="mono"><strong>' + esc(sid) + '</strong></td>' +
          '<td class="muted-text">' + esc(sk.description || sk.error || '') + '</td>' +
          '<td class="mono">' + esc(slots) + '</td>' +
          '<td class="num mono">' + esc(Number(sk.steps) || 0) + '</td>' +
          '<td>' + hmacBadge + lvlBadge + '</td>' +
          '<td class="num mono">' + esc(runs) + esc(avgTxt) + '</td>' +
          '<td><div class="toolbar">' +
            '<button type="button" class="btn btn-sm" data-export-skill="' + esc(sid) + '" ' + (sk.hmacValid ? '' : 'disabled') + '>Xuất tệp</button>' +
            '<button type="button" class="btn btn-sm btn-danger-ghost" data-delete-skill="' + esc(sid) + '">Xóa</button>' +
          '</div></td>' +
        '</tr>';
      }).join('');
      var ebtns = tbody.querySelectorAll('button[data-export-skill]');
      for (var k = 0; k < ebtns.length; k++) {
        (function (b) {
          b.addEventListener('click', function () { exportSkill(String(b.dataset.exportSkill || '')); });
        })(ebtns[k]);
      }
      var dbtns = tbody.querySelectorAll('button[data-delete-skill]');
      for (var q = 0; q < dbtns.length; q++) {
        (function (b) {
          b.addEventListener('click', function () { deleteSkill(String(b.dataset.deleteSkill || '')); });
        })(dbtns[q]);
      }
    }
  }

  async function toggleRecording() {
    var recOn = !!(lastSkillState && lastSkillState.recordingActive);
    if (recOn) {
      var d = await apiPost('/api/skills/trace/stop', {});
      if (d && d.ok) showToast('Đã lưu bản ghi (' + String(Number(d.stepCount || 0)) + ' bước).');
    } else {
      var label = ($('recLabelInput').value || '').trim();
      var d2 = await apiPost('/api/skills/trace/start', { label: label });
      if (d2 && d2.ok) showToast('Đang ghi nhận thao tác.');
    }
    await fetchSkills();
  }
  async function compileCandidate(idx) {
    var c = (lastSkillState && Array.isArray(lastSkillState.candidates)) ? lastSkillState.candidates[idx] : null;
    if (!c) return;
    var sig = String(c.signature || '');
    var skillId = '';
    var inputs = document.querySelectorAll('#candidatesBox input[data-candidate-sig]');
    for (var i = 0; i < inputs.length; i++) {
      if (inputs[i].dataset.candidateSig === sig) { skillId = inputs[i].value.trim(); break; }
    }
    if (!skillId) skillId = String(c.suggestedSkillId || '');
    var d = await apiPost('/api/skills/compile', { skillId: skillId, traceIds: c.traceIds });
    if (d && d.ok) {
      candInputVals = {};
      showToast('Đã biên dịch kịch bản \'' + String((d.skill && d.skill.skillId) || skillId) + '\'.');
    }
    await fetchSkills();
  }
  async function mineSkills() {
    var d = await apiPost('/api/skills/mine', { minRuns: 2 });
    if (d && d.ok) showToast('Đã tổng hợp: ' + String((d.compiled || []).length) + ' kịch bản mới.');
    await fetchSkills();
  }
  function exportSkill(skillId) {
    window.location.href = '/api/skills/export?id=' + encodeURIComponent(skillId);
  }
  async function deleteSkill(skillId) {
    if (!window.confirm('Xóa kịch bản \'' + skillId + '\' khỏi thư viện cục bộ?')) return;
    var d = await apiPost('/api/skills/delete', { skillId: skillId });
    if (d && d.ok) showToast('Đã xóa kịch bản \'' + skillId + '\'.');
    await fetchSkills();
  }

  function openImportModal() {
    pendingImport = null;
    $('packFileInp').value = '';
    $('packJsonInp').value = '';
    $('importSkillIdInp').value = '';
    $('chkOverwriteSkill').checked = false;
    $('importErrorBox').style.display = 'none';
    $('importPreviewBox').style.display = 'none';
    $('btnConfirmImport').disabled = true;
    openModal('importModal');
  }
  function loadPackFile(inp) {
    var f = inp.files && inp.files[0];
    if (!f) return;
    var reader = new FileReader();
    reader.onload = function () {
      $('packJsonInp').value = String(reader.result || '');
      previewImportPack();
    };
    reader.readAsText(f, 'utf-8');
  }
  async function previewImportPack() {
    pendingImport = null;
    var errBox = $('importErrorBox');
    var prevBox = $('importPreviewBox');
    var confirmBtn = $('btnConfirmImport');
    errBox.style.display = 'none';
    prevBox.style.display = 'none';
    confirmBtn.disabled = true;
    var packObj = null;
    try {
      packObj = JSON.parse($('packJsonInp').value || '');
    } catch (e) {
      errBox.textContent = 'JSON không hợp lệ: ' + e.message;
      errBox.style.display = 'block';
      return;
    }
    var overrideId = ($('importSkillIdInp').value || '').trim() || null;
    try {
      var res = await fetch('/api/skills/import/preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CU-CSRF': window.__CU_CSRF__ },
        body: JSON.stringify({ pack: packObj, skillId: overrideId })
      });
      var data = await res.json();
      if (!res.ok || !data.ok) {
        errBox.textContent = 'Bị từ chối (' + String(data.status || res.status) + '): ' + String(data.detail || data.error || 'Gói không an toàn');
        errBox.style.display = 'block';
        return;
      }
      pendingImport = { pack: packObj, skillId: overrideId, previewHash: data.previewHash };
      var p = data.preview || {};
      var warns = (p.warnings || []).map(function (w) { return '<div class="callout warn">' + esc(w) + '</div>'; }).join('');
      var conflictWarn = data.overwriteConflict
        ? '<div class="callout warn">Mã kịch bản này đã tồn tại cục bộ. Bật "Ghi đè" hoặc đổi mã kịch bản mới.</div>'
        : '';
      var win = p.targetWindow || {};
      var stepRows = (p.steps || []).map(function (st) {
        var cls = st.policyLevel === 'L2' ? 'badge-warn' : (st.policyLevel === 'L3' ? 'badge-danger' : 'badge-neutral');
        return '<tr><td class="mono">' + esc(st.stepIndex) + '</td><td><span class="badge ' + cls + '">' + esc(st.policyLevel) + '</span></td><td>' + esc(st.summary) + '</td><td class="muted-text">' + esc(st.postcondition || '-') + '</td></tr>';
      }).join('');
      var slotsTxt = (p.slots || []).map(function (x) { return '$' + x; }).join(', ') || 'không có';
      prevBox.innerHTML = warns + conflictWarn +
        '<div class="muted-text mb-16" style="line-height:1.7;">' +
          '<strong>' + esc(p.skillId) + '</strong> · Đích: <span class="mono">' + esc(win.processName || win.origin || 'desktop') + '</span> · Tham số: <span class="mono">' + esc(slotsTxt) + '</span> · ' +
          'Yêu cầu duyệt L2 khi chạy: <strong>' + (p.requiresApproval ? 'Có (L2)' : 'Không (L1)') + '</strong>' +
        '</div>' +
        '<div class="table-wrap"><table><thead><tr><th>#</th><th>Cấp</th><th>Hành động</th><th>Điều kiện sau</th></tr></thead><tbody>' + stepRows + '</tbody></table></div>';
      prevBox.style.display = 'block';
      confirmBtn.disabled = false;
    } catch (e) {
      errBox.textContent = 'Không quét được gói: ' + e.message;
      errBox.style.display = 'block';
    }
  }
  async function confirmImportPack() {
    if (!pendingImport) return;
    var overwrite = $('chkOverwriteSkill').checked;
    var d = await apiPost('/api/skills/import/confirm', {
      pack: pendingImport.pack,
      skillId: pendingImport.skillId,
      previewHash: pendingImport.previewHash,
      overwrite: overwrite,
      confirmed: true
    });
    if (d && d.ok) {
      closeModal('importModal');
      showToast('Đã nhập và ký cục bộ kịch bản \'' + String(d.skillId || '') + '\'.');
      await fetchSkills();
    } else {
      var errBox = $('importErrorBox');
      errBox.textContent = String((d && (d.status || d.error)) || 'LỖI') + ': ' + String((d && (d.detail || d.error)) || 'Nhập thất bại');
      errBox.style.display = 'block';
    }
  }

  function renderInputGapSettings() {
    var locked = isSystemLocked();
    var notice = $('inputGapLockedNotice');
    if (notice) notice.style.display = locked ? 'flex' : 'none';
    var ids = ['igEnabled', 'igActivateQuietMs', 'igActivateMaxWaitMs', 'igInputQuietMs', 'igInputMaxWaitMs', 'btnSaveInputGap'];
    ids.forEach(function (id) {
      var el = $(id);
      if (el) el.disabled = locked;
    });
    if (!inputGapDirty && lastState && lastState.policyProfile) {
      var ig = lastState.policyProfile.inputGap || {};
      $('igEnabled').checked = !!ig.enabled;
      $('igActivateQuietMs').value = ig.activateQuietMs != null ? ig.activateQuietMs : 800;
      $('igActivateMaxWaitMs').value = ig.activateMaxWaitMs != null ? ig.activateMaxWaitMs : 3000;
      $('igInputQuietMs').value = ig.inputQuietMs != null ? ig.inputQuietMs : 400;
      $('igInputMaxWaitMs').value = ig.inputMaxWaitMs != null ? ig.inputMaxWaitMs : 1200;
    }
  }
  async function saveInputGap() {
    if (isSystemLocked()) return;
    var payload = {
      enabled: !!$('igEnabled').checked,
      activateQuietMs: Number($('igActivateQuietMs').value) || 0,
      activateMaxWaitMs: Number($('igActivateMaxWaitMs').value) || 0,
      inputQuietMs: Number($('igInputQuietMs').value) || 0,
      inputMaxWaitMs: Number($('igInputMaxWaitMs').value) || 0
    };
    var d = await apiPost('/api/policy/input-gap', payload);
    if (d && d.ok) {
      inputGapDirty = false;
      showToast('Đã lưu cấu hình tạm nhường thao tác người dùng.');
    }
    renderInputGapSettings();
  }

  function renderSystem() {
    var sys = lastSystemState;
    if (!sys) return;
    var auto = sys.autostart || {};
    var supported = auto.supported !== false;
    var chk = $('chkAutostart');
    chk.checked = !!auto.enabled && supported;
    chk.disabled = !supported;
    $('autostartRegPath').textContent = auto.registryPath || 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';
    $('autostartCommand').textContent = auto.command || auto.expectedCommand || '—';
    var noticeTxt = '';
    if (!supported) noticeTxt = 'Tự khởi động cùng Windows chỉ hỗ trợ trên Windows.';
    else if (auto.ok === false) noticeTxt = String(auto.detail || 'Không đọc được cấu hình khởi động cùng Windows.');
    else if (auto.enabled) noticeTxt = 'Đang bật tự khởi động cùng Windows.';
    else noticeTxt = 'Đang tắt tự khởi động cùng Windows.';
    $('autostartNotice').textContent = noticeTxt;

    var doc = sys.doctor || {};
    var bins = doc.binaries || {};
    var chrome = doc.chromeNativeHost || {};
    var vlm = doc.groundingVlm || {};
    var worm = sys.wormStatus || {};
    var pip = sys.pip || {};

    var wormBadge = $('wormBadge');
    if (worm.ok) {
      wormBadge.className = 'badge badge-ok';
      wormBadge.textContent = 'Chuỗi WORM hợp lệ';
      wormBadge.title = String(Number(worm.count) || 0) + ' bản ghi';
    } else {
      wormBadge.className = 'badge badge-danger';
      wormBadge.textContent = 'Cảnh báo';
      wormBadge.title = String(worm.error || 'Chuỗi WORM có dấu hiệu bất thường.');
    }

    function diagItem(label, valueHtml, subHtml) {
      return '<div class="diag-item"><div class="diag-label">' + esc(label) + '</div><div class="diag-value">' + valueHtml + '</div><div class="diag-sub">' + (subHtml || '') + '</div></div>';
    }
    var items = [];
    items.push(diagItem('Tệp Engine', bins.cuEngineExists ? '<span class="badge badge-ok">Sẵn sàng</span>' : '<span class="badge badge-danger">Thiếu tệp</span>', 'CuEngine'));
    items.push(diagItem('Tệp Watchdog', bins.cuWatchdogExists ? '<span class="badge badge-ok">Sẵn sàng</span>' : '<span class="badge badge-danger">Thiếu tệp</span>', 'CuWatchdog'));
    items.push(diagItem('Engine', doc.daemonRunning ? '<span class="badge badge-ok">Đang chạy</span>' : '<span class="badge badge-neutral">Chờ lệnh</span>', 'Kết nối IPC cục bộ'));
    items.push(diagItem('Phanh khẩn cấp', doc.killSwitchActive ? '<span class="badge badge-danger">Đang kích hoạt</span>' : '<span class="badge badge-ok">Bình thường</span>', 'Win+Alt+K và khay hệ thống'));
    items.push(diagItem('Chuỗi WORM', worm.ok ? '<span class="badge badge-ok">Hợp lệ</span>' : '<span class="badge badge-danger">Cảnh báo</span>', esc(String(Number(worm.count) || 0)) + ' bản ghi' + (worm.error ? ' · ' + esc(worm.error) : '')));
    items.push(diagItem('PiP', pip.active ? '<span class="badge badge-ok">Đang bật</span>' : '<span class="badge badge-neutral">Đang tắt</span>', pip.active ? (esc(pip.mode || '') + ' · ' + esc(String(Number(pip.allowedWindowCount) || 0)) + ' cửa sổ được phép') : 'Không có phiên PiP'));
    var chromeVal = !chrome.supported ? '<span class="badge badge-neutral">Không hỗ trợ</span>' : (chrome.registered ? '<span class="badge badge-ok">Đã đăng ký</span>' : '<span class="badge badge-neutral">Chưa đăng ký</span>');
    items.push(diagItem('Chrome MV3 host', chromeVal, chrome.supported ? (chrome.manifestExists ? 'Manifest đã tạo' : 'Chưa có manifest') : 'Chỉ hỗ trợ trên Windows'));
    var vlmVal = vlm.configured ? '<span class="badge badge-ok">Đã cấu hình</span>' : '<span class="badge badge-neutral">Chưa cấu hình</span>';
    var vlmSub = '';
    if (vlm.configured) {
      var hostTxt = vlm.endpointHost ? String(vlm.endpointHost) : '-';
      var modelTxt = vlm.model ? String(vlm.model) : '-';
      var scopeTxt = vlm.loopbackOnly ? 'Chỉ loopback' : (vlm.allowRemote ? 'Cho phép remote' : 'Tắt remote');
      vlmSub = esc(modelTxt) + ' · ' + esc(hostTxt) + ' · ' + esc(scopeTxt);
    } else {
      vlmSub = vlm.loopbackOnly ? 'Mặc định chỉ loopback' : 'Chưa bật';
    }
    items.push(diagItem('Local Grounding VLM', vlmVal, vlmSub));
    items.push(diagItem('Phiên bản', '<span class="mono">v' + esc(sys.version || '') + '</span>', 'CompMaster cục bộ'));

    var clientRows = (Array.isArray(doc.clients) ? doc.clients : []).map(function (c) {
      var name = String(c.name || '');
      var ok = !!c.configExists;
      return '<tr><td>' + esc(name) + '</td><td>' + (ok ? '<span class="badge badge-ok">Đã cấu hình</span>' : '<span class="badge badge-neutral">Chưa cấu hình</span>') + '</td></tr>';
    }).join('');
    var clientsHtml = clientRows
      ? '<div class="table-wrap"><table><thead><tr><th>Ứng dụng MCP</th><th>Trạng thái</th></tr></thead><tbody>' + clientRows + '</tbody></table></div>'
      : '<div class="empty-state">Chưa có thông tin ứng dụng MCP.</div>';

    $('diagBox').innerHTML =
      '<div class="diag-grid">' + items.join('') + '</div>' +
      '<div class="card-head mt-12" style="margin-bottom:8px;"><h3 class="card-title">Ứng dụng MCP</h3></div>' +
      clientsHtml +
      '<div class="kv mt-12"><span class="kv-label">Thư mục trạng thái</span><span class="kv-val mono break">' + esc(sys.stateDir || '-') + '</span></div>';
  }

  async function onAutostartToggle() {
    var chk = $('chkAutostart');
    if (!chk || chk.disabled) return;
    var desired = !!chk.checked;
    chk.disabled = true;
    var d = await apiPost('/api/settings/autostart', { enabled: desired });
    if (d && d.ok) showToast(desired ? 'Đã bật khởi động cùng Windows.' : 'Đã tắt khởi động cùng Windows.');
    await fetchSystem();
  }

  async function setMode(mode) {
    var d = await apiPost('/api/mode', { mode: mode });
    if (d && d.ok) {
      if (mode === 'turbo') showToast('Đã bật chế độ Nhanh.');
      else showToast('Đã chuyển về chế độ Tiêu chuẩn.');
    }
  }
  function openUnrestrictedModal() {
    openModal('unresModal');
  }
  async function confirmUnrestricted() {
    var minutes = Number($('unresDuration').value) || 0;
    var revReboot = !!$('chkRevertReboot').checked;
    closeModal('unresModal');
    var d = await apiPost('/api/mode', { mode: 'unrestricted', autoRevertMinutes: minutes, revertOnReboot: revReboot });
    if (d && d.ok) {
      if (minutes > 0) showToast('Đã bật chế độ Mở rộng, tự trở về sau ' + minutes + ' phút.');
      else showToast('Đã bật chế độ Mở rộng.');
    }
  }
  async function toggleKill() {
    if (!lastState) return;
    if (lastState.killSwitchActive || lastState.pausedForHuman) {
      var isWatchdog = lastState.killSwitch && String(lastState.killSwitch.source || '').toLowerCase() === 'watchdog';
      if (isWatchdog) {
        openModal('watchdogModal');
        return;
      }
      var d = await apiPost('/api/resume', {});
      if (d && d.ok) showToast('Đã tiếp tục hoạt động.');
    } else {
      var d2 = await apiPost('/api/kill', {});
      if (d2 && d2.ok) showToast('Đã kích hoạt tạm dừng khẩn cấp.');
    }
  }
  async function confirmWatchdogResume() {
    closeModal('watchdogModal');
    var d = await apiPost('/api/resume', { confirmWatchdogReset: true });
    if (d && d.ok) showToast('Đã tiếp tục hoạt động.');
  }
  async function resetTelemetry() {
    if (!window.confirm('Xóa toàn bộ bộ đếm token đã ghi nhận?')) return;
    var d = await apiPost('/api/metrics/reset', {});
    if (d && d.ok) showToast('Đã xóa bộ đếm token.');
    await fetchSystem();
  }
  function exportAudit() {
    var a = document.createElement('a');
    a.href = '/api/audit/export';
    a.download = 'compmaster-audit.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    showToast('Đang xuất tệp JSON kiểm toán.');
  }
  function setActiveFilter(f) {
    activeFilter = f;
    var chips = document.querySelectorAll('.chip[data-filter]');
    for (var i = 0; i < chips.length; i++) chips[i].classList.toggle('active', chips[i].dataset.filter === f);
    renderActivityTable();
  }

  async function refreshAll() {
    await fetchState();
    if (activeView === 'apps') await fetchApps();
    if (activeView === 'skills') await fetchSkills();
    await fetchSystem();
    showToast('Đã làm mới dữ liệu.');
  }

  function getPaletteCommands() {
    return [
      { label: 'Đi đến Tổng quan', hint: 'Điều hướng', icon: ICONS.overview, run: function () { setView('overview'); } },
      { label: 'Đi đến Nhật ký & Kiểm toán', hint: 'Điều hướng', icon: ICONS.activity, run: function () { setView('activity'); } },
      { label: 'Đi đến Quyền ứng dụng', hint: 'Điều hướng', icon: ICONS.apps, run: function () { setView('apps'); } },
      { label: 'Đi đến Kịch bản tự động', hint: 'Điều hướng', icon: ICONS.skills, run: function () { setView('skills'); } },
      { label: 'Đi đến Cài đặt hệ thống', hint: 'Điều hướng', icon: ICONS.settings, run: function () { setView('settings'); } },
      { label: 'Chuyển giao diện Tối / Sáng', hint: 'Hiển thị', icon: ICONS.sun, run: function () { toggleTheme(); } },
      { label: 'Đặt chế độ Tiêu chuẩn', hint: 'Chế độ', icon: ICONS.overview, run: function () { setMode('strict'); } },
      { label: 'Đặt chế độ Nhanh', hint: 'Chế độ', icon: ICONS.overview, run: function () { setMode('turbo'); } },
      { label: 'Đặt chế độ Mở rộng', hint: 'Chế độ', icon: ICONS.overview, run: function () { openUnrestrictedModal(); } },
      { label: 'Tạm dừng khẩn cấp / Tiếp tục hoạt động', hint: 'Hệ thống', icon: ICONS.power, run: function () { toggleKill(); } },
      { label: 'Xuất JSON kiểm toán', hint: 'Dữ liệu', icon: ICONS.download, run: function () { exportAudit(); } },
      { label: 'Làm mới dữ liệu', hint: 'Dữ liệu', icon: ICONS.refresh, run: function () { refreshAll(); } }
    ];
  }
  function renderPalette() {
    var inp = $('paletteInput');
    var q = (inp ? inp.value : '').trim().toLowerCase();
    var all = getPaletteCommands();
    paletteItems = all.filter(function (c) { return !q || c.label.toLowerCase().indexOf(q) !== -1; });
    if (paletteIndex >= paletteItems.length) paletteIndex = 0;
    var list = $('paletteList');
    if (!paletteItems.length) {
      list.innerHTML = '<div class="palette-empty">Không có lệnh phù hợp.</div>';
      return;
    }
    list.innerHTML = paletteItems.map(function (c, idx) {
      return '<button type="button" class="palette-item' + (idx === paletteIndex ? ' active' : '') + '" data-palette-idx="' + idx + '">' +
        '<span class="palette-item-left">' + c.icon + '<span class="palette-item-label">' + esc(c.label) + '</span></span>' +
        '<span class="palette-item-hint">' + esc(c.hint) + '</span>' +
      '</button>';
    }).join('');
    var btns = list.querySelectorAll('button[data-palette-idx]');
    for (var i = 0; i < btns.length; i++) {
      (function (b) {
        b.addEventListener('click', function () {
          var idx = Number(b.dataset.paletteIdx);
          runPaletteItem(idx);
        });
      })(btns[i]);
    }
  }
  function runPaletteItem(idx) {
    var cmd = paletteItems[idx];
    if (!cmd) return;
    closeModal('paletteModal');
    try { cmd.run(); } catch (e) {}
  }
  function openPalette() {
    $('paletteInput').value = '';
    paletteIndex = 0;
    renderPalette();
    openModal('paletteModal');
    setTimeout(function () { $('paletteInput').focus(); }, 0);
  }
  function togglePalette() {
    var m = $('paletteModal');
    if (m && m.classList.contains('open')) closeModal('paletteModal');
    else openPalette();
  }

  function bindEvents() {
    var navs = document.querySelectorAll('.nav-item[data-view]');
    for (var i = 0; i < navs.length; i++) {
      (function (b) { b.addEventListener('click', function () { setView(b.dataset.view); }); })(navs[i]);
    }
    $('btnMenu').addEventListener('click', openSidebar);
    $('scrim').addEventListener('click', closeSidebar);
    $('btnKill').addEventListener('click', toggleKill);
    $('btnPalette').addEventListener('click', openPalette);
    $('btnTheme').addEventListener('click', toggleTheme);
    $('btnViewAllLog').addEventListener('click', function () { setView('activity'); });
    $('btnConfirmUnres').addEventListener('click', confirmUnrestricted);
    $('btnConfirmWatchdog').addEventListener('click', confirmWatchdogResume);

    var modeBtns = document.querySelectorAll('.seg-mode button[data-mode]');
    for (var j = 0; j < modeBtns.length; j++) {
      (function (b) {
        b.addEventListener('click', function () {
          var mode = String(b.dataset.mode || 'strict');
          if (mode === 'unrestricted') openUnrestrictedModal();
          else setMode(mode);
        });
      })(modeBtns[j]);
    }
    var themeBtns = document.querySelectorAll('[data-theme-choice]');
    for (var t = 0; t < themeBtns.length; t++) {
      (function (b) { b.addEventListener('click', function () { applyTheme(String(b.dataset.themeChoice || 'dark')); }); })(themeBtns[t]);
    }

    var chips = document.querySelectorAll('.chip[data-filter]');
    for (var c = 0; c < chips.length; c++) {
      (function (b) { b.addEventListener('click', function () { setActiveFilter(String(b.dataset.filter || 'all')); }); })(chips[c]);
    }
    $('logSearch').addEventListener('input', renderActivityTable);
    $('btnExportAudit').addEventListener('click', exportAudit);
    $('btnResetMetrics').addEventListener('click', resetTelemetry);

    ['appDefaultAccess', 'chkAllowPersistent', 'chkAllowUnsigned', 'chkRequireInteractive'].forEach(function (id) {
      var el = $(id);
      if (el) el.addEventListener('change', function () { appPolicyDirty = true; });
    });
    $('btnSaveAppPolicy').addEventListener('click', saveAppPolicy);
    $('btnRevokeAll').addEventListener('click', revokeAllSession);
    $('btnRefreshApps').addEventListener('click', function () { fetchApps(); });
    $('btnAddRule').addEventListener('click', openRuleModal);
    $('btnSaveRule').addEventListener('click', saveNewRule);

    $('btnRecToggle').addEventListener('click', toggleRecording);
    $('btnMineSkills').addEventListener('click', mineSkills);
    $('btnOpenImport').addEventListener('click', openImportModal);
    $('btnPreviewImport').addEventListener('click', previewImportPack);
    $('btnConfirmImport').addEventListener('click', confirmImportPack);
    $('packFileInp').addEventListener('change', function () { loadPackFile(this); });
    $('recLabelInput').addEventListener('keydown', function (ev) { if (ev.key === 'Enter') toggleRecording(); });

    ['igEnabled', 'igActivateQuietMs', 'igActivateMaxWaitMs', 'igInputQuietMs', 'igInputMaxWaitMs'].forEach(function (id) {
      var el = $(id);
      if (el) {
        el.addEventListener('input', function () { inputGapDirty = true; });
        el.addEventListener('change', function () { inputGapDirty = true; });
      }
    });
    $('btnSaveInputGap').addEventListener('click', saveInputGap);
    $('chkAutostart').addEventListener('change', onAutostartToggle);
    $('btnRefreshSystem').addEventListener('click', async function () {
      await fetchSystem();
      showToast('Đã làm mới chẩn đoán.');
    });

    var closes = document.querySelectorAll('[data-close]');
    for (var q = 0; q < closes.length; q++) {
      (function (b) { b.addEventListener('click', function () { closeModal(String(b.dataset.close || '')); }); })(closes[q]);
    }
    var modals = document.querySelectorAll('.modal-backdrop');
    for (var k = 0; k < modals.length; k++) {
      (function (m) {
        m.addEventListener('mousedown', function (ev) { if (ev.target === m) closeModal(m.id); });
      })(modals[k]);
    }

    $('paletteInput').addEventListener('input', function () { paletteIndex = 0; renderPalette(); });
    $('paletteInput').addEventListener('keydown', function (ev) {
      if (ev.key === 'ArrowDown') {
        ev.preventDefault();
        if (paletteItems.length) { paletteIndex = (paletteIndex + 1) % paletteItems.length; renderPalette(); }
      } else if (ev.key === 'ArrowUp') {
        ev.preventDefault();
        if (paletteItems.length) { paletteIndex = (paletteIndex - 1 + paletteItems.length) % paletteItems.length; renderPalette(); }
      } else if (ev.key === 'Enter') {
        ev.preventDefault();
        runPaletteItem(paletteIndex);
      }
    });

    document.addEventListener('keydown', function (ev) {
      if ((ev.ctrlKey || ev.metaKey) && String(ev.key || '').toLowerCase() === 'k') {
        ev.preventDefault();
        togglePalette();
        return;
      }
      if (ev.key === 'Escape') {
        var pal = $('paletteModal');
        if (pal && pal.classList.contains('open')) { closeModal('paletteModal'); return; }
        if (document.querySelector('.modal-backdrop.open')) { closeAllModals(); return; }
        closeSidebar();
      }
    });
    window.addEventListener('hashchange', function () {
      setView(normalizeView(window.location.hash), { skipHash: true });
    });
  }

  function init() {
    applyTheme(document.documentElement.getAttribute('data-theme') || 'dark');
    bindEvents();
    setView(normalizeView(window.location.hash), { skipHash: true });
    fetchState();
    fetchSystem();
    if (normalizeView(window.location.hash) === 'apps') fetchApps();
    if (normalizeView(window.location.hash) === 'skills') fetchSkills();
    setInterval(function () {
      fetchState();
      if (activeView === 'skills') fetchSkills();
      if (activeView === 'apps') fetchApps();
    }, 2000);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
</script>
</body>
</html>
""".replace("__CSRF_JSON__", json.dumps(csrf_token))


def _render_locked_control_center_html() -> str:
    return r"""<!DOCTYPE html>
<html lang="vi" data-theme="dark">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>CompMaster — Bảng điều khiển cục bộ</title>
<script>
(function () {
  try {
    var t = localStorage.getItem('cu_cc_theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (e) {}
})();
</script>
<style>
  :root, [data-theme="dark"] {
    --bg:#09090b; --surface:#111113; --elevated:#18181b; --border:#27272a; --border-subtle:#1f1f23;
    --text:#fafafa; --text-secondary:#a1a1aa; --muted:#71717a; --accent:#fafafa; --accent-fg:#09090b;
    --font:"Inter", "Segoe UI Variable", system-ui, -apple-system, sans-serif;
    --mono:"JetBrains Mono", "Cascadia Mono", Consolas, monospace;
  }
  [data-theme="light"] {
    --bg:#fafafa; --surface:#ffffff; --elevated:#f4f4f5; --border:#e4e4e7; --border-subtle:#f1f1f4;
    --text:#09090b; --text-secondary:#52525b; --muted:#71717a; --accent:#18181b; --accent-fg:#fafafa;
    --font:"Inter", "Segoe UI Variable", system-ui, -apple-system, sans-serif;
    --mono:"JetBrains Mono", "Cascadia Mono", Consolas, monospace;
  }
  * { box-sizing:border-box; }
  body {
    margin:0; min-height:100vh; background:var(--bg); color:var(--text); font-family:var(--font);
    font-size:13px; line-height:1.6; display:flex; align-items:center; justify-content:center; padding:24px;
    -webkit-font-smoothing:antialiased;
  }
  .wrap { width:100%; max-width:440px; }
  .card {
    background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:24px;
    box-shadow:0 12px 32px rgba(0,0,0,0.18);
  }
  .brand { display:flex; align-items:center; gap:12px; margin-bottom:24px; }
  .brand-mark { display:flex; align-items:center; justify-content:center; color:var(--text); }
  .brand-name { font-size:14px; font-weight:600; letter-spacing:-0.02em; line-height:1.2; }
  .brand-sub { font-size:11px; color:var(--muted); margin-top:4px; }
  .lock-row { display:flex; align-items:center; gap:12px; margin-bottom:12px; }
  .lock-ico {
    width:32px; height:32px; border-radius:8px; border:1px solid var(--border); background:var(--elevated);
    display:flex; align-items:center; justify-content:center; color:var(--text-secondary); flex:none;
  }
  h1 { margin:0; font-size:16px; font-weight:600; letter-spacing:-0.02em; }
  p { margin:0 0 12px; color:var(--text-secondary); font-size:12px; }
  ol { margin:0 0 16px; padding-left:20px; color:var(--text-secondary); font-size:12px; }
  li { margin-bottom:8px; }
  strong { color:var(--text); font-weight:600; }
  code {
    font-family:var(--mono); font-size:12px; background:var(--elevated); border:1px solid var(--border-subtle);
    color:var(--text); padding:2px 8px; border-radius:6px;
  }
  .hint { margin:0; padding-top:12px; border-top:1px solid var(--border-subtle); color:var(--muted); font-size:11px; }
  .card-foot { display:flex; justify-content:flex-end; margin-top:16px; }
  .theme-btn {
    height:28px; padding:0 12px; border-radius:8px; border:1px solid var(--border); background:transparent;
    color:var(--text-secondary); font:inherit; font-size:11px; cursor:pointer;
    transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .theme-btn:hover { background:var(--elevated); color:var(--text); }
  :focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
</style>
</head>
<body>
  <main class="wrap">
    <div class="card">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 20 20" fill="none" xmlns="http://www.w3.org/2000/svg">
            <rect x="1.5" y="1.5" width="17" height="17" rx="4" stroke="currentColor" stroke-width="1.5"/>
            <path d="M12.5 7A4 4 0 1 0 12.5 13" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>
          </svg>
        </span>
        <div>
          <div class="brand-name">CompMaster</div>
          <div class="brand-sub">Bảng điều khiển cục bộ</div>
        </div>
      </div>
      <div class="lock-row">
        <span class="lock-ico" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>
          </svg>
        </span>
        <h1>Cần mở phiên qua khay hệ thống</h1>
      </div>
      <p>Để bảo vệ bảng điều khiển khỏi truy cập trái phép từ tiến trình cục bộ, phiên làm việc chỉ được mở qua một trong hai cách:</p>
      <ol>
        <li>Mở biểu tượng <strong>CuTray</strong> trên khay hệ thống Windows và chọn <strong>Mở bảng điều khiển</strong>.</li>
        <li>Chạy lệnh <code>python -m cu_mcp dashboard</code> trong cửa sổ dòng lệnh.</li>
      </ol>
      <p class="hint">Trang này không chứa mã xác thực phiên và không yêu cầu nhập mật khẩu tại đây.</p>
      <div class="card-foot">
        <button type="button" id="themeToggle" class="theme-btn">Chuyển Tối / Sáng</button>
      </div>
    </div>
  </main>
  <script>
  (function () {
    var btn = document.getElementById('themeToggle');
    if (!btn) return;
    btn.addEventListener('click', function () {
      var cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
      var next = cur === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', next);
      try { localStorage.setItem('cu_cc_theme', next); } catch (e) {}
    });
  })();
  </script>
</body>
</html>
"""


class _ExclusiveThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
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
    auth_html_bytes = _render_control_center_html(token).encode("utf-8")
    locked_html_bytes = _render_locked_control_center_html().encode("utf-8")

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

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
                except Exception:
                    pass

        def _has_valid_session_cookie(self) -> bool:
            raw_cookie = self.headers.get("Cookie") or ""
            if not raw_cookie:
                return False
            c = SimpleCookie()
            try:
                c.load(raw_cookie)
            except Exception:
                return False
            morsel = c.get("cu_cc_session")
            if morsel is None:
                return False
            return hmac.compare_digest((morsel.value or "").strip(), session_token)

        def _check_origin(self) -> bool:
            if not is_allowed_origin(self.headers.get("Origin")):
                self._drain_body()
                self._send_json(403, {"ok": False, "error": "FORBIDDEN_ORIGIN"})
                return False
            return True

        def _has_valid_tray_auth(self) -> bool:
            tray_hdr = (self.headers.get("X-CU-TRAY-AUTH") or "").strip()
            return bool(tray_hdr) and hmac.compare_digest(tray_hdr, token)

        def _check_csrf(self) -> bool:
            if self._has_valid_tray_auth():
                return True
            hdr = (self.headers.get("X-CU-CSRF") or "").strip()
            if self._has_valid_session_cookie() and hmac.compare_digest(hdr, token):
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
            except Exception:
                return {}

        def do_GET(self) -> None:
            if not self._check_origin():
                return
            parsed_url = urlparse(self.path)
            path = parsed_url.path.rstrip("/") or "/"
            if path == "/auth":
                qs = parse_qs(parsed_url.query)
                cand = (qs.get("token") or [""])[0].strip()
                with bootstrap_lock:
                    cur_tok = str(bootstrap_state["token"] or "")
                    if not cand or not cur_tok or not hmac.compare_digest(cand, cur_tok):
                        self._send_json(403, {"ok": False, "error": "INVALID_BOOTSTRAP_TOKEN"})
                        return
                    next_tok = secrets.token_urlsafe(24)
                    bootstrap_state["token"] = next_tok
                    base_meta = bootstrap_state.get("meta")
                    if isinstance(base_meta, dict):
                        try:
                            updated_meta = {
                                **base_meta,
                                "bootstrapToken": next_tok,
                                "authUrl": f"{base_meta['url']}/auth?token={next_tok}",
                            }
                            (sd / CONTROL_CENTER_INFO_FILE).write_text(
                                json.dumps(updated_meta, indent=2), encoding="utf-8"
                            )
                        except OSError:
                            pass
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
                self.send_header("Set-Cookie", f"cu_cc_session={session_token}; HttpOnly; SameSite=Strict; Path=/")
                self.send_header("Location", redirect_loc)
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
            if path == "/":
                body_bytes = auth_html_bytes if self._has_valid_session_cookie() else locked_html_bytes
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body_bytes)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body_bytes)
                return
            if path == "/api/health":
                self._send_json(200, {"ok": True, "version": __version__, "pid": os.getpid(), "stateDir": str(sd)})
                return
            if path == "/api/state":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                self._send_json(200, collect_control_center_state(sd))
                return
            if path == "/api/skills":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                self._send_json(200, collect_skill_studio_state(sd))
                return
            if path == "/api/apps":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                self._send_json(200, collect_app_consent_state(sd))
                return
            if path == "/api/system":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                self._send_json(200, collect_system_diagnostics(sd))
                return
            if path == "/api/settings/autostart":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                self._send_json(200, get_autostart_status(ROOT_DIR))
                return
            if path == "/api/audit/export":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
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
                return
            if path == "/api/skills/export":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                qs = parse_qs(parsed_url.query)
                sid = (qs.get("id") or [""])[0].strip()
                try:
                    pack = export_skill_pack(sd, sid)
                except SkillTamperedError as exc:
                    self._send_json(409, {"ok": False, "status": "SKILL_TAMPERED", "detail": exc.detail})
                    return
                except (FileNotFoundError, ValueError) as exc:
                    self._send_json(404, {"ok": False, "status": "SKILL_NOT_FOUND", "detail": str(exc)})
                    return
                raw = (json.dumps(pack, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="{pack["skillId"]}.cuskill.json"')
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

        def do_POST(self) -> None:
            if not self._check_origin() or not self._check_csrf():
                return
            path = self.path.split("?", 1)[0].rstrip("/")
            body = self._read_json_body()
            audit = WormAuditLog(sd)

            if path == "/api/mode":
                mode = str(body.get("mode") or "strict").strip().lower()
                if mode not in {"strict", "turbo", "unrestricted"}:
                    self._send_json(400, {"ok": False, "error": "INVALID_MODE"})
                    return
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
                return

            if path == "/api/kill":
                payload = json.dumps({"source": "control_center", "reason": "USER_DASHBOARD_KILL", "ts": time.time()}, separators=(",", ":"))
                (sd / "KILL_SWITCH").write_text(payload, encoding="utf-8")
                audit.append("L1", "control_center_ui", "system", "kill", "KILL_SWITCH_ACTIVE", {})
                self._send_json(200, {"ok": True, "status": "KILL_SWITCH_ACTIVE"})
                return

            if path == "/api/resume":
                kf = sd / "KILL_SWITCH"
                if kf.exists():
                    is_watchdog_latch = False
                    try:
                        kraw = kf.read_text(encoding="utf-8-sig").strip()
                        kobj = json.loads(kraw) if kraw.startswith("{") else {}
                        is_watchdog_latch = str(kobj.get("source") or "").strip().lower() == "watchdog"
                    except Exception:
                        is_watchdog_latch = False
                    if is_watchdog_latch and not bool(body.get("confirmWatchdogReset", False)):
                        audit.append("L2", "control_center_ui", "system", "resume_kill", "WATCHDOG_LATCH_LOCKED", {})
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "status": "WATCHDOG_LATCH_LOCKED",
                                "error": "CuWatchdog emergency latch requires explicit confirmWatchdogReset=true.",
                            },
                        )
                        return
                    try:
                        kf.unlink()
                    except OSError:
                        pass
                clear_paused_for_human(sd)
                audit.append("L1", "control_center_ui", "system", "resume_kill", "RESUMED", {"via": "control_center_ui"})
                self._send_json(200, {"ok": True, "status": "RESUMED"})
                return

            if path == "/api/metrics/reset":
                res = reset_metrics(sd)
                audit.append("L1", "control_center_ui", "metrics", "reset", "METRICS_RESET", {})
                self._send_json(200, res)
                return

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
                    return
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
                        return
                    if port_val < 1 or port_val > 65535:
                        self._send_json(
                            400,
                            {
                                "ok": False,
                                "status": "INVALID_AUTOSTART_PORT",
                                "error": "port must be between 1 and 65535.",
                            },
                        )
                        return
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
                return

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
                return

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
                return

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
                    return
                if scope not in {"session", "persistent"}:
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "status": "INVALID_CONSENT_SCOPE",
                            "detail": f"scope must be 'session' or 'persistent' (got '{scope}').",
                        },
                    )
                    return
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
                    ipc_caller=cu._try_ipc,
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
                return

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
                    ipc_caller=cu._try_ipc,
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
                return

            if path == "/api/skills/trace/start":
                label = str(body.get("label") or "").strip()[:80]
                res = TraceRecorder(sd).start_trace(label=label)
                audit.append("L1", "control_center_ui", "skill_trace", "trace_start", "TRACE_STARTED", {"label": label})
                self._send_json(200, res)
                return

            if path == "/api/skills/trace/stop":
                res = TraceRecorder(sd).end_trace()
                audit.append("L1", "control_center_ui", "skill_trace", "trace_stop", str(res.get("status") or "STOPPED"), {"steps": res.get("stepCount", 0)})
                self._send_json(200 if res.get("ok") else 409, res)
                return

            if path == "/api/skills/mine":
                try:
                    min_runs = max(2, int(body.get("minRuns") or 2))
                except (TypeError, ValueError):
                    min_runs = 2
                res = mine_compilable_skills(sd, min_runs=min_runs)
                audit.append("L1", "control_center_ui", "skills", "skill_mine", "MINED", {"compiled": len(res.get("compiled") or [])})
                self._send_json(200, res)
                return

            if path == "/api/skills/compile":
                rec = TraceRecorder(sd)
                raw_ids = body.get("traceIds")
                if isinstance(raw_ids, list) and raw_ids:
                    traces = rec.get_traces_by_ids([str(x) for x in raw_ids], include_active=True)
                else:
                    all_tr = rec.list_traces(include_active=True)
                    traces = all_tr[-2:] if len(all_tr) >= 2 else all_tr
                sid = str(body.get("skillId") or f"skill_{int(time.time())}").strip()
                desc = str(body.get("description") or "").strip()
                try:
                    sk = compile_skill_from_traces(sid, traces, description=desc)
                    saved = SkillStore(sd).save(sk)
                    audit.append("L1", "control_center_ui", sk["skillId"], "skill_compile", "COMPILED", {"traces": sk["compiledFromTraces"]})
                    self._send_json(200, {"ok": True, "status": "COMPILED", "path": str(saved), "skill": sk})
                except (SkillCompilationError, ValueError) as exc:
                    code = getattr(exc, "code", "COMPILE_FAILED")
                    detail = getattr(exc, "detail", str(exc))
                    audit.append("L1", "control_center_ui", sid, "skill_compile", code, {"detail": detail})
                    self._send_json(400, {"ok": False, "status": code, "detail": detail})
                return

            if path == "/api/skills/import/preview":
                raw_pack = body.get("pack")
                override_id = body.get("skillId")
                res = inspect_skill_pack(raw_pack, state_dir=sd, override_skill_id=override_id)
                res.pop("_candidateSkill", None)
                code = 200 if res.get("ok") else (403 if res.get("status") == "DENIED_L3" else 400)
                self._send_json(code, res)
                return

            if path == "/api/skills/import/confirm":
                raw_pack = body.get("pack")
                override_id = body.get("skillId")
                preview_hash = body.get("previewHash")
                confirmed = bool(body.get("confirmed", False))
                overwrite = bool(body.get("overwrite", False))
                res = import_skill_pack(
                    sd,
                    raw_pack,
                    confirmed=confirmed,
                    expected_preview_hash=str(preview_hash) if preview_hash is not None else "",
                    override_skill_id=override_id,
                    overwrite=overwrite,
                    actor="control_center_ui",
                )
                st = str(res.get("status") or "")
                if res.get("ok"):
                    code = 200
                elif st == "DENIED_L3":
                    code = 403
                elif st in {"IMPORT_CONFIRM_REQUIRED", "PREVIEW_HASH_MISMATCH", "SKILL_EXISTS"}:
                    code = 409
                else:
                    code = 400
                self._send_json(code, res)
                return

            if path == "/api/skills/delete":
                sid = str(body.get("skillId") or "").strip()
                try:
                    validate_skill_id(sid)
                    deleted = SkillStore(sd).delete(sid)
                    audit.append("L2", "control_center_ui", sid, "skill_delete", "DELETED" if deleted else "NOT_FOUND", {})
                    self._send_json(200 if deleted else 404, {"ok": deleted, "status": "DELETED" if deleted else "NOT_FOUND", "skillId": sid})
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "status": "INVALID_SKILL_ID", "detail": str(exc)})
                return

            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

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
    except OSError:
        pass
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
        with urllib.request.urlopen(f"{url}/api/health", timeout=timeout_s) as resp:
            if resp.status == 200:
                body = json.loads(resp.read().decode("utf-8"))
                expected_pid = meta.get("pid")
                if expected_pid is not None and body.get("pid") != expected_pid:
                    return None
                return meta
    except Exception:
        return None
    return None


def ensure_control_center_process(
    state_dir: Path,
    root_dir: Path = ROOT_DIR,
    port: int = DEFAULT_CONTROL_CENTER_PORT,
    startup_timeout_s: float = 3.0,
) -> Optional[Dict[str, Any]]:
    sd = Path(state_dir)
    live = read_live_control_center(sd)
    if live is not None:
        return live

    env = dict(os.environ)
    env["CU_STATE_DIR"] = str(sd)
    env["PYTHONPATH"] = f"{root_dir}{os.pathsep}{env.get('PYTHONPATH', '')}".rstrip(os.pathsep)
    cmd = [sys.executable, "-m", "cu_mcp", "control-center", "--state-dir", str(sd), "--port", str(port), "--no-tray"]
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
    except Exception:
        return None

    deadline = time.time() + max(0.5, startup_timeout_s)
    while time.time() < deadline:
        live = read_live_control_center(sd, timeout_s=0.25)
        if live is not None:
            return live
        time.sleep(0.08)
    return None


def serve_control_center(
    state_dir: Path,
    port: int = DEFAULT_CONTROL_CENTER_PORT,
    start_tray: bool = False,
) -> int:
    sd = Path(state_dir)
    httpd, meta = create_control_center_server(sd, port=port)
    sys.stderr.write(f"[cu_mcp] Control Center listening on {meta['url']}\n")
    sys.stderr.flush()
    if start_tray and not lifecycle.is_tray_disabled():
        tray_exe = lifecycle.get_tray_path(ROOT_DIR)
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
                    cwd=str(ROOT_DIR),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=0x08000000 if os.name == "nt" else 0,  # CREATE_NO_WINDOW
                )
            except Exception:
                pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        info_path = sd / CONTROL_CENTER_INFO_FILE
        try:
            if info_path.exists():
                cur = json.loads(info_path.read_text(encoding="utf-8-sig"))
                if cur.get("pid") == os.getpid():
                    info_path.unlink(missing_ok=True)
        except Exception:
            pass
    return 0
