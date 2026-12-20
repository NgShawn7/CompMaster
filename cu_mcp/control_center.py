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
from cu_mcp.paths import ROOT_DIR, ensure_sys_paths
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
from policy_profile import get_system_profile_path, load_policy_profile, write_local_policy_profile  # noqa: E402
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


def collect_control_center_state(state_dir: Path) -> Dict[str, Any]:
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    ping_res = lifecycle._ping_daemon(sd, timeout_s=0.35)
    profile = load_policy_profile(sd)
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
    }


def _render_control_center_html(csrf_token: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Local-First Computer Use — Control Center</title>
<style>
  :root {{
    --bg:#0b1120; --panel:#111a2e; --panel2:#162238; --border:#24324d;
    --text:#e6edf7; --muted:#91a4be;
    --green:#22c55e; --amber:#f59e0b; --red:#ef4444; --blue:#38bdf8; --purple:#a78bfa;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }}
  .topbar {{
    position:sticky; top:0; z-index:20; background:rgba(11,17,32,0.95); backdrop-filter:blur(10px);
    border-bottom:1px solid var(--border); padding:14px 22px;
    display:flex; flex-wrap:wrap; gap:14px; align-items:center; justify-content:space-between;
  }}
  .brand {{ display:flex; align-items:center; gap:12px; }}
  .dot {{ width:12px; height:12px; border-radius:50%; background:var(--green); box-shadow:0 0 10px var(--green); flex-shrink:0; }}
  .dot.turbo {{ background:var(--amber); box-shadow:0 0 10px var(--amber); }}
  .dot.unrestricted {{ background:var(--red); box-shadow:0 0 12px var(--red); }}
  .dot.killed {{ background:#991b1b; box-shadow:0 0 14px var(--red); animation:pulse 1s infinite; }}
  @keyframes pulse {{ 0%,100% {{ opacity:1; }} 50% {{ opacity:0.35; }} }}
  .brand h1 {{ margin:0; font-size:17px; font-weight:700; letter-spacing:0.2px; }}
  .brand .sub {{ font-size:12px; color:var(--muted); margin-top:2px; }}
  .controls {{ display:flex; flex-wrap:wrap; align-items:center; gap:10px; }}
  .seg {{ display:inline-flex; background:#0c1425; border:1px solid var(--border); border-radius:10px; padding:3px; gap:3px; }}
  .seg button {{
    border:none; background:transparent; color:var(--muted); padding:7px 13px; border-radius:8px;
    font-size:13px; font-weight:600; cursor:pointer; transition:all .15s;
  }}
  .seg button:hover {{ color:var(--text); background:rgba(255,255,255,0.05); }}
  .seg button.active-strict {{ background:rgba(34,197,94,0.18); color:#86efac; box-shadow:inset 0 0 0 1px rgba(34,197,94,0.45); }}
  .seg button.active-turbo {{ background:rgba(245,158,11,0.2); color:#fcd34d; box-shadow:inset 0 0 0 1px rgba(245,158,11,0.5); }}
  .seg button.active-unrestricted {{ background:rgba(239,68,68,0.22); color:#fca5a5; box-shadow:inset 0 0 0 1px rgba(239,68,68,0.55); }}
  .countdown {{
    display:none; font-size:12px; font-weight:700; color:#fca5a5; background:rgba(239,68,68,0.16);
    border:1px solid rgba(239,68,68,0.45); padding:5px 10px; border-radius:999px; font-variant-numeric:tabular-nums;
  }}
  .btn-kill {{
    border:none; border-radius:10px; padding:9px 16px; font-size:13px; font-weight:700; cursor:pointer;
    background:#dc2626; color:#fff; box-shadow:0 2px 10px rgba(220,38,38,0.35); transition:all .15s;
  }}
  .btn-kill:hover {{ background:#b91c1c; }}
  .btn-kill.resume {{ background:#16a34a; box-shadow:0 2px 10px rgba(22,163,74,0.35); }}
  .btn-kill.resume:hover {{ background:#15803d; }}
  .banner {{
    display:none; padding:10px 22px; font-size:13px; font-weight:600; border-bottom:1px solid var(--border);
  }}
  .banner.warn-turbo {{ background:rgba(245,158,11,0.12); color:#fde68a; }}
  .banner.warn-unrestricted {{ background:rgba(239,68,68,0.15); color:#fecaca; }}
  .banner.warn-killed {{ background:rgba(220,38,38,0.25); color:#fee2e2; }}
  .wrap {{ max-width:1280px; margin:0 auto; padding:20px 22px 40px; }}
  .pills {{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:16px; }}
  .pill {{
    font-size:12px; color:var(--muted); background:var(--panel); border:1px solid var(--border);
    padding:5px 10px; border-radius:999px; display:inline-flex; align-items:center; gap:6px;
  }}
  .pill b {{ color:var(--text); }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; margin-bottom:16px; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:15px 16px; }}
  .kpi-lbl {{ font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:0.4px; }}
  .kpi-val {{ font-size:26px; font-weight:700; margin-top:6px; font-variant-numeric:tabular-nums; }}
  .kpi-sub {{ font-size:12px; color:var(--muted); margin-top:3px; }}
  .c-green {{ color:var(--green); }} .c-blue {{ color:var(--blue); }} .c-amber {{ color:var(--amber); }} .c-purple {{ color:var(--purple); }}
  .grid2 {{ display:grid; grid-template-columns:2fr 1fr; gap:14px; margin-bottom:16px; }}
  @media (max-width:920px) {{ .grid2 {{ grid-template-columns:1fr; }} }}
  h2 {{ margin:0 0 12px; font-size:15px; display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; }}
  .bar-row {{ margin-bottom:10px; }}
  .bar-head {{ display:flex; justify-content:space-between; font-size:12px; margin-bottom:4px; }}
  .bar-track {{ height:8px; background:#1e293b; border-radius:999px; overflow:hidden; }}
  .bar-fill {{ height:100%; background:linear-gradient(90deg,var(--blue),var(--purple)); border-radius:999px; }}
  .toolbar {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; }}
  .filter-inp {{
    background:#0c1425; border:1px solid var(--border); color:var(--text); border-radius:8px;
    padding:6px 11px; font-size:13px; min-width:220px;
  }}
  .chip {{
    border:1px solid var(--border); background:#0c1425; color:var(--muted); border-radius:8px;
    padding:6px 10px; font-size:12px; font-weight:600; cursor:pointer;
  }}
  .chip.active {{ background:rgba(56,189,248,0.16); color:#7dd3fc; border-color:rgba(56,189,248,0.5); }}
  .btn-ghost {{
    border:1px solid var(--border); background:transparent; color:var(--muted); border-radius:8px;
    padding:6px 10px; font-size:12px; cursor:pointer;
  }}
  .btn-ghost:hover {{ color:var(--text); border-color:#475569; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ padding:9px 10px; border-bottom:1px solid #1b2740; text-align:left; vertical-align:middle; }}
  th {{ color:var(--muted); font-weight:600; font-size:11.5px; text-transform:uppercase; }}
  td.num, th.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }}
  .b-ok {{ background:rgba(34,197,94,0.16); color:#86efac; }}
  .b-err {{ background:rgba(239,68,68,0.2); color:#fca5a5; }}
  .b-l2 {{ background:rgba(245,158,11,0.2); color:#fcd34d; }}
  .b-l3 {{ background:rgba(239,68,68,0.25); color:#fecaca; }}
  .b-l0 {{ background:rgba(148,163,184,0.16); color:#cbd5e1; }}
  .modal-bg {{
    display:none; position:fixed; inset:0; background:rgba(2,6,23,0.75); z-index:50;
    align-items:center; justify-content:center; padding:16px;
  }}
  .modal-bg.open {{ display:flex; }}
  .modal {{
    background:var(--panel2); border:1px solid rgba(239,68,68,0.5); border-radius:14px;
    max-width:440px; width:100%; padding:20px; box-shadow:0 20px 50px rgba(0,0,0,0.6);
  }}
  .modal h3 {{ margin:0 0 8px; color:#fca5a5; font-size:17px; }}
  .modal p {{ margin:0 0 14px; color:var(--muted); font-size:13px; line-height:1.5; }}
  .modal label {{ display:flex; align-items:center; gap:8px; font-size:13px; margin-bottom:10px; cursor:pointer; }}
  .modal-actions {{ display:flex; justify-content:flex-end; gap:10px; margin-top:16px; }}
  .toast {{
    position:fixed; bottom:18px; right:18px; background:#1e293b; border:1px solid var(--border);
    color:var(--text); padding:10px 14px; border-radius:10px; font-size:13px; display:none; z-index:60;
  }}
  .tabs {{ display:flex; gap:8px; margin-bottom:16px; border-bottom:1px solid var(--border); padding-bottom:10px; flex-wrap:wrap; }}
  .tab-btn {{
    border:1px solid var(--border); background:var(--panel); color:var(--muted); border-radius:10px;
    padding:8px 14px; font-size:13px; font-weight:700; cursor:pointer; display:inline-flex; align-items:center; gap:8px;
  }}
  .tab-btn:hover {{ color:var(--text); border-color:#475569; }}
  .tab-btn.active {{ background:rgba(56,189,248,0.16); color:#7dd3fc; border-color:rgba(56,189,248,0.55); }}
  .tab-btn.has-pending {{ border-color:rgba(245,158,11,0.5); color:#fcd34d; }}
  .tab-btn.has-pending.active {{ border-color:rgba(245,158,11,0.72); }}
  .rec-dot {{ width:8px; height:8px; border-radius:50%; background:var(--red); display:none; animation:pulse 1s infinite; }}
  .rec-dot.on {{ display:inline-block; }}
  .btn-pri {{
    border:none; border-radius:9px; padding:8px 14px; font-size:13px; font-weight:700; cursor:pointer;
    background:#0284c7; color:#fff; transition:all .15s;
  }}
  .btn-pri:hover {{ background:#0369a1; }}
  .btn-pri:disabled {{ opacity:0.45; cursor:not-allowed; }}
  .btn-rec {{ background:#dc2626; color:#fff; }}
  .btn-rec:hover {{ background:#b91c1c; }}
  .btn-ok {{ background:#16a34a; color:#fff; }}
  .btn-ok:hover {{ background:#15803d; }}
  .step-chips {{ display:flex; flex-wrap:wrap; gap:6px; margin-top:8px; }}
  .step-chip {{ font-size:11.5px; background:#0c1425; border:1px solid var(--border); color:#cbd5e1; padding:3px 8px; border-radius:6px; font-family:ui-monospace,Consolas,monospace; }}
  .cand-card {{ background:#0c1425; border:1px solid var(--border); border-radius:10px; padding:12px 14px; margin-bottom:10px; }}
  .cand-row {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; justify-content:space-between; }}
  .modal-wide {{ max-width:680px; border-color:rgba(56,189,248,0.45); }}
  .modal-wide h3 {{ color:#7dd3fc; }}
  textarea.pack-inp {{
    width:100%; min-height:110px; background:#0b1120; border:1px solid var(--border); color:var(--text);
    border-radius:8px; padding:10px; font-family:ui-monospace,Consolas,monospace; font-size:12px; resize:vertical;
  }}
  .preview-box {{
    margin-top:12px; background:#0b1120; border:1px solid var(--border); border-radius:10px; padding:12px; max-height:280px; overflow-y:auto;
  }}
  .err-box {{ background:rgba(239,68,68,0.16); border:1px solid rgba(239,68,68,0.5); color:#fecaca; padding:10px 12px; border-radius:8px; font-size:12.5px; margin-top:10px; }}
  .warn-box {{ background:rgba(245,158,11,0.14); border:1px solid rgba(245,158,11,0.45); color:#fde68a; padding:8px 10px; border-radius:8px; font-size:12px; margin-bottom:8px; }}
</style>
</head>
<body>
<div class="topbar">
  <div class="brand">
    <div id="statusDot" class="dot"></div>
    <div>
      <h1>Local-First Computer Use — Control Center</h1>
      <div class="sub" id="subMeta">Đang tải trạng thái hệ thống...</div>
    </div>
  </div>
  <div class="controls">
    <div class="seg" role="group" aria-label="Safety Mode">
      <button id="btnStrict" onclick="setMode('strict')">🛡️ An Toàn</button>
      <button id="btnTurbo" onclick="setMode('turbo')">⚡ Turbo</button>
      <button id="btnUnrestricted" onclick="openUnrestrictedModal()">🔓 Toàn Quyền</button>
    </div>
    <span id="countdownPill" class="countdown"></span>
    <button id="btnKill" class="btn-kill" onclick="toggleKill()">🛑 DỪNG KHẨN CẤP</button>
  </div>
</div>

<div id="modeBanner" class="banner"></div>

<div class="wrap">
  <div class="pills" id="statusPills"></div>

  <div class="tabs" role="tablist">
    <button id="tabMonitor" class="tab-btn active" onclick="switchTab('monitor')">📊 Giám Sát &amp; Bảo Mật</button>
    <button id="tabSkills" class="tab-btn" onclick="switchTab('skills')">
      <span id="recTabDot" class="rec-dot"></span>
      ⚡ Skill Studio (0-Token Replay)
      <span id="skillTabBadge" class="badge b-l0">0</span>
    </button>
    <button id="tabApps" class="tab-btn" onclick="switchTab('apps')">
      Quyền Ứng Dụng
      <span id="appsTabBadge" class="badge b-l0">0</span>
    </button>
  </div>

  <div id="viewMonitor">
  <div class="kpis">
    <div class="card"><div class="kpi-lbl">Tổng Token Đã Dùng</div><div id="kpiUsed" class="kpi-val c-blue">0</div><div id="kpiInOut" class="kpi-sub">In: 0 • Out: 0</div></div>
    <div class="card"><div class="kpi-lbl">Tiết Kiệm Ước Tính</div><div id="kpiSaved" class="kpi-val c-green">0</div><div class="kpi-sub">So với chụp full-screen 1080p</div></div>
    <div class="card"><div class="kpi-lbl">Tỉ Lệ Tiết Kiệm</div><div id="kpiPct" class="kpi-val c-green">0%</div><div class="kpi-sub">UIA/DOM 0-screenshot + Skill</div></div>
    <div class="card"><div class="kpi-lbl">Tổng Số Lệnh</div><div id="kpiCalls" class="kpi-val c-purple">0</div><div id="kpiImg" class="kpi-sub">Ảnh gửi model: 0 tok</div></div>
  </div>

  <div class="grid2">
    <div class="card">
      <h2>Dòng Thời Gian Token <span style="font-size:11.5px;color:var(--muted);font-weight:400;">Xanh dương: đã dùng • Xanh lá: tiết kiệm</span></h2>
      <div id="timelineBox" style="min-height:210px;"></div>
    </div>
    <div class="card">
      <h2>Phân Bổ Theo Tool</h2>
      <div id="toolBars"></div>
    </div>
  </div>

  <div class="card">
    <h2>
      <span>Nhật Ký Hoạt Động &amp; Quyết Định Bảo Mật (Live)</span>
      <div class="toolbar">
        <button class="chip active" id="fltAll" onclick="setFilter('all')">Tất cả</button>
        <button class="chip" id="fltPolicy" onclick="setFilter('policy')">Bảo mật (L0–L3)</button>
        <button class="chip" id="fltBlocked" onclick="setFilter('blocked')">Bị chặn / Lỗi</button>
        <input id="searchBox" class="filter-inp" type="text" placeholder="Lọc tool, mục tiêu, L2/L3..." oninput="renderTable()" />
        <button class="btn-ghost" onclick="resetTelemetry()">Xóa bộ đếm token</button>
      </div>
    </h2>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>Thời gian</th><th>Loại</th><th>Hành động / Tool</th><th>Cấp</th><th>Trạng thái</th>
            <th class="num">Độ trễ</th><th class="num">Token</th><th class="num">Tiết kiệm</th>
          </tr>
        </thead>
        <tbody id="logBody"></tbody>
      </table>
    </div>
  </div>
  </div>

  <div id="viewSkills" style="display:none;">
    <div class="card" style="margin-bottom:16px;">
      <h2>
        <span>🎙️ Ghi &amp; Biên Dịch Skill 1-Click (Agent Trace Recorder)</span>
        <div class="toolbar">
          <button class="btn-ghost" onclick="openImportModal()">📥 Import .cuskill.json</button>
          <button class="btn-ghost" onclick="mineSkills()">⛏️ Auto-Mine tất cả</button>
        </div>
      </h2>
      <div class="toolbar" style="margin-bottom:10px;">
        <input id="recLabelInp" class="filter-inp" type="text" placeholder="Tên tác vụ (vd: invoice_submit)..." />
        <button id="btnRecToggle" class="btn-pri btn-rec" onclick="toggleRecording()">🔴 Bắt đầu ghi</button>
        <span id="recStatusTxt" style="font-size:12.5px;color:var(--muted);">Chưa ghi — Bấm Bắt đầu ghi, cho agent chạy tác vụ 2 lần rồi bấm Biên dịch 1-Click.</span>
      </div>
      <div id="activeTraceBox"></div>
    </div>

    <div class="card" style="margin-bottom:16px;">
      <h2>
        <span>✨ Ứng Viên Sẵn Sàng Biên Dịch (≥ 2 Traces tương thích)</span>
        <span id="candCountLbl" style="font-size:12px;color:var(--muted);font-weight:400;">0 ứng viên</span>
      </h2>
      <div id="candidatesBox"></div>
    </div>

    <div class="card">
      <h2>
        <span>🔐 Thư Viện Skill Đã Ký Cục Bộ (HMAC session.key)</span>
        <span id="skillCountLbl" style="font-size:12px;color:var(--muted);font-weight:400;">0 skills</span>
      </h2>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Skill ID</th><th>Mô tả</th><th>Tham số ($arg)</th><th class="num">Bước</th><th>Bảo mật / HMAC</th><th class="num">Chạy / Avg</th><th>Thao tác</th>
            </tr>
          </thead>
          <tbody id="skillsBody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <div id="viewApps" style="display:none;">
    <div class="card" style="margin-bottom:16px;">
      <h2><span>Chính Sách Quyền Ứng Dụng</span></h2>
      <div id="appsPolicyBox"></div>
    </div>

    <div class="card" style="margin-bottom:16px;">
      <h2>
        <span>Yêu Cầu Chờ Duyệt <span id="appsPendingCount" style="font-size:12px;color:var(--muted);font-weight:400;">0 yêu cầu</span></span>
      </h2>
      <div id="appsPendingBox"></div>
    </div>

    <div class="card">
      <h2>
        <span>Quyền Đang Hoạt Động <span id="appsGrantCount" style="font-size:12px;color:var(--muted);font-weight:400;">0 quyền</span></span>
        <div class="toolbar">
          <button class="btn-ghost" onclick="revokeAllSession()">Thu hồi tất cả phiên</button>
          <button class="btn-ghost" onclick="fetchApps()">Làm mới</button>
        </div>
      </h2>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Ứng dụng / Publisher / Path</th>
              <th>Phạm vi</th>
              <th>Quyết định</th>
              <th>Nguồn duyệt</th>
              <th>Thời điểm</th>
              <th>Hành động</th>
            </tr>
          </thead>
          <tbody id="appsGrantsBody"></tbody>
        </table>
      </div>
    </div>
  </div>
</div>

<div id="importModal" class="modal-bg">
  <div class="modal modal-wide">
    <h3>📥 Import Workflow Pack (.cuskill.json) — Kiểm Duyệt L2</h3>
    <p>Mọi gói skill ngoại lai đều bị quét tĩnh theo chuẩn <b>Strict L3</b> và tự tính lại cấp <b>L2</b> cục bộ trước khi ký lại bằng <code>session.key</code> của máy bạn.</p>
    <div class="toolbar" style="margin-bottom:8px;">
      <input type="file" id="packFileInp" accept=".json,.cuskill.json" onchange="loadPackFile(this)" style="font-size:12px;color:var(--muted);" />
      <input type="text" id="importSkillIdInp" class="filter-inp" style="min-width:170px;" placeholder="Đổi Skill ID (tùy chọn)" />
      <label style="margin:0;font-size:12px;"><input type="checkbox" id="chkOverwriteSkill" /> Ghi đè nếu trùng ID</label>
    </div>
    <textarea id="packJsonInp" class="pack-inp" placeholder="Chọn file .cuskill.json hoặc dán nội dung JSON vào đây..."></textarea>
    <div id="importErrorBox" class="err-box" style="display:none;"></div>
    <div id="importPreviewBox" class="preview-box" style="display:none;"></div>
    <div class="modal-actions">
      <button class="btn-ghost" onclick="closeImportModal()">Đóng</button>
      <button class="btn-pri" onclick="previewImportPack()">🔍 Quét bảo mật &amp; Xem trước</button>
      <button id="btnConfirmImport" class="btn-pri btn-ok" onclick="confirmImportPack()" disabled>🛡️ Xác nhận L2 &amp; Ký cục bộ</button>
    </div>
  </div>
</div>

<div id="unresModal" class="modal-bg">
  <div class="modal">
    <h3>⚠️ Bật chế độ Toàn Quyền (Unrestricted)?</h3>
    <p>AI sẽ chạy không hỏi xác nhận và có thể truy cập cả các mục nhạy cảm. Chỉ còn giữ duy nhất phanh dừng khẩn cấp <b>Win+Alt+K</b> và nút <b>DỪNG KHẨN CẤP</b>.</p>
    <label><input type="checkbox" id="chkAutoRevert" checked /> Tự động quay về <b>An Toàn</b> sau 30 phút</label>
    <label><input type="checkbox" id="chkRevertReboot" checked /> Tự động quay về <b>An Toàn</b> khi khởi động lại máy</label>
    <div class="modal-actions">
      <button class="btn-ghost" onclick="closeUnrestrictedModal()">Hủy</button>
      <button class="btn-kill" onclick="confirmUnrestricted()">Bật Toàn Quyền</button>
    </div>
  </div>
</div>

<div id="toast" class="toast"></div>

<script>
window.__CU_CSRF__ = {json.dumps(csrf_token)};
let lastState = null;
let lastSkillState = null;
let lastAppsState = null;
let activeFilter = 'all';
let activeTab = (window.location.hash === '#skills') ? 'skills' : ((window.location.hash === '#apps') ? 'apps' : 'monitor');
let pendingImport = null;

function esc(s) {{
  return String(s ?? '').replace(/[&<>"']/g, m => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[m]));
}}
function fmtNum(n) {{ return Number(n || 0).toLocaleString('en-US'); }}
function fmtTime(ms) {{
  if (!ms) return '-';
  const d = new Date(ms);
  return d.toTimeString().slice(0,8);
}}
function fmtCountdown(sec) {{
  if (sec == null || sec < 0) return '';
  const m = Math.floor(sec / 60), s = Math.floor(sec % 60);
  return String(m).padStart(2,'0') + ':' + String(s).padStart(2,'0');
}}
function showToast(msg) {{
  const t = document.getElementById('toast');
  t.textContent = msg; t.style.display = 'block';
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => t.style.display = 'none', 2600);
}}

async function apiPost(path, body) {{
  const res = await fetch(path, {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json', 'X-CU-CSRF': window.__CU_CSRF__ }},
    body: JSON.stringify(body || {{}})
  }});
  const data = await res.json();
  if (!res.ok || data.ok === false) {{
    showToast('Lỗi: ' + (data.detail || data.error || data.status || res.status));
  }}
  await fetchState();
  return data;
}}

async function setMode(mode) {{
  const d = await apiPost('/api/mode', {{ mode }});
  if (d.ok) showToast(mode === 'turbo' ? 'Đã bật chế độ Turbo ⚡' : 'Đã chuyển về chế độ An Toàn 🛡️');
}}
function openUnrestrictedModal() {{
  document.getElementById('unresModal').classList.add('open');
}}
function closeUnrestrictedModal() {{
  document.getElementById('unresModal').classList.remove('open');
}}
async function confirmUnrestricted() {{
  const autoMin = document.getElementById('chkAutoRevert').checked ? 30 : 0;
  const revReboot = document.getElementById('chkRevertReboot').checked;
  closeUnrestrictedModal();
  const d = await apiPost('/api/mode', {{ mode: 'unrestricted', autoRevertMinutes: autoMin, revertOnReboot: revReboot }});
  if (d.ok) showToast('Đã bật Toàn Quyền 🔓' + (autoMin ? ' (tự hoàn tác sau 30 phút)' : ''));
}}
async function toggleKill() {{
  if (!lastState) return;
  if (lastState.killSwitchActive || lastState.pausedForHuman) {{
    const isWatchdog = lastState.killSwitch && String(lastState.killSwitch.source || '').toLowerCase() === 'watchdog';
    let payload = {{}};
    if (isWatchdog) {{
      if (!confirm('CuWatchdog đã kích hoạt dừng khẩn cấp. Xác nhận môi trường đã an toàn để mở khóa?')) return;
      payload = {{ confirmWatchdogReset: true }};
    }}
    const d = await apiPost('/api/resume', payload);
    if (d.ok) showToast('Đã tiếp tục hoạt động ▶');
  }} else {{
    const d = await apiPost('/api/kill', {{}});
    if (d.ok) showToast('ĐÃ KÍCH HOẠT DỪNG KHẨN CẤP 🛑');
  }}
}}
async function resetTelemetry() {{
  if (!confirm('Xóa toàn bộ bộ đếm token lịch sử?')) return;
  const d = await apiPost('/api/metrics/reset', {{}});
  if (d.ok) showToast('Đã đặt lại bộ đếm token');
}}

function setFilter(f) {{
  activeFilter = f;
  for (const [id, val] of [['fltAll','all'],['fltPolicy','policy'],['fltBlocked','blocked']]) {{
    document.getElementById(id).classList.toggle('active', val === f);
  }}
  renderTable();
}}

function renderTimeline(events) {{
  const box = document.getElementById('timelineBox');
  const slice = (events || []).slice(-40);
  if (!slice.length) {{
    box.innerHTML = '<div style="color:var(--muted);padding:60px 0;text-align:center;font-size:13px;">Chưa có dữ liệu lệnh cu_* nào.</div>';
    return;
  }}
  const w = 780, h = 210, pl = 46, pr = 12, pt = 14, pb = 24;
  const pw = w - pl - pr, ph = h - pt - pb;
  const maxV = Math.max(100, ...slice.map(e => (e.totalTokens || 0) + (e.savedTokensEst || 0)));
  const slot = pw / slice.length, bw = Math.max(4, Math.min(20, slot * 0.68));
  let svg = `<svg viewBox="0 0 ${{w}} ${{h}}" style="width:100%;height:auto;display:block;">`;
  for (const f of [0, 0.25, 0.5, 0.75, 1]) {{
    const y = pt + ph * (1 - f);
    svg += `<line x1="${{pl}}" y1="${{y}}" x2="${{w-pr}}" y2="${{y}}" stroke="#23314d" stroke-dasharray="3 3"/>`;
    svg += `<text x="${{pl-6}}" y="${{y+4}}" text-anchor="end" fill="#8fa0b8" font-size="10">${{Math.round(maxV*f)}}</text>`;
  }}
  slice.forEach((ev, i) => {{
    const tot = ev.totalTokens || 0, sav = ev.savedTokensEst || 0;
    const x = pl + i * slot + (slot - bw) / 2;
    const ht = (tot / maxV) * ph, hs = (sav / maxV) * ph;
    const yt = pt + ph - ht, ys = yt - hs;
    svg += `<rect x="${{x.toFixed(1)}}" y="${{ys.toFixed(1)}}" width="${{bw.toFixed(1)}}" height="${{Math.max(0,hs).toFixed(1)}}" rx="2" fill="#22c55e" opacity="0.65"><title>${{esc(ev.tool)}} | Tiết kiệm: ${{sav}}</title></rect>`;
    svg += `<rect x="${{x.toFixed(1)}}" y="${{yt.toFixed(1)}}" width="${{bw.toFixed(1)}}" height="${{Math.max(1,ht).toFixed(1)}}" rx="2" fill="#38bdf8"><title>${{esc(ev.tool)}} | Dùng: ${{tot}}</title></rect>`;
  }});
  svg += '</svg>';
  box.innerHTML = svg;
}}

function renderToolBars(byTool) {{
  const box = document.getElementById('toolBars');
  const entries = Object.entries(byTool || {{}}).sort((a,b) => (b[1].totalTokens||0) - (a[1].totalTokens||0));
  if (!entries.length) {{
    box.innerHTML = '<div style="color:var(--muted);font-size:13px;">Chưa có thống kê tool.</div>';
    return;
  }}
  const maxT = Math.max(1, ...entries.map(e => e[1].totalTokens || 0));
  box.innerHTML = entries.slice(0, 8).map(([name, d]) => {{
    const pct = Math.max(3, Math.round(((d.totalTokens || 0) / maxT) * 100));
    return `<div class="bar-row"><div class="bar-head"><span><b>${{esc(name)}}</b> (${{d.calls}} lần)</span><span>${{fmtNum(d.totalTokens)}} tok</span></div><div class="bar-track"><div class="bar-fill" style="width:${{pct}}%"></div></div></div>`;
  }}).join('');
}}

function renderTable() {{
  if (!lastState) return;
  const q = (document.getElementById('searchBox').value || '').trim().toLowerCase();
  const rows = (lastState.unifiedLog || []).filter(item => {{
    if (activeFilter === 'policy' && item.kind !== 'policy') return false;
    if (activeFilter === 'blocked' && item.ok) return false;
    if (q) {{
      const hay = `${{item.tool}} ${{item.target}} ${{item.level}} ${{item.status}} ${{item.detail}} ${{item.source}}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});
  const tbody = document.getElementById('logBody');
  if (!rows.length) {{
    tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:24px;">Không có bản ghi phù hợp.</td></tr>';
    return;
  }}
  tbody.innerHTML = rows.slice(0, 80).map(r => {{
    const lvlCls = r.level === 'L3' ? 'b-l3' : (r.level === 'L2' ? 'b-l2' : 'b-l0');
    const stCls = r.ok ? 'b-ok' : 'b-err';
    const targetTxt = r.target ? ` <span style="color:var(--muted);font-size:12px;">→ ${{esc(r.target)}}</span>` : '';
    const detTxt = r.detail ? `<div style="color:var(--muted);font-size:11.5px;margin-top:2px;">${{esc(r.detail)}}</div>` : '';
    return `<tr>
      <td style="white-space:nowrap;color:var(--muted);">${{fmtTime(r.tsMs)}}</td>
      <td>${{r.kind === 'policy' ? '🛡️ Bảo mật' : '⚙️ Tool'}}</td>
      <td><b>${{esc(r.tool)}}</b>${{targetTxt}}${{detTxt}}</td>
      <td>${{r.level ? `<span class="badge ${{lvlCls}}">${{esc(r.level)}}</span>` : '-'}}</td>
      <td><span class="badge ${{stCls}}">${{esc(r.status)}}</span></td>
      <td class="num">${{r.elapsedMs ? r.elapsedMs.toFixed(0)+' ms' : '-'}}</td>
      <td class="num">${{r.totalTokens ? fmtNum(r.totalTokens) : '-'}}</td>
      <td class="num c-green">${{r.savedTokensEst ? '+'+fmtNum(r.savedTokensEst) : '-'}}</td>
    </tr>`;
  }}).join('');
}}

function renderState(s) {{
  lastState = s;
  const prof = s.policyProfile || {{ mode: 'strict' }};
  const mode = prof.mode || 'strict';
  const killed = !!s.killSwitchActive;

  const dot = document.getElementById('statusDot');
  dot.className = 'dot ' + (killed ? 'killed' : mode);

  document.getElementById('btnStrict').className = mode === 'strict' ? 'active-strict' : '';
  document.getElementById('btnTurbo').className = mode === 'turbo' ? 'active-turbo' : '';
  document.getElementById('btnUnrestricted').className = mode === 'unrestricted' ? 'active-unrestricted' : '';

  const cd = document.getElementById('countdownPill');
  if (mode === 'unrestricted' && prof.remainingSeconds != null) {{
    cd.style.display = 'inline-block';
    cd.textContent = '⏱ Tự hoàn tác: ' + fmtCountdown(prof.remainingSeconds);
  }} else {{
    cd.style.display = 'none';
  }}

  const killBtn = document.getElementById('btnKill');
  if (killed || s.pausedForHuman) {{
    killBtn.className = 'btn-kill resume';
    killBtn.textContent = '▶ TIẾP TỤC HOẠT ĐỘNG';
  }} else {{
    killBtn.className = 'btn-kill';
    killBtn.textContent = '🛑 DỪNG KHẨN CẤP';
  }}

  const banner = document.getElementById('modeBanner');
  if (killed) {{
    banner.className = 'banner warn-killed';
    banner.style.display = 'block';
    banner.textContent = '🛑 ĐANG KÍCH HOẠT DỪNG KHẨN CẤP (KILL_SWITCH). Mọi thao tác AI đều bị chặn cứng. Bấm "TIẾP TỤC HOẠT ĐỘNG" khi bạn đã sẵn sàng.';
  }} else if (mode === 'unrestricted') {{
    banner.className = 'banner warn-unrestricted';
    banner.style.display = 'block';
    banner.textContent = '🔓 CHẾ ĐỘ TOÀN QUYỀN ĐANG BẬT — AI không bị hỏi xác nhận và có thể truy cập ứng dụng nhạy cảm. Phanh khẩn cấp Win+Alt+K luôn hoạt động.';
  }} else if (mode === 'turbo') {{
    banner.className = 'banner warn-turbo';
    banner.style.display = 'block';
    banner.textContent = '⚡ CHẾ ĐỘ TURBO ĐANG BẬT — Bỏ qua hỏi xác nhận L2 để chạy nhanh liền mạch. Ứng dụng mật khẩu & bí mật (L3) vẫn được khóa chặt.';
  }} else {{
    banner.style.display = 'none';
  }}

  document.getElementById('subMeta').textContent = `v${{s.version}} • ${{s.stateDir}}`;
  const clientNames = (s.clients || []).map(c => c.client || ('PID ' + c.pid)).join(', ');
  document.getElementById('statusPills').innerHTML = `
    <span class="pill">CuEngine: <b>${{s.daemonRunning ? 'Đang chạy (PID ' + (s.daemonPid || '?') + ')' : 'Chờ lệnh (Lazy)'}}</b></span>
    <span class="pill">CuWatchdog: <b>${{s.watchdogPid ? 'PID ' + s.watchdogPid : 'Sẵn sàng'}}</b></span>
    <span class="pill">AI Client đang nối: <b>${{s.activeClients || 0}}</b>${{clientNames ? ' (' + esc(clientNames) + ')' : ''}}</span>
    <span class="pill">Phanh khẩn cấp: <b>Win+Alt+K</b></span>
  `;

  const m = s.metrics || {{}};
  document.getElementById('kpiUsed').textContent = fmtNum(m.totalTokens);
  document.getElementById('kpiInOut').textContent = `In: ${{fmtNum(m.totalInputTokens)}} • Out: ${{fmtNum(m.totalOutputTokens)}}`;
  document.getElementById('kpiSaved').textContent = fmtNum(m.totalSavedTokensEst);
  document.getElementById('kpiPct').textContent = (m.savingsPct || 0).toFixed(1) + '%';
  document.getElementById('kpiCalls').textContent = fmtNum(m.totalCalls);
  document.getElementById('kpiImg').textContent = `Ảnh gửi model: ${{fmtNum(m.totalImageTokens)}} tok`;

  renderTimeline(m.recentEvents || []);
  renderToolBars(m.byTool || {{}});
  renderTable();

  const ss = s.skillSummary || {{}};
  document.getElementById('recTabDot').classList.toggle('on', !!ss.recordingActive);
  const badge = document.getElementById('skillTabBadge');
  if (ss.readyCandidatesCount > 0) {{
    badge.className = 'badge b-ok';
    badge.textContent = `${{ss.skillCount || 0}} • +${{ss.readyCandidatesCount}} mới`;
  }} else {{
    badge.className = 'badge b-l0';
    badge.textContent = String(ss.skillCount || 0);
  }}

  const ac = s.appConsentSummary || {{}};
  const pendingApps = Number(ac.pendingCount || 0);
  const appsBadge = document.getElementById('appsTabBadge');
  appsBadge.className = pendingApps > 0 ? 'badge b-l2' : 'badge b-l0';
  appsBadge.textContent = String(pendingApps);
  document.getElementById('tabApps').classList.toggle('has-pending', pendingApps > 0);
}}

function switchTab(tab) {{
  activeTab = (tab === 'skills' || tab === 'apps') ? tab : 'monitor';
  document.getElementById('tabMonitor').classList.toggle('active', activeTab === 'monitor');
  document.getElementById('tabSkills').classList.toggle('active', activeTab === 'skills');
  document.getElementById('tabApps').classList.toggle('active', activeTab === 'apps');
  document.getElementById('viewMonitor').style.display = activeTab === 'monitor' ? 'block' : 'none';
  document.getElementById('viewSkills').style.display = activeTab === 'skills' ? 'block' : 'none';
  document.getElementById('viewApps').style.display = activeTab === 'apps' ? 'block' : 'none';
  if (activeTab === 'skills') {{
    history.replaceState(null, '', '#skills');
    fetchSkills();
  }} else if (activeTab === 'apps') {{
    history.replaceState(null, '', '#apps');
    fetchApps();
  }} else {{
    history.replaceState(null, '', '#');
  }}
}}

window.addEventListener('hashchange', () => {{
  const h = String(window.location.hash || '');
  const t = h === '#skills' ? 'skills' : (h === '#apps' ? 'apps' : 'monitor');
  if (t !== activeTab) switchTab(t);
}});

function renderSkillStudio(st) {{
  lastSkillState = st;
  const recOn = !!st.recordingActive;
  const act = st.activeTrace;
  const btn = document.getElementById('btnRecToggle');
  const txt = document.getElementById('recStatusTxt');
  const actBox = document.getElementById('activeTraceBox');
  if (recOn) {{
    btn.className = 'btn-pri btn-ok';
    btn.textContent = '⏹ Dừng & Lưu Trace';
    txt.innerHTML = `<b style="color:#fca5a5;">ĐANG GHI</b>: ${{esc(act.label || act.traceId)}} (${{act.stepCount || 0}} bước)`;
  }} else {{
    btn.className = 'btn-pri btn-rec';
    btn.textContent = '🔴 Bắt đầu ghi';
    txt.textContent = 'Chưa ghi — Bấm Bắt đầu ghi, cho agent chạy tác vụ 2 lần rồi bấm Biên dịch 1-Click.';
  }}
  if (act && (act.stepsPreview || []).length) {{
    actBox.innerHTML = '<div class="step-chips">' + act.stepsPreview.map(p => `<span class="step-chip">${{esc(p)}}</span>`).join('') + '</div>';
  }} else {{
    actBox.innerHTML = '';
  }}

  const cands = st.candidates || [];
  document.getElementById('candCountLbl').textContent = `${{cands.length}} ứng viên`;
  const cBox = document.getElementById('candidatesBox');
  if (!cands.length) {{
    cBox.innerHTML = '<div style="color:var(--muted);font-size:13px;padding:8px 0;">Chưa có nhóm ≥ 2 trace tương thích. Hãy ghi nhận hoặc chạy tác vụ ít nhất 2 lần để tự suy luận biến $arg_0..$arg_N.</div>';
  }} else {{
    cBox.innerHTML = cands.map((c, idx) => {{
      const win = c.targetWindow || {{}};
      const winLbl = [win.processName, win.title].filter(Boolean).join(' — ') || 'desktop';
      const chips = (c.stepsPreview || []).map(p => `<span class="step-chip">${{esc(p)}}</span>`).join('');
      return `<div class="cand-card">
        <div class="cand-row">
          <div>
            <b>${{esc(winLbl)}}</b>
            <span class="badge b-ok" style="margin-left:6px;">${{c.traceCount}} traces • ${{c.stepCount}} bước</span>
          </div>
          <div class="toolbar">
            <input id="candId_${{idx}}" class="filter-inp" style="min-width:170px;" value="${{esc(c.suggestedSkillId)}}" />
            <button class="btn-pri" onclick="compileCandidate(${{idx}})">⚡ Biên dịch 1-Click</button>
          </div>
        </div>
        <div class="step-chips">${{chips}}</div>
      </div>`;
    }}).join('');
  }}

  const skills = st.skills || [];
  document.getElementById('skillCountLbl').textContent = `${{skills.length}} skills`;
  const tbody = document.getElementById('skillsBody');
  if (!skills.length) {{
    tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:20px;">Chưa có skill nào được biên dịch hoặc import.</td></tr>';
  }} else {{
    tbody.innerHTML = skills.map(sk => {{
      const slots = (sk.slots || []).map(x => '$' + x).join(', ') || '-';
      const hmacBadge = sk.hmacValid ? '<span class="badge b-ok">HMAC Valid</span>' : '<span class="badge b-err">TAMPERED</span>';
      const l2Badge = sk.requiresApproval ? ' <span class="badge b-l2">L2</span>' : ' <span class="badge b-l0">L1</span>';
      const stObj = sk.stats || {{}};
      const runTxt = `${{stObj.runs || 0}} lần${{stObj.avgStepMs ? ' • ' + Number(stObj.avgStepMs).toFixed(0) + 'ms' : ''}}`;
      const sid = sk.skillId || '';
      return `<tr>
        <td><b>${{esc(sid)}}</b></td>
        <td style="color:var(--muted);max-width:260px;">${{esc(sk.description || sk.error || '')}}</td>
        <td><code>${{esc(slots)}}</code></td>
        <td class="num">${{sk.steps || 0}}</td>
        <td>${{hmacBadge}}${{l2Badge}}</td>
        <td class="num">${{esc(runTxt)}}</td>
        <td style="white-space:nowrap;">
          <button class="btn-ghost" onclick="exportSkill(${{JSON.stringify(sid)}})" ${{sk.hmacValid ? '' : 'disabled'}}>⬇️ Export</button>
          <button class="btn-ghost" style="color:#fca5a5;" onclick="deleteSkill(${{JSON.stringify(sid)}})">🗑️</button>
        </td>
      </tr>`;
    }}).join('');
  }}
}}

async function fetchSkills() {{
  try {{
    const res = await fetch('/api/skills', {{ cache: 'no-store' }});
    if (res.ok) renderSkillStudio(await res.json());
  }} catch (e) {{}}
}}

async function toggleRecording() {{
  const recOn = !!(lastSkillState && lastSkillState.recordingActive);
  if (recOn) {{
    const d = await apiPost('/api/skills/trace/stop', {{}});
    if (d.ok) showToast(`Đã lưu trace (${{d.stepCount || 0}} bước)`);
  }} else {{
    const label = (document.getElementById('recLabelInp').value || '').trim();
    const d = await apiPost('/api/skills/trace/start', {{ label }});
    if (d.ok) showToast('Đang ghi nhận trace mới 🔴');
  }}
  await fetchSkills();
}}

async function compileCandidate(idx) {{
  const c = (lastSkillState && lastSkillState.candidates || [])[idx];
  if (!c) return;
  const inp = document.getElementById('candId_' + idx);
  const skillId = (inp ? inp.value : c.suggestedSkillId || '').trim();
  const d = await apiPost('/api/skills/compile', {{ skillId, traceIds: c.traceIds }});
  if (d.ok) showToast(`Đã biên dịch & ký HMAC skill '${{d.skill.skillId}}' ⚡`);
  await fetchSkills();
}}

async function mineSkills() {{
  const d = await apiPost('/api/skills/mine', {{ minRuns: 2 }});
  if (d.ok) showToast(`Auto-Mine xong: ${{(d.compiled || []).length}} skill mới`);
  await fetchSkills();
}}

function exportSkill(skillId) {{
  window.location.href = '/api/skills/export?id=' + encodeURIComponent(skillId);
}}

async function deleteSkill(skillId) {{
  if (!confirm(`Xóa skill '${{skillId}}' khỏi thư viện cục bộ?`)) return;
  const d = await apiPost('/api/skills/delete', {{ skillId }});
  if (d.ok) showToast(`Đã xóa skill '${{skillId}}'`);
  await fetchSkills();
}}

function openImportModal() {{
  pendingImport = null;
  document.getElementById('packFileInp').value = '';
  document.getElementById('packJsonInp').value = '';
  document.getElementById('importSkillIdInp').value = '';
  document.getElementById('chkOverwriteSkill').checked = false;
  document.getElementById('importErrorBox').style.display = 'none';
  document.getElementById('importPreviewBox').style.display = 'none';
  document.getElementById('btnConfirmImport').disabled = true;
  document.getElementById('importModal').classList.add('open');
}}

function closeImportModal() {{
  document.getElementById('importModal').classList.remove('open');
}}

function loadPackFile(inp) {{
  const f = inp.files && inp.files[0];
  if (!f) return;
  const reader = new FileReader();
  reader.onload = () => {{
    document.getElementById('packJsonInp').value = String(reader.result || '');
    previewImportPack();
  }};
  reader.readAsText(f, 'utf-8');
}}

async function previewImportPack() {{
  pendingImport = null;
  const errBox = document.getElementById('importErrorBox');
  const prevBox = document.getElementById('importPreviewBox');
  const btn = document.getElementById('btnConfirmImport');
  errBox.style.display = 'none';
  prevBox.style.display = 'none';
  btn.disabled = true;

  let packObj = null;
  try {{
    packObj = JSON.parse(document.getElementById('packJsonInp').value || '');
  }} catch (e) {{
    errBox.textContent = 'JSON không hợp lệ: ' + e.message;
    errBox.style.display = 'block';
    return;
  }}
  const overrideId = (document.getElementById('importSkillIdInp').value || '').trim() || null;
  const res = await fetch('/api/skills/import/preview', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json', 'X-CU-CSRF': window.__CU_CSRF__ }},
    body: JSON.stringify({{ pack: packObj, skillId: overrideId }})
  }});
  const data = await res.json();
  if (!res.ok || !data.ok) {{
    errBox.innerHTML = `<b>Bị từ chối (${{esc(data.status || res.status)}}):</b> ${{esc(data.detail || data.error || 'Pack không an toàn')}}`;
    errBox.style.display = 'block';
    return;
  }}

  pendingImport = {{ pack: packObj, skillId: overrideId, previewHash: data.previewHash }};
  const p = data.preview || {{}};
  const warns = (p.warnings || []).map(w => `<div class="warn-box">⚠️ ${{esc(w)}}</div>`).join('');
  const conflictWarn = data.overwriteConflict ? '<div class="warn-box">⚠️ Skill ID này đã tồn tại cục bộ — bật "Ghi đè" hoặc đổi Skill ID mới.</div>' : '';
  const win = p.targetWindow || {{}};
  const stepRows = (p.steps || []).map(s => {{
    const cls = s.policyLevel === 'L2' ? 'b-l2' : 'b-l0';
    return `<tr><td>#${{s.stepIndex}}</td><td><span class="badge ${{cls}}">${{esc(s.policyLevel)}}</span></td><td>${{esc(s.summary)}}</td><td style="color:var(--muted);">${{esc(s.postcondition || '-')}}</td></tr>`;
  }}).join('');
  prevBox.innerHTML = `${{warns}}${{conflictWarn}}
    <div style="font-size:12.5px;margin-bottom:8px;">
      <b>${{esc(p.skillId)}}</b> • Đích: <code>${{esc(win.processName || win.origin || 'desktop')}}</code> •
      Tham số: <code>${{esc((p.slots || []).map(x => '$' + x).join(', ') || 'không có')}}</code> •
      Yêu cầu duyệt L2 khi chạy: <b>${{p.requiresApproval ? 'Có (L2)' : 'Không (L1)'}}</b>
    </div>
    <table><thead><tr><th>#</th><th>Cấp</th><th>Hành động</th><th>Postcondition</th></tr></thead><tbody>${{stepRows}}</tbody></table>`;
  prevBox.style.display = 'block';
  btn.disabled = false;
}}

async function confirmImportPack() {{
  if (!pendingImport) return;
  const overwrite = document.getElementById('chkOverwriteSkill').checked;
  const d = await apiPost('/api/skills/import/confirm', {{
    pack: pendingImport.pack,
    skillId: pendingImport.skillId,
    previewHash: pendingImport.previewHash,
    overwrite,
    confirmed: true
  }});
  if (d.ok) {{
    closeImportModal();
    showToast(`Đã import & ký cục bộ skill '${{d.skillId}}' 🔐`);
    await fetchSkills();
  }} else {{
    const errBox = document.getElementById('importErrorBox');
    errBox.textContent = `${{d.status || 'ERROR'}}: ${{d.detail || d.error || 'Import thất bại'}}`;
    errBox.style.display = 'block';
  }}
}}

function verifyBadge(ident) {{
  const id = (ident && typeof ident === 'object') ? ident : {{}};
  if (id.signed === true) {{
    const src = String(id.signatureSource || 'embedded').toLowerCase();
    const lbl = src === 'catalog' ? 'Signed (Catalog)' : 'Signed (Embedded)';
    return `<span class="badge b-ok">${{esc(lbl)}}</span>`;
  }}
  return '<span class="badge b-l0">Unsigned</span>';
}}

function renderApps(st) {{
  lastAppsState = st || {{}};
  const rules = (st && st.appRules && typeof st.appRules === 'object') ? st.appRules : {{}};
  const allowPersistent = rules.allowPersistentApproval !== false;
  const allowUnsigned = rules.allowUnsignedPersistent === true;
  const requireInteractive = rules.requireInteractiveConsent === true;
  const defAccess = String(rules.defaultAppAccess || 'allow');
  const systemLocked = !!(st && st.systemLocked);
  const statusTxt = String((st && st.status) || 'UNKNOWN');

  const policyBox = document.getElementById('appsPolicyBox');
  const tamperBanner = (st && st.consentTampered === true)
    ? `<div class="err-box" style="margin-bottom:10px;"><b>Lỗi toàn vẹn dữ liệu consent:</b> app_consent.json không vượt qua kiểm tra HMAC (${{esc(statusTxt)}}).</div>`
    : '';
  policyBox.innerHTML = tamperBanner + `
    <div class="pills" style="margin-bottom:0;">
      <span class="pill">Mặc định: <b>${{esc(defAccess)}}</b></span>
      <span class="pill">Enterprise Lock: <b>${{systemLocked ? 'ProgramData (đang khóa)' : 'Local (không khóa)'}}</b></span>
      <span class="pill">allowPersistentApproval: <b>${{allowPersistent ? 'Bật' : 'Tắt'}}</b></span>
      <span class="pill">allowUnsignedPersistent: <b>${{allowUnsigned ? 'Bật' : 'Tắt'}}</b></span>
      <span class="pill">requireInteractiveConsent: <b>${{requireInteractive ? 'Bật' : 'Tắt'}}</b></span>
    </div>`;

  const pending = (st && Array.isArray(st.pending)) ? st.pending : [];
  document.getElementById('appsPendingCount').textContent = `${{pending.length}} yêu cầu`;
  const pendingBox = document.getElementById('appsPendingBox');
  if (!pending.length) {{
    pendingBox.innerHTML = '<div style="color:var(--muted);font-size:13px;padding:6px 0;">Không có yêu cầu quyền ứng dụng nào đang chờ duyệt.</div>';
  }} else {{
    pendingBox.innerHTML = pending.map((p, idx) => {{
      const item = (p && typeof p === 'object') ? p : {{}};
      const ident = (item.identity && typeof item.identity === 'object') ? item.identity : {{}};
      const displayName = String(ident.displayName || ident.processName || 'Ứng dụng');
      const signed = ident.signed === true;
      const publisher = String(ident.publisher || 'Chưa ký số');
      const exePath = String(ident.exePath || ident.normalizedExePath || '-');
      const aumid = String(ident.aumid || '').trim();
      const shaShort = String(ident.sha256 || '').slice(0, 16) || '-';
      const action = String(item.action || '-');
      const requestedAt = String(item.requestedAtUtc || '-');
      const persistentDisabled = !allowPersistent || (!signed && !aumid && !allowUnsigned);
      let persistTip = 'Ghi nhớ quyền cho ứng dụng này.';
      if (!allowPersistent) {{
        persistTip = 'Không thể ghi nhớ: allowPersistentApproval=false.';
      }} else if (!signed && !aumid && !allowUnsigned) {{
        persistTip = 'Không thể ghi nhớ: ứng dụng chưa ký số và không có AUMID (allowUnsignedPersistent=false).';
      }}
      return `<div class="cand-card">
        <div class="cand-row">
          <div>
            <b>${{esc(displayName)}}</b>
            ${{verifyBadge(ident)}}
            <span style="margin-left:6px;font-size:12px;color:var(--muted);">${{esc(publisher)}}</span>
          </div>
          <div class="toolbar">
            <button class="btn-ghost" data-pending-idx="${{idx}}" data-decision="deny" data-scope="session">Từ chối</button>
            <button class="btn-pri" data-pending-idx="${{idx}}" data-decision="allow" data-scope="session">Cho phép phiên này</button>
            <button class="btn-pri btn-ok" data-pending-idx="${{idx}}" data-decision="allow" data-scope="persistent" ${{persistentDisabled ? 'disabled' : ''}} title="${{esc(persistTip)}}">Ghi nhớ</button>
          </div>
        </div>
        <div style="font-size:12px;color:var(--muted);margin-top:8px;line-height:1.55;">
          <div>Publisher: <b>${{esc(publisher)}}</b> • SHA-256: <code>${{esc(shaShort)}}</code></div>
          <div>Path: <code style="word-break:break-all;">${{esc(exePath)}}</code></div>
          ${{aumid ? `<div>AUMID: <code>${{esc(aumid)}}</code></div>` : ''}}
          <div>Hành động: ${{esc(action)}} • Yêu cầu lúc: ${{esc(requestedAt)}}</div>
        </div>
      </div>`;
    }}).join('');
    document.querySelectorAll('#appsPendingBox button[data-pending-idx]').forEach(btn => {{
      btn.addEventListener('click', () => {{
        submitAppConsent(Number(btn.dataset.pendingIdx), String(btn.dataset.decision || ''), String(btn.dataset.scope || ''));
      }});
    }});
  }}

  const grants = (st && Array.isArray(st.grants)) ? st.grants : [];
  document.getElementById('appsGrantCount').textContent = `${{grants.length}} quyền`;
  const grantsBody = document.getElementById('appsGrantsBody');
  if (!grants.length) {{
    grantsBody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:20px;">Chưa có quyền ứng dụng nào được ghi nhận.</td></tr>';
  }} else {{
    grantsBody.innerHTML = grants.map((g, idx) => {{
      const grant = (g && typeof g === 'object') ? g : {{}};
      const ident = (grant.identity && typeof grant.identity === 'object') ? grant.identity : {{}};
      const displayName = String(ident.displayName || ident.processName || 'Ứng dụng');
      const publisher = String(ident.publisher || 'Chưa ký số');
      const exePath = String(ident.exePath || ident.normalizedExePath || '-');
      const scope = String(grant.scope || '');
      const decision = String(grant.decision || '');
      const grantedBy = String(grant.grantedBy || '-');
      const createdAt = String(grant.createdAtUtc || '-');
      const scopeCls = scope === 'persistent' ? 'b-l2' : 'b-l0';
      const decCls = decision === 'deny' ? 'b-err' : 'b-ok';
      return `<tr>
        <td><b>${{esc(displayName)}}</b><div style="color:var(--muted);font-size:12px;">${{esc(publisher)}}</div><div style="color:var(--muted);font-size:11.5px;word-break:break-all;"><code>${{esc(exePath)}}</code></div></td>
        <td><span class="badge ${{scopeCls}}">${{esc(scope)}}</span></td>
        <td><span class="badge ${{decCls}}">${{esc(decision)}}</span></td>
        <td>${{esc(grantedBy)}}</td>
        <td style="white-space:nowrap;color:var(--muted);">${{esc(createdAt)}}</td>
        <td><button class="btn-ghost" data-grant-idx="${{idx}}">Thu hồi</button></td>
      </tr>`;
    }}).join('');
    document.querySelectorAll('#appsGrantsBody button[data-grant-idx]').forEach(btn => {{
      btn.addEventListener('click', () => {{
        revokeGrant(Number(btn.dataset.grantIdx));
      }});
    }});
  }}
}}

async function submitAppConsent(idx, decision, scope) {{
  const st = lastAppsState || {{}};
  const pending = (st && Array.isArray(st.pending)) ? st.pending : [];
  const p = pending[idx];
  if (!p || typeof p !== 'object') return;
  const ident = (p.identity && typeof p.identity === 'object') ? p.identity : {{}};
  const payload = {{
    requestId: String(p.requestId || ''),
    hwnd: String(p.hwnd || ''),
    pid: Number(p.pid || 0),
    exePath: String(ident.exePath || ident.normalizedExePath || ''),
    decision: String(decision || ''),
    scope: String(scope || '')
  }};
  const d = await apiPost('/api/apps/consent', payload);
  if (d && d.ok) {{
    const lbl = decision === 'deny' ? 'Đã từ chối' : (scope === 'persistent' ? 'Đã ghi nhớ quyền' : 'Đã cho phép phiên này');
    showToast(lbl);
  }}
  await fetchApps();
}}

async function revokeGrant(idx) {{
  const st = lastAppsState || {{}};
  const grants = (st && Array.isArray(st.grants)) ? st.grants : [];
  const g = grants[idx];
  if (!g || typeof g !== 'object') return;
  const ident = (g.identity && typeof g.identity === 'object') ? g.identity : {{}};
  const payload = {{
    grantId: String(g.grantId || ''),
    exe: String(ident.exePath || ident.normalizedExePath || ''),
    aumid: String(ident.aumid || ''),
    publisher: String(ident.publisher || ''),
    allSession: false,
    clearPending: false
  }};
  const d = await apiPost('/api/apps/revoke', payload);
  if (d && d.ok) showToast(`Đã thu hồi quyền (${{d.removedCount || 0}} bản ghi)`);
  await fetchApps();
}}

async function revokeAllSession() {{
  if (!confirm('Thu hồi toàn bộ quyền tạm thời (session)?')) return;
  const d = await apiPost('/api/apps/revoke', {{ allSession: true, clearPending: false }});
  if (d && d.ok) showToast(`Đã thu hồi ${{d.removedCount || 0}} quyền phiên`);
  await fetchApps();
}}

async function fetchApps() {{
  try {{
    const res = await fetch('/api/apps', {{ cache: 'no-store' }});
    if (res.ok) renderApps(await res.json());
  }} catch (e) {{}}
}}

async function fetchState() {{
  try {{
    const res = await fetch('/api/state', {{ cache: 'no-store' }});
    if (res.ok) renderState(await res.json());
  }} catch (e) {{}}
}}

switchTab(activeTab);
fetchState();
setInterval(() => {{
  fetchState();
  if (activeTab === 'skills') fetchSkills();
  if (activeTab === 'apps') fetchApps();
}}, 2000);
</script>
</body>
</html>
"""


def _render_locked_control_center_html() -> str:
    return """<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Local-First Computer Use — Locked</title>
<style>
  body { background:#0b1020; color:#e5e7eb; font-family:system-ui,-apple-system,Segoe UI,sans-serif; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; }
  .card { max-width:520px; background:#111827; border:1px solid #334155; border-radius:14px; padding:28px; box-shadow:0 20px 50px rgba(0,0,0,.45); }
  h1 { margin:0 0 12px; font-size:20px; color:#f8fafc; }
  p { margin:0 0 12px; color:#94a3b8; line-height:1.5; font-size:14px; }
  code { background:#1e293b; color:#38bdf8; padding:2px 6px; border-radius:6px; }
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Control Center yêu cầu xác thực phiên</h1>
    <p>Để ngăn chặn truy cập trái phép từ tác tử cục bộ, giao diện điều khiển chỉ mở phiên xác thực thông qua:</p>
    <p>1. Click biểu tượng <strong>CuTray</strong> trên thanh System Tray Windows, hoặc</p>
    <p>2. Chạy lệnh <code>python -m cu_mcp dashboard</code>.</p>
  </div>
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
                if next_tab == "skills":
                    redirect_loc = "/#skills"
                elif next_tab == "apps":
                    redirect_loc = "/#apps"
                else:
                    redirect_loc = "/"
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


def serve_control_center(state_dir: Path, port: int = DEFAULT_CONTROL_CENTER_PORT) -> int:
    sd = Path(state_dir)
    httpd, meta = create_control_center_server(sd, port=port)
    sys.stderr.write(f"[cu_mcp] Control Center listening on {meta['url']}\n")
    sys.stderr.flush()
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
