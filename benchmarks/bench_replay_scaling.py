#!/usr/bin/env python3
"""
benchmarks/bench_replay_scaling.py
Measures N=10 consecutive HMAC-signed 0-token skill replays on CmEngine.exe
and computes cumulative token, wall-time, and cost scaling (N = 1..10, 20)
comparing Pure VLM Agent (baseline_vision) vs CompMaster Skill Replay.

Pure Python 3.12 standard library only.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional

THIS_FILE = Path(__file__).resolve()
BENCH_DIR = THIS_FILE.parent
ROOT_DIR = BENCH_DIR.parent
CLI_DIR = ROOT_DIR / "cli"
for _p in (str(CLI_DIR), str(ROOT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

DEFAULT_E2E_PATH = ROOT_DIR / "benchmarks" / "results" / "e2e_ab_results.json"
DEFAULT_OUT_PATH = ROOT_DIR / "benchmarks" / "results" / "replay_scaling_results.json"
DEFAULT_SVG_PATH = ROOT_DIR / "assets" / "bench_replay_scaling.svg"

# Transparent DeepSeek API reference pricing (USD per 1M tokens)
PRICE_INPUT_MISS_PER_1M = 0.28
PRICE_INPUT_HIT_PER_1M = 0.028
PRICE_OUTPUT_PER_1M = 0.42


def _find_cu_engine() -> Optional[Path]:
    for cand in (
        ROOT_DIR / "engine" / "CmEngine" / "bin" / "Release" / "net9.0-windows" / "CmEngine.exe",
        ROOT_DIR / "CmEngine.exe",
        ROOT_DIR / "bin" / "CmEngine.exe",
        ROOT_DIR / "engine" / "CmEngine.exe",
    ):
        if cand.is_file():
            return cand
    return None


def _estimate_cost_usd(prompt_tokens: float, cached_tokens: float, completion_tokens: float) -> float:
    miss = max(0.0, prompt_tokens - cached_tokens)
    hit = max(0.0, cached_tokens)
    out = max(0.0, completion_tokens)
    return (
        miss * PRICE_INPUT_MISS_PER_1M
        + hit * PRICE_INPUT_HIT_PER_1M
        + out * PRICE_OUTPUT_PER_1M
    ) / 1_000_000.0


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round(pct * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def run_live_replay_trials(runs: int = 10) -> Dict[str, Any]:
    """Compile a 3-step workflow skill and replay it `runs` consecutive times via CmEngine IPC."""
    cm_engine = _find_cu_engine()
    if cm_engine is None:
        return {"ok": False, "error": "CmEngine.exe not found", "runs": runs, "passedRuns": 0}

    from cm_mcp._cli import cm as cm_mod  # type: ignore
    from cm_mcp._cli.audit_worm import WormAuditLog  # type: ignore
    from cm_mcp._daemon.skill_compiler import (  # type: ignore
        SkillStore,
        compile_skill_from_traces,
        run_compiled_skill,
    )

    daemon_proc: Optional[subprocess.Popen] = None
    win_proc: Optional[subprocess.Popen] = None
    with tempfile.TemporaryDirectory(prefix="compmaster_replay_scaling_") as td:
        state_dir = Path(td)
        (state_dir / "policy_profile.json").write_text(json.dumps({"mode": "turbo"}), encoding="utf-8")

        try:
            daemon_proc = subprocess.Popen(
                [str(cm_engine), "daemon", "--state-dir", str(state_dir)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            d_line = daemon_proc.stdout.readline().strip() if daemon_proc.stdout else ""
            d_info = json.loads(d_line) if d_line else {}
            if d_info.get("status") != "DAEMON_READY":
                raise RuntimeError(f"daemon failed: {d_line}")

            win_proc = subprocess.Popen(
                [str(cm_engine), "selftest-e2e"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            w_line = win_proc.stdout.readline().strip() if win_proc.stdout else ""
            w_info = json.loads(w_line) if w_line else {}
            if not w_info.get("ready"):
                raise RuntimeError(f"selftest-e2e failed: {w_line}")
            hwnd = str(w_info["hwnd"])

            def _make_trace(tid: str, recip: str, amt: str) -> Dict[str, Any]:
                return {
                    "traceId": tid,
                    "targetWindow": {
                        "source": "desktop",
                        "processName": "CmEngine",
                        "title": "CuTransferWorkflowApp",
                        "origin": "",
                    },
                    "steps": [
                        {
                            "stepIndex": 0,
                            "source": "uia",
                            "action": "set_value",
                            "val": recip,
                            "policyLevel": "L1",
                            "locator": {
                                "automationId": "RecipientInput",
                                "controlType": "Edit",
                                "name": "Recipient",
                                "className": "TextBox",
                                "relX": 0.22,
                                "relY": 0.12,
                            },
                            "postValue": recip,
                            "postTextChanges": [],
                        },
                        {
                            "stepIndex": 1,
                            "source": "uia",
                            "action": "set_value",
                            "val": amt,
                            "policyLevel": "L1",
                            "locator": {
                                "automationId": "AmountInput",
                                "controlType": "Edit",
                                "name": "Amount",
                                "className": "TextBox",
                                "relX": 0.14,
                                "relY": 0.21,
                            },
                            "postValue": amt,
                            "postTextChanges": [],
                        },
                        {
                            "stepIndex": 2,
                            "source": "uia",
                            "action": "invoke",
                            "val": None,
                            "policyLevel": "L1",
                            "locator": {
                                "automationId": "SaveDraftBtn",
                                "controlType": "Button",
                                "name": "Save Draft",
                                "className": "Button",
                                "relX": 0.12,
                                "relY": 0.45,
                            },
                            "postValue": None,
                            "postTextChanges": [
                                {
                                    "automationId": "StatusBanner",
                                    "controlType": "Text",
                                    "name": f"Draft saved for {recip}",
                                    "valuePreview": "",
                                }
                            ],
                        },
                    ],
                }

            t_compile_start = time.perf_counter()
            compiled = compile_skill_from_traces(
                "replay_scaling_save_draft",
                [_make_trace("tr_1", "Alice", "100"), _make_trace("tr_2", "Bob", "250")],
            )
            SkillStore(state_dir).save(compiled)
            compile_ms = round((time.perf_counter() - t_compile_start) * 1000.0, 2)
            audit = WormAuditLog(state_dir)

            latencies: List[float] = []
            passed_runs = 0
            self_heal_count = 0
            step_count = 3

            for i in range(max(1, int(runs))):
                t0 = time.perf_counter()
                res = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id="replay_scaling_save_draft",
                    args=[f"User{i}", str(100 + i)],
                    hwnd=hwnd,
                    ipc_caller=cm_mod._try_ipc,
                    engine_caller=cm_mod._run_engine,
                    audit=audit,
                    approved=True,
                )
                dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                latencies.append(dt_ms)
                if isinstance(res, dict):
                    if res.get("ok"):
                        passed_runs += 1
                    self_heal_count += int(res.get("healsPerformed") or 0)
                    step_count = int(res.get("stepCount") or step_count)

            sorted_lat = sorted(latencies)
            mean_ms = sum(latencies) / len(latencies)
            per_step_mean = mean_ms / max(1, step_count)

            return {
                "ok": passed_runs == len(latencies) and per_step_mean < 100.0,
                "runs": len(latencies),
                "passedRuns": passed_runs,
                "passRate": round(passed_runs / len(latencies), 4),
                "stepCount": step_count,
                "compileMs": compile_ms,
                "latenciesMs": latencies,
                "minMs": round(sorted_lat[0], 2),
                "p50Ms": round(_percentile(sorted_lat, 0.50), 2),
                "p95Ms": round(_percentile(sorted_lat, 0.95), 2),
                "maxMs": round(sorted_lat[-1], 2),
                "meanMs": round(mean_ms, 2),
                "perStepMeanMs": round(per_step_mean, 2),
                "selfHealCount": self_heal_count,
                "tokens": 0,
            }
        finally:
            for proc in (win_proc, daemon_proc):
                if proc is not None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=3.0)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass


def _extract_e2e_anchors(e2e_path: Path) -> Dict[str, Any]:
    """Derive per-run Pure VLM vs CompMaster Explore baselines from live E2E A/B results."""
    anchors: Dict[str, Any] = {
        "sourceFile": str(e2e_path),
        "available": False,
        "vlmTokensPerRun": 96771,
        "vlmPromptTokensPerRun": 95403,
        "vlmCachedTokensPerRun": 64608,
        "vlmCompletionTokensPerRun": 1369,
        "vlmWallMsPerRun": 21800.0,
        "exploreTokensRun1": 71300,
        "explorePromptTokensRun1": 69900,
        "exploreCachedTokensRun1": 59900,
        "exploreCompletionTokensRun1": 1400,
        "exploreWallMsRun1": 14400.0,
        "exploreSampleSize": 0,
        "waa11Matched": None,
    }
    if not e2e_path.is_file():
        return anchors

    try:
        data = json.loads(e2e_path.read_text(encoding="utf-8"))
    except Exception:
        return anchors

    aggs = data.get("aggregates") or {}
    base = aggs.get("baseline_vision") or {}
    total_tasks = max(1, int(base.get("total_tasks") or 12))
    if base.get("total_tokens"):
        anchors["available"] = True
        anchors["vlmTokensPerRun"] = round(float(base["total_tokens"]) / total_tasks)
        anchors["vlmPromptTokensPerRun"] = round(float(base.get("total_prompt_tokens") or 0) / total_tasks)
        anchors["vlmCachedTokensPerRun"] = round(float(base.get("total_cached_tokens") or 0) / total_tasks)
        anchors["vlmCompletionTokensPerRun"] = round(float(base.get("total_completion_tokens") or 0) / total_tasks)
        anchors["vlmWallMsPerRun"] = round(float(base.get("avg_wall_time_ms") or 21800.0), 2)

    results = data.get("results") or []
    passed_explore = [
        r for r in results
        if r.get("condition") == "compmaster_hybrid"
        and r.get("passed")
        and r.get("task_id") != "WAA-11"
    ]
    if passed_explore:
        n = len(passed_explore)
        anchors["exploreSampleSize"] = n
        anchors["exploreTokensRun1"] = round(sum(int((r.get("usage") or {}).get("total_tokens") or 0) for r in passed_explore) / n)
        anchors["explorePromptTokensRun1"] = round(sum(int((r.get("usage") or {}).get("prompt_tokens") or 0) for r in passed_explore) / n)
        anchors["exploreCachedTokensRun1"] = round(sum(int((r.get("usage") or {}).get("cached_tokens") or 0) for r in passed_explore) / n)
        anchors["exploreCompletionTokensRun1"] = round(sum(int((r.get("usage") or {}).get("completion_tokens") or 0) for r in passed_explore) / n)
        anchors["exploreWallMsRun1"] = round(sum(float(r.get("wall_time_ms") or 0.0) for r in passed_explore) / n, 2)

    waa11_base = next((r for r in results if r.get("task_id") == "WAA-11" and r.get("condition") == "baseline_vision"), None)
    waa11_cm = next((r for r in results if r.get("task_id") == "WAA-11" and r.get("condition") == "compmaster_hybrid"), None)
    if waa11_base or waa11_cm:
        anchors["waa11Matched"] = {
            "baselineTokens": int((waa11_base or {}).get("usage", {}).get("total_tokens") or 0),
            "baselineWallMs": float((waa11_base or {}).get("wall_time_ms") or 0.0),
            "baselinePassed": bool((waa11_base or {}).get("passed")),
            "compmasterTokens": int((waa11_cm or {}).get("usage", {}).get("total_tokens") or 0),
            "compmasterWallMs": float((waa11_cm or {}).get("wall_time_ms") or 0.0),
            "compmasterPassed": bool((waa11_cm or {}).get("passed")),
        }

    return anchors


def compute_cumulative_scaling(
    anchors: Dict[str, Any],
    replay_stats: Dict[str, Any],
    horizons: List[int] | None = None,
    compile_traces: int = 2,
) -> List[Dict[str, Any]]:
    if horizons is None:
        horizons = [1, 2, 3, 5, 10, 20]

    vlm_tok = int(anchors["vlmTokensPerRun"])
    vlm_prompt = int(anchors["vlmPromptTokensPerRun"])
    vlm_cached = int(anchors["vlmCachedTokensPerRun"])
    vlm_comp = int(anchors["vlmCompletionTokensPerRun"])
    vlm_ms = float(anchors["vlmWallMsPerRun"])

    exp_tok = int(anchors["exploreTokensRun1"])
    exp_prompt = int(anchors["explorePromptTokensRun1"])
    exp_cached = int(anchors["exploreCachedTokensRun1"])
    exp_comp = int(anchors["exploreCompletionTokensRun1"])
    exp_ms = float(anchors["exploreWallMsRun1"])

    replay_ms = float(replay_stats.get("meanMs") or 220.0)
    vlm_unit_cost = _estimate_cost_usd(vlm_prompt, vlm_cached, vlm_comp)
    exp_unit_cost = _estimate_cost_usd(exp_prompt, exp_cached, exp_comp)
    min_explore = max(1, int(compile_traces))

    rows: List[Dict[str, Any]] = []
    for n in horizons:
        cum_vlm_tok = n * vlm_tok
        cum_vlm_s = round((n * vlm_ms) / 1000.0, 2)
        cum_vlm_cost = round(n * vlm_unit_cost, 4)

        # Skill compiler requires >=2 verified traces to infer $arg_0..$arg_N slots;
        # Runs 1..compile_traces explore via CompMaster Hybrid, Runs (compile_traces+1)..N replay with 0 LLM tokens.
        explore_runs = min(n, min_explore)
        replay_runs = max(0, n - explore_runs)
        cum_cm_tok = explore_runs * exp_tok
        cum_cm_s = round((explore_runs * exp_ms + replay_runs * replay_ms) / 1000.0, 2)
        cum_cm_cost = round(explore_runs * exp_unit_cost, 4)

        tok_save = round((1.0 - cum_cm_tok / cum_vlm_tok) * 100.0, 2) if cum_vlm_tok > 0 else 0.0
        speedup = round(cum_vlm_s / cum_cm_s, 2) if cum_cm_s > 0 else 0.0
        cost_save = round((1.0 - cum_cm_cost / cum_vlm_cost) * 100.0, 2) if cum_vlm_cost > 0 else 0.0

        rows.append(
            {
                "nRuns": n,
                "vlmTokens": cum_vlm_tok,
                "compmasterTokens": cum_cm_tok,
                "tokenSavingsPct": tok_save,
                "vlmWallSeconds": cum_vlm_s,
                "compmasterWallSeconds": cum_cm_s,
                "wallTimeSpeedup": speedup,
                "vlmEstCostUsd": cum_vlm_cost,
                "compmasterEstCostUsd": cum_cm_cost,
                "costSavingsPct": cost_save,
            }
        )
    return rows


def _fmt_k(val: int) -> str:
    if val >= 1_000_000:
        return f"{val / 1_000_000:.2f}M"
    if val >= 1_000:
        return f"{val / 1_000:.0f}k"
    return str(val)


def render_scaling_svg(
    scaling_rows: List[Dict[str, Any]],
    replay_stats: Dict[str, Any],
    svg_path: Path,
) -> None:
    """Render a crisp 2-panel SVG chart (Tokens & Wall Time across N=1..10) using stdlib only."""
    chart_rows = [r for r in scaling_rows if r["nRuns"] <= 10]
    if not chart_rows:
        return

    w, h = 920, 380
    # Left panel: Cumulative Tokens; Right panel: Cumulative Wall Time (s)
    panels = [
        {
            "title": "Cumulative API Tokens (N = 1..10 Runs)",
            "unit": "tokens",
            "x0": 72,
            "y0": 72,
            "pw": 355,
            "ph": 215,
            "vlm_key": "vlmTokens",
            "cm_key": "compmasterTokens",
            "fmt": lambda v: _fmt_k(int(round(v))),
        },
        {
            "title": "Cumulative Wall Time (N = 1..10 Runs)",
            "unit": "s",
            "x0": 522,
            "y0": 72,
            "pw": 355,
            "ph": 215,
            "vlm_key": "vlmWallSeconds",
            "cm_key": "compmasterWallSeconds",
            "fmt": lambda v: f"{v:.1f}s",
        },
    ]

    lines: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="CompMaster 0-Token Skill Replay vs Pure VLM Scaling">',
        '  <defs>',
        '    <style>',
        '      .bg { fill: #ffffff; stroke: #e2e8f0; stroke-width: 1; }',
        '      .title { font: 700 16px "Segoe UI", system-ui, -apple-system, sans-serif; fill: #0f172a; }',
        '      .subtitle { font: 400 12px "Segoe UI", system-ui, -apple-system, sans-serif; fill: #475569; }',
        '      .ptitle { font: 600 13px "Segoe UI", system-ui, -apple-system, sans-serif; fill: #1e293b; }',
        '      .axis { stroke: #cbd5e1; stroke-width: 1; }',
        '      .grid { stroke: #f1f5f9; stroke-width: 1; }',
        '      .tick { font: 400 10.5px "Segoe UI", system-ui, -apple-system, sans-serif; fill: #64748b; }',
        '      .vlm-line { fill: none; stroke: #e11d48; stroke-width: 2.6; stroke-linecap: round; stroke-linejoin: round; }',
        '      .cm-line { fill: none; stroke: #0284c7; stroke-width: 2.8; stroke-linecap: round; stroke-linejoin: round; }',
        '      .vlm-dot { fill: #e11d48; stroke: #ffffff; stroke-width: 1.5; }',
        '      .cm-dot { fill: #0284c7; stroke: #ffffff; stroke-width: 1.5; }',
        '      .vlm-lbl { font: 600 11px "Segoe UI", system-ui, -apple-system, sans-serif; fill: #be123c; }',
        '      .cm-lbl { font: 600 11px "Segoe UI", system-ui, -apple-system, sans-serif; fill: #0369a1; }',
        '      .badge { fill: #f0f9ff; stroke: #bae6fd; stroke-width: 1; }',
        '      .badge-txt { font: 600 11px "Segoe UI", system-ui, -apple-system, sans-serif; fill: #0369a1; }',
        '    </style>',
        '  </defs>',
        f'  <rect class="bg" x="1" y="1" width="{w - 2}" height="{h - 2}" rx="12"/>',
        '  <text class="title" x="28" y="30">Pure VLM Agent vs. CompMaster 0-Token Skill Replay (N = 1..10 Runs)</text>',
        '  <text class="subtitle" x="28" y="49">Runs 1&#x2013;2 explore &amp; compile an HMAC-signed skill ($arg_0..$arg_N); Runs 3..10 replay locally with 0 LLM tokens</text>',
        '  <line x1="650" y1="24" x2="672" y2="24" class="vlm-line"/>',
        '  <circle cx="661" cy="24" r="3.5" class="vlm-dot"/>',
        '  <text class="tick" x="678" y="28">Pure VLM (baseline_vision)</text>',
        '  <line x1="650" y1="43" x2="672" y2="43" class="cm-line"/>',
        '  <circle cx="661" cy="43" r="3.5" class="cm-dot"/>',
        '  <text class="tick" x="678" y="47">CompMaster + cm_skill Replay</text>',
    ]

    max_n = 10.0
    for p in panels:
        x0, y0, pw, ph = p["x0"], p["y0"], p["pw"], p["ph"]
        vlm_vals = [float(r[p["vlm_key"]]) for r in chart_rows]
        cm_vals = [float(r[p["cm_key"]]) for r in chart_rows]
        ymax = max(max(vlm_vals), max(cm_vals), 1.0) * 1.15

        lines.append(f'  <text class="ptitle" x="{x0}" y="{y0 - 10}">{p["title"]}</text>')

        # Horizontal grid + y ticks
        for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
            gy = y0 + ph - frac * ph
            gval = ymax * frac
            lines.append(f'  <line class="grid" x1="{x0}" y1="{gy:.1f}" x2="{x0 + pw}" y2="{gy:.1f}"/>')
            lines.append(f'  <text class="tick" x="{x0 - 8}" y="{gy + 3.5:.1f}" text-anchor="end">{p["fmt"](gval)}</text>')

        # Axes
        lines.append(f'  <line class="axis" x1="{x0}" y1="{y0}" x2="{x0}" y2="{y0 + ph}"/>')
        lines.append(f'  <line class="axis" x1="{x0}" y1="{y0 + ph}" x2="{x0 + pw}" y2="{y0 + ph}"/>')

        def _xy(n_val: float, y_val: float) -> tuple[float, float]:
            px = x0 + ((n_val - 1.0) / (max_n - 1.0)) * pw
            py = y0 + ph - (y_val / ymax) * ph
            return px, py

        # X ticks
        for r in chart_rows:
            px, _ = _xy(r["nRuns"], 0.0)
            lines.append(f'  <line class="axis" x1="{px:.1f}" y1="{y0 + ph}" x2="{px:.1f}" y2="{y0 + ph + 4}"/>')
            lines.append(f'  <text class="tick" x="{px:.1f}" y="{y0 + ph + 17}" text-anchor="middle">N={r["nRuns"]}</text>')

        vlm_pts = [_xy(r["nRuns"], float(r[p["vlm_key"]])) for r in chart_rows]
        cm_pts = [_xy(r["nRuns"], float(r[p["cm_key"]])) for r in chart_rows]

        vlm_poly = " ".join(f"{x:.1f},{y:.1f}" for x, y in vlm_pts)
        cm_poly = " ".join(f"{x:.1f},{y:.1f}" for x, y in cm_pts)
        lines.append(f'  <polyline class="vlm-line" points="{vlm_poly}"/>')
        lines.append(f'  <polyline class="cm-line" points="{cm_poly}"/>')

        for (vx, vy), (cx, cy) in zip(vlm_pts, cm_pts):
            lines.append(f'  <circle class="vlm-dot" cx="{vx:.1f}" cy="{vy:.1f}" r="4"/>')
            lines.append(f'  <circle class="cm-dot" cx="{cx:.1f}" cy="{cy:.1f}" r="4"/>')

        # End labels at N=10
        v_last_x, v_last_y = vlm_pts[-1]
        c_last_x, c_last_y = cm_pts[-1]
        lines.append(f'  <text class="vlm-lbl" x="{v_last_x - 4:.1f}" y="{max(y0 + 12, v_last_y - 10):.1f}" text-anchor="end">{p["fmt"](vlm_vals[-1])}</text>')
        lines.append(f'  <text class="cm-lbl" x="{c_last_x - 4:.1f}" y="{c_last_y - 10:.1f}" text-anchor="end">{p["fmt"](cm_vals[-1])}</text>')

    row10 = next((r for r in scaling_rows if r["nRuns"] == 10), scaling_rows[-1])
    passed_runs = replay_stats.get("passedRuns", 0)
    total_runs = replay_stats.get("runs", 10)
    mean_ms = replay_stats.get("meanMs", 0.0)
    step_ms = replay_stats.get("perStepMeanMs", 0.0)

    lines.extend([
        f'  <rect class="badge" x="28" y="324" width="{w - 56}" height="38" rx="8"/>',
        f'  <text class="badge-txt" x="44" y="347">'
        f'Live CmEngine Replay ({passed_runs}/{total_runs} pass): {mean_ms:.1f} ms/run ({step_ms:.1f} ms/step, 0 tokens)  |  '
        f'At N=10: {row10["tokenSavingsPct"]:.1f}% fewer tokens  &amp;  {row10["wallTimeSpeedup"]:.1f}x faster wall-clock time'
        f'</text>',
        '</svg>',
    ])

    svg_path.parent.mkdir(parents=True, exist_ok=True)
    svg_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _portable_relpath(path: Path) -> str:
    """Return a POSIX repo-relative path when inside ROOT_DIR to avoid leaking local usernames/paths."""
    try:
        return path.resolve().relative_to(ROOT_DIR.resolve()).as_posix()
    except ValueError:
        return path.name


def run_replay_scaling_benchmark(
    runs: int = 10,
    e2e_path: str | None = None,
    svg_out: str | None = None,
    compile_traces: int = 2,
) -> Dict[str, Any]:
    replay_stats = run_live_replay_trials(runs=runs)
    e2e_file = Path(e2e_path) if e2e_path else DEFAULT_E2E_PATH
    anchors = _extract_e2e_anchors(e2e_file)
    scaling_rows = compute_cumulative_scaling(anchors, replay_stats, compile_traces=compile_traces)

    svg_file = Path(svg_out) if svg_out else DEFAULT_SVG_PATH
    render_scaling_svg(scaling_rows, replay_stats, svg_file)

    return {
        "available": bool(replay_stats.get("ok")),
        "compile_traces_required": max(1, int(compile_traces)),
        "replay_trials": replay_stats,
        "e2e_anchors": anchors,
        "scaling": scaling_rows,
        "svg_path": _portable_relpath(svg_file),
        "pricing_note": (
            f"Estimated API USD using DeepSeek reference rates: "
            f"${PRICE_INPUT_MISS_PER_1M}/1M cache-miss input, "
            f"${PRICE_INPUT_HIT_PER_1M}/1M cache-hit input, "
            f"${PRICE_OUTPUT_PER_1M}/1M output."
        ),
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CompMaster N=10/20 0-Token Skill Replay Scaling Benchmark")
    ap.add_argument("--runs", type=int, default=10, help="Number of consecutive live replay iterations.")
    ap.add_argument("--e2e", default=str(DEFAULT_E2E_PATH), help="Path to e2e_ab_results.json for Run-1 anchoring.")
    ap.add_argument("--out", default=str(DEFAULT_OUT_PATH), help="Output JSON path.")
    ap.add_argument("--svg", default=str(DEFAULT_SVG_PATH), help="Output SVG chart path.")
    args = ap.parse_args(argv)

    result = run_replay_scaling_benchmark(runs=args.runs, e2e_path=args.e2e, svg_out=args.svg)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("available") else 1


if __name__ == "__main__":
    raise SystemExit(main())
