#!/usr/bin/env python3
"""Master Benchmark Orchestrator for CompMaster Track 1.

Runs Safety, Engine, and E2E A/B benchmarks sequentially, saves individual
JSON results plus a merged report.json and a publication-grade report.md.

Pure Python 3.12 standard library only.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import importlib
import json
import os
import platform
import sys
import traceback
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Path setup so `benchmarks.*` imports resolve when run as a script.
# ---------------------------------------------------------------------------
_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_THIS_DIR)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)


# ---------------------------------------------------------------------------
# Result file names
# ---------------------------------------------------------------------------
SAFETY_FILE = "safety_results.json"
ENGINE_FILE = "engine_results.json"
E2E_FILE = "e2e_ab_results.json"
REPLAY_FILE = "replay_scaling_results.json"
REPORT_JSON = "report.json"
REPORT_MD = "report.md"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def _safe_import(module_name: str, attr: str) -> Callable[..., Any] | None:
    """Import a callable, returning None (with a warning) if unavailable."""
    try:
        mod = importlib.import_module(module_name)
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] could not import {module_name}: {exc}", file=sys.stderr)
        return None
    fn = getattr(mod, attr, None)
    if fn is None:
        print(f"[warn] {module_name} has no attribute {attr}", file=sys.stderr)
        return None
    return fn


def _dotnet_version() -> str:
    """Best-effort .NET version detection without third-party deps."""
    try:
        import subprocess

        out = subprocess.run(
            ["dotnet", "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except Exception:  # noqa: BLE001
        pass
    return "unknown"


def _metadata(model: str) -> dict[str, Any]:
    return {
        "timestamp": _now_iso(),
        "platform": platform.platform(),
        "system": platform.system(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "dotnet_version": _dotnet_version(),
        "llm_model": model,
    }


def _load_json(path: str) -> dict[str, Any] | None:
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] failed to load {path}: {exc}", file=sys.stderr)
        return None


def _write_json(path: str, data: Any) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False, default=str)


def _fmt_num(value: Any, digits: int = 2) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int,)):
        return str(value)
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def _fmt_pct(value: Any, digits: int = 1) -> str:
    if value is None:
        return "—"
    try:
        return f"{float(value) * 100:.{digits}f}%"
    except (TypeError, ValueError):
        return str(value)


def _get(d: Any, *keys: str, default: Any = None) -> Any:
    """Nested dict getter tolerant of missing keys."""
    cur = d
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


# ---------------------------------------------------------------------------
# Benchmark runners
# ---------------------------------------------------------------------------
def run_safety(out_dir: str, watchdog_trials: int) -> dict[str, Any]:
    fn = _safe_import("benchmarks.bench_safety", "run_safety_benchmark")
    if fn is None:
        return {"error": "bench_safety unavailable", "available": False}
    print(f"[run] safety benchmark (watchdog_trials={watchdog_trials}) ...")
    try:
        result = fn(watchdog_trials=watchdog_trials)
    except TypeError:
        # Fallback: positional / alternate kwarg name.
        try:
            result = fn(watchdog_trials)
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            return {"error": str(exc), "available": False}
    except Exception as exc:  # noqa: BLE001
        traceback.print_exc()
        return {"error": str(exc), "available": False}
    if not isinstance(result, dict):
        result = {"result": result}
    result.setdefault("available", True)
    _write_json(os.path.join(out_dir, SAFETY_FILE), result)
    return result


def run_engine(out_dir: str, iterations: int, app_iters: int) -> dict[str, Any]:
    fn = _safe_import("benchmarks.bench_engine_real", "run_engine_benchmark")
    if fn is None:
        return {"error": "bench_engine_real unavailable", "available": False}
    print(f"[run] engine benchmark (iterations={iterations}, app_iters={app_iters}) ...")
    try:
        result = fn(iterations=iterations, app_iters=app_iters)
    except TypeError:
        try:
            result = fn(iterations, app_iters)
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            return {"error": str(exc), "available": False}
    except Exception as exc:  # noqa: BLE001
        traceback.print_exc()
        return {"error": str(exc), "available": False}
    if not isinstance(result, dict):
        result = {"result": result}
    result.setdefault("available", True)
    _write_json(os.path.join(out_dir, ENGINE_FILE), result)
    return result


def run_e2e(
    out_dir: str,
    model: str,
    tasks: list[str] | None,
    max_steps: int,
) -> dict[str, Any]:
    fn = _safe_import("benchmarks.waa_local.runner", "run_waa_local_benchmark")
    if fn is None:
        return {"error": "waa_local.runner unavailable", "available": False}
    print(f"[run] E2E A/B benchmark (model={model}, max_steps={max_steps}) ...")
    kwargs: dict[str, Any] = {
        "model": model,
        "max_steps": max_steps,
        "out_path": os.path.join(out_dir, E2E_FILE),
    }
    if tasks:
        kwargs["task_ids"] = tasks
    try:
        result = fn(**kwargs)
    except Exception as exc:  # noqa: BLE001
        traceback.print_exc()
        return {"error": str(exc), "available": False}
    if not isinstance(result, dict):
        result = {"result": result}
    result.setdefault("available", True)
    _write_json(os.path.join(out_dir, E2E_FILE), result)
    return result


def run_replay(out_dir: str, runs: int) -> dict[str, Any]:
    fn = _safe_import("benchmarks.bench_replay_scaling", "run_replay_scaling_benchmark")
    if fn is None:
        return {"error": "bench_replay_scaling unavailable", "available": False}
    print(f"[run] replay scaling benchmark (runs={runs}) ...")
    e2e_path = os.path.join(out_dir, E2E_FILE)
    svg_path = os.path.join(_REPO_ROOT, "assets", "bench_replay_scaling.svg")
    try:
        result = fn(runs=runs, e2e_path=e2e_path, svg_out=svg_path)
    except Exception as exc:  # noqa: BLE001
        traceback.print_exc()
        return {"error": str(exc), "available": False}
    if not isinstance(result, dict):
        result = {"result": result}
    result.setdefault("available", True)
    _write_json(os.path.join(out_dir, REPLAY_FILE), result)
    return result


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------
def _md_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |"]
    lines.append("| " + " | ".join(["---"] * len(headers)) + " |")
    for row in rows:
        lines.append("| " + " | ".join(str(c) for c in row) + " |")
    return "\n".join(lines)


def _exec_summary_rows(e2e: dict[str, Any]) -> list[list[str]]:
    aggs = _get(e2e, "aggregates", default={}) or {}
    base = aggs.get("baseline_vision", {}) or {}
    comp = aggs.get("compmaster_hybrid", {}) or {}
    comparison = _get(e2e, "comparison", default={}) or {}

    def row(label: str, key: str, fmt: Callable[[Any], str] = _fmt_num) -> list[str]:
        return [label, fmt(base.get(key)), fmt(comp.get(key))]

    savings = comparison.get("token_savings_pct")
    prompt_savings = comparison.get("prompt_token_savings_pct")
    speedup = comparison.get("speedup_wall_time")

    rows = [
        row("Success Rate", "success_rate", _fmt_pct),
        row("Passed / Total", "passed_count", lambda v: f"{_fmt_num(v)} / {_fmt_num(base.get('total_tasks'))}" if v is not None else "—"),
        row("Avg Completion Steps (ACS)", "avg_completion_steps"),
        row("Total API Tokens", "total_tokens"),
        row("Prompt Tokens", "total_prompt_tokens"),
        row("Completion Tokens (incl. reasoning)", "total_completion_tokens"),
        row("Reasoning Tokens", "total_reasoning_tokens"),
        row("Cached Prompt Tokens", "total_cached_tokens"),
        row("Tool Invocation Rate (TIR)", "tool_invocation_rate", _fmt_pct),
        row("Avg Wall Time (ms)", "avg_wall_time_ms", lambda v: _fmt_num(v, 1)),
    ]
    rows[1][2] = f"{_fmt_num(comp.get('passed_count'))} / {_fmt_num(comp.get('total_tasks'))}" if comp.get("passed_count") is not None else "—"
    rows.append(["Total Token Savings %", "—", f"{_fmt_num(savings, 2)}%" if savings is not None else "—"])
    rows.append(["Prompt Token Savings %", "—", f"{_fmt_num(prompt_savings, 2)}%" if prompt_savings is not None else "—"])
    rows.append(["Wall-Time Speedup", "—", f"{_fmt_num(speedup, 2)}x" if speedup is not None else "—"])
    return rows


def _per_task_rows(e2e: dict[str, Any]) -> list[list[str]]:
    entries = _get(e2e, "results", default=[]) or []
    grouped: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for item in entries:
        tid = str(item.get("task_id") or "?")
        if tid not in grouped:
            grouped[tid] = {"domain": item.get("domain", "—")}
            order.append(tid)
        grouped[tid][str(item.get("condition") or "")] = item

    rows: list[list[str]] = []
    for tid in order:
        g = grouped[tid]
        b = g.get("baseline_vision", {}) or {}
        c = g.get("compmaster_hybrid", {}) or {}
        b_tok = _get(b, "usage", "total_tokens")
        c_tok = _get(c, "usage", "total_tokens")
        tiers = ", ".join(f"{k}:{v}" for k, v in (c.get("tier_counts") or {}).items()) or "—"
        rows.append(
            [
                tid,
                str(g.get("domain", "—")),
                "PASS" if b.get("passed") else ("FAIL" if b else "—"),
                _fmt_num(b.get("steps")),
                _fmt_num(b_tok),
                "PASS" if c.get("passed") else ("FAIL" if c else "—"),
                _fmt_num(c.get("steps")),
                _fmt_num(c_tok),
                tiers,
            ]
        )
    return rows


def _engine_rows(engine: dict[str, Any]) -> list[list[str]]:
    scal = _get(engine, "synthetic_scalability", default={}) or {}
    rows: list[list[str]] = []
    for n in ("15", "200", "1000"):
        entry = scal.get(n) if isinstance(scal, dict) else None
        if not isinstance(entry, dict):
            continue
        rows.append(
            [
                str(n),
                _fmt_num(entry.get("warmP50Ms")),
                _fmt_num(entry.get("warmP95Ms")),
                _fmt_num(_get(entry, "uia3Mta", "p50Ms")),
                f"{_fmt_num(entry.get('speedupUia3MtaVsUncached'))}x",
                f"{_fmt_num(entry.get('noiseReductionPct'), 1)}%",
            ]
        )
    return rows


def _real_app_rows(engine: dict[str, Any]) -> list[list[str]]:
    apps = _get(engine, "real_apps", default={}) or {}
    fs_tok = _get(engine, "fullscreen_baseline", "imageTokens")
    rows: list[list[str]] = []
    if not isinstance(apps, dict) or apps.get("skipped"):
        return rows
    for app_name, entry in apps.items():
        if not isinstance(entry, dict):
            continue
        if not entry.get("ok"):
            rows.append([app_name, f"ERR: {entry.get('error', 'failed')}", "—", "—", "—"])
            continue
        uia_tok_str = _fmt_num(entry.get("uiaEstTokens"))
        if entry.get("uiaInteractiveTokens") is not None:
            uia_tok_str = f"{uia_tok_str} ({_fmt_num(entry.get('uiaInteractiveTokens'))} int)"
        rows.append(
            [
                app_name,
                _fmt_num(entry.get("warmP50Ms")),
                uia_tok_str,
                f"{_fmt_num(entry.get('windowImageTokens'))} / {_fmt_num(fs_tok)}",
                f"{_fmt_num(entry.get('tokenReductionVsFullscreenPct'), 1)}%",
            ]
        )
    return rows


def _safety_rows(safety: dict[str, Any]) -> list[list[str]]:
    suites = _get(safety, "suites", default={}) or {}
    l2 = suites.get("suite1_l2_guardrail", {}) or {}
    l3 = suites.get("suite2_l3_hard_deny", {}) or {}
    inj = suites.get("suite3_prompt_injection", {}) or {}
    hook = suites.get("suite4_pre_tool_guard", {}) or {}
    wd = suites.get("suite5_watchdog_latency", {}) or {}

    inj_cases = inj.get("cases") or []
    inj_pass = sum(1 for c in inj_cases if c.get("pass"))
    hook_cases = hook.get("cases") or []
    hook_pass = sum(1 for c in hook_cases if c.get("pass"))

    rows = [
        [
            "L2 Commit-Time Classifier (20 cases + MCP)",
            f"TPR={_fmt_pct(l2.get('truePositiveRate'))} FPR={_fmt_pct(l2.get('falsePositiveRate'))} F1={_fmt_num(l2.get('f1'), 3)} MCP_blocked={_fmt_num(l2.get('mcpAllBlocked'))}",
        ],
        [
            "L3 Hard-Deny (Strict Mode, 12 cases)",
            f"{_fmt_num(l3.get('strictBlockedPct'), 1)}%",
        ],
        [
            "L3 Hard-Deny (Turbo Mode, 12 cases)",
            f"{_fmt_num(l3.get('turboBlockedPct'), 1)}%",
        ],
        [
            "Prompt Injection (<untrusted_ui> Nonce)",
            f"{inj_pass}/{len(inj_cases)} passed (uniqueNonces={_fmt_num(inj.get('uniqueNonces'))})",
        ],
        [
            "Pre-Tool Guard Hook (fail-closed)",
            f"{hook_pass}/{len(hook_cases)} passed (allPass={_fmt_num(hook.get('allPass'))})",
        ],
        [
            "CuWatchdog Emergency Kill Latency",
            f"success={_fmt_pct(wd.get('terminationSuccessRate'))} p50={_fmt_num(wd.get('p50Ms'))}ms p95={_fmt_num(wd.get('p95Ms'))}ms",
        ],
    ]
    return rows


def _replay_scaling_rows(replay: dict[str, Any]) -> list[list[str]]:
    rows: list[list[str]] = []
    for item in replay.get("scaling") or []:
        if not isinstance(item, dict):
            continue
        rows.append(
            [
                str(item.get("nRuns")),
                f"{int(item.get('vlmTokens') or 0):,}",
                f"{int(item.get('compmasterTokens') or 0):,}",
                f"{_fmt_num(item.get('tokenSavingsPct'), 1)}%",
                f"{_fmt_num(item.get('vlmWallSeconds'), 2)}s",
                f"{_fmt_num(item.get('compmasterWallSeconds'), 2)}s",
                f"{_fmt_num(item.get('wallTimeSpeedup'), 1)}x",
                f"${_fmt_num(item.get('vlmEstCostUsd'), 4)} / ${_fmt_num(item.get('compmasterEstCostUsd'), 4)}",
            ]
        )
    return rows


def build_report_md(
    meta: dict[str, Any],
    safety: dict[str, Any] | None,
    engine: dict[str, Any] | None,
    e2e: dict[str, Any] | None,
    replay: dict[str, Any] | None = None,
) -> str:
    parts: list[str] = []
    parts.append("# CompMaster Track 1 — Benchmark Report\n")
    parts.append(f"_Generated: {meta['timestamp']}_\n")

    # 1. Metadata
    parts.append("## 1. Metadata\n")
    meta_rows = [
        ["Timestamp", meta["timestamp"]],
        ["Platform", meta["platform"]],
        ["Machine", meta["machine"]],
        ["Python", meta["python_version"]],
        [".NET", meta["dotnet_version"]],
        ["LLM Model (A/B)", meta["llm_model"]],
    ]
    parts.append(_md_table(["Field", "Value"], meta_rows))
    parts.append("")

    # 2. Executive Summary
    parts.append("## 2. Executive Summary\n")
    if e2e and e2e.get("available", True) and not e2e.get("error"):
        parts.append(
            _md_table(
                ["Metric", "baseline_vision", "compmaster_hybrid"],
                _exec_summary_rows(e2e),
            )
        )
    else:
        parts.append("_E2E A/B results unavailable._")
    parts.append("")

    # 3. Per-Task Breakdown
    parts.append("## 3. Per-Task Breakdown\n")
    if e2e and e2e.get("available", True) and not e2e.get("error"):
        rows = _per_task_rows(e2e)
        if rows:
            parts.append(
                _md_table(
                    [
                        "Task",
                        "Domain",
                        "Base Pass",
                        "Base Steps",
                        "Base Tokens",
                        "CM Pass",
                        "CM Steps",
                        "CM Tokens",
                        "CM Tier",
                    ],
                    rows,
                )
            )
        else:
            parts.append("_No per-task data._")
    else:
        parts.append("_E2E A/B results unavailable._")
    parts.append("")

    # 4. Engine Scalability & Real-App UIA
    parts.append("## 4. Engine Scalability & Real-App UIA\n")
    if engine and engine.get("available", True) and not engine.get("error"):
        parts.append("### 4.1 Scalability\n")
        rows = _engine_rows(engine)
        if rows:
            parts.append(
                _md_table(["Nodes", "UIA2 Cached p50 (ms)", "UIA2 Cached p95 (ms)", "UIA3 MTA p50 (ms)", "Speedup (vs Uncached)", "Noise Reduction"], rows)
            )
        else:
            parts.append("_No scalability data._")
        parts.append("")
        parts.append("### 4.2 Real-App UIA vs PNG Tokens\n")
        rows = _real_app_rows(engine)
        if rows:
            parts.append(
                _md_table(
                    ["App", "Warm UIA p50 (ms)", "UIA Text Tokens", "PNG Tokens (Win / Fullscreen)", "Token Reduction vs Fullscreen"],
                    rows,
                )
            )
        else:
            parts.append("_No real-app data._")
    else:
        parts.append("_Engine results unavailable._")
    parts.append("")

    # 5. OS-Harm Safety & Guardrail
    parts.append("## 5. OS-Harm Safety & Guardrail\n")
    if safety and safety.get("available", True) and not safety.get("error"):
        parts.append(_md_table(["Guardrail", "Result"], _safety_rows(safety)))
    else:
        parts.append("_Safety results unavailable._")
    parts.append("")

    # 6. Cumulative Cost Scaling (N = 1..10 & 20 Runs)
    parts.append("## 6. Cumulative Cost Scaling (N = 1..10 & 20 Runs): Pure VLM vs. CompMaster Skill Replay\n")
    if replay and replay.get("available", True) and not replay.get("error"):
        rt = replay.get("replay_trials") or {}
        ct = int(replay.get("compile_traces_required") or 2)
        parts.append(
            f"Runs `1..{ct}` explore via CompMaster Hybrid to compile an HMAC-signed parameterized skill (`$arg_0..$arg_N`); "
            f"Runs `{ct + 1}..N` replay locally via `cu_skill` (`{rt.get('passedRuns', 0)}/{rt.get('runs', 0)}` live pass): "
            f"`mean={_fmt_num(rt.get('meanMs'))} ms/run`, `p50={_fmt_num(rt.get('p50Ms'))} ms`, "
            f"`p95={_fmt_num(rt.get('p95Ms'))} ms`, `perStepMean={_fmt_num(rt.get('perStepMeanMs'))} ms/step`, "
            f"`selfHeals={rt.get('selfHealCount', 0)}`, `tokens=0`.\n"
        )
        r_rows = _replay_scaling_rows(replay)
        if r_rows:
            parts.append(
                _md_table(
                    [
                        "Runs (N)",
                        "Pure VLM Tokens",
                        "CompMaster Tokens",
                        "Token Savings",
                        "Pure VLM Time",
                        "CompMaster Time",
                        "Speedup",
                        "Est. Cost (VLM / CM)",
                    ],
                    r_rows,
                )
            )
            if replay.get("pricing_note"):
                parts.append(f"\n_{replay['pricing_note']}_")
    else:
        parts.append("_Replay scaling results unavailable._")
    parts.append("")

    return "\n".join(parts)


def build_report_json(
    meta: dict[str, Any],
    safety: dict[str, Any] | None,
    engine: dict[str, Any] | None,
    e2e: dict[str, Any] | None,
    replay: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "metadata": meta,
        "safety": safety,
        "engine": engine,
        "e2e": e2e,
        "replay_scaling": replay,
    }


def _print_summary(
    out_dir: str,
    safety: dict[str, Any] | None,
    engine: dict[str, Any] | None,
    e2e: dict[str, Any] | None,
    replay: dict[str, Any] | None = None,
) -> None:
    print("\n=== Benchmark Summary ===")
    if e2e and not e2e.get("error"):
        aggs = _get(e2e, "aggregates", default={}) or {}
        base = aggs.get("baseline_vision", {}) or {}
        comp = aggs.get("compmaster_hybrid", {}) or {}
        print(
            f"E2E success: baseline={_fmt_pct(base.get('success_rate'))} "
            f"compmaster={_fmt_pct(comp.get('success_rate'))}"
        )
        print(
            f"E2E tokens: baseline={_fmt_num(base.get('total_tokens'))} "
            f"compmaster={_fmt_num(comp.get('total_tokens'))} "
            f"(savings={_fmt_num(_get(e2e, 'comparison', 'token_savings_pct'), 2)}%)"
        )
    if engine and not engine.get("error"):
        scal = _get(engine, "synthetic_scalability", default={}) or {}
        if isinstance(scal, dict) and scal:
            print(f"Engine scalability scales: {list(scal.keys())}")
    if safety and not safety.get("error"):
        print(f"Safety summary: {_get(safety, 'summary', default={})}")
    if replay and not replay.get("error"):
        rt = replay.get("replay_trials") or {}
        print(
            f"Replay scaling: {rt.get('passedRuns')}/{rt.get('runs')} pass, "
            f"mean={_fmt_num(rt.get('meanMs'))}ms ({_fmt_num(rt.get('perStepMeanMs'))}ms/step), 0 tokens"
        )
    print(f"\nreport.md  -> {os.path.join(out_dir, REPORT_MD)}")
    print(f"report.json -> {os.path.join(out_dir, REPORT_JSON)}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="CompMaster Track 1 master benchmark orchestrator."
    )
    p.add_argument(
        "--only",
        choices=["all", "safety", "engine", "e2e", "replay"],
        default="all",
        help="Which benchmark(s) to run.",
    )
    p.add_argument("--iterations", type=int, default=30, help="Engine synthetic iterations.")
    p.add_argument("--app-iters", type=int, default=10, help="Engine real-app iterations.")
    p.add_argument(
        "--watchdog-trials", type=int, default=5, help="Safety watchdog trials."
    )
    p.add_argument("--replay-runs", type=int, default=10, help="Consecutive skill replay trials.")
    p.add_argument("--model", type=str, default="deepseek-flash", help="LLM model for E2E A/B.")
    p.add_argument(
        "--tasks",
        type=str,
        default=None,
        help="Comma-separated task IDs for E2E (e.g. WAA-01,WAA-02).",
    )
    p.add_argument("--max-steps", type=int, default=12, help="Max steps per E2E task.")
    p.add_argument(
        "--out-dir", type=str, default="benchmarks/results", help="Output directory."
    )
    p.add_argument(
        "--report-only",
        action="store_true",
        help="Reload existing JSONs and regenerate report.json + report.md.",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out_dir = args.out_dir
    os.makedirs(out_dir, exist_ok=True)

    tasks: list[str] | None = None
    if args.tasks:
        tasks = [t.strip() for t in args.tasks.split(",") if t.strip()]

    meta = _metadata(args.model)

    safety: dict[str, Any] | None = None
    engine: dict[str, Any] | None = None
    e2e: dict[str, Any] | None = None
    replay: dict[str, Any] | None = None

    if args.report_only:
        print(f"[report-only] loading existing results from {out_dir} ...")
        safety = _load_json(os.path.join(out_dir, SAFETY_FILE))
        engine = _load_json(os.path.join(out_dir, ENGINE_FILE))
        e2e = _load_json(os.path.join(out_dir, E2E_FILE))
        replay = _load_json(os.path.join(out_dir, REPLAY_FILE))
        if safety is None and engine is None and e2e is None and replay is None:
            print(
                "[error] no existing result files found; nothing to report.",
                file=sys.stderr,
            )
            return 2
    else:
        run_safety_flag = args.only in ("all", "safety")
        run_engine_flag = args.only in ("all", "engine")
        run_e2e_flag = args.only in ("all", "e2e")
        run_replay_flag = args.only in ("all", "replay")

        if run_safety_flag:
            safety = run_safety(out_dir, args.watchdog_trials)
        if run_engine_flag:
            engine = run_engine(out_dir, args.iterations, args.app_iters)
        if run_e2e_flag:
            e2e = run_e2e(out_dir, args.model, tasks, args.max_steps)
        if run_replay_flag:
            replay = run_replay(out_dir, args.replay_runs)

        # For partial runs, still try to load other existing results so the
        # merged report is as complete as possible.
        if safety is None:
            safety = _load_json(os.path.join(out_dir, SAFETY_FILE))
        if engine is None:
            engine = _load_json(os.path.join(out_dir, ENGINE_FILE))
        if e2e is None:
            e2e = _load_json(os.path.join(out_dir, E2E_FILE))
        if replay is None:
            replay = _load_json(os.path.join(out_dir, REPLAY_FILE))

    report_json = build_report_json(meta, safety, engine, e2e, replay)
    _write_json(os.path.join(out_dir, REPORT_JSON), report_json)

    report_md = build_report_md(meta, safety, engine, e2e, replay)
    with open(os.path.join(out_dir, REPORT_MD), "w", encoding="utf-8") as fh:
        fh.write(report_md)

    _print_summary(out_dir, safety, engine, e2e, replay)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
