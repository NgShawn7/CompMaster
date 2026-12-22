"""Track 5A — Controlled A/B/C Harness Benchmark runner (stdlib only).

Compares three tool surfaces on the same 12 deterministic Windows tasks:

* ``compmaster``  — CompMaster MCP tools (``python -m cm_mcp serve``)
* ``windows_mcp`` — CursorTouch/Windows-MCP MCP tools
* ``vision_only`` — minimal 5-tool screenshot + Win32 input baseline

The neutral system prompt is identical across all backends; only the
backend's own tool schemas differ.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from benchmarks.ab_harness.backends import (  # noqa: E402
    AgentBackend,
    CompMasterBackend,
    MockBackend,
    VisionOnlyBackend,
    WindowsMcpBackend,
    estimate_image_tokens_from_base64,
)
from benchmarks.ab_harness.sandbox import (  # noqa: E402
    BENCH_TASK_IDS,
    Sandbox,
    evaluate_task,
    format_instruction,
)
from benchmarks.waa_official.llm_client import (  # noqa: E402
    WaaLlmClient as OpenCodeGoLlmClient,
    build_user_content,
)

__all__ = [
    "DEFAULT_BACKENDS",
    "DEFAULT_BASE_URL",
    "DEFAULT_MODEL",
    "DEFAULT_TASKS_PATH",
    "SYSTEM_PROMPT",
    "aggregate_runs",
    "build_markdown_table",
    "compute_cost_usd",
    "execute_benchmark",
    "load_tasks",
    "main",
    "make_usage",
    "percentile",
    "run_mock_single",
    "run_live_single",
    "wilson_95_ci",
]

DEFAULT_MODEL = "deepseek-v4.1-flash"
DEFAULT_BASE_URL = "https://opencode.ai/zen/go/v1"
DEFAULT_BACKENDS = ("compmaster", "windows_mcp", "vision_only")
DEFAULT_TASKS_PATH = Path(__file__).with_name("tasks_ab.json")

SYSTEM_PROMPT = (
    "You are a computer-use agent solving deterministically verifiable Windows desktop and browser tasks.\n"
    "Use only the tools provided in this conversation to inspect and interact with the computer.\n"
    "Work efficiently: inspect state when needed, perform the required actions, and check outcomes when useful.\n"
    "Do not ask the user questions and do not invent results. Use the provided file paths and URLs exactly.\n"
    "When the task is complete, reply with a brief final message without any tool calls."
)

_MOCK_SUCCESS_THRESHOLDS = {
    "compmaster": 0.93,
    "windows_mcp": 0.74,
    "vision_only": 0.44,
    "mock": 0.85,
}

_MOCK_TOOL_NAMES = {
    "compmaster": ("cm_state", "cm_batch", "cm_act"),
    "windows_mcp": ("Snapshot", "Click", "Type"),
    "vision_only": ("screenshot", "click", "type_text"),
}


# ---------------------------------------------------------------------------
# Task loading & selection
# ---------------------------------------------------------------------------


def load_tasks(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    target = Path(path) if path is not None else DEFAULT_TASKS_PATH
    data = json.loads(target.read_text(encoding="utf-8"))
    raw_tasks = data.get("tasks") if isinstance(data, dict) else data
    if not isinstance(raw_tasks, list):
        raise ValueError(f"Invalid tasks file structure: {target}")
    tasks: List[Dict[str, Any]] = []
    for item in raw_tasks:
        if isinstance(item, dict):
            tasks.append(item)
    return tasks


def select_tasks(tasks: List[Dict[str, Any]], task_spec: str) -> List[Dict[str, Any]]:
    spec = str(task_spec or "all").strip()
    if not spec or spec.lower() == "all":
        return list(tasks)
    by_id = {str(task.get("id")): task for task in tasks}
    requested = [part.strip() for part in spec.split(",") if part.strip()]
    unknown = [task_id for task_id in requested if task_id not in by_id]
    if unknown:
        raise ValueError(f"Unknown task id(s): {', '.join(unknown)}")
    return [by_id[task_id] for task_id in requested]


def parse_backends(spec: str) -> List[str]:
    raw = [part.strip() for part in str(spec or "").split(",") if part.strip()]
    if not raw:
        raise ValueError("At least one backend must be selected")
    allowed = set(DEFAULT_BACKENDS) | {"mock"}
    unknown = [name for name in raw if name not in allowed]
    if unknown:
        raise ValueError(
            f"Unknown backend(s): {', '.join(unknown)}. Allowed: {', '.join(DEFAULT_BACKENDS)}"
        )
    # Preserve order while removing duplicates.
    seen = set()
    result: List[str] = []
    for name in raw:
        if name not in seen:
            seen.add(name)
            result.append(name)
    return result


# ---------------------------------------------------------------------------
# Usage, pricing, statistics
# ---------------------------------------------------------------------------


def make_usage(
    *,
    input_tokens: int = 0,
    cached_tokens: int = 0,
    output_tokens: int = 0,
    estimated_image_tokens: int = 0,
) -> Dict[str, int]:
    input_i = max(0, int(input_tokens))
    cached_i = max(0, min(int(cached_tokens), input_i))
    output_i = max(0, int(output_tokens))
    image_i = max(0, int(estimated_image_tokens))
    return {
        "input_tokens": input_i,
        "cached_tokens": cached_i,
        "output_tokens": output_i,
        "estimated_image_tokens": image_i,
        "total_tokens": input_i + output_i + image_i,
    }


def compute_cost_usd(usage: Dict[str, Any], pricing: Dict[str, Any]) -> float:
    input_tokens = max(0, int(usage.get("input_tokens", 0) or 0))
    cached_tokens = max(0, min(int(usage.get("cached_tokens", 0) or 0), input_tokens))
    output_tokens = max(0, int(usage.get("output_tokens", 0) or 0))
    input_price = float(pricing.get("input_price_per_m", 0.0) or 0.0)
    cached_price = float(pricing.get("cached_price_per_m", 0.0) or 0.0)
    output_price = float(pricing.get("output_price_per_m", 0.0) or 0.0)
    uncached_input = max(0, input_tokens - cached_tokens)
    return (
        (uncached_input / 1_000_000.0) * input_price
        + (cached_tokens / 1_000_000.0) * cached_price
        + (output_tokens / 1_000_000.0) * output_price
    )


def wilson_95_ci(successes: int, total: int, z: float = 1.959963984540054) -> List[float]:
    """Wilson score 95% confidence interval for a binomial proportion."""
    if total <= 0:
        return [0.0, 0.0]
    k = max(0, min(int(successes), int(total)))
    n = int(total)
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    margin = (z * math.sqrt((p * (1.0 - p)) / n + (z * z) / (4.0 * n * n))) / denom
    low = 0.0 if k == 0 else max(0.0, center - margin)
    high = 1.0 if k == n else min(1.0, center + margin)
    return [low, high]


def percentile(values: Sequence[float], q: float) -> float:
    """Linear-interpolation percentile (numpy default) with 0.0 on empty."""
    vals = sorted(float(v) for v in values)
    if not vals:
        return 0.0
    if len(vals) == 1:
        return vals[0]
    q_clamped = min(100.0, max(0.0, float(q)))
    pos = (len(vals) - 1) * (q_clamped / 100.0)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return vals[lo]
    frac = pos - lo
    return vals[lo] * (1.0 - frac) + vals[hi] * frac


def _mean(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    return sum(float(v) for v in values) / len(values)


def _aggregate_core(runs: List[Dict[str, Any]]) -> Dict[str, Any]:
    total = len(runs)
    passed = sum(1 for run in runs if run.get("passed"))
    success_rate = (passed / total) if total else 0.0
    ci = wilson_95_ci(passed, total)

    total_tokens: List[float] = []
    input_tokens: List[float] = []
    cached_tokens: List[float] = []
    output_tokens: List[float] = []
    image_tokens: List[float] = []
    task_latencies_s: List[float] = []
    step_latencies_ms: List[float] = []
    costs: List[float] = []
    steps_used: List[float] = []

    for run in runs:
        usage = run.get("usage") if isinstance(run.get("usage"), dict) else {}
        total_tokens.append(float(usage.get("total_tokens", 0) or 0))
        input_tokens.append(float(usage.get("input_tokens", 0) or 0))
        cached_tokens.append(float(usage.get("cached_tokens", 0) or 0))
        output_tokens.append(float(usage.get("output_tokens", 0) or 0))
        image_tokens.append(float(usage.get("estimated_image_tokens", 0) or 0))
        task_latencies_s.append(float(run.get("task_latency_s", 0) or 0))
        for lat in run.get("step_latencies_ms") or []:
            try:
                step_latencies_ms.append(float(lat))
            except (TypeError, ValueError):
                continue
        costs.append(float(run.get("cost_usd", 0) or 0))
        steps_used.append(float(run.get("steps_used", 0) or 0))

    mean_input = _mean(input_tokens)
    mean_cached = _mean(cached_tokens)
    mean_output = _mean(output_tokens)
    mean_image = _mean(image_tokens)
    total_cost = sum(costs)

    return {
        "total_runs": total,
        "passed": passed,
        "success_rate": success_rate,
        "wilson_95_ci": ci,
        "mean_total_tokens": _mean(total_tokens),
        "median_total_tokens": statistics.median(total_tokens) if total_tokens else 0.0,
        "mean_input_tokens": mean_input,
        "mean_cached_tokens": mean_cached,
        "mean_output_tokens": mean_output,
        "mean_estimated_image_tokens": mean_image,
        "mean_token_breakdown": {
            "input_tokens": mean_input,
            "cached_tokens": mean_cached,
            "output_tokens": mean_output,
            "estimated_image_tokens": mean_image,
        },
        "mean_cost_usd": _mean(costs),
        "total_cost_usd": total_cost,
        "task_latency_p50_s": percentile(task_latencies_s, 50.0),
        "task_latency_p95_s": percentile(task_latencies_s, 95.0),
        "step_latency_p50_ms": percentile(step_latencies_ms, 50.0),
        "step_latency_p95_ms": percentile(step_latencies_ms, 95.0),
        "mean_steps_used": _mean(steps_used),
    }


def aggregate_runs(runs: List[Dict[str, Any]]) -> Dict[str, Any]:
    core = _aggregate_core(runs)

    categories: Dict[str, List[Dict[str, Any]]] = {}
    tasks: Dict[str, List[Dict[str, Any]]] = {}
    for run in runs:
        cat = str(run.get("category") or "unknown")
        categories.setdefault(cat, []).append(run)
        task_id = str(run.get("task_id") or "unknown")
        tasks.setdefault(task_id, []).append(run)

    per_category = {
        cat: _aggregate_core(cat_runs) for cat, cat_runs in sorted(categories.items())
    }

    per_task: Dict[str, Dict[str, Any]] = {}
    for task_id in sorted(tasks.keys()):
        task_runs = tasks[task_id]
        task_passed = sum(1 for run in task_runs if run.get("passed"))
        n = len(task_runs)
        task_core = _aggregate_core(task_runs)
        per_task[task_id] = {
            "total_runs": n,
            "passed_runs": task_passed,
            "success_rate": (task_passed / n) if n else 0.0,
            "wilson_95_ci": wilson_95_ci(task_passed, n),
            "pass@1": (task_passed / n) if n else 0.0,
            "pass@repeats": 1.0 if task_passed > 0 else 0.0,
            "mean_total_tokens": task_core["mean_total_tokens"],
            "mean_cost_usd": task_core["mean_cost_usd"],
            "task_latency_p50_s": task_core["task_latency_p50_s"],
            "task_latency_p95_s": task_core["task_latency_p95_s"],
        }

    core["per_category"] = per_category
    core["per_task"] = per_task
    return core


# ---------------------------------------------------------------------------
# Markdown table
# ---------------------------------------------------------------------------


def build_markdown_table(
    by_backend: Dict[str, Dict[str, Any]], repeats: Optional[int] = None
) -> str:
    order = [name for name in DEFAULT_BACKENDS if name in by_backend]
    order.extend(name for name in by_backend if name not in order)

    lines = [
        "| Backend | Runs | Passed | Success Rate (Wilson 95% CI) | Mean Tokens | Median Tokens | Image Tokens | Mean Cost (USD) | p50 Task (s) | p95 Task (s) | p50 Step (ms) | p95 Step (ms) |",
        "| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name in order:
        agg = by_backend[name]
        ci = agg.get("wilson_95_ci") or [0.0, 0.0]
        lines.append(
            "| {name} | {runs} | {passed}/{total} | {rate:.1f}% [{lo:.1f}%, {hi:.1f}%] | {mean_tok:.1f} | {med_tok:.1f} | {img:.1f} | {cost:.6f} | {p50t:.3f} | {p95t:.3f} | {p50s:.1f} | {p95s:.1f} |".format(
                name=name,
                runs=agg.get("total_runs", 0),
                passed=agg.get("passed", 0),
                total=agg.get("total_runs", 0),
                rate=float(agg.get("success_rate", 0.0)) * 100.0,
                lo=float(ci[0]) * 100.0,
                hi=float(ci[1]) * 100.0,
                mean_tok=float(agg.get("mean_total_tokens", 0.0)),
                med_tok=float(agg.get("median_total_tokens", 0.0)),
                img=float(agg.get("mean_estimated_image_tokens", 0.0)),
                cost=float(agg.get("mean_cost_usd", 0.0)),
                p50t=float(agg.get("task_latency_p50_s", 0.0)),
                p95t=float(agg.get("task_latency_p95_s", 0.0)),
                p50s=float(agg.get("step_latency_p50_ms", 0.0)),
                p95s=float(agg.get("step_latency_p95_ms", 0.0)),
            )
        )

    categories: List[str] = []
    for name in order:
        for cat in (by_backend[name].get("per_category") or {}).keys():
            if cat not in categories:
                categories.append(cat)
    categories.sort()
    if categories:
        lines.extend(
            [
                "",
                "### Per-category success rate",
                "",
                "| Backend | " + " | ".join(categories) + " |",
                "| --- | " + " | ".join("---:" for _ in categories) + " |",
            ]
        )
        for name in order:
            per_cat = by_backend[name].get("per_category") or {}
            cells = []
            for cat in categories:
                item = per_cat.get(cat) or {}
                cells.append(
                    "{p}/{n} ({r:.1f}%)".format(
                        p=item.get("passed", 0),
                        n=item.get("total_runs", 0),
                        r=float(item.get("success_rate", 0.0)) * 100.0,
                    )
                )
            lines.append("| " + name + " | " + " | ".join(cells) + " |")

    task_ids: List[str] = []
    for name in order:
        for task_id in (by_backend[name].get("per_task") or {}).keys():
            if task_id not in task_ids:
                task_ids.append(task_id)
    task_ids.sort()
    if task_ids:
        k = repeats if repeats is not None else None
        header = f"Per-task pass@{k}" if k is not None else "Per-task pass@repeats"
        lines.extend(
            [
                "",
                f"### {header} (passed/total, pass@repeats)",
                "",
                "| Backend | " + " | ".join(task_ids) + " |",
                "| --- | " + " | ".join("---:" for _ in task_ids) + " |",
            ]
        )
        for name in order:
            per_task = by_backend[name].get("per_task") or {}
            cells = []
            for task_id in task_ids:
                item = per_task.get(task_id) or {}
                cells.append(
                    "{p}/{n} ({pr:.0f})".format(
                        p=item.get("passed_runs", 0),
                        n=item.get("total_runs", 0),
                        pr=float(item.get("pass@repeats", 0.0)),
                    )
                )
            lines.append("| " + name + " | " + " | ".join(cells) + " |")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Helpers for run records
# ---------------------------------------------------------------------------


def _session_id(task_id: str, repeat: int) -> str:
    # Shared across backends for the same task/repeat so prompt caching is
    # attributable with parity between A/B/C runs.
    return f"cm-ab-{task_id}-r{repeat}"


def _sanitize_evidence(value: Any, sandbox: Sandbox) -> Any:
    root = str(sandbox.root)
    output = str(sandbox.output_dir)
    if isinstance(value, str):
        return value.replace(output, "{output_dir}").replace(root, "{sandbox_dir}")
    if isinstance(value, list):
        return [_sanitize_evidence(item, sandbox) for item in value]
    if isinstance(value, dict):
        return {
            str(key): _sanitize_evidence(item, sandbox)
            for key, item in value.items()
        }
    return value


def _truncate(text: str, limit: int = 320) -> str:
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _args_preview(args: Any) -> str:
    try:
        return _truncate(json.dumps(args, ensure_ascii=False, separators=(",", ":")))
    except Exception:
        return _truncate(str(args))


def _run_record(
    *,
    task: Dict[str, Any],
    backend_name: str,
    repeat: int,
    mode: str,
    passed: bool,
    verifier_reason: str,
    verifier_evidence: Dict[str, Any],
    steps_used: int,
    max_steps: int,
    stop_reason: str,
    usage: Dict[str, int],
    cost_usd: float,
    task_latency_s: float,
    step_latencies_ms: List[float],
    tool_calls: List[Dict[str, Any]],
    tools_available: Optional[int],
    error: Optional[str],
    session_id: str,
    model: Optional[str] = None,
    base_url: Optional[str] = None,
    setup_error: Optional[str] = None,
) -> Dict[str, Any]:
    record: Dict[str, Any] = {
        "task_id": str(task.get("id") or ""),
        "category": str(task.get("category") or ""),
        "title": str(task.get("title") or ""),
        "backend": backend_name,
        "repeat": int(repeat),
        "mode": mode,
        "passed": bool(passed),
        "verifier_reason": str(verifier_reason),
        "verifier_evidence": verifier_evidence,
        "steps_used": int(steps_used),
        "max_steps": int(max_steps),
        "stop_reason": str(stop_reason),
        "usage": usage,
        "cost_usd": float(cost_usd),
        "task_latency_s": float(task_latency_s),
        "step_latencies_ms": [float(x) for x in step_latencies_ms],
        "tool_calls": tool_calls,
        "tools_available": tools_available,
        "error": error,
        "session_id": session_id,
        "model": model,
        "base_url": base_url,
    }
    if setup_error:
        record["setup_error"] = setup_error
    return record


# ---------------------------------------------------------------------------
# Mock mode
# ---------------------------------------------------------------------------


def run_mock_single(
    backend_name: str,
    task: Dict[str, Any],
    repeat: int,
    *,
    max_steps: int,
    pricing: Dict[str, Any],
) -> Dict[str, Any]:
    digest = hashlib.sha256(
        f"mock|{backend_name}|{task.get('id')}|{repeat}".encode("utf-8")
    ).digest()
    score = int.from_bytes(digest[:4], "big") / float(1 << 32)
    threshold = float(_MOCK_SUCCESS_THRESHOLDS.get(backend_name, 0.80))
    passed_expected = score < threshold

    steps = 3 + (digest[0] % 7)  # 3..9
    steps = max(1, min(int(max_steps), steps))
    if passed_expected:
        stop_reason = "completed"
    elif digest[5] % 3 == 0:
        steps = max(1, int(max_steps))
        stop_reason = "max_steps_exceeded"
    else:
        stop_reason = "completed_without_verified_success"

    with Sandbox(start_server=False) as sandbox:
        if passed_expected:
            sandbox.mock_complete_task(str(task["id"]))
        verdict = evaluate_task(task, sandbox)
        evidence = _sanitize_evidence(verdict.get("evidence") or {}, sandbox)

    if backend_name == "compmaster":
        first_input = 720 + digest[1] * 2
        step_input = 190 + (digest[2] % 90)
        step_output = 38 + (digest[3] % 16)
        cached_percent = 22
        estimated_image = 0
        base_step_ms = 820
        image_every = 0
    elif backend_name == "windows_mcp":
        first_input = 960 + digest[1] * 2
        step_input = 260 + (digest[2] % 100)
        step_output = 45 + (digest[3] % 18)
        cached_percent = 15
        image_every = 2
        estimated_image = 0
        base_step_ms = 1180
    elif backend_name == "vision_only":
        first_input = 640 + digest[1] * 2
        step_input = 150 + (digest[2] % 60)
        step_output = 40 + (digest[3] % 14)
        cached_percent = 10
        estimated_image = steps * 2125  # full-HD screenshot tile estimate
        base_step_ms = 1040
        image_every = 1
    else:
        first_input = 800 + digest[1]
        step_input = 200 + (digest[2] % 80)
        step_output = 40 + (digest[3] % 15)
        cached_percent = 15
        estimated_image = steps * 765
        base_step_ms = 1000
        image_every = 2

    if backend_name == "windows_mcp":
        estimated_image = max(1, steps // image_every) * 765

    input_tokens = first_input + step_input * steps + (digest[4] % 40)
    output_tokens = step_output * steps + (digest[5] % 25)
    cached_tokens = int(input_tokens * cached_percent / 100.0)
    usage = make_usage(
        input_tokens=input_tokens,
        cached_tokens=cached_tokens,
        output_tokens=output_tokens,
        estimated_image_tokens=estimated_image,
    )
    cost_usd = compute_cost_usd(usage, pricing)

    step_latencies_ms: List[float] = []
    for idx in range(steps):
        jitter = (
            digest[(6 + idx) % len(digest)] * 3
            + idx * 47
            + digest[(7 + idx) % len(digest)]
        ) % 650
        step_latencies_ms.append(round(float(base_step_ms + jitter), 3))
    task_latency_s = sum(step_latencies_ms) / 1000.0

    tool_names = _MOCK_TOOL_NAMES.get(
        backend_name, ("mock_screenshot", "mock_click", "mock_type")
    )
    tool_calls: List[Dict[str, Any]] = []
    for idx in range(steps):
        tool_name = tool_names[idx % len(tool_names)]
        has_image = bool(
            backend_name == "windows_mcp"
            and idx % 2 == 0
            or backend_name == "vision_only"
            and tool_name == "screenshot"
        )
        tool_calls.append(
            {
                "step": idx + 1,
                "name": tool_name,
                "args_preview": "{}",
                "latency_ms": round(step_latencies_ms[idx] * 0.35, 3),
                "error": None,
                "text_chars": 120 + (digest[(idx + 9) % 32] % 400),
                "has_image": has_image,
                "estimated_image_tokens": 2125 if backend_name == "vision_only" and has_image else (765 if has_image else 0),
            }
        )

    return _run_record(
        task=task,
        backend_name=backend_name,
        repeat=repeat,
        mode="mock",
        passed=bool(verdict.get("passed")),
        verifier_reason=str(verdict.get("reason") or ""),
        verifier_evidence=evidence,
        steps_used=steps,
        max_steps=max_steps,
        stop_reason=stop_reason,
        usage=usage,
        cost_usd=cost_usd,
        task_latency_s=task_latency_s,
        step_latencies_ms=step_latencies_ms,
        tool_calls=tool_calls,
        tools_available=None,
        error=None,
        session_id=_session_id(str(task.get("id") or ""), repeat),
        model=None,
        base_url=None,
    )


# ---------------------------------------------------------------------------
# Live LLM mode
# ---------------------------------------------------------------------------


def _make_backend(name: str) -> AgentBackend:
    if name == "compmaster":
        return CompMasterBackend()
    if name == "windows_mcp":
        return WindowsMcpBackend()
    if name == "vision_only":
        return VisionOnlyBackend()
    if name == "mock":
        return MockBackend()
    raise ValueError(f"Unknown backend: {name}")


def run_live_single(
    backend: AgentBackend,
    task: Dict[str, Any],
    repeat: int,
    *,
    llm: OpenCodeGoLlmClient,
    max_steps: int,
    pricing: Dict[str, Any],
    model: str,
    base_url: str,
) -> Dict[str, Any]:
    backend_name = str(getattr(backend, "name", "backend"))
    session_id = _session_id(str(task.get("id") or ""), repeat)
    input_tokens = 0
    cached_tokens = 0
    output_tokens = 0
    estimated_image_tokens = 0
    step_latencies_ms: List[float] = []
    tool_call_logs: List[Dict[str, Any]] = []
    tools: List[Dict[str, Any]] = []
    error_msg: Optional[str] = None
    setup_error: Optional[str] = None
    stop_reason = "not_started"
    steps_used = 0

    with Sandbox(start_server=True) as sandbox:
        if str(task.get("id")) in BENCH_TASK_IDS:
            try:
                sandbox.start_bench()
            except Exception as exc:
                setup_error = f"bench_start_failed: {exc}"
        instruction = format_instruction(task, sandbox)
        user_message = (
            f"Task ID: {task.get('id')}\n{instruction}\n\n"
            "When the task is complete, reply with a short final message and no tool calls."
        )
        messages: List[Dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_message},
        ]

        task_t0 = time.perf_counter()
        try:
            tools = backend.list_tools()
        except Exception as exc:
            error_msg = f"list_tools_failed: {exc}"
            stop_reason = "backend_error"
            tools = []

        if tools and error_msg is None:
            stop_reason = "max_steps_exceeded"
            for step_idx in range(1, int(max_steps) + 1):
                steps_used = step_idx
                step_t0 = time.perf_counter()
                try:
                    response = llm.chat(
                        messages,
                        tools=tools,
                        temperature=0.0,
                        session_id=session_id,
                    )
                except Exception as exc:
                    error_msg = f"llm_error: {exc}"
                    stop_reason = "llm_error"
                    break

                usage = response.usage if isinstance(response.usage, dict) else {}
                input_tokens += int(usage.get("prompt_tokens", 0) or 0)
                output_tokens += int(usage.get("completion_tokens", 0) or 0)
                cached_tokens += int(usage.get("cached_tokens", 0) or 0)

                if not response.tool_calls:
                    if response.content:
                        messages.append({"role": "assistant", "content": response.content})
                    stop_reason = "completed"
                    step_latencies_ms.append(
                        round((time.perf_counter() - step_t0) * 1000.0, 3)
                    )
                    break

                assistant_message: Dict[str, Any] = {
                    "role": "assistant",
                    "content": response.content or "",
                    "tool_calls": response.tool_calls,
                }
                messages.append(assistant_message)

                for call_index, call in enumerate(response.tool_calls):
                    if not isinstance(call, dict):
                        continue
                    call_id = str(
                        call.get("id") or f"call_{step_idx}_{call_index}"
                    )
                    fn = call.get("function") if isinstance(call.get("function"), dict) else {}
                    tool_name = str(fn.get("name") or call.get("name") or "")
                    raw_arguments = fn.get("arguments", call.get("arguments", "{}"))
                    args_error: Optional[str] = None
                    if isinstance(raw_arguments, dict):
                        args: Dict[str, Any] = dict(raw_arguments)
                    else:
                        arg_text = str(
                            raw_arguments if raw_arguments is not None else "{}"
                        )
                        try:
                            parsed = json.loads(arg_text) if arg_text.strip() else {}
                            if isinstance(parsed, dict):
                                args = parsed
                            else:
                                args = {}
                                args_error = "tool arguments must be a JSON object"
                        except Exception as exc:
                            args = {}
                            args_error = f"invalid JSON arguments: {exc}"

                    if args_error:
                        result = {
                            "text": "",
                            "image_b64": None,
                            "image_mime": None,
                            "latency_ms": 0.0,
                            "error": args_error,
                        }
                    else:
                        try:
                            result = backend.call_tool(tool_name, args)
                        except Exception as exc:
                            result = {
                                "text": "",
                                "image_b64": None,
                                "image_mime": None,
                                "latency_ms": 0.0,
                                "error": str(exc),
                            }

                    result_text = str(result.get("text") or "")
                    result_error = result.get("error")
                    if result_error and result_text:
                        content = result_text + "\nERROR: " + str(result_error)
                    elif result_error:
                        content = "ERROR: " + str(result_error)
                    elif result_text:
                        content = result_text
                    else:
                        content = "(tool returned no text output)"
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call_id,
                            "content": content,
                        }
                    )

                    image_b64 = result.get("image_b64")
                    image_tokens = 0
                    if image_b64:
                        image_tokens = estimate_image_tokens_from_base64(str(image_b64))
                        estimated_image_tokens += image_tokens
                        mime = str(result.get("image_mime") or "image/png")
                        messages.append(
                            {
                                "role": "user",
                                "content": build_user_content(
                                    f"Screenshot returned by tool `{tool_name}`:",
                                    str(image_b64),
                                    mime,
                                ),
                            }
                        )

                    tool_call_logs.append(
                        {
                            "step": step_idx,
                            "name": tool_name,
                            "args_preview": _args_preview(args),
                            "latency_ms": round(float(result.get("latency_ms") or 0.0), 3),
                            "error": _truncate(str(result_error), 300)
                            if result_error
                            else None,
                            "text_chars": len(result_text),
                            "has_image": bool(image_b64),
                            "estimated_image_tokens": image_tokens,
                        }
                    )

                step_latencies_ms.append(
                    round((time.perf_counter() - step_t0) * 1000.0, 3)
                )

        task_latency_s = time.perf_counter() - task_t0
        verdict = evaluate_task(task, sandbox)
        evidence = _sanitize_evidence(verdict.get("evidence") or {}, sandbox)

    usage = make_usage(
        input_tokens=input_tokens,
        cached_tokens=cached_tokens,
        output_tokens=output_tokens,
        estimated_image_tokens=estimated_image_tokens,
    )
    cost_usd = compute_cost_usd(usage, pricing)
    return _run_record(
        task=task,
        backend_name=backend_name,
        repeat=repeat,
        mode="live-llm",
        passed=bool(verdict.get("passed")),
        verifier_reason=str(verdict.get("reason") or ""),
        verifier_evidence=evidence,
        steps_used=steps_used,
        max_steps=max_steps,
        stop_reason=stop_reason,
        usage=usage,
        cost_usd=cost_usd,
        task_latency_s=task_latency_s,
        step_latencies_ms=step_latencies_ms,
        tool_calls=tool_call_logs,
        tools_available=len(tools),
        error=error_msg,
        session_id=session_id,
        model=model,
        base_url=base_url,
        setup_error=setup_error,
    )


def _run_start_failed(
    backend_name: str,
    task: Dict[str, Any],
    repeat: int,
    *,
    max_steps: int,
    pricing: Dict[str, Any],
    model: str,
    base_url: str,
    error: str,
) -> Dict[str, Any]:
    usage = make_usage()
    return _run_record(
        task=task,
        backend_name=backend_name,
        repeat=repeat,
        mode="live-llm",
        passed=False,
        verifier_reason="backend_start_failed",
        verifier_evidence={"error": _truncate(error, 400)},
        steps_used=0,
        max_steps=max_steps,
        stop_reason="backend_start_failed",
        usage=usage,
        cost_usd=compute_cost_usd(usage, pricing),
        task_latency_s=0.0,
        step_latencies_ms=[],
        tool_calls=[],
        tools_available=0,
        error=error,
        session_id=_session_id(str(task.get("id") or ""), repeat),
        model=model,
        base_url=base_url,
    )


def _run_live_batch(
    *,
    backend_names: List[str],
    tasks: List[Dict[str, Any]],
    repeats: int,
    max_steps: int,
    pricing: Dict[str, Any],
    model: str,
    base_url: str,
) -> List[Dict[str, Any]]:
    llm = OpenCodeGoLlmClient(base_url=base_url, model=model)
    runs: List[Dict[str, Any]] = []
    for backend_name in backend_names:
        backend = _make_backend(backend_name)
        try:
            backend.start()
        except Exception as exc:
            start_error = str(exc)
            for task in tasks:
                for repeat in range(1, repeats + 1):
                    runs.append(
                        _run_start_failed(
                            backend_name,
                            task,
                            repeat,
                            max_steps=max_steps,
                            pricing=pricing,
                            model=model,
                            base_url=base_url,
                            error=start_error,
                        )
                    )
            continue
        try:
            total_runs = len(backend_names) * len(tasks) * repeats
            for task in tasks:
                for repeat in range(1, repeats + 1):
                    try:
                        rec = run_live_single(
                            backend,
                            task,
                            repeat,
                            llm=llm,
                            max_steps=max_steps,
                            pricing=pricing,
                            model=model,
                            base_url=base_url,
                        )
                        runs.append(rec)
                    except Exception as exc:
                        rec = _run_start_failed(
                            backend_name,
                            task,
                            repeat,
                            max_steps=max_steps,
                            pricing=pricing,
                            model=model,
                            base_url=base_url,
                            error=f"run_exception: {exc}",
                        )
                        runs.append(rec)
                    print(
                        f"[5A {len(runs)}/{total_runs}] {backend_name} {task.get('id')} r{repeat}: "
                        f"pass={rec.get('passed')} steps={rec.get('steps_used')} "
                        f"tok={rec.get('usage', {}).get('total_tokens', 0)} "
                        f"lat={rec.get('task_latency_s', 0):.1f}s ({rec.get('stop_reason')})",
                        file=sys.stderr,
                        flush=True,
                    )
        finally:
            try:
                backend.stop()
            except Exception:
                pass
    return runs


# ---------------------------------------------------------------------------
# Benchmark execution / CLI
# ---------------------------------------------------------------------------


def execute_benchmark(
    *,
    mode: str = "mock",
    backend_names: Sequence[str] = DEFAULT_BACKENDS,
    tasks: Sequence[Dict[str, Any]],
    repeats: int = 1,
    max_steps: int = 15,
    model: str = DEFAULT_MODEL,
    base_url: str = DEFAULT_BASE_URL,
    pricing: Dict[str, Any],
) -> Dict[str, Any]:
    backend_list = list(backend_names)
    task_list = [dict(task) for task in tasks]
    runs: List[Dict[str, Any]] = []

    if mode == "mock":
        for backend_name in backend_list:
            for task in task_list:
                for repeat in range(1, int(repeats) + 1):
                    runs.append(
                        run_mock_single(
                            backend_name,
                            task,
                            repeat,
                            max_steps=int(max_steps),
                            pricing=pricing,
                        )
                    )
    elif mode == "live-llm":
        runs = _run_live_batch(
            backend_names=backend_list,
            tasks=task_list,
            repeats=int(repeats),
            max_steps=int(max_steps),
            pricing=pricing,
            model=model,
            base_url=base_url,
        )
    else:
        raise ValueError(f"Unknown mode: {mode}")

    by_backend: Dict[str, Dict[str, Any]] = {}
    for backend_name in backend_list:
        backend_runs = [run for run in runs if run.get("backend") == backend_name]
        by_backend[backend_name] = aggregate_runs(backend_runs)

    aggregates = {
        "overall": aggregate_runs(runs),
        "by_backend": by_backend,
    }
    markdown_table = build_markdown_table(by_backend, repeats=int(repeats))

    config_pricing = {
        "input_price_per_m": float(pricing.get("input_price_per_m", 0.0)),
        "cached_price_per_m": float(pricing.get("cached_price_per_m", 0.0)),
        "output_price_per_m": float(pricing.get("output_price_per_m", 0.0)),
        "currency": "USD",
        "unit": "per_1M_tokens",
        "cost_formula": "(max(0, input_tokens - cached_tokens) * input_price_per_m + cached_tokens * cached_price_per_m + output_tokens * output_price_per_m) / 1_000_000",
        "note": "Configurable transparent pricing metadata; recorded in JSON for reproducibility.",
    }

    result: Dict[str, Any] = {
        "schema_version": "1.0",
        "track": "5A_controlled_abc_harness_benchmark",
        "mode": mode,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "config": {
            "mode": mode,
            "backends": backend_list,
            "task_ids": [str(task.get("id")) for task in task_list],
            "repeats": int(repeats),
            "max_steps": int(max_steps),
            "model": model,
            "base_url": base_url,
            "temperature": 0.0,
            "session_header": "x-opencode-session",
            "session_header_mode": "shared per task/repeat across backends for prompt-cache parity",
            "system_prompt": SYSTEM_PROMPT,
            "pricing": config_pricing,
            "token_accounting": (
                "input_tokens = provider prompt_tokens; cached_tokens = provider cached_tokens "
                "(subset of input_tokens); output_tokens = provider completion_tokens; "
                "estimated_image_tokens = local estimate for tool-returned images using "
                "85 + 170 * ceil(width/512) * ceil(height/512); "
                "total_tokens = input_tokens + output_tokens + estimated_image_tokens."
            ),
        },
        "runs": runs,
        "aggregates": aggregates,
        "markdownTable": markdown_table,
    }
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ab_harness_runner",
        description="Track 5A controlled A/B/C harness benchmark (CompMaster vs Windows-MCP vs Vision-Only).",
    )
    parser.add_argument("--mode", choices=["mock", "live-llm"], default="mock")
    parser.add_argument(
        "--backends",
        default=",".join(DEFAULT_BACKENDS),
        help="Comma-separated: compmaster,windows_mcp,vision_only (default all 3)",
    )
    parser.add_argument(
        "--tasks",
        default="all",
        help="Comma-separated task IDs (e.g. AB-01,AB-05) or 'all' (default)",
    )
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--max-steps", type=int, default=15)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--input-price-per-m", type=float, default=0.27)
    parser.add_argument("--cached-price-per-m", type=float, default=0.07)
    parser.add_argument("--output-price-per-m", type=float, default=1.10)
    parser.add_argument("--out", default="benchmarks/results/ab_harness_results.json")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.repeats < 1:
        print("--repeats must be >= 1", file=sys.stderr)
        return 2
    if args.max_steps < 1:
        print("--max-steps must be >= 1", file=sys.stderr)
        return 2
    for flag_name, value in (
        ("--input-price-per-m", args.input_price_per_m),
        ("--cached-price-per-m", args.cached_price_per_m),
        ("--output-price-per-m", args.output_price_per_m),
    ):
        if float(value) < 0.0:
            print(f"{flag_name} must be >= 0", file=sys.stderr)
            return 2

    try:
        backend_names = parse_backends(args.backends)
        all_tasks = load_tasks()
        selected_tasks = select_tasks(all_tasks, args.tasks)
        if not selected_tasks:
            raise ValueError("No tasks selected")
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    pricing = {
        "input_price_per_m": float(args.input_price_per_m),
        "cached_price_per_m": float(args.cached_price_per_m),
        "output_price_per_m": float(args.output_price_per_m),
    }
    try:
        result = execute_benchmark(
            mode=args.mode,
            backend_names=backend_names,
            tasks=selected_tasks,
            repeats=int(args.repeats),
            max_steps=int(args.max_steps),
            model=str(args.model),
            base_url=str(args.base_url),
            pricing=pricing,
        )
    except Exception as exc:
        print(f"Benchmark failed: {exc}", file=sys.stderr)
        return 1

    out_path = Path(args.out)
    if out_path.parent and str(out_path.parent) not in ("", "."):
        out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(result["markdownTable"])
    print(f"\nWrote JSON: {out_path}")
    print(
        "Pricing (USD per 1M tokens): input={:.4f}, cached={:.4f}, output={:.4f}".format(
            float(args.input_price_per_m),
            float(args.cached_price_per_m),
            float(args.output_price_per_m),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
