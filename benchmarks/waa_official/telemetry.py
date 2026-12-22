"""Telemetry aggregation & Markdown reporting for official WAA results.

Loads WAA ``results/`` task directories containing ``result.txt``,
``traj.jsonl`` and (optionally) CompMaster's ``compmaster_metrics.jsonl``.
Pure Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

__all__ = [
    "TaskResult",
    "aggregate_results",
    "classify_domain",
    "load_results",
    "main",
    "parse_result_txt",
    "parse_score_txt",
    "render_markdown",
]

CANONICAL_DOMAINS: Tuple[str, ...] = (
    "OS",
    "Windows Calc",
    "Chrome",
    "Edge",
    "VS Code",
    "LibreOffice Calc",
    "LibreOffice Writer",
    "GIMP",
    "VLC",
    "Thunderbird",
    "File Explorer",
    "Settings",
    "Clock",
    "Paint",
)

# Official Microsoft WindowsAgentArena paper baselines (for honest comparison).
WAA_PAPER_NAVI_PCT = 19.5
WAA_PAPER_HUMAN_PCT = 74.5

_DOMAIN_RULES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("Windows Calc", ("windows_calc", "windows calc", "windows-calc")),
    ("Edge", ("msedge", "microsoft edge", "edge")),
    (
        "LibreOffice Calc",
        ("libreoffice_calc", "libreoffice calc", "libreoffice-calc", "lo_calc", "oocalc", "calc", "spreadsheet", "excel"),
    ),
    (
        "LibreOffice Writer",
        ("libreoffice_writer", "libreoffice writer", "libreoffice-writer", "lo_writer", "oowriter", "writer", "word"),
    ),
    ("VS Code", ("vscode", "vs_code", "vs code", "vs-code", "visual studio code")),
    ("Chrome", ("chrome", "chromium", "google chrome")),
    ("GIMP", ("gimp",)),
    ("VLC", ("vlc", "videolan")),
    ("Thunderbird", ("thunderbird",)),
    ("File Explorer", ("file_explorer", "file explorer", "file-explorer", "explorer")),
    ("Settings", ("settings", "ms-settings", "control_panel", "control panel")),
    ("Clock", ("clock", "alarm", "stopwatch", "timer")),
    ("Paint", ("paint", "mspaint", "ms paint")),
)

_TRUTHY = frozenset({"1", "1.0", "true", "pass", "passed", "success", "successful", "ok", "yes"})
_FALSY = frozenset({"0", "0.0", "false", "fail", "failed", "failure", "error", "no"})


@dataclass
class TaskResult:
    task_id: str
    passed: bool
    domain: str
    score: Optional[float] = None
    steps: Optional[int] = None
    wall_time_s: Optional[float] = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    image_tokens: int = 0
    total_tokens: int = 0
    has_metrics: bool = False
    source_dir: str = ""

    def __post_init__(self) -> None:
        if self.score is None:
            self.score = 1.0 if self.passed else 0.0
        else:
            self.score = max(0.0, min(1.0, float(self.score)))

    def token_dict(self) -> Dict[str, int]:
        return {
            "prompt_tokens": int(self.prompt_tokens),
            "completion_tokens": int(self.completion_tokens),
            "cached_tokens": int(self.cached_tokens),
            "image_tokens": int(self.image_tokens),
            "total_tokens": int(self.total_tokens),
        }


def _parse_score_scalar(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return max(0.0, min(1.0, float(value)))
    if value is None:
        return None
    text = str(value).strip().strip("\"'").strip().lower()
    if not text:
        return None
    if text in _TRUTHY:
        return 1.0
    if text in _FALSY:
        return 0.0
    try:
        return max(0.0, min(1.0, float(text)))
    except ValueError:
        return None


def parse_score_txt(text: str) -> float:
    """Parse WAA's ``result.txt`` into a continuous score in ``[0.0, 1.0]``.

    Matches Microsoft WAA's official evaluation semantics where evaluators may
    return binary ``0``/``1``, booleans, or continuous partial scores (e.g. SSIM).
    """
    if text is None:
        return 0.0
    stripped = str(text).strip()
    if not stripped:
        return 0.0
    try:
        obj = json.loads(stripped)
    except Exception:
        obj = None
    if obj is not None:
        if isinstance(obj, dict):
            for key in ("score", "reward", "result", "passed", "success"):
                if key in obj:
                    parsed = _parse_score_scalar(obj.get(key))
                    if parsed is not None:
                        return parsed
        else:
            parsed = _parse_score_scalar(obj)
            if parsed is not None:
                return parsed
    for line in reversed([ln.strip() for ln in stripped.splitlines() if ln.strip()]):
        parsed = _parse_score_scalar(line)
        if parsed is not None:
            return parsed
    return 0.0


def parse_result_txt(text: str) -> bool:
    """Return True only for a full pass (``score >= 1.0``) from WAA ``result.txt``."""
    return parse_score_txt(text) >= (1.0 - 1e-9)


def _match_keyword(haystack: str, keyword: str) -> bool:
    kw = keyword.lower().strip()
    if not kw or not haystack:
        return False
    if re.search(r"[^a-z0-9]", kw):
        if kw in haystack:
            return True
        # Also try separators normalized to underscores/spaces.
        alt = re.sub(r"[^a-z0-9]+", "_", kw).strip("_")
        if alt and alt in haystack:
            return True
        alt_space = alt.replace("_", " ")
        return alt_space in haystack
    pattern = rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])"
    return re.search(pattern, haystack) is not None


def classify_domain(task_id: str, path_parts: Sequence[str] = (), meta: Optional[Dict[str, Any]] = None) -> str:
    """Map a task to one of the official WAA domain/application buckets."""
    parts: List[str] = []
    if meta:
        for key in ("domain", "application", "app", "category", "tags"):
            val = meta.get(key)
            if isinstance(val, (list, tuple)):
                parts.extend(str(v) for v in val if v is not None)
            elif val is not None:
                parts.append(str(val))
    haystack = " ".join(
        [str(task_id or "")] + [str(p) for p in path_parts if p] + parts
    ).lower()
    if not haystack.strip():
        return "OS"
    for domain, keywords in _DOMAIN_RULES:
        for kw in keywords:
            if _match_keyword(haystack, kw):
                return domain
    return "OS"


def _read_traj(task_dir: Path) -> Tuple[Dict[str, Any], int, Optional[float]]:
    """Return (meta, json_line_count, elapsed_ms_if_timestamps_available)."""
    traj_path = task_dir / "traj.jsonl"
    meta: Dict[str, Any] = {}
    count = 0
    elapsed_ms: Optional[float] = None
    if not traj_path.is_file():
        return meta, count, elapsed_ms
    timestamps: List[float] = []
    summed_elapsed = 0.0
    has_elapsed = False
    try:
        with traj_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                count += 1
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                for key in ("task_id", "domain", "application", "app", "category", "instruction"):
                    if key in obj and key not in meta and obj.get(key) is not None:
                        meta[key] = obj.get(key)
                task_meta = obj.get("task_meta")
                if isinstance(task_meta, dict):
                    for key, val in task_meta.items():
                        if key in ("task_id", "domain", "application", "app", "category") and key not in meta:
                            meta[key] = val
                for tkey in ("timestamp", "time", "ts"):
                    tval = obj.get(tkey)
                    if isinstance(tval, (int, float)) and not isinstance(tval, bool):
                        timestamps.append(float(tval))
                        break
                el = obj.get("elapsed_ms")
                if isinstance(el, (int, float)) and not isinstance(el, bool) and el >= 0:
                    summed_elapsed += float(el)
                    has_elapsed = True
    except OSError:
        pass
    if has_elapsed and summed_elapsed > 0:
        elapsed_ms = summed_elapsed
    elif len(timestamps) >= 2:
        diff = (timestamps[-1] - timestamps[0]) * 1000.0
        if diff > 0:
            elapsed_ms = diff
    return meta, count, elapsed_ms


def _int_or_none(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _float_or_none(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        out = float(value)
        return out if out >= 0 else None
    except (TypeError, ValueError):
        return None


def _extract_metrics(record: Dict[str, Any]) -> Dict[str, Any]:
    usage = record.get("usage")
    if not isinstance(usage, dict):
        usage = record.get("cumulative_tokens")
    if not isinstance(usage, dict):
        usage = record

    def _tok(key: str, alias: str) -> int:
        val = usage.get(key, usage.get(alias, record.get(key, record.get(alias, 0))))
        return max(0, _int_or_none(val) or 0)

    prompt = _tok("prompt_tokens", "input_tokens")
    completion = _tok("completion_tokens", "output_tokens")
    cached = _tok("cached_tokens", "cache_read_input_tokens")
    image = _tok("image_tokens", "input_image_tokens")
    total = _tok("total_tokens", "tokens")
    if total <= 0:
        total = prompt + completion

    steps = _int_or_none(record.get("steps"))
    if steps is None:
        steps = _int_or_none(record.get("step"))
    wall_ms = _float_or_none(record.get("wall_time_ms"))
    if wall_ms is None:
        wall_s = _float_or_none(record.get("wall_time_s"))
        wall_ms = wall_s * 1000.0 if wall_s is not None else None
    if wall_ms is None:
        elapsed = _float_or_none(record.get("elapsed_ms"))
        wall_ms = elapsed
    return {
        "steps": steps,
        "wall_time_ms": wall_ms,
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "cached_tokens": cached,
        "image_tokens": image,
        "total_tokens": total,
    }


def _load_metrics_index(results_root: Path) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    by_task: Dict[str, Dict[str, Any]] = {}
    by_dir: Dict[str, Dict[str, Any]] = {}
    try:
        metric_files = sorted(results_root.rglob("compmaster_metrics.jsonl"))
    except OSError:
        metric_files = []
    for mf in metric_files:
        last: Optional[Dict[str, Any]] = None
        try:
            with mf.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        continue
                    if isinstance(obj, dict):
                        last = obj
        except OSError:
            continue
        if last is None:
            continue
        task_id = last.get("task_id")
        if task_id is not None and str(task_id).strip():
            by_task[str(task_id)] = last
        parent = mf.parent
        try:
            by_dir[str(parent.resolve())] = last
            by_dir[str(parent)] = last
        except OSError:
            by_dir[str(parent)] = last
    return by_task, by_dir


def load_results(results_dir: str | Path) -> List[TaskResult]:
    """Load all WAA task results under ``results_dir``."""
    root = Path(results_dir)
    if not root.exists():
        raise FileNotFoundError(f"Results directory not found: {root}")

    if root.is_file():
        result_files = [root] if root.name == "result.txt" else []
        base_root = root.parent
    else:
        result_files = sorted(root.rglob("result.txt"))
        base_root = root

    metrics_by_task, metrics_by_dir = _load_metrics_index(base_root)
    results: List[TaskResult] = []

    for rf in result_files:
        task_dir = rf.parent
        try:
            raw_res = rf.read_text(encoding="utf-8", errors="replace")
            task_score = parse_score_txt(raw_res)
            passed = task_score >= (1.0 - 1e-9)
        except OSError:
            task_score = 0.0
            passed = False

        meta, traj_count, traj_elapsed_ms = _read_traj(task_dir)
        try:
            rel_parts = task_dir.relative_to(base_root).parts
        except ValueError:
            rel_parts = (task_dir.name,)

        metrics_record: Optional[Dict[str, Any]] = None
        local_metrics = task_dir / "compmaster_metrics.jsonl"
        if local_metrics.is_file():
            try:
                with local_metrics.open("r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            obj = json.loads(line)
                        except Exception:
                            continue
                        if isinstance(obj, dict):
                            metrics_record = obj
            except OSError:
                metrics_record = None
        if metrics_record is None:
            metrics_record = metrics_by_dir.get(str(task_dir.resolve())) or metrics_by_dir.get(str(task_dir))
            if metrics_record is None:
                cand_id = meta.get("task_id") if meta else None
                if cand_id is None:
                    cand_id = task_dir.name
                metrics_record = metrics_by_task.get(str(cand_id))
        if metrics_record is None:
            cum_files = list(task_dir.glob("cumulative_tokens-step_*.json"))
            if cum_files:
                def _step_num(p: Path) -> int:
                    m = re.search(r"step_(\d+)", p.name)
                    return int(m.group(1)) if m else -1
                latest_cum = max(cum_files, key=_step_num)
                try:
                    obj = json.loads(latest_cum.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(obj, dict):
                        metrics_record = {"cumulative_tokens": obj}
                except Exception:
                    pass

        task_id = None
        if metrics_record and metrics_record.get("task_id") is not None:
            task_id = str(metrics_record.get("task_id"))
        if not task_id:
            for key in ("task_id", "id"):
                val = meta.get(key) if meta else None
                if val is not None and str(val).strip():
                    task_id = str(val)
                    break
        if not task_id:
            task_id = task_dir.name

        domain = classify_domain(task_id, path_parts=rel_parts, meta=meta)

        has_metrics = metrics_record is not None
        metrics = _extract_metrics(metrics_record or {})
        steps = metrics["steps"] if metrics["steps"] is not None else (traj_count if traj_count > 0 else None)
        wall_ms = metrics["wall_time_ms"]
        if wall_ms is None and traj_elapsed_ms is not None:
            wall_ms = traj_elapsed_ms
        wall_time_s = round(wall_ms / 1000.0, 3) if wall_ms is not None else None

        results.append(
            TaskResult(
                task_id=task_id,
                passed=passed,
                score=task_score,
                domain=domain,
                steps=steps,
                wall_time_s=wall_time_s,
                prompt_tokens=metrics["prompt_tokens"],
                completion_tokens=metrics["completion_tokens"],
                cached_tokens=metrics["cached_tokens"],
                image_tokens=metrics["image_tokens"],
                total_tokens=metrics["total_tokens"],
                has_metrics=has_metrics,
                source_dir=str(task_dir),
            )
        )
    return results


def _mean(values: Sequence[float]) -> Optional[float]:
    if not values:
        return None
    return sum(values) / float(len(values))


def _median(values: Sequence[float]) -> Optional[float]:
    if not values:
        return None
    return float(statistics.median(values))


def _token_totals(results: Sequence[TaskResult]) -> Dict[str, int]:
    return {
        "prompt_tokens": sum(r.prompt_tokens for r in results),
        "completion_tokens": sum(r.completion_tokens for r in results),
        "cached_tokens": sum(r.cached_tokens for r in results),
        "image_tokens": sum(r.image_tokens for r in results),
        "total_tokens": sum(r.total_tokens for r in results),
    }


def _domain_stats(domain: str, results: Sequence[TaskResult], with_metrics_count: int) -> Dict[str, Any]:
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    score_sum = sum(float(r.score if r.score is not None else (1.0 if r.passed else 0.0)) for r in results)
    steps_vals = [float(r.steps) for r in results if r.steps is not None]
    wall_vals = [float(r.wall_time_s) for r in results if r.wall_time_s is not None]
    totals = _token_totals(results)
    denom = with_metrics_count if with_metrics_count > 0 else 0
    avg_tokens = {
        k: round(v / denom, 2) if denom else 0.0 for k, v in totals.items()
    }
    return {
        "domain": domain,
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "score_sum": round(score_sum, 4),
        "score_pct": round(100.0 * score_sum / total, 2) if total else 0.0,
        "strict_pass_pct": round(100.0 * passed / total, 2) if total else 0.0,
        "median_steps": _median(steps_vals),
        "avg_wall_time_s": round(_mean(wall_vals), 3) if wall_vals else None,
        "total_tokens": totals,
        "avg_tokens": avg_tokens,
        "avg_prompt_tokens": avg_tokens["prompt_tokens"],
        "avg_completion_tokens": avg_tokens["completion_tokens"],
        "avg_cached_tokens": avg_tokens["cached_tokens"],
        "avg_image_tokens": avg_tokens["image_tokens"],
    }


def aggregate_results(results: Sequence[TaskResult]) -> Dict[str, Any]:
    """Aggregate task results into score, latency, token and domain summaries."""
    results = list(results)
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    failed = total - passed
    score_sum = sum(float(r.score if r.score is not None else (1.0 if r.passed else 0.0)) for r in results)
    score = (score_sum / total) if total else 0.0
    score_pct = round(100.0 * score, 2) if total else 0.0
    strict_pass_pct = round(100.0 * passed / total, 2) if total else 0.0

    steps_vals = [float(r.steps) for r in results if r.steps is not None]
    wall_vals = [float(r.wall_time_s) for r in results if r.wall_time_s is not None]
    metrics_tasks = [r for r in results if r.has_metrics]
    metrics_count = len(metrics_tasks)
    totals = _token_totals(results)
    avg_tokens = {
        k: round(v / metrics_count, 2) if metrics_count else 0.0 for k, v in totals.items()
    }

    by_domain: Dict[str, List[TaskResult]] = {}
    for r in results:
        by_domain.setdefault(r.domain, []).append(r)

    ordered_domains: List[str] = [d for d in CANONICAL_DOMAINS if d in by_domain]
    ordered_domains.extend(sorted(d for d in by_domain if d not in CANONICAL_DOMAINS))

    domains_list: List[Dict[str, Any]] = []
    breakdown: Dict[str, Dict[str, Any]] = {}
    for dom in ordered_domains:
        dom_results = by_domain[dom]
        dom_metrics_count = sum(1 for r in dom_results if r.has_metrics)
        stats = _domain_stats(dom, dom_results, dom_metrics_count)
        domains_list.append(stats)
        breakdown[dom] = stats

    summary: Dict[str, Any] = {
        "total": total,
        "passed": passed,
        "failed": failed,
        "score_sum": round(score_sum, 4),
        "score": round(score, 6),
        "score_pct": score_pct,
        "strict_pass_pct": strict_pass_pct,
        "official_waa_score": {"passed": passed, "total": total, "pct": score_pct},
        "median_steps": _median(steps_vals),
        "avg_wall_time_s": round(_mean(wall_vals), 3) if wall_vals else None,
        "avg_wall_time_ms": round(_mean(wall_vals) * 1000.0, 2) if wall_vals else None,
        "tasks_with_metrics": metrics_count,
        "total_tokens": totals,
        "avg_tokens": avg_tokens,
        "avg_prompt_tokens": avg_tokens["prompt_tokens"],
        "avg_completion_tokens": avg_tokens["completion_tokens"],
        "avg_cached_tokens": avg_tokens["cached_tokens"],
        "avg_image_tokens": avg_tokens["image_tokens"],
        "domains": domains_list,
        "breakdown": breakdown,
        "baselines": {
            "navi_pct": WAA_PAPER_NAVI_PCT,
            "human_pct": WAA_PAPER_HUMAN_PCT,
            "source": "Microsoft WindowsAgentArena (WAA) paper",
        },
        "delta_vs_navi_pp": round(score_pct - WAA_PAPER_NAVI_PCT, 2),
        "gap_to_human_pp": round(WAA_PAPER_HUMAN_PCT - score_pct, 2),
    }
    return summary


def _fmt_opt(value: Optional[float], spec: str = ".2f", suffix: str = "") -> str:
    if value is None:
        return "n/a"
    if spec.endswith("g"):
        return f"{value:g}{suffix}"
    return f"{value:{spec}}{suffix}"


def render_markdown(
    summary: Dict[str, Any],
    *,
    results_dir: Optional[str | Path] = None,
    results: Optional[Sequence[TaskResult]] = None,
) -> str:
    """Render a reproducible Markdown report with honest WAA baseline comparison."""
    total = int(summary.get("total", 0))
    passed = int(summary.get("passed", 0))
    score_pct = float(summary.get("score_pct", 0.0))
    navi = float(summary.get("baselines", {}).get("navi_pct", WAA_PAPER_NAVI_PCT))
    human = float(summary.get("baselines", {}).get("human_pct", WAA_PAPER_HUMAN_PCT))
    delta_navi = score_pct - navi
    delta_human = score_pct - human

    total_tokens = summary.get("total_tokens", {}) or {}
    avg_tokens = summary.get("avg_tokens", {}) or {}
    metrics_tasks = int(summary.get("tasks_with_metrics", 0))

    lines: List[str] = []
    lines.append("# CompMaster - Official WindowsAgentArena (WAA) Report")
    lines.append("")
    if results_dir is not None:
        lines.append(f"- Results directory: `{results_dir}`")
    lines.append(f"- Official WAA score: **{passed}/{total} ({score_pct:.2f}%)**")
    lines.append(f"- Median steps: {_fmt_opt(summary.get('median_steps'), '.1f')}")
    lines.append(
        f"- Average wall time: {_fmt_opt(summary.get('avg_wall_time_s'), '.2f', ' s')}"
    )
    lines.append(
        "- Tokens (total / avg per task with metrics, n="
        f"{metrics_tasks}): "
        f"input {int(total_tokens.get('prompt_tokens', 0))} / {float(avg_tokens.get('prompt_tokens', 0.0)):.2f}, "
        f"output {int(total_tokens.get('completion_tokens', 0))} / {float(avg_tokens.get('completion_tokens', 0.0)):.2f}, "
        f"cached {int(total_tokens.get('cached_tokens', 0))} / {float(avg_tokens.get('cached_tokens', 0.0)):.2f}, "
        f"image {int(total_tokens.get('image_tokens', 0))} / {float(avg_tokens.get('image_tokens', 0.0)):.2f}, "
        f"total {int(total_tokens.get('total_tokens', 0))} / {float(avg_tokens.get('total_tokens', 0.0)):.2f}"
    )
    lines.append("")
    lines.append("## Breakdown by Domain / Application")
    lines.append("")
    lines.append(
        "| Domain / App | Passed | Total | Score | Median Steps | Avg Wall Time (s) | "
        "Avg Input Tokens | Avg Output Tokens | Avg Cached Tokens | Avg Image Tokens |"
    )
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for row in summary.get("domains", []) or []:
        lines.append(
            "| {domain} | {passed} | {total} | {score:.2f}% | {steps} | {wall} | {inp:.2f} | {out:.2f} | {cached:.2f} | {img:.2f} |".format(
                domain=row.get("domain", "OS"),
                passed=int(row.get("passed", 0)),
                total=int(row.get("total", 0)),
                score=float(row.get("score_pct", 0.0)),
                steps=_fmt_opt(row.get("median_steps"), ".1f"),
                wall=_fmt_opt(row.get("avg_wall_time_s"), ".2f"),
                inp=float(row.get("avg_prompt_tokens", 0.0)),
                out=float(row.get("avg_completion_tokens", 0.0)),
                cached=float(row.get("avg_cached_tokens", 0.0)),
                img=float(row.get("avg_image_tokens", 0.0)),
            )
        )
    if not summary.get("domains"):
        lines.append("| OS | 0 | 0 | 0.00% | n/a | n/a | 0.00 | 0.00 | 0.00 | 0.00 |")
    lines.append("")
    lines.append("## Comparison with Official Microsoft WAA Baselines")
    lines.append("")
    lines.append("| Agent | Official WAA Score | Delta vs CompMaster |")
    lines.append("| --- | ---: | ---: |")
    lines.append(
        f"| CompMaster (this run, n={total}) | {score_pct:.2f}% | - |"
    )
    lines.append(
        f"| Microsoft WAA paper - Navi | {navi:.1f}% | {delta_navi:+.2f} pp |"
    )
    lines.append(
        f"| Microsoft WAA paper - Human | {human:.1f}% | {delta_human:+.2f} pp |"
    )
    lines.append("")
    lines.append(
        "> Notes: Navi ("
        f"{navi:.1f}%) and Human ({human:.1f}%) are official baselines reported in the "
        "Microsoft WindowsAgentArena paper, not re-run here. CompMaster's score is computed "
        "only from WAA's official `result.txt` (`passed / total`) for the tasks present in "
        "this results directory; no evaluator or task ground truth was read or modified by "
        "the agent. Scores from small task subsets are descriptive only (no confidence "
        "interval or variance is claimed). `cached_tokens` is a subset of input tokens; "
        "`image_tokens` is provider-reported when available (0 otherwise)."
    )
    lines.append("")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Aggregate WAA results and render Markdown report.")
    parser.add_argument("results_dir", help="WAA results/ directory containing task folders with result.txt")
    parser.add_argument("--json-out", default=None, help="Optional path to write aggregate summary JSON.")
    parser.add_argument("--md-out", default=None, help="Optional path to write Markdown report.")
    args = parser.parse_args(argv)

    results = load_results(args.results_dir)
    summary = aggregate_results(results)
    markdown = render_markdown(summary, results_dir=args.results_dir, results=results)

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = dict(summary)
        payload["tasks"] = [
            {
                "task_id": r.task_id,
                "passed": r.passed,
                "score": r.score,
                "domain": r.domain,
                "steps": r.steps,
                "wall_time_s": r.wall_time_s,
                **r.token_dict(),
                "has_metrics": r.has_metrics,
            }
            for r in results
        ]
        out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.md_out:
        md_path = Path(args.md_out)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(markdown, encoding="utf-8")

    print(markdown)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
