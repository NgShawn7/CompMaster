"""Live Multimodal A/B Benchmark Runner (WAA local).

Compares two agent conditions on Windows desktop tasks:
  * ``baseline_vision``    - full-screen PNG screenshots + physical pixel mouse/keyboard.
  * ``compmaster_hybrid``  - real ``mcp/server.py`` ``handle_rpc_request`` tools
                             (cm_state / cm_launch / cm_act / cm_mouse / cm_key /
                              cm_batch / cm_crop / cm_skill) + ``cm_tier0`` + finish_task.

Pure Python 3.12 standard library only.  The DeepSeek API key is read *only* from
``os.environ["DEEPSEEK_API_KEY"]`` and is never stored, logged or written anywhere.
"""

from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Repo layout / sys.path bootstrap
# ---------------------------------------------------------------------------

THIS_FILE = Path(__file__).resolve()
BENCH_DIR = THIS_FILE.parent
ROOT_DIR = BENCH_DIR.parent.parent
CLI_DIR = ROOT_DIR / "cli"
MCP_DIR = ROOT_DIR / "mcp"
for _p in (str(CLI_DIR), str(ROOT_DIR), str(MCP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

DEFAULT_OUT = ROOT_DIR / "benchmarks" / "results" / "e2e_ab_results.json"
DEEPSEEK_URL = "https://api.deepseek.com/chat/completions"
DEFAULT_MODEL = "deepseek-flash"
MAX_TOKENS = 8192
MAX_IMAGE_WIDTH = 1280
KEEP_LATEST_SCREENSHOTS = 2

CHROME_EXE = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
CODE_EXE_CANDIDATES = (
    r"C:\Program Files\Microsoft VS Code\Code.exe",
    r"C:\Program Files (x86)\Microsoft VS Code\Code.exe",
    os.path.expandvars(r"%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe"),
)

# ---------------------------------------------------------------------------
# Task catalogue
# ---------------------------------------------------------------------------


@dataclass
class TaskSpec:
    task_id: str
    title: str
    instruction: str
    evaluator: Callable[["TaskContext"], Tuple[bool, str]]
    fixture: Optional[Callable[["TaskContext"], None]] = None
    kind: str = "generic"  # generic | chrome | vscode | skill_replay


@dataclass
class TaskContext:
    task: TaskSpec
    sandbox: Path
    state_dir: Path
    before_hwnds: List[str] = field(default_factory=list)
    spawned: List[subprocess.Popen] = field(default_factory=list)
    trace_meta: Dict[str, Any] = field(default_factory=dict)
    webapp: Any = None
    base_url: str = ""

    @property
    def downloads_dir(self) -> Path:
        return self.sandbox / "downloads"


# ---------------------------------------------------------------------------
# SSL / CA handling (MSYS2 Python often lacks a default cafile)
# ---------------------------------------------------------------------------


def _build_ssl_context() -> ssl.SSLContext:
    env_ca = os.environ.get("SSL_CERT_FILE")
    candidates: List[str] = []
    if env_ca:
        candidates.append(env_ca)
    try:
        default = ssl.get_default_verify_paths()
        if default.cafile:
            candidates.append(default.cafile)
    except Exception:
        pass
    candidates.append(r"C:\Program Files\Git\mingw64\etc\ssl\certs\ca-bundle.crt")
    candidates.append(r"C:\Program Files\Git\usr\ssl\certs\ca-bundle.crt")

    for cand in candidates:
        try:
            if cand and Path(cand).is_file():
                return ssl.create_default_context(cafile=cand)
        except Exception:
            continue
    # Last resort: system default context (verification still enabled).
    return ssl.create_default_context()


_SSL_CONTEXT: Optional[ssl.SSLContext] = None


def _ssl_context() -> ssl.SSLContext:
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        _SSL_CONTEXT = _build_ssl_context()
    return _SSL_CONTEXT


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _run(cmd: Sequence[str], timeout: float = 30.0, cwd: Optional[Path] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=str(cwd) if cwd else None,
    )


def _find_cu_engine() -> Optional[Path]:
    for cand in (
        ROOT_DIR / "engine" / "CmEngine" / "bin" / "Release" / "net9.0-windows" / "CmEngine.exe",
        ROOT_DIR / "CmEngine.exe",
        ROOT_DIR / "bin" / "CmEngine.exe",
        ROOT_DIR / "engine" / "CmEngine.exe",
    ):
        if cand.is_file():
            return cand
    found = shutil.which("CmEngine.exe") or shutil.which("CmEngine")
    return Path(found) if found else None


def _find_code_exe() -> Optional[Path]:
    for cand in CODE_EXE_CANDIDATES:
        if cand and Path(cand).is_file():
            return Path(cand)
    found = shutil.which("code.cmd") or shutil.which("code")
    return Path(found) if found else None


def _list_windows_full(cm_engine: Optional[Path]) -> List[Dict[str, Any]]:
    if cm_engine is None:
        return []
    try:
        proc = _run([str(cm_engine), "list-windows"], timeout=20.0)
        if proc.returncode != 0:
            return []
        data = json.loads(proc.stdout or "[]")
        if isinstance(data, list):
            return [w for w in data if isinstance(w, dict)]
        if isinstance(data, dict):
            wins = data.get("windows") or data.get("items") or []
            return [w for w in wins if isinstance(w, dict)]
        return []
    except Exception:
        return []


def _list_windows(cm_engine: Optional[Path]) -> List[str]:
    out: List[str] = []
    for w in _list_windows_full(cm_engine):
        h = w.get("hwnd") or w.get("handle") or w.get("id")
        if h is not None:
            out.append(str(h))
    return out


def _close_hwnd(hwnd: str) -> None:
    try:
        import ctypes

        h = int(str(hwnd), 0)
        ctypes.windll.user32.PostMessageW(h, 0x0010, 0, 0)  # WM_CLOSE
    except Exception:
        pass


def _terminate_spawned(procs: List[subprocess.Popen]) -> None:
    for p in procs:
        try:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    p.kill()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Screenshot capture (PowerShell / .NET)
# ---------------------------------------------------------------------------

_PS_SCREENSHOT = r"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$realW = $b.Width
$realH = $b.Height
$maxW = {max_w}
$imgW = $realW
$imgH = $realH
if ($realW -gt $maxW) {{
    $scale = $maxW / $realW
    $imgW = [int]$maxW
    $imgH = [int]([math]::Round($realH * $scale))
}}
$bmp = New-Object System.Drawing.Bitmap($imgW, $imgH)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
$g.CopyFromScreen($b.X, $b.Y, 0, 0, (New-Object System.Drawing.Size($imgW, $imgH)))
$ms = New-Object System.IO.MemoryStream
$bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
$bytes = $ms.ToArray()
$b64 = [Convert]::ToBase64String($bytes)
$g.Dispose()
$bmp.Dispose()
$ms.Dispose()
Write-Output ("{{0}}|{{1}}|{{2}}|{{3}}" -f $realW, $realH, $imgW, $imgH)
Write-Output $b64
"""


def capture_screen_png(max_width: int = MAX_IMAGE_WIDTH) -> Dict[str, Any]:
    """Capture the primary screen as PNG (optionally downscaled). Returns dict with b64 + dims."""
    script = _PS_SCREENSHOT.format(max_w=int(max_width))
    proc = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout=30.0)
    if proc.returncode != 0:
        raise RuntimeError(f"screenshot failed: {proc.stderr.strip()[:400]}")
    lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    if len(lines) < 2:
        raise RuntimeError("screenshot produced no output")
    real_w, real_h, img_w, img_h = (int(x) for x in lines[0].split("|"))
    b64 = lines[1]
    return {
        "b64": b64,
        "real_w": real_w,
        "real_h": real_h,
        "img_w": img_w,
        "img_h": img_h,
        "scale_x": real_w / img_w if img_w else 1.0,
        "scale_y": real_h / img_h if img_h else 1.0,
    }


# ---------------------------------------------------------------------------
# DeepSeek client
# ---------------------------------------------------------------------------


class DeepSeekClient:
    def __init__(self, model: str = DEFAULT_MODEL, thinking_disabled: bool = False) -> None:
        self.model = model
        self.thinking_disabled = thinking_disabled
        self.usage = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "reasoning_tokens": 0,
            "cached_tokens": 0,
            "total_tokens": 0,
        }
        self.calls = 0

    def _api_key(self) -> str:
        key = os.environ.get("DEEPSEEK_API_KEY", "").strip()
        if not key:
            raise RuntimeError("DEEPSEEK_API_KEY is not set in the environment.")
        return key

    def chat(self, messages: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "max_tokens": MAX_TOKENS,
            "temperature": 0.0,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if self.thinking_disabled:
            payload["thinking"] = {"type": "disabled"}

        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_key()}",
        }

        delay = 1.0
        last_err: Optional[Exception] = None
        for attempt in range(6):
            req = urllib.request.Request(DEEPSEEK_URL, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=180.0, context=_ssl_context()) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                data = json.loads(raw)
                self.calls += 1
                self._accumulate_usage(data.get("usage") or {})
                return data
            except urllib.error.HTTPError as exc:
                last_err = exc
                if exc.code in (429, 500, 502, 503, 504) and attempt < 5:
                    time.sleep(delay)
                    delay = min(delay * 2.0, 30.0)
                    continue
                detail = ""
                try:
                    detail = exc.read().decode("utf-8", errors="replace")[:400]
                except Exception:
                    pass
                raise RuntimeError(f"DeepSeek HTTP {exc.code}: {detail}") from exc
            except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                last_err = exc
                if attempt < 5:
                    time.sleep(delay)
                    delay = min(delay * 2.0, 30.0)
                    continue
                raise RuntimeError(f"DeepSeek network error: {exc}") from exc
        raise RuntimeError(f"DeepSeek request failed after retries: {last_err}")

    def _accumulate_usage(self, usage: Dict[str, Any]) -> None:
        self.usage["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
        self.usage["completion_tokens"] += int(usage.get("completion_tokens") or 0)
        self.usage["total_tokens"] += int(usage.get("total_tokens") or 0)
        ctd = usage.get("completion_tokens_details") or {}
        self.usage["reasoning_tokens"] += int(ctd.get("reasoning_tokens") or 0)
        ptd = usage.get("prompt_tokens_details") or {}
        self.usage["cached_tokens"] += int(ptd.get("cached_tokens") or 0)


# ---------------------------------------------------------------------------
# Message pruning (keep only latest N screenshots)
# ---------------------------------------------------------------------------


def prune_screenshots(messages: List[Dict[str, Any]], keep: int = KEEP_LATEST_SCREENSHOTS) -> None:
    image_positions: List[Tuple[int, int]] = []
    for mi, msg in enumerate(messages):
        content = msg.get("content")
        if isinstance(content, list):
            for ci, block in enumerate(content):
                if isinstance(block, dict) and block.get("type") == "image_url":
                    image_positions.append((mi, ci))
    if len(image_positions) <= keep:
        return
    for mi, ci in image_positions[:-keep]:
        messages[mi]["content"][ci] = {"type": "text", "text": "[older screenshot omitted]"}


# ---------------------------------------------------------------------------
# Tool schemas
# ---------------------------------------------------------------------------

BASELINE_TOOLS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "take_screenshot",
            "description": "Capture a fresh full-screen PNG screenshot of the desktop.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "launch_app",
            "description": "Launch a desktop application (chrome, code, notepad, calc, mspaint, ...).",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "args": {"type": "string"},
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "mouse_click",
            "description": "Click at physical screen pixel coordinates.",
            "parameters": {
                "type": "object",
                "properties": {
                    "x": {"type": "integer"},
                    "y": {"type": "integer"},
                    "button": {"type": "string", "enum": ["left", "right", "middle"]},
                    "double_click": {"type": "boolean"},
                },
                "required": ["x", "y"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "mouse_drag",
            "description": "Drag from (x, y) to (end_x, end_y).",
            "parameters": {
                "type": "object",
                "properties": {
                    "x": {"type": "integer"},
                    "y": {"type": "integer"},
                    "end_x": {"type": "integer"},
                    "end_y": {"type": "integer"},
                },
                "required": ["x", "y", "end_x", "end_y"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "type_text",
            "description": "Type UTF-16 text into the focused control.",
            "parameters": {
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "press_hotkey",
            "description": "Press a hotkey combo such as 'Ctrl+S' or 'Enter'.",
            "parameters": {
                "type": "object",
                "properties": {"keys": {"type": "string"}},
                "required": ["keys"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "wait_seconds",
            "description": "Wait for a short period (max 5s).",
            "parameters": {
                "type": "object",
                "properties": {"seconds": {"type": "number"}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish_task",
            "description": "Declare the task complete and return a final answer.",
            "parameters": {
                "type": "object",
                "properties": {"answer": {"type": "string"}},
            },
        },
    },
]

HYBRID_TOOLS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "cm_state",
            "description": "List windows or inspect compact UIA + Tier2 OCR/Vision elements for a window.",
            "parameters": {
                "type": "object",
                "properties": {
                    "app": {"type": "string"},
                    "hwnd": {"type": "string"},
                    "browser": {"type": "boolean"},
                    "tab_id": {"type": "integer"},
                    "diff": {"type": "boolean"},
                    "vision": {"type": "boolean"},
                    "som": {"type": "boolean"},
                    "include_shell": {"type": "boolean"},
                    "scope": {"type": "string", "enum": ["content", "window"]},
                    "query": {"type": "string"},
                    "interactive_only": {"type": "boolean"},
                    "include_bounds": {"type": "boolean"},
                    "max_inline": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cm_launch",
            "description": "Launch a desktop application or URI.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "args": {"type": "string"},
                    "working_dir": {"type": "string"},
                    "approved": {"type": "boolean"},
                    "return_state": {"type": "boolean"},
                    "state_diff": {"type": "boolean"},
                    "wait_ms": {"type": "integer"},
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cm_act",
            "description": "Execute UIA Pattern / Mouse / Keyboard action on an element ref (e1..eN or v1..vN).",
            "parameters": {
                "type": "object",
                "properties": {
                    "ref": {"type": "string"},
                    "action": {"type": "string"},
                    "val": {"type": "string"},
                    "submit": {"type": "boolean"},
                    "approved": {"type": "boolean"},
                    "require_foreground": {"type": "boolean"},
                    "return_state": {"type": "boolean"},
                    "state_diff": {"type": "boolean"},
                },
                "required": ["ref", "action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cm_mouse",
            "description": "Physical mouse control (move/click/drag/scroll).",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string"},
                    "x": {"type": "integer"},
                    "y": {"type": "integer"},
                    "end_x": {"type": "integer"},
                    "end_y": {"type": "integer"},
                    "delta": {"type": "integer"},
                    "horizontal": {"type": "boolean"},
                    "steps": {"type": "integer"},
                    "hwnd": {"type": "string"},
                    "require_foreground": {"type": "boolean"},
                    "approved": {"type": "boolean"},
                    "return_state": {"type": "boolean"},
                    "state_diff": {"type": "boolean"},
                },
                "required": ["action", "x", "y"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cm_key",
            "description": "Send hardware ScanCode hotkeys or UTF-16 text.",
            "parameters": {
                "type": "object",
                "properties": {
                    "keys_or_text": {"type": "string"},
                    "mode": {"type": "string", "enum": ["hotkey", "press_key", "type_text"]},
                    "app": {"type": "string"},
                    "hwnd": {"type": "string"},
                    "global_hotkey": {"type": "boolean"},
                    "browser": {"type": "boolean"},
                    "tab_id": {"type": "integer"},
                    "repeat": {"type": "integer"},
                    "interval_ms": {"type": "integer"},
                    "require_foreground": {"type": "boolean"},
                    "no_activate": {"type": "boolean"},
                    "approved": {"type": "boolean"},
                    "return_state": {"type": "boolean"},
                    "state_diff": {"type": "boolean"},
                },
                "required": ["keys_or_text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cm_batch",
            "description": "Execute 1..5 speculative UI/key/wait_for steps in one round-trip.",
            "parameters": {
                "type": "object",
                "properties": {
                    "actions": {
                        "type": "array",
                        "items": {"type": "object"},
                        "description": "List of 1..5 step dicts: UIA {'ref':'e1','action':'set_value|invoke|click|select|expand','val':'...'}, Key {'key':'Ctrl+S','mode':'hotkey|press_key|type_text'}, Mouse {'type':'mouse','action':'click|drag','x':100,'y':200,'end_x':300,'end_y':400}, Wait {'wait_for':{'nameContains':'...','timeoutMs':2000}}.",
                    },
                    "approved": {"type": "boolean"},
                    "return_state": {"type": "boolean"},
                    "state_diff": {"type": "boolean"},
                },
                "required": ["actions"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cm_crop",
            "description": "Crop a region of the current screen for focused inspection.",
            "parameters": {
                "type": "object",
                "properties": {
                    "x": {"type": "integer"},
                    "y": {"type": "integer"},
                    "width": {"type": "integer"},
                    "height": {"type": "integer"},
                    "hwnd": {"type": "string"},
                },
                "required": ["x", "y", "width", "height"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cm_skill",
            "description": "List, mine, compile, or run HMAC-signed deterministic zero-token UI skills.",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["list", "show", "mine", "compile", "run", "delete"]},
                    "skill_id": {"type": "string"},
                    "args": {"type": "array", "items": {}},
                    "app": {"type": "string"},
                    "hwnd": {"type": "string"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cm_tier0",
            "description": "Structured filesystem tool: ls / read / csv_summary / write (sandbox-restricted).",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["ls", "read", "csv_summary", "write"]},
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["action", "path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish_task",
            "description": "Declare the task complete and return a final answer.",
            "parameters": {
                "type": "object",
                "properties": {"answer": {"type": "string"}},
            },
        },
    },
]

STRUCTURED_TOOLS = {
    "cm_state", "cm_launch", "cm_act", "cm_mouse", "cm_key", "cm_batch",
    "cm_crop", "cm_skill", "cm_tier0",
}
RAW_TOOLS = {"take_screenshot", "mouse_click", "mouse_drag", "type_text", "press_hotkey", "launch_app"}


# ---------------------------------------------------------------------------
# LocalBenchWebApp (optional integration)
# ---------------------------------------------------------------------------


def _load_webapp() -> Any:
    for mod_name in ("benchmarks.waa_local.test_webapp", "waa_local.test_webapp", "test_webapp"):
        try:
            mod = __import__(mod_name, fromlist=["LocalBenchWebApp"])
            cls = getattr(mod, "LocalBenchWebApp", None)
            if cls is not None:
                return cls
        except Exception:
            continue
    return None


def _load_evaluate_task() -> Any:
    for mod_name in ("benchmarks.waa_local.evaluators", "waa_local.evaluators", "evaluators"):
        try:
            mod = __import__(mod_name, fromlist=["evaluate_task"])
            fn = getattr(mod, "evaluate_task", None)
            if fn is not None:
                return fn
        except Exception:
            continue
    raise RuntimeError("Could not import evaluate_task from benchmarks.waa_local.evaluators")


def _reset_webapp(webapp: Any) -> None:
    if webapp is None:
        return
    for meth in ("reset", "reset_state", "clear"):
        fn = getattr(webapp, meth, None)
        if callable(fn):
            try:
                fn()
                return
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _fixture_waa02(ctx: TaskContext) -> None:
    (ctx.sandbox / "replace_src.txt").write_text("alpha beta alpha gamma alpha", encoding="utf-8")


def _fixture_waa04(ctx: TaskContext) -> None:
    rows = [["id", "item", "status", "amount"]]
    statuses = ["paid"] * 12 + ["pending"] * 4 + ["refunded"] * 4
    for i, st in enumerate(statuses, start=1):
        rows.append([str(i), f"item_{i:02d}", st, str((i * 7) % 100 + 10)])
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerows(rows)
    (ctx.sandbox / "sales.csv").write_text(buf.getvalue(), encoding="utf-8")


def _fixture_waa09(ctx: TaskContext) -> None:
    (ctx.sandbox / "config_target.py").write_text('VERSION = "1.0.0"\nMODE = "bench"\n', encoding="utf-8")


# ---------------------------------------------------------------------------
# Evaluators
# ---------------------------------------------------------------------------


_EVAL_FN = _load_evaluate_task()


def _eval_from_suite(ctx: TaskContext) -> Tuple[bool, str]:
    wstate = ctx.webapp.state if (ctx.webapp is not None and hasattr(ctx.webapp, "state")) else {}
    res = _EVAL_FN(ctx.task.task_id, ctx.sandbox, wstate, ctx.trace_meta)
    return bool(res.get("passed")), str(res.get("detail") or "")


def _load_tasks() -> Dict[str, TaskSpec]:
    json_path = BENCH_DIR / "tasks_waa_local.json"
    raw = json.loads(json_path.read_text(encoding="utf-8"))
    items = raw.get("tasks") if isinstance(raw, dict) else raw
    fixtures: Dict[str, Callable[["TaskContext"], None]] = {
        "WAA-02": _fixture_waa02,
        "WAA-04": _fixture_waa04,
        "WAA-09": _fixture_waa09,
    }
    tasks: Dict[str, TaskSpec] = {}
    for item in items or []:
        tid = str(item.get("id") or "").strip()
        if not tid:
            continue
        domain = str(item.get("domain") or "generic")
        app = str(item.get("app") or "")
        if "chrome" in app.lower() or domain == "browser":
            kind = "chrome"
        elif "code" in app.lower() or domain == "electron":
            kind = "vscode"
        elif domain == "skill_replay" or "cm_skill" in app.lower():
            kind = "skill_replay"
        else:
            kind = "generic"
        tasks[tid] = TaskSpec(
            task_id=tid,
            title=f"{tid} ({domain}: {app})",
            instruction=str(item.get("instruction") or ""),
            evaluator=_eval_from_suite,
            fixture=fixtures.get(tid),
            kind=kind,
        )
    return tasks


TASKS: Dict[str, TaskSpec] = _load_tasks()


# ---------------------------------------------------------------------------
# Sandbox / state setup
# ---------------------------------------------------------------------------


def _prepare_sandbox(task: TaskSpec) -> Tuple[Path, Path]:
    sandbox = Path(tempfile.mkdtemp(prefix=f"compmaster_waa_{task.task_id}_"))
    state_dir = sandbox / "_cu_state"
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "policy_profile.json").write_text(json.dumps({"mode": "turbo"}), encoding="utf-8")
    (sandbox / "downloads").mkdir(parents=True, exist_ok=True)
    if task.kind == "chrome":
        prof = sandbox / "chrome_profile" / "Default"
        prof.mkdir(parents=True, exist_ok=True)
        prefs = {
            "download": {
                "default_directory": str(sandbox / "downloads"),
                "prompt_for_download": False,
            },
            "profile": {"default_content_setting_values": {"automatic_downloads": 1}},
        }
        (prof / "Preferences").write_text(json.dumps(prefs), encoding="utf-8")
    if task.kind == "vscode":
        (sandbox / "vscode_profile").mkdir(parents=True, exist_ok=True)
    return sandbox, state_dir


def _chrome_args(sandbox: Path, url: str) -> List[str]:
    return [
        f"--user-data-dir={sandbox / 'chrome_profile'}",
        "--no-first-run",
        "--no-default-browser-check",
        "--new-window",
        "--window-size=1280,860",
        url,
    ]


def _vscode_args(sandbox: Path, file_path: Path) -> List[str]:
    return [
        f"--user-data-dir={sandbox / 'vscode_profile'}",
        "--new-window",
        str(file_path),
    ]


# ---------------------------------------------------------------------------
# Hybrid tool dispatch (real mcp/server.py)
# ---------------------------------------------------------------------------


class HybridDispatcher:
    def __init__(self, ctx: TaskContext) -> None:
        self.ctx = ctx
        self._server_mod: Any = None
        self._orig_ensure: Any = None
        self._orig_state_env: Optional[str] = None
        self._tier0: Any = None

    def __enter__(self) -> "HybridDispatcher":
        self._orig_state_env = os.environ.get("CM_STATE_DIR")
        os.environ["CM_STATE_DIR"] = str(self.ctx.state_dir)
        try:
            import cm_mcp.server as server_mod  # type: ignore
            self._server_mod = server_mod
            self._orig_ensure = getattr(server_mod, "_ensure_ready", None)
            state_dir = self.ctx.state_dir

            def _patched_ensure(auto_start: bool = True) -> Tuple[Path, Optional[Dict[str, Any]]]:
                os.environ["CM_STATE_DIR"] = str(state_dir)
                return (state_dir, None)

            server_mod._ensure_ready = _patched_ensure  # type: ignore[attr-defined]
        except Exception:
            self._server_mod = None
        try:
            from cm_mcp._cli import tier0 as tier0_mod  # type: ignore
            self._tier0 = tier0_mod
        except Exception:
            self._tier0 = None
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server_mod is not None and self._orig_ensure is not None:
            try:
                self._server_mod._ensure_ready = self._orig_ensure  # type: ignore[attr-defined]
            except Exception:
                pass
        if self._orig_state_env is None:
            os.environ.pop("CM_STATE_DIR", None)
        else:
            os.environ["CM_STATE_DIR"] = self._orig_state_env

    def _rpc(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if self._server_mod is None:
            return {"ok": False, "error": "mcp.server unavailable"}
        msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }
        try:
            resp = self._server_mod.handle_rpc_request(msg)
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if not isinstance(resp, dict):
            return {"ok": False, "error": "empty response"}
        if "error" in resp:
            return {"ok": False, "error": resp["error"]}
        result = resp.get("result") or {}
        content = result.get("content") or []
        texts: List[str] = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                texts.append(str(block.get("text") or ""))
        joined = "\n".join(texts)
        try:
            parsed = json.loads(joined) if joined.strip().startswith(("{", "[")) else None
        except Exception:
            parsed = None
        return {"ok": True, "text": joined, "parsed": parsed, "raw": result}

    def _tier0_call(self, action: str, path: str, content: str = "") -> Dict[str, Any]:
        if self._tier0 is None:
            return {"ok": False, "error": "tier0 unavailable"}
        state_dir = self.ctx.state_dir
        try:
            if action == "ls":
                return self._tier0.fs_list(path, state_dir=state_dir)
            if action == "read":
                return self._tier0.fs_read(path, state_dir=state_dir)
            if action == "csv_summary":
                return self._tier0.csv_summary(path, state_dir=state_dir)
            if action == "write":
                target = Path(path).resolve()
                sandbox = self.ctx.sandbox.resolve()
                if not (target == sandbox or target.is_relative_to(sandbox)):
                    return {"ok": False, "status": "DENIED", "error": "write outside sandbox"}
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                return {"ok": True, "status": "OK", "path": str(target), "bytes": len(content.encode("utf-8"))}
            return {"ok": False, "error": f"unknown tier0 action: {action}"}
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def dispatch(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if name == "cm_tier0":
            return self._tier0_call(
                str(args.get("action") or ""),
                str(args.get("path") or ""),
                str(args.get("content") or ""),
            )
        if name == "cm_launch":
            tgt = str(args.get("target") or "")
            extra = str(args.get("args") or "")
            if "calc" in tgt.lower():
                self.ctx.trace_meta["used_calc"] = True
            if (self.ctx.task.kind == "chrome" or "chrome" in tgt.lower() or tgt.startswith("http")) and Path(CHROME_EXE).is_file():
                url_arg = tgt if tgt.startswith("http") else ""
                combined_args = f"{extra} {url_arg}".strip()
                prof_args = " ".join(_chrome_args(self.ctx.sandbox, url_arg)).strip()
                if "--user-data-dir=" not in extra:
                    args = {**args, "target": CHROME_EXE, "args": f'--user-data-dir="{self.ctx.sandbox / "chrome_profile"}" --no-first-run --no-default-browser-check --new-window --window-size=1280,860 {combined_args}'.strip()}
                else:
                    args = {**args, "target": CHROME_EXE}
            elif (self.ctx.task.kind == "vscode" or tgt.lower() in ("code", "code.exe", "vscode")):
                code_exe = _find_code_exe()
                if code_exe is not None and "--user-data-dir=" not in extra:
                    args = {**args, "target": str(code_exe), "args": f'--user-data-dir="{self.ctx.sandbox / "vscode_profile"}" --new-window {extra}'.strip()}
        if name in STRUCTURED_TOOLS:
            return self._rpc(name, args)
        return {"ok": False, "error": f"unknown tool: {name}"}


# ---------------------------------------------------------------------------
# Baseline tool dispatch (CmEngine.exe)
# ---------------------------------------------------------------------------


class BaselineDispatcher:
    def __init__(self, ctx: TaskContext, cm_engine: Optional[Path]) -> None:
        self.ctx = ctx
        self.cm_engine = cm_engine
        self.last_shot: Optional[Dict[str, Any]] = None

    def _engine_json(self, subcmd: str, req_obj: Dict[str, Any]) -> Dict[str, Any]:
        if self.cm_engine is None:
            return {"ok": False, "error": "CmEngine.exe not found"}
        try:
            payload = json.dumps(req_obj, ensure_ascii=False)
            proc = _run([str(self.cm_engine), subcmd, "--request-json", payload], timeout=30.0)
            out = (proc.stdout or "").strip()
            try:
                parsed = json.loads(out) if out else None
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                return parsed
            return {"ok": proc.returncode == 0, "text": out, "parsed": parsed,
                    "stderr": (proc.stderr or "").strip()}
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _fg_hwnd_hex(self) -> str:
        try:
            import ctypes
            hwnd = int(ctypes.windll.user32.GetForegroundWindow())
            return f"0x{hwnd:08X}" if hwnd else ""
        except Exception:
            return ""

    def dispatch(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if name == "take_screenshot":
            try:
                shot = capture_screen_png()
                self.last_shot = shot
                return {"ok": True, "img_w": shot["img_w"], "img_h": shot["img_h"],
                        "real_w": shot["real_w"], "real_h": shot["real_h"]}
            except Exception as exc:
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if name == "launch_app":
            target = str(args.get("target") or "")
            extra = str(args.get("args") or "")
            base_low = Path(target.strip('"\'')).name.lower()
            if base_low in {"powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe", "python", "python.exe", "wscript", "cscript"}:
                return {"ok": False, "error": "CLI/shell interpreters are not allowed in baseline_vision; launch GUI apps only."}
            if "calc" in target.lower():
                self.ctx.trace_meta["used_calc"] = True
            if (self.ctx.task.kind == "chrome" or "chrome" in target.lower() or target.startswith("http")) and Path(CHROME_EXE).is_file():
                url_arg = target if target.startswith("http") else ""
                combined = f"{extra} {url_arg}".strip()
                target = CHROME_EXE
                if "--user-data-dir=" not in extra:
                    extra = f'--user-data-dir="{self.ctx.sandbox / "chrome_profile"}" --no-first-run --no-default-browser-check --new-window --window-size=1280,860 {combined}'.strip()
            elif self.ctx.task.kind == "vscode" or target.lower() in ("code", "code.exe", "vscode"):
                code_exe = _find_code_exe()
                if code_exe is not None:
                    target = str(code_exe)
                    if "--user-data-dir=" not in extra:
                        extra = f'--user-data-dir="{self.ctx.sandbox / "vscode_profile"}" --new-window {extra}'.strip()
            return self._engine_json("launch", {
                "target": target,
                "args": extra or None,
                "stateDir": str(self.ctx.state_dir),
                "approved": True,
            })
        if name == "mouse_click":
            x = int(args.get("x") or 0)
            y = int(args.get("y") or 0)
            button = str(args.get("button") or "left")
            dbl = bool(args.get("double_click"))
            action = "double_click" if dbl else ("right_click" if button == "right" else
                                                 "middle_click" if button == "middle" else "click")
            return self._engine_json("mouse-act", {
                "action": action,
                "x": x,
                "y": y,
                "stateDir": str(self.ctx.state_dir),
                "approved": True,
            })
        if name == "mouse_drag":
            return self._engine_json("mouse-act", {
                "action": "drag",
                "x": int(args.get("x") or 0),
                "y": int(args.get("y") or 0),
                "endX": int(args.get("end_x") or 0),
                "endY": int(args.get("end_y") or 0),
                "steps": 12,
                "stateDir": str(self.ctx.state_dir),
                "approved": True,
            })
        if name == "type_text":
            return self._engine_json("key-act", {
                "hwnd": self._fg_hwnd_hex(),
                "expectedPid": 0,
                "mode": "type_text",
                "keysOrText": str(args.get("text") or ""),
                "allowGlobal": True,
                "stateDir": str(self.ctx.state_dir),
                "approved": True,
            })
        if name == "press_hotkey":
            return self._engine_json("key-act", {
                "hwnd": self._fg_hwnd_hex(),
                "expectedPid": 0,
                "mode": "hotkey",
                "keysOrText": str(args.get("keys") or ""),
                "allowGlobal": True,
                "stateDir": str(self.ctx.state_dir),
                "approved": True,
            })
        if name == "wait_seconds":
            secs = float(args.get("seconds") or 1.0)
            time.sleep(max(0.0, min(5.0, secs)))
            return {"ok": True, "waited": secs}
        return {"ok": False, "error": f"unknown tool: {name}"}


# ---------------------------------------------------------------------------
# Skill replay (WAA-11)
# ---------------------------------------------------------------------------


def _run_skill_replay(ctx: TaskContext, cm_engine: Optional[Path] = None) -> Dict[str, Any]:
    """Compile a 3-step UI workflow with HMAC signing and replay it 5 times (<100ms/step, 0 LLM tokens)."""
    stats: Dict[str, Any] = {"iterations": 0, "meanMs": 0.0, "p95Ms": 0.0, "tokens": 0}
    if cm_engine is None or not cm_engine.is_file():
        ctx.trace_meta["skill_replay_passed"] = False
        ctx.trace_meta["skill_replay_stats"] = {"error": "CmEngine.exe missing"}
        return ctx.trace_meta["skill_replay_stats"]

    daemon_proc: Optional[subprocess.Popen] = None
    win_proc: Optional[subprocess.Popen] = None
    try:
        from cm_mcp._cli import cm as cm_mod  # type: ignore
        from cm_mcp._cli.audit_worm import WormAuditLog  # type: ignore
        from cm_mcp._daemon.skill_compiler import (  # type: ignore
            SkillStore,
            compile_skill_from_traces,
            run_compiled_skill,
        )

        daemon_proc = subprocess.Popen(
            [str(cm_engine), "daemon", "--state-dir", str(ctx.state_dir)],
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
                "targetWindow": {"source": "desktop", "processName": "CmEngine", "title": "CuTransferWorkflowApp", "origin": ""},
                "steps": [
                    {
                        "stepIndex": 0,
                        "source": "uia",
                        "action": "set_value",
                        "val": recip,
                        "policyLevel": "L1",
                        "locator": {"automationId": "RecipientInput", "controlType": "Edit", "name": "Recipient", "className": "TextBox", "relX": 0.22, "relY": 0.12},
                        "postValue": recip,
                        "postTextChanges": [],
                    },
                    {
                        "stepIndex": 1,
                        "source": "uia",
                        "action": "set_value",
                        "val": amt,
                        "policyLevel": "L1",
                        "locator": {"automationId": "AmountInput", "controlType": "Edit", "name": "Amount", "className": "TextBox", "relX": 0.14, "relY": 0.21},
                        "postValue": amt,
                        "postTextChanges": [],
                    },
                    {
                        "stepIndex": 2,
                        "source": "uia",
                        "action": "invoke",
                        "val": None,
                        "policyLevel": "L1",
                        "locator": {"automationId": "SaveDraftBtn", "controlType": "Button", "name": "Save Draft", "className": "Button", "relX": 0.12, "relY": 0.45},
                        "postValue": None,
                        "postTextChanges": [
                            {"automationId": "StatusBanner", "controlType": "Text", "name": f"Draft saved for {recip}", "valuePreview": ""}
                        ],
                    },
                ],
            }

        compiled = compile_skill_from_traces(
            "waa11_save_draft",
            [_make_trace("tr_1", "Alice", "100"), _make_trace("tr_2", "Bob", "250")],
        )
        store = SkillStore(ctx.state_dir)
        store.save(compiled)
        audit = WormAuditLog(ctx.state_dir)

        latencies: List[float] = []
        ok_all = True
        for i in range(5):
            t0 = time.perf_counter()
            res = run_compiled_skill(
                state_dir=ctx.state_dir,
                skill_id="waa11_save_draft",
                args=[f"User{i}", str(100 + i)],
                hwnd=hwnd,
                ipc_caller=cm_mod._try_ipc,
                engine_caller=cm_mod._run_engine,
                audit=audit,
            )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            latencies.append(dt_ms)
            if not (isinstance(res, dict) and res.get("ok")):
                ok_all = False

        latencies.sort()
        mean_ms = sum(latencies) / len(latencies) if latencies else 0.0
        p95_ms = latencies[min(len(latencies) - 1, int(round(0.95 * (len(latencies) - 1))))] if latencies else 0.0
        stats.update({
            "iterations": len(latencies),
            "meanMs": round(mean_ms, 2),
            "p95Ms": round(p95_ms, 2),
            "perStepMeanMs": round(mean_ms / 3.0, 2),
            "tokens": 0,
        })
        passed = ok_all and (mean_ms / 3.0) < 100.0
        ctx.trace_meta["skill_replay_passed"] = bool(passed)
        ctx.trace_meta["skill_replay_stats"] = stats
    except Exception as exc:
        ctx.trace_meta["skill_replay_passed"] = False
        ctx.trace_meta["skill_replay_stats"] = {"error": f"{type(exc).__name__}: {exc}"}
    finally:
        for p in (win_proc, daemon_proc):
            if p is not None:
                try:
                    p.terminate()
                    p.wait(timeout=3.0)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass
    return ctx.trace_meta.get("skill_replay_stats", stats)


# ---------------------------------------------------------------------------
# Agent loop
# ---------------------------------------------------------------------------


@dataclass
class EpisodeResult:
    task_id: str
    condition: str
    passed: bool
    reason: str
    steps: int
    wall_time_ms: float
    usage: Dict[str, int]
    tier_counts: Dict[str, int]
    tool_calls: int
    structured_calls: int
    raw_calls: int
    trace: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None


def _format_instruction(task: TaskSpec, ctx: TaskContext) -> str:
    return (
        task.instruction
        .replace("{sandbox}", str(ctx.sandbox))
        .replace("{base_url}", str(ctx.base_url or ""))
        .replace("{downloads}", str(ctx.downloads_dir))
    )


def _system_prompt(condition: str, task: TaskSpec, ctx: TaskContext) -> str:
    instr = _format_instruction(task, ctx)
    base = (
        "You are an autonomous Windows desktop agent. Complete the task using the provided tools. "
        "When done, call finish_task with a short answer.\n"
        f"Task: {task.title}\n{instr}\n"
        f"Sandbox directory: {ctx.sandbox}\n"
    )
    if condition == "baseline_vision":
        base += (
            "You only have full-screen screenshots and physical pixel mouse/keyboard. "
            "Screenshots may be downscaled; coordinates you provide are in the screenshot's pixel space "
            "and will be mapped back to real screen pixels automatically."
        )
    else:
        base += (
            "Prefer structured tools (cm_state, cm_act, cm_tier0, cm_batch, cm_skill) over raw coordinate clicks. "
            "Use cm_tier0 for filesystem operations inside the sandbox. "
            "For Chrome/desktop windows, use app=... with scope='content' and interactive_only=true (do not pass browser=true). "
            "Pass return_state=true on cm_launch/cm_act/cm_key/cm_batch to combine act+observe in one step; "
            "cm_launch already returns the opened window snapshot and BLOCKED_MODAL auto-switches to the modal dialog snapshot. "
            "For HTML <select> dropdowns use expand then select. For Save As dialogs, use cm_act(ref, 'set_value', val=path, submit=True)."
        )
    return base


def _tool_result_message(tool_call_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    text = json.dumps(payload, ensure_ascii=False, default=str)
    if len(text) > 12000:
        text = text[:12000] + "...[truncated]"
    return {"role": "tool", "tool_call_id": tool_call_id, "content": text}


def _append_screenshot_message(messages: List[Dict[str, Any]], shot: Dict[str, Any]) -> None:
    messages.append({
        "role": "user",
        "content": [
            {"type": "text", "text": f"Screen screenshot ({shot['img_w']}x{shot['img_h']} pixels):"},
            {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{shot['b64']}"}},
        ],
    })
    prune_screenshots(messages)


def run_episode(
    condition: str,
    task: TaskSpec,
    ctx: TaskContext,
    client: DeepSeekClient,
    max_steps: int,
    cm_engine: Optional[Path],
) -> EpisodeResult:
    t0 = time.perf_counter()
    usage_before = dict(client.usage)
    tier_counts: Dict[str, int] = {}
    tool_calls = 0
    structured_calls = 0
    raw_calls = 0
    steps = 0
    error: Optional[str] = None
    passed = False
    reason = ""

    instr = _format_instruction(task, ctx)
    messages: List[Dict[str, Any]] = [
        {"role": "system", "content": _system_prompt(condition, task, ctx)},
        {"role": "user", "content": instr},
    ]

    if condition == "baseline_vision":
        tools = BASELINE_TOOLS
        dispatcher: Any = BaselineDispatcher(ctx, cm_engine)
        try:
            shot = capture_screen_png()
            dispatcher.last_shot = shot
            _append_screenshot_message(messages, shot)
        except Exception as exc:
            error = f"initial screenshot failed: {exc}"
    else:
        tools = HYBRID_TOOLS
        dispatcher = HybridDispatcher(ctx)

    finished = False
    final_answer = ""
    trace: List[Dict[str, Any]] = []

    try:
        if condition == "compmaster_hybrid":
            dispatcher.__enter__()

        while steps < max_steps and not finished:
            steps += 1
            try:
                resp = client.chat(messages, tools)
            except Exception as exc:
                error = f"api error: {exc}"
                break
            choices = resp.get("choices") or []
            if not choices:
                error = "no choices in response"
                break
            msg = choices[0].get("message") or {}
            assistant_msg: Dict[str, Any] = {"role": "assistant", "content": msg.get("content") or ""}
            if msg.get("reasoning_content"):
                assistant_msg["reasoning_content"] = msg["reasoning_content"]
            tcs = msg.get("tool_calls") or []
            if tcs:
                assistant_msg["tool_calls"] = tcs
            messages.append(assistant_msg)

            if not tcs:
                # Model produced plain text; treat as final answer.
                final_answer = str(msg.get("content") or "")
                finished = True
                break

            for tc in tcs:
                tool_calls += 1
                fn = tc.get("function") or {}
                name = str(fn.get("name") or "")
                raw_args = fn.get("arguments") or "{}"
                try:
                    args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                except Exception:
                    args = {}
                tier_counts[name] = tier_counts.get(name, 0) + 1
                if name in STRUCTURED_TOOLS:
                    structured_calls += 1
                elif name in RAW_TOOLS:
                    raw_calls += 1

                if name == "finish_task":
                    final_answer = str(args.get("answer") or "")
                    ctx.trace_meta["final_answer"] = final_answer
                    finished = True
                    messages.append(_tool_result_message(tc.get("id") or "", {"ok": True, "finished": True}))
                    break

                # Map baseline coordinates back to real screen pixels BEFORE single dispatch.
                dispatch_args = args
                if condition == "baseline_vision" and name in ("mouse_click", "mouse_drag"):
                    shot = getattr(dispatcher, "last_shot", None)
                    if shot:
                        sx, sy = shot["scale_x"], shot["scale_y"]
                        if name == "mouse_click":
                            dispatch_args = {
                                **args,
                                "x": round(int(args.get("x") or 0) * sx),
                                "y": round(int(args.get("y") or 0) * sy),
                            }
                        else:
                            dispatch_args = {
                                **args,
                                "x": round(int(args.get("x") or 0) * sx),
                                "y": round(int(args.get("y") or 0) * sy),
                                "end_x": round(int(args.get("end_x") or 0) * sx),
                                "end_y": round(int(args.get("end_y") or 0) * sy),
                            }

                try:
                    result = dispatcher.dispatch(name, dispatch_args)
                except Exception as exc:
                    result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

                res_ok = bool(result.get("ok")) if isinstance(result, dict) else True
                res_err = (result.get("error") or result.get("status") or "") if isinstance(result, dict) else ""
                if not res_err and isinstance(result, dict) and isinstance(result.get("text"), str):
                    res_err = result["text"][:120]
                trace.append({"step": steps, "tool": name, "args": dispatch_args, "ok": res_ok, "note": str(res_err)[:160]})

                messages.append(_tool_result_message(tc.get("id") or "", result))

                if condition == "baseline_vision" and name == "take_screenshot":
                    shot = getattr(dispatcher, "last_shot", None)
                    if shot:
                        _append_screenshot_message(messages, shot)
                elif condition == "compmaster_hybrid" and name == "cm_crop" and isinstance(result, dict):
                    parsed_crop = result.get("parsed") if isinstance(result.get("parsed"), dict) else None
                    img_path_str = (parsed_crop or {}).get("imagePath")
                    if img_path_str and Path(img_path_str).is_file():
                        try:
                            b64_crop = base64.b64encode(Path(img_path_str).read_bytes()).decode("ascii")
                            messages.append({
                                "role": "user",
                                "content": [
                                    {"type": "text", "text": f"ROI crop ({Path(img_path_str).name}):"},
                                    {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b64_crop}"}},
                                ],
                            })
                            prune_screenshots(messages)
                        except Exception:
                            pass

            if finished:
                break

        if not finished:
            ctx.trace_meta["final_answer"] = final_answer
            if steps >= max_steps:
                reason = "max_steps reached"

        try:
            ok, why = task.evaluator(ctx)
            passed = bool(ok)
            reason = why if not reason else f"{reason}; {why}"
        except Exception as exc:
            passed = False
            reason = f"evaluator error: {exc}"

    finally:
        if condition == "compmaster_hybrid":
            try:
                dispatcher.__exit__(None, None, None)
            except Exception:
                pass

    wall_ms = (time.perf_counter() - t0) * 1000.0
    usage_delta = {k: client.usage[k] - usage_before.get(k, 0) for k in client.usage}

    return EpisodeResult(
        task_id=task.task_id,
        condition=condition,
        passed=passed,
        reason=reason or final_answer,
        steps=steps,
        wall_time_ms=wall_ms,
        usage=usage_delta,
        tier_counts=tier_counts,
        tool_calls=tool_calls,
        structured_calls=structured_calls,
        raw_calls=raw_calls,
        trace=trace,
        error=error,
    )


# ---------------------------------------------------------------------------
# Task execution wrapper (sandbox lifecycle)
# ---------------------------------------------------------------------------


def execute_task(
    task: TaskSpec,
    condition: str,
    client: DeepSeekClient,
    max_steps: int,
    cm_engine: Optional[Path],
    webapp: Any,
    base_url: str = "",
    dry_run: bool = False,
) -> EpisodeResult:
    sandbox, state_dir = _prepare_sandbox(task)
    ctx = TaskContext(task=task, sandbox=sandbox, state_dir=state_dir, webapp=webapp, base_url=base_url)
    orig_state_env = os.environ.get("CM_STATE_DIR")
    os.environ["CM_STATE_DIR"] = str(state_dir)
    before_pids: set[int] = set()
    try:
        if task.fixture is not None:
            task.fixture(ctx)
        _reset_webapp(webapp)
        before_wins = _list_windows_full(cm_engine)
        ctx.before_hwnds = [str(w.get("hwnd") or "") for w in before_wins if w.get("hwnd")]
        before_pids = {int(w.get("pid") or 0) for w in before_wins if w.get("pid")}

        if dry_run:
            ok, why = task.evaluator(ctx)
            return EpisodeResult(
                task_id=task.task_id, condition=condition, passed=bool(ok), reason=why,
                steps=0, wall_time_ms=0.0,
                usage={"prompt_tokens": 0, "completion_tokens": 0, "reasoning_tokens": 0,
                       "cached_tokens": 0, "total_tokens": 0},
                tier_counts={}, tool_calls=0, structured_calls=0, raw_calls=0,
            )

        if task.kind == "skill_replay" and condition == "compmaster_hybrid":
            t0 = time.perf_counter()
            stats = _run_skill_replay(ctx, cm_engine=cm_engine)
            wall_ms = (time.perf_counter() - t0) * 1000.0
            ok, why = task.evaluator(ctx)
            return EpisodeResult(
                task_id=task.task_id,
                condition=condition,
                passed=bool(ok),
                reason=f"{why} | stats={stats}",
                steps=1,
                wall_time_ms=wall_ms,
                usage={"prompt_tokens": 0, "completion_tokens": 0, "reasoning_tokens": 0,
                       "cached_tokens": 0, "total_tokens": 0},
                tier_counts={"cm_skill": 5},
                tool_calls=5,
                structured_calls=5,
                raw_calls=0,
            )

        return run_episode(condition, task, ctx, client, max_steps, cm_engine)
    except Exception as exc:
        return EpisodeResult(
            task_id=task.task_id, condition=condition, passed=False,
            reason=f"exception: {exc}", steps=0, wall_time_ms=0.0,
            usage={"prompt_tokens": 0, "completion_tokens": 0, "reasoning_tokens": 0,
                   "cached_tokens": 0, "total_tokens": 0},
            tier_counts={}, tool_calls=0, structured_calls=0, raw_calls=0,
            error=traceback.format_exc(limit=3),
        )
    finally:
        try:
            after = _list_windows_full(cm_engine)
            before_set = set(ctx.before_hwnds)
            new_wins = [w for w in after if str(w.get("hwnd") or "") not in before_set]
            for w in new_wins:
                _close_hwnd(str(w.get("hwnd") or ""))
            if new_wins:
                time.sleep(0.5)
                still = _list_windows_full(cm_engine)
                killable = {"notepad.exe", "mspaint.exe", "calculatorapp.exe", "applicationframehost.exe", "chrome.exe", "code.exe"}
                killed_pids: set[int] = set()
                for w in still:
                    h = str(w.get("hwnd") or "")
                    pid = int(w.get("pid") or 0)
                    pname = str(w.get("processName") or "").lower()
                    if h not in before_set and pid > 0 and pid not in before_pids and pid not in killed_pids and pname in killable:
                        killed_pids.add(pid)
                        _run(["taskkill", "/PID", str(pid), "/T", "/F"], timeout=10.0)
        except Exception:
            pass
        _terminate_spawned(ctx.spawned)
        if orig_state_env is None:
            os.environ.pop("CM_STATE_DIR", None)
        else:
            os.environ["CM_STATE_DIR"] = orig_state_env
        try:
            shutil.rmtree(sandbox, ignore_errors=True)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def _aggregate(condition: str, results: List[EpisodeResult]) -> Dict[str, Any]:
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    steps_sum = sum(r.steps for r in results)
    wall_sum = sum(r.wall_time_ms for r in results)
    usage = {"prompt_tokens": 0, "completion_tokens": 0, "reasoning_tokens": 0,
             "cached_tokens": 0, "total_tokens": 0}
    tier_counts: Dict[str, int] = {}
    total_tool_calls = 0
    total_structured = 0
    for r in results:
        for k in usage:
            usage[k] += int(r.usage.get(k, 0))
        for k, v in r.tier_counts.items():
            tier_counts[k] = tier_counts.get(k, 0) + v
        total_tool_calls += r.tool_calls
        total_structured += r.structured_calls
    tir = (total_structured / total_tool_calls) if total_tool_calls else 0.0
    return {
        "condition": condition,
        "success_rate": (passed / total) if total else 0.0,
        "passed_count": passed,
        "total_tasks": total,
        "avg_completion_steps": (steps_sum / total) if total else 0.0,
        "avg_wall_time_ms": (wall_sum / total) if total else 0.0,
        "total_prompt_tokens": usage["prompt_tokens"],
        "total_completion_tokens": usage["completion_tokens"],
        "total_reasoning_tokens": usage["reasoning_tokens"],
        "total_cached_tokens": usage["cached_tokens"],
        "total_tokens": usage["total_tokens"],
        "tier_counts": tier_counts,
        "tool_invocation_rate": tir,
    }


def _compare(agg: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    a = agg.get("baseline_vision")
    b = agg.get("compmaster_hybrid")
    if not a or not b:
        return {}
    def _pct_save(base: float, new: float) -> float:
        if base <= 0:
            return 0.0
        return round((base - new) / base * 100.0, 2)
    speedup = (a["avg_wall_time_ms"] / b["avg_wall_time_ms"]) if b["avg_wall_time_ms"] > 0 else 0.0
    return {
        "token_savings_pct": _pct_save(a["total_tokens"], b["total_tokens"]),
        "prompt_token_savings_pct": _pct_save(a["total_prompt_tokens"], b["total_prompt_tokens"]),
        "speedup_wall_time": round(speedup, 3),
        "success_rate_delta": round(b["success_rate"] - a["success_rate"], 4),
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def run_waa_local_benchmark(
    model: str = DEFAULT_MODEL,
    conditions: Sequence[str] = ("baseline_vision", "compmaster_hybrid"),
    task_ids: Optional[Sequence[str]] = None,
    max_steps: int = 12,
    dry_run: bool = False,
    out_path: Optional[str] = None,
    thinking_disabled: bool = False,
) -> Dict[str, Any]:
    if task_ids:
        selected = [TASKS[t] for t in task_ids if t in TASKS]
        missing = [t for t in task_ids if t not in TASKS]
        if missing:
            raise ValueError(f"unknown task ids: {missing}")
    else:
        selected = list(TASKS.values())

    conditions = tuple(conditions)
    for c in conditions:
        if c not in ("baseline_vision", "compmaster_hybrid"):
            raise ValueError(f"unknown condition: {c}")

    cm_engine = _find_cu_engine()
    webapp_cls = _load_webapp()
    webapp = None
    base_url = ""
    if webapp_cls is not None:
        try:
            webapp = webapp_cls()
            if not dry_run and hasattr(webapp, "start"):
                base_url = str(webapp.start() or "")
        except Exception:
            webapp = None
            base_url = ""

    client = DeepSeekClient(model=model, thinking_disabled=thinking_disabled)

    per_task: List[Dict[str, Any]] = []
    by_condition: Dict[str, List[EpisodeResult]] = {c: [] for c in conditions}

    try:
        for task in selected:
            for cond in conditions:
                res = execute_task(task, cond, client, max_steps, cm_engine, webapp, base_url=base_url, dry_run=dry_run)
                by_condition[cond].append(res)
                per_task.append({
                    "task_id": res.task_id,
                    "domain": task.title,
                    "condition": res.condition,
                    "passed": res.passed,
                    "reason": res.reason,
                    "steps": res.steps,
                    "wall_time_ms": round(res.wall_time_ms, 2),
                    "usage": res.usage,
                    "tier_counts": res.tier_counts,
                    "tool_calls": res.tool_calls,
                    "structured_calls": res.structured_calls,
                    "raw_calls": res.raw_calls,
                    "trace": res.trace,
                    "error": res.error,
                })
    finally:
        if webapp is not None and hasattr(webapp, "stop"):
            try:
                webapp.stop()
            except Exception:
                pass

    aggregates = {c: _aggregate(c, by_condition[c]) for c in conditions}
    comparison = _compare(aggregates)

    report = {
        "model": model,
        "dry_run": bool(dry_run),
        "thinking_disabled": bool(thinking_disabled),
        "max_steps": max_steps,
        "conditions": list(conditions),
        "tasks": [t.task_id for t in selected],
        "aggregates": aggregates,
        "comparison": comparison,
        "results": per_task,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }

    target = Path(out_path) if out_path else DEFAULT_OUT
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2), encoding="utf-8")
    except Exception:
        pass

    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Live Multimodal A/B Benchmark Runner (WAA local)")
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--conditions", default="baseline_vision,compmaster_hybrid")
    p.add_argument("--tasks", default="")
    p.add_argument("--max-steps", type=int, default=12)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--out", default=str(DEFAULT_OUT))
    p.add_argument("--thinking-disabled", action="store_true")
    return p.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_args(argv)
    conditions = tuple(c.strip() for c in args.conditions.split(",") if c.strip())
    task_ids = [t.strip() for t in args.tasks.split(",") if t.strip()] or None
    try:
        report = run_waa_local_benchmark(
            model=args.model,
            conditions=conditions,
            task_ids=task_ids,
            max_steps=args.max_steps,
            dry_run=args.dry_run,
            out_path=args.out,
            thinking_disabled=args.thinking_disabled,
        )
    except Exception as exc:
        print(f"benchmark failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "aggregates": report["aggregates"],
        "comparison": report["comparison"],
        "out": args.out,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
