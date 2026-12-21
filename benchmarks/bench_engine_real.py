#!/usr/bin/env python3
"""benchmarks/bench_engine_real.py

Real-engine benchmark for CmEngine.exe:
  Section A - Synthetic UIA scalability (bench-phase0 at multiple node scales)
  Section B - Real Windows app UIA snapshot & screenshot token comparison

Pure Python 3.12 stdlib only.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
for _p in (str(ROOT_DIR / "cli"), str(ROOT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cli import cm  # noqa: E402
import token_telemetry  # noqa: E402
from token_telemetry import estimate_text_tokens, estimate_image_tokens  # noqa: E402

ENGINE_EXE = ROOT_DIR / "engine" / "CmEngine" / "bin" / "Release" / "net9.0-windows" / "CmEngine.exe"

CHROME_EXE = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
VSCODE_EXE = Path(r"C:\Users\ADMIN\AppData\Local\Programs\Microsoft VS Code\Code.exe")

PNG_SIG = b"\x89PNG\r\n\x1a\n"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _run_engine(args: List[str], timeout: float = 120.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(ENGINE_EXE)] + args,
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def _run_engine_json(args: List[str], timeout: float = 120.0) -> Any:
    proc = _run_engine(args, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"engine {' '.join(args)} failed (code {proc.returncode}): {proc.stderr.strip()[:500]}"
        )
    out = (proc.stdout or "").strip()
    if not out:
        raise RuntimeError(f"engine {' '.join(args)} produced empty stdout")
    return json.loads(out)


def _parse_png_ihdr(path: Path) -> Tuple[int, int]:
    """Parse PNG IHDR width/height using pure stdlib."""
    data = path.read_bytes()
    if len(data) < 24 or data[:8] != PNG_SIG:
        raise ValueError(f"not a valid PNG: {path}")
    if data[12:16] != b"IHDR":
        raise ValueError(f"missing IHDR chunk: {path}")
    width, height = struct.unpack(">II", data[16:24])
    return int(width), int(height)


def _percentile(values: List[float], pct: float) -> float:
    """Linear-interpolation percentile (pct in [0,100])."""
    if not values:
        return 0.0
    if len(values) == 1:
        return float(values[0])
    ordered = sorted(float(v) for v in values)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = int(rank)
    hi = min(lo + 1, len(ordered) - 1)
    frac = rank - lo
    return ordered[lo] + (ordered[hi] - ordered[lo]) * frac


def _list_windows() -> List[Dict[str, Any]]:
    try:
        data = _run_engine_json(["list-windows"], timeout=30.0)
    except Exception:
        return []
    if isinstance(data, dict):
        for key in ("windows", "items", "results"):
            if isinstance(data.get(key), list):
                return [w for w in data[key] if isinstance(w, dict)]
        return []
    if isinstance(data, list):
        return [w for w in data if isinstance(w, dict)]
    return []


def _hwnd_str(w: Dict[str, Any]) -> Optional[str]:
    for key in ("hwnd", "handle", "HWND"):
        v = w.get(key)
        if v is None:
            continue
        if isinstance(v, int):
            return f"0x{v:08X}"
        s = str(v).strip()
        if not s:
            continue
        if s.lower().startswith("0x"):
            s = s[2:]
        return f"0x{s.upper()}"
    return None


def _win_field(w: Dict[str, Any], *names: str) -> str:
    for n in names:
        v = w.get(n)
        if v is not None:
            return str(v)
    return ""


def _post_close(hwnd_hex: str) -> None:
    try:
        hwnd_int = int(hwnd_hex, 0)
    except Exception:
        return
    try:
        ctypes.windll.user32.PostMessageW(hwnd_int, 0x0010, 0, 0)
    except Exception:
        pass


def _terminate_proc(proc: Optional[subprocess.Popen]) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
    except Exception:
        pass


def _start_temp_daemon(tmp_dir: Path) -> subprocess.Popen:
    """Start one CmEngine daemon bound to the isolated temp state dir."""
    tmp_path = Path(tmp_dir)
    tmp_path.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [str(ENGINE_EXE), "daemon", "--state-dir", str(tmp_path)],
        cwd=str(ROOT_DIR),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        ready_line = proc.stdout.readline() if proc.stdout else ""
        ready_line = (ready_line or "").strip()
        info: Any = {}
        if ready_line:
            try:
                info = json.loads(ready_line)
            except Exception:
                info = {}
        if not isinstance(info, dict) or info.get("status") != "DAEMON_READY":
            raise RuntimeError(
                f"CmEngine daemon failed to start: {ready_line[:500] or f'exit {proc.poll()}'}"
            )
        return proc
    except Exception:
        _terminate_proc(proc)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream:
                try:
                    stream.close()
                except Exception:
                    pass
        raise


def _stop_temp_daemon(proc: Optional[subprocess.Popen], tmp_dir: Path) -> None:
    """Stop the temp daemon cleanly: IPC shutdown first, terminate if still alive."""
    if proc is None:
        return
    try:
        if proc.poll() is None:
            shutdown_ok = False
            try:
                resp = cm._try_ipc(Path(tmp_dir), "shutdown", {}, timeout_s=2.0)
                shutdown_ok = isinstance(resp, dict) and bool(resp.get("ok"))
            except Exception:
                pass
            if shutdown_ok:
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass
    except Exception:
        pass
    finally:
        try:
            close_pipe = getattr(cu, "_close_cached_pipe", None)
            if callable(close_pipe):
                close_pipe()
        except Exception:
            pass
        _terminate_proc(proc)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream:
                try:
                    stream.close()
                except Exception:
                    pass


def _empty_daemon_metrics(error: str = "") -> Dict[str, Any]:
    return {
        "daemonIpcP50Ms": 0.0,
        "daemonIpcP95Ms": 0.0,
        "daemonIpcMeanMs": 0.0,
        "daemonEngineScanP50Ms": 0.0,
        "daemonIpcMeasured": False,
        "daemonIpcSampleCount": 0,
        "daemonIpcError": error,
    }


def _measure_daemon_ipc(hwnd: str, tmp_dir: Path, iters: int) -> Dict[str, Any]:
    """Measure warm in-daemon snapshot IPC latency with CM_IPC_PERSISTENT=1."""
    out = _empty_daemon_metrics()
    prev_persistent = os.environ.get("CM_IPC_PERSISTENT")
    os.environ["CM_IPC_PERSISTENT"] = "1"
    try:
        # One warm-up call (excluded from reported latency) primes the persistent pipe.
        try:
            warm_resp = cm._try_ipc(tmp_dir, "snapshot", {"hwnd": hwnd, "cached": True})
        except Exception as e:
            out["daemonIpcError"] = f"warmup failed: {e}"
            return out
        if not isinstance(warm_resp, dict) or not warm_resp.get("ok"):
            detail = str(warm_resp.get("error") or "") if isinstance(warm_resp, dict) else ""
            out["daemonIpcError"] = f"warmup failed: {detail or 'no IPC response'}"
            return out

        ipc_times: List[float] = []
        scan_times: List[float] = []
        errors = 0
        last_err = ""
        for _ in range(max(1, int(iters))):
            t0 = time.perf_counter()
            try:
                resp = cm._try_ipc(tmp_dir, "snapshot", {"hwnd": hwnd, "cached": True})
            except Exception as e:
                resp = None
                last_err = str(e)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if not isinstance(resp, dict) or not resp.get("ok"):
                errors += 1
                if isinstance(resp, dict) and resp.get("error"):
                    last_err = str(resp.get("error"))
                elif not last_err:
                    last_err = "no IPC response"
                continue
            snap: Any = {}
            raw_json = resp.get("resultJson")
            if isinstance(raw_json, str) and raw_json.strip():
                try:
                    snap = json.loads(raw_json)
                except Exception as e:
                    errors += 1
                    last_err = f"invalid resultJson: {e}"
                    continue
            ipc_times.append(elapsed_ms)
            if isinstance(snap, dict):
                scan_val = snap.get("scanMs")
                if isinstance(scan_val, (int, float)) and not isinstance(scan_val, bool):
                    scan_times.append(float(scan_val))

        if ipc_times:
            out["daemonIpcP50Ms"] = round(_percentile(ipc_times, 50.0), 3)
            out["daemonIpcP95Ms"] = round(_percentile(ipc_times, 95.0), 3)
            out["daemonIpcMeanMs"] = round(sum(ipc_times) / len(ipc_times), 3)
            out["daemonIpcSampleCount"] = len(ipc_times)
            out["daemonIpcMeasured"] = True
            if scan_times:
                out["daemonEngineScanP50Ms"] = round(_percentile(scan_times, 50.0), 3)
            if errors:
                out["daemonIpcError"] = f"{errors} snapshot IPC call(s) failed: {last_err}".strip()
        else:
            out["daemonIpcError"] = f"all snapshot IPC calls failed: {last_err}".strip()
        return out
    finally:
        if prev_persistent is None:
            os.environ.pop("CM_IPC_PERSISTENT", None)
        else:
            os.environ["CM_IPC_PERSISTENT"] = prev_persistent


def _capture_fullscreen_png(out_path: Path) -> Tuple[int, int, int]:
    """Capture primary screen to PNG via PowerShell/.NET. Returns (w, h, bytes)."""
    ps_script = (
        "Add-Type -AssemblyName System.Windows.Forms;"
        "Add-Type -AssemblyName System.Drawing;"
        "$b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds;"
        "$bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height;"
        "$g=[System.Drawing.Graphics]::FromImage($bmp);"
        "$g.CopyFromScreen($b.Location,[System.Drawing.Point]::Empty,$b.Size);"
        f"$bmp.Save('{str(out_path).replace(chr(39), chr(39) + chr(39))}',[System.Drawing.Imaging.ImageFormat]::Png);"
        "$g.Dispose();$bmp.Dispose();"
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if not out_path.exists():
        raise RuntimeError("fullscreen capture failed (no PNG produced)")
    w, h = _parse_png_ihdr(out_path)
    return w, h, out_path.stat().st_size


def _wait_for_new_window(
    before_hwnds: set,
    matcher,
    timeout: float,
    poll: float = 0.4,
    match_existing: bool = False,
) -> Optional[Dict[str, Any]]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        windows = _list_windows()
        for w in windows:
            h = _hwnd_str(w)
            if not h or h in before_hwnds:
                continue
            try:
                if matcher(w):
                    return w
            except Exception:
                continue
        if match_existing:
            for w in windows:
                try:
                    if matcher(w):
                        return w
                except Exception:
                    continue
        time.sleep(poll)
    return None


def _snapshot(hwnd: str, uncached: bool = False) -> Tuple[Dict[str, Any], float]:
    args = ["snapshot", "--hwnd", hwnd]
    if uncached:
        args.append("--uncached")
    t0 = time.perf_counter()
    data = _run_engine_json(args, timeout=120.0)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if not isinstance(data, dict):
        data = {"raw": data}
    return data, elapsed_ms


def _extract_counts(snap: Dict[str, Any]) -> Tuple[int, int]:
    raw = 0
    filt = 0
    for key in ("rawNodeCount", "rawNodesSeen", "rawNodes", "rawCount"):
        if isinstance(snap.get(key), (int, float)):
            raw = int(snap[key])
            break
    for key in ("filteredNodeCount", "filteredNodesKept", "filteredNodes", "filteredCount"):
        if isinstance(snap.get(key), (int, float)):
            filt = int(snap[key])
            break
    if raw == 0 and filt == 0:
        nodes = snap.get("nodes")
        if isinstance(nodes, list):
            filt = len(nodes)
            raw = filt
    return raw, filt


def _noise_reduction(raw: int, filt: int) -> float:
    if raw <= 0:
        return 0.0
    return round((1.0 - (filt / raw)) * 100.0, 2)


# ---------------------------------------------------------------------------
# Section A
# ---------------------------------------------------------------------------
def _run_synthetic(iterations: int, scales: List[int]) -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    for n in scales:
        key = str(n)
        try:
            data = _run_engine_json(
                ["bench-phase0", "--nodes", str(n), "--iterations", str(iterations)],
                timeout=300.0,
            )
            if not isinstance(data, dict):
                data = {"raw": data}
            results[key] = data
        except Exception as e:
            results[key] = {"ok": False, "error": str(e)}
    return results


# ---------------------------------------------------------------------------
# Section B - app fixtures
# ---------------------------------------------------------------------------
def _write_notepad_fixture(tmp_dir: Path) -> Path:
    p = tmp_dir / "bench_note.txt"
    p.write_text(
        "CompMaster Bench Note\n"
        "Line 2: The quick brown fox jumps over the lazy dog.\n"
        "Line 3: 0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ\n"
        "Line 4: Vietnamese: Xin chào thế giới, đây là bài kiểm tra.\n"
        "Line 5: End of benchmark note.\n",
        encoding="utf-8",
    )
    return p


def _write_explorer_fixture(tmp_dir: Path) -> Path:
    folder = tmp_dir / "folder_sample"
    folder.mkdir(parents=True, exist_ok=True)
    for i in range(8):
        (folder / f"sample_{i:02d}.txt").write_text(f"sample file {i}\n", encoding="utf-8")
    return folder


def _write_chrome_fixture(tmp_dir: Path) -> Path:
    p = tmp_dir / "bench.html"
    parts = [
        "<!doctype html><html><head><meta charset='utf-8'>",
        "<title>CompMaster Bench Page</title></head><body>",
        "<h1>CompMaster Bench Page</h1>",
    ]
    for i in range(7):
        parts.append(f"<button id='btn{i}'>Button {i}</button>")
    for i in range(7):
        parts.append(f"<input id='inp{i}' placeholder='Input {i}' />")
    for i in range(6):
        parts.append(f"<a href='#link{i}' id='lnk{i}'>Link {i}</a>")
    parts.append("</body></html>")
    p.write_text("".join(parts), encoding="utf-8")
    return p


def _write_vscode_fixture(tmp_dir: Path) -> Path:
    p = tmp_dir / "bench_code.py"
    lines = ["# CompMaster VS Code benchmark fixture"]
    for i in range(19):
        lines.append(f"def func_{i}(x):\n    return x + {i}\n")
    p.write_text("\n".join(lines), encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# Section B - per-app benchmark
# ---------------------------------------------------------------------------
def _bench_app(
    name: str,
    launch_cmd: List[str],
    matcher,
    timeout: float,
    app_iters: int,
    tmp_dir: Path,
    fullscreen_image_tokens: int,
    match_existing: bool = False,
    daemon_running: bool = False,
    skip_daemon_ipc: bool = False,
) -> Dict[str, Any]:
    before_hwnds = {h for h in (_hwnd_str(w) for w in _list_windows()) if h}
    proc: Optional[subprocess.Popen] = None
    new_hwnds: List[str] = []
    try:
        proc = subprocess.Popen(
            launch_cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        )
        matched = _wait_for_new_window(
            before_hwnds, matcher, timeout=timeout, match_existing=match_existing
        )
        if matched is None:
            raise RuntimeError(f"no matching window appeared within {timeout}s")

        hwnd = _hwnd_str(matched)
        if not hwnd:
            raise RuntimeError("matched window has no hwnd")

        # Track all new hwnds for cleanup
        for w in _list_windows():
            h = _hwnd_str(w)
            if h and h not in before_hwnds and h not in new_hwnds:
                new_hwnds.append(h)

        time.sleep(0.6)

        # Cold snapshot
        cold_snap, cold_ms = _snapshot(hwnd, uncached=False)

        # Warm snapshots
        warm_times: List[float] = []
        last_snap: Dict[str, Any] = cold_snap
        for _ in range(max(1, app_iters)):
            snap, ms = _snapshot(hwnd, uncached=False)
            warm_times.append(ms)
            last_snap = snap

        # Uncached snapshot
        uncached_snap, uncached_ms = _snapshot(hwnd, uncached=True)

        # In-daemon warm IPC snapshots (persistent Named Pipe; excludes process spawn)
        if daemon_running and not skip_daemon_ipc:
            daemon_metrics = _measure_daemon_ipc(hwnd, tmp_dir, app_iters)
        else:
            daemon_metrics = _empty_daemon_metrics()

        warm_mean = sum(warm_times) / len(warm_times) if warm_times else 0.0
        warm_p50 = _percentile(warm_times, 50.0)
        warm_p95 = _percentile(warm_times, 95.0)
        speedup = round(uncached_ms / warm_mean, 3) if warm_mean > 0 else 0.0

        raw_count, filt_count = _extract_counts(last_snap)
        noise_pct = _noise_reduction(raw_count, filt_count)

        # Render compact snapshot text (using default dense-app cap & compact ref format)
        rendered = ""
        try:
            rendered = cm.format_compact_snapshot(last_snap, tmp_dir / "dummy.yml", max_inline=None)
        except Exception:
            try:
                rendered = json.dumps(last_snap, ensure_ascii=False)
            except Exception:
                rendered = str(last_snap)
        if not isinstance(rendered, str):
            rendered = str(rendered)
        wrapped = f'<untrusted_ui nonce="bench000">{rendered}</untrusted_ui nonce="bench000">'
        uia_chars = len(wrapped)
        uia_bytes = len(wrapped.encode("utf-8"))
        uia_tokens = estimate_text_tokens(wrapped)

        # Compact interactive-only UIA token estimate for dense apps
        rendered_interactive = ""
        try:
            rendered_interactive = cm.format_compact_snapshot(
                last_snap, tmp_dir / "dummy.yml", max_inline=None, interactive_only=True
            )
        except Exception:
            rendered_interactive = rendered
        if not isinstance(rendered_interactive, str):
            rendered_interactive = str(rendered_interactive)
        wrapped_interactive = (
            f'<untrusted_ui nonce="bench000">{rendered_interactive}</untrusted_ui nonce="bench000">'
        )
        uia_interactive_tokens = estimate_text_tokens(wrapped_interactive)

        # Window PNG capture (confined to <stateDir>/snapshots/*.png per CaptureService.IsSafeOutPath)
        snap_dir = tmp_dir / "snapshots"
        snap_dir.mkdir(parents=True, exist_ok=True)
        png_path = snap_dir / f"win_{name}_{int(time.time() * 1000)}.png"
        if png_path.exists():
            png_path.unlink()
        win_w = 0
        win_h = 0
        win_bytes = 0
        win_tokens = 0
        try:
            _run_engine(
                [
                    "capture",
                    "--hwnd",
                    hwnd,
                    "--state-dir",
                    str(tmp_dir),
                    "--out",
                    str(png_path),
                    "--no-boxes",
                ],
                timeout=60.0,
            )
            if png_path.exists():
                win_w, win_h = _parse_png_ihdr(png_path)
                win_bytes = png_path.stat().st_size
                win_tokens = estimate_image_tokens(win_w, win_h)
        except Exception:
            pass

        red_full = (
            round((1.0 - uia_tokens / fullscreen_image_tokens) * 100.0, 2)
            if fullscreen_image_tokens > 0
            else 0.0
        )
        red_interactive_full = (
            round((1.0 - uia_interactive_tokens / fullscreen_image_tokens) * 100.0, 2)
            if fullscreen_image_tokens > 0
            else 0.0
        )
        red_win = (
            round((1.0 - uia_tokens / win_tokens) * 100.0, 2) if win_tokens > 0 else 0.0
        )

        return {
            "ok": True,
            "hwnd": hwnd,
            "title": _win_field(matched, "title", "Title"),
            "processName": _win_field(matched, "processName", "process", "ProcessName"),
            "coldScanMs": round(cold_ms, 3),
            # Legacy CLI snapshot metrics (subprocess; includes spawn) kept for compatibility.
            "warmMeanMs": round(warm_mean, 3),
            "warmP50Ms": round(warm_p50, 3),
            "warmP95Ms": round(warm_p95, 3),
            "cliWarmMeanMs": round(warm_mean, 3),
            "cliWarmP50Ms": round(warm_p50, 3),
            "cliWarmP95Ms": round(warm_p95, 3),
            "cliSnapshotIncludesSpawn": True,
            "warmMetricMethod": "cli-snapshot-incl-spawn",
            # In-daemon warm IPC metrics (persistent Named Pipe snapshot; no spawn).
            "daemonIpcP50Ms": daemon_metrics["daemonIpcP50Ms"],
            "daemonIpcP95Ms": daemon_metrics["daemonIpcP95Ms"],
            "daemonIpcMeanMs": daemon_metrics["daemonIpcMeanMs"],
            "daemonEngineScanP50Ms": daemon_metrics["daemonEngineScanP50Ms"],
            "daemonIpcMeasured": daemon_metrics["daemonIpcMeasured"],
            "daemonIpcSampleCount": daemon_metrics["daemonIpcSampleCount"],
            "daemonIpcError": daemon_metrics["daemonIpcError"],
            "uncachedScanMs": round(uncached_ms, 3),
            "speedupCachedVsUncached": speedup,
            "rawNodeCount": raw_count,
            "filteredNodeCount": filt_count,
            "noiseReductionPct": noise_pct,
            "uiaTextChars": uia_chars,
            "uiaTextBytes": uia_bytes,
            "uiaEstTokens": uia_tokens,
            "uiaInteractiveTokens": uia_interactive_tokens,
            "tokenReductionInteractiveVsFullscreenPct": red_interactive_full,
            "windowPngWidth": win_w,
            "windowPngHeight": win_h,
            "windowPngBytes": win_bytes,
            "windowImageTokens": win_tokens,
            "tokenReductionVsFullscreenPct": red_full,
            "tokenReductionVsWindowPngPct": red_win,
        }
    except Exception as e:
        return {"ok": False, "error": str(e)}
    finally:
        # Close only newly spawned windows
        for h in new_hwnds:
            _post_close(h)
        time.sleep(0.3)
        _terminate_proc(proc)


def _run_real_apps(
    app_iters: int,
    tmp_dir: Path,
    fullscreen_image_tokens: int,
    daemon_running: bool = False,
    skip_daemon_ipc: bool = False,
) -> Dict[str, Any]:
    results: Dict[str, Any] = {}

    # 1. Notepad
    try:
        note_path = _write_notepad_fixture(tmp_dir)
        results["notepad"] = _bench_app(
            "notepad",
            ["notepad.exe", str(note_path)],
            lambda w: (
                "bench_note" in _win_field(w, "title", "Title").lower()
                or "notepad" in _win_field(w, "processName", "process", "ProcessName").lower()
            ),
            timeout=20.0,
            app_iters=app_iters,
            tmp_dir=tmp_dir,
            fullscreen_image_tokens=fullscreen_image_tokens,
            match_existing=True,
            daemon_running=daemon_running,
            skip_daemon_ipc=skip_daemon_ipc,
        )
    except Exception as e:
        results["notepad"] = {"ok": False, "error": str(e)}

    # 2. Calculator
    try:
        results["calculator"] = _bench_app(
            "calculator",
            ["calc.exe"],
            lambda w: (
                "calculator" in _win_field(w, "title", "Title").lower()
                or "calculatorapp" in _win_field(w, "processName", "process", "ProcessName").lower()
                or "applicationframehost" in _win_field(w, "processName", "process", "ProcessName").lower()
            ),
            timeout=10.0,
            app_iters=app_iters,
            tmp_dir=tmp_dir,
            fullscreen_image_tokens=fullscreen_image_tokens,
            daemon_running=daemon_running,
            skip_daemon_ipc=skip_daemon_ipc,
        )
    except Exception as e:
        results["calculator"] = {"ok": False, "error": str(e)}

    # 3. Explorer
    try:
        folder = _write_explorer_fixture(tmp_dir)
        results["explorer"] = _bench_app(
            "explorer",
            ["explorer.exe", str(folder)],
            lambda w: (
                "explorer" in _win_field(w, "processName", "process", "ProcessName").lower()
                and "folder_sample" in _win_field(w, "title", "Title").lower()
            ),
            timeout=10.0,
            app_iters=app_iters,
            tmp_dir=tmp_dir,
            fullscreen_image_tokens=fullscreen_image_tokens,
            daemon_running=daemon_running,
            skip_daemon_ipc=skip_daemon_ipc,
        )
    except Exception as e:
        results["explorer"] = {"ok": False, "error": str(e)}

    # 4. Chrome
    try:
        if not CHROME_EXE.exists():
            results["chrome"] = {"ok": False, "error": f"chrome not found at {CHROME_EXE}"}
        else:
            html_path = _write_chrome_fixture(tmp_dir)
            file_uri = html_path.resolve().as_uri()
            chrome_prof = tmp_dir / "chrome_prof"
            results["chrome"] = _bench_app(
                "chrome",
                [
                    str(CHROME_EXE),
                    f"--user-data-dir={chrome_prof}",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--new-window",
                    "--window-size=1200,800",
                    file_uri,
                ],
                lambda w: "compmaster bench page" in _win_field(w, "title", "Title").lower(),
                timeout=12.0,
                app_iters=app_iters,
                tmp_dir=tmp_dir,
                fullscreen_image_tokens=fullscreen_image_tokens,
                daemon_running=daemon_running,
                skip_daemon_ipc=skip_daemon_ipc,
            )
    except Exception as e:
        results["chrome"] = {"ok": False, "error": str(e)}

    # 5. VS Code
    try:
        if not VSCODE_EXE.exists():
            results["vscode"] = {"ok": False, "error": f"vscode not found at {VSCODE_EXE}"}
        else:
            code_path = _write_vscode_fixture(tmp_dir)
            vscode_prof = tmp_dir / "vscode_prof"
            results["vscode"] = _bench_app(
                "vscode",
                [
                    str(VSCODE_EXE),
                    f"--user-data-dir={vscode_prof}",
                    "--new-window",
                    str(code_path),
                ],
                lambda w: "bench_code.py" in _win_field(w, "title", "Title").lower(),
                timeout=15.0,
                app_iters=app_iters,
                tmp_dir=tmp_dir,
                fullscreen_image_tokens=fullscreen_image_tokens,
                daemon_running=daemon_running,
                skip_daemon_ipc=skip_daemon_ipc,
            )
    except Exception as e:
        results["vscode"] = {"ok": False, "error": str(e)}

    return results


# ---------------------------------------------------------------------------
# Reporting helpers
# ---------------------------------------------------------------------------
def _fmt_metric(value: Any, digits: int = 3) -> str:
    if value is None or isinstance(value, bool):
        return "—"
    try:
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return "—"


def _format_markdown_table(result: Dict[str, Any]) -> str:
    lines = [
        "| App | CLI Snapshot p50 (incl. spawn) | In-Daemon IPC p50 (warm) | Daemon Engine scan p50 (ms) | UIA est. tokens | Token reduction vs fullscreen |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    apps = result.get("real_apps") or {}
    if not isinstance(apps, dict) or apps.get("skipped"):
        lines.append("| _(real apps skipped)_ | — | — | — | — | — |")
        return "\n".join(lines)

    rows = 0
    for app_name, entry in apps.items():
        if app_name == "skipped" or not isinstance(entry, dict):
            continue
        safe_name = str(app_name).replace("|", "\\|")
        if not entry.get("ok"):
            err = (
                str(entry.get("error") or "failed")
                .replace("|", "\\|")
                .replace("\n", " ")
                .strip()
            )
            lines.append(f"| {safe_name} | ERR: {err} | — | — | — | — |")
            rows += 1
            continue
        cli_p50 = entry.get("cliWarmP50Ms", entry.get("warmP50Ms"))
        cli_str = _fmt_metric(cli_p50, 3)
        if entry.get("daemonIpcMeasured"):
            ipc_str = _fmt_metric(entry.get("daemonIpcP50Ms"), 3)
            scan_str = _fmt_metric(entry.get("daemonEngineScanP50Ms"), 3)
        else:
            ipc_str = "—"
            scan_str = "—"
        tok_str = _fmt_metric(entry.get("uiaEstTokens"), 0)
        red_str = _fmt_metric(entry.get("tokenReductionVsFullscreenPct"), 1)
        if red_str != "—":
            red_str = f"{red_str}%"
        lines.append(
            f"| {safe_name} | {cli_str} | {ipc_str} | {scan_str} | {tok_str} | {red_str} |"
        )
        rows += 1
    if rows == 0:
        lines.append("| _(no real apps)_ | — | — | — | — | — |")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main benchmark
# ---------------------------------------------------------------------------
def run_engine_benchmark(
    iterations: int = 30,
    scales: tuple[int, ...] | list[int] = (15, 200, 1000),
    app_iters: int = 10,
    skip_real_apps: bool = False,
    reuse_synthetic: Optional[Dict[str, Any]] = None,
    skip_daemon_ipc: bool = False,
) -> dict:
    scales_list = [int(s) for s in scales]
    timestamp = datetime.now(timezone.utc).isoformat()
    measurement_metadata: Dict[str, Any] = {
        "benchmarkVersion": "2.7.0",
        "cliWarmFields": ["warmP50Ms", "warmP95Ms", "warmMeanMs"],
        "cliWarmAliases": ["cliWarmP50Ms", "cliWarmP95Ms", "cliWarmMeanMs"],
        "cliWarmMethod": "CLI snapshot via subprocess (includes process spawn); legacy keys retained",
        "cliSnapshotIncludesSpawn": True,
        "daemonIpcEnabled": not skip_daemon_ipc,
        "daemonIpcMethod": "In-daemon warm Named Pipe IPC snapshot with CM_IPC_PERSISTENT=1",
        "daemonIpcStarted": False,
        "daemonIpcError": "",
        "daemonStateDirIsolatedTemp": True,
    }

    result: Dict[str, Any] = {
        "timestampUtc": timestamp,
        "engineExe": str(ENGINE_EXE),
        "iterations": int(iterations),
        "scales": scales_list,
        "measurementMetadata": measurement_metadata,
        "synthetic_scalability": {},
        "fullscreen_baseline": {},
        "real_apps": {},
        "summary": {},
    }

    if not ENGINE_EXE.exists():
        result["error"] = f"CmEngine.exe not found at {ENGINE_EXE}"
        result["summary"] = {
            "appsSucceeded": 0,
            "appsTotal": 0,
            "avgWarmP50Ms": 0.0,
            "avgCliWarmP50Ms": 0.0,
            "avgDaemonIpcP50Ms": 0.0,
            "avgTokenReductionVsFullscreenPct": 0.0,
        }
        result["markdownTable"] = _format_markdown_table(result)
        return result

    # Section A
    if isinstance(reuse_synthetic, dict) and reuse_synthetic:
        result["synthetic_scalability"] = reuse_synthetic
    else:
        result["synthetic_scalability"] = _run_synthetic(int(iterations), scales_list)

    # Section B
    tmp_dir = Path(tempfile.mkdtemp(prefix="compmaster_eng_bench_"))
    daemon_proc: Optional[subprocess.Popen] = None
    try:
        # Fullscreen baseline
        fullscreen_image_tokens = 0
        try:
            fs_png = tmp_dir / "fullscreen.png"
            sw, sh, fs_bytes = _capture_fullscreen_png(fs_png)
            fullscreen_image_tokens = estimate_image_tokens(sw, sh)
            result["fullscreen_baseline"] = {
                "width": sw,
                "height": sh,
                "pngBytes": fs_bytes,
                "imageTokens": fullscreen_image_tokens,
            }
        except Exception as e:
            result["fullscreen_baseline"] = {"ok": False, "error": str(e)}

        if skip_real_apps:
            result["real_apps"] = {"skipped": True}
        else:
            daemon_ready = False
            if not skip_daemon_ipc:
                try:
                    daemon_proc = _start_temp_daemon(tmp_dir)
                    daemon_ready = daemon_proc is not None
                except Exception as e:
                    measurement_metadata["daemonIpcError"] = str(e)
                    daemon_proc = None
                measurement_metadata["daemonIpcStarted"] = daemon_ready
            result["real_apps"] = _run_real_apps(
                app_iters=int(app_iters),
                tmp_dir=tmp_dir,
                fullscreen_image_tokens=fullscreen_image_tokens,
                daemon_running=daemon_ready,
                skip_daemon_ipc=skip_daemon_ipc,
            )
    finally:
        _stop_temp_daemon(daemon_proc, tmp_dir)
        shutil.rmtree(tmp_dir, ignore_errors=True)

    # Summary
    apps = result.get("real_apps") or {}
    app_keys = ["notepad", "calculator", "explorer", "chrome", "vscode"]
    succeeded = 0
    warm_p50s: List[float] = []
    daemon_p50s: List[float] = []
    reductions: List[float] = []
    for k in app_keys:
        entry = apps.get(k)
        if isinstance(entry, dict) and entry.get("ok"):
            succeeded += 1
            try:
                warm_p50s.append(float(entry.get("warmP50Ms") or 0.0))
            except Exception:
                pass
            if entry.get("daemonIpcMeasured"):
                try:
                    daemon_p50s.append(float(entry.get("daemonIpcP50Ms") or 0.0))
                except Exception:
                    pass
            try:
                reductions.append(float(entry.get("tokenReductionVsFullscreenPct") or 0.0))
            except Exception:
                pass

    avg_warm = round(sum(warm_p50s) / len(warm_p50s), 3) if warm_p50s else 0.0
    result["summary"] = {
        "appsSucceeded": succeeded,
        "appsTotal": len(app_keys),
        "avgWarmP50Ms": avg_warm,
        "avgCliWarmP50Ms": avg_warm,
        "avgDaemonIpcP50Ms": (
            round(sum(daemon_p50s) / len(daemon_p50s), 3) if daemon_p50s else 0.0
        ),
        "avgTokenReductionVsFullscreenPct": (
            round(sum(reductions) / len(reductions), 2) if reductions else 0.0
        ),
    }
    result["markdownTable"] = _format_markdown_table(result)
    return result


def _parse_scales(s: str) -> List[int]:
    out: List[int] = []
    for part in str(s).split(","):
        part = part.strip()
        if not part:
            continue
        out.append(int(part))
    return out or [15, 200, 1000]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="CmEngine real benchmark")
    parser.add_argument("--iterations", type=int, default=30)
    parser.add_argument("--scales", type=str, default="15,200,1000")
    parser.add_argument("--app-iters", type=int, default=10)
    parser.add_argument("--skip-real-apps", action="store_true")
    parser.add_argument(
        "--skip-daemon-ipc",
        action="store_true",
        help="Skip in-daemon warm IPC snapshots (legacy CLI-only path).",
    )
    parser.add_argument("--reuse-synthetic", type=str, default=None)
    parser.add_argument("--out", type=str, default="benchmarks/results/engine_results.json")
    args = parser.parse_args(argv)

    scales = _parse_scales(args.scales)
    reused: Optional[Dict[str, Any]] = None
    if args.reuse_synthetic:
        rp = Path(args.reuse_synthetic)
        if not rp.is_absolute():
            rp = ROOT_DIR / rp
        if rp.is_file():
            try:
                old = json.loads(rp.read_text(encoding="utf-8"))
                if isinstance(old, dict) and isinstance(old.get("synthetic_scalability"), dict):
                    reused = old["synthetic_scalability"]
            except Exception:
                reused = None

    result = run_engine_benchmark(
        iterations=args.iterations,
        scales=scales,
        app_iters=args.app_iters,
        skip_real_apps=args.skip_real_apps,
        reuse_synthetic=reused,
        skip_daemon_ipc=args.skip_daemon_ipc,
    )

    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = ROOT_DIR / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    summary = {
        "out": str(out_path),
        "summary": result.get("summary", {}),
        "syntheticScales": list(result.get("synthetic_scalability", {}).keys()),
        "fullscreenBaseline": result.get("fullscreen_baseline", {}),
    }
    table = result.get("markdownTable")
    if isinstance(table, str) and table:
        print(table)
    print(json.dumps(summary, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
