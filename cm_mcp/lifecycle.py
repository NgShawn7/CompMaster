"""Multi-client reference-counted daemon lifecycle & UAC elevation helpers (`cm_mcp.lifecycle`)."""

from __future__ import annotations

import atexit
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from cm_mcp.paths import ROOT_DIR, ensure_sys_paths, get_env

ensure_sys_paths()

from cm_mcp._cli import cm  # noqa: E402

CREATE_NO_WINDOW = 0x08000000
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259

_LOCK = threading.Lock()
_OWNED_GUARD_PROC: Optional[subprocess.Popen[Any]] = None
_OWNED_STATE_DIR: Optional[Path] = None
_KEEP_DAEMON: bool = False


def get_guard_path(root_dir: Path = ROOT_DIR) -> Path:
    env = get_env("CM_GUARD_PATH", "CU_WATCHDOG_PATH")
    if env:
        return Path(env)
    return root_dir / "engine" / "CmGuard" / "bin" / "Release" / "net9.0-windows" / "CmGuard.exe"


# Backward-compatible alias for legacy callers.
def get_watchdog_path(root_dir: Path = ROOT_DIR) -> Path:
    return get_guard_path(root_dir)


def get_tray_path(root_dir: Path = ROOT_DIR) -> Path:
    env = get_env("CM_TRAY_PATH", "CU_TRAY_PATH")
    if env:
        return Path(env)
    return root_dir / "engine" / "CmTray" / "bin" / "Release" / "net9.0-windows" / "CmTray.exe"


def is_tray_disabled() -> bool:
    if os.name != "nt":
        return True
    if get_env("CM_DISABLE_TRAY", "CU_DISABLE_TRAY") == "1":
        return True
    if "unittest" in sys.modules or "pytest" in sys.modules:
        return True
    return False


def ensure_control_center_and_tray(
    state_dir: Path,
    root_dir: Path = ROOT_DIR,
    open_browser: bool = False,
    start_tray: bool = True,
    stay_open: bool = False,
) -> Optional[Dict[str, Any]]:
    """Lazily start the localhost Control Center and Windows System Tray icon."""
    try:
        from cm_mcp.control_center import ensure_control_center_process

        meta = ensure_control_center_process(Path(state_dir), root_dir=root_dir)
    except Exception:
        meta = None

    tray_started = False
    if start_tray and not is_tray_disabled():
        tray_exe = get_tray_path(root_dir)
        if tray_exe.exists():
            cmd = [str(tray_exe), "--state-dir", str(state_dir)]
            if meta and meta.get("url"):
                cmd += ["--url", str(meta["url"])]
            if stay_open:
                cmd.append("--stay-open")
            try:
                subprocess.Popen(
                    cmd,
                    cwd=str(root_dir),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
                tray_started = True
            except Exception:
                pass

    opened = False
    target_open = str(meta.get("authUrl") or meta.get("url") or "") if meta else ""
    if open_browser and target_open:
        try:
            import webbrowser

            opened = bool(webbrowser.open(target_open))
        except Exception:
            opened = False

    if meta is not None:
        return {**meta, "trayStarted": tray_started, "openedInBrowser": opened}
    return None


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name == "nt":
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            k32.GetExitCodeProcess.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            handle = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                err = ctypes.get_last_error()
                return err == 5  # Access denied means process exists at higher privilege
            try:
                code = wintypes.DWORD(0)
                if k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return int(code.value) == _STILL_ACTIVE
                return True
            finally:
                k32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _clients_dir(state_dir: Path) -> Path:
    d = Path(state_dir) / "clients"
    d.mkdir(parents=True, exist_ok=True)
    return d


def register_client_lease(
    state_dir: Path,
    client_name: str = "stdio",
    pid: Optional[int] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Path:
    eff_pid = int(pid or os.getpid())
    cdir = _clients_dir(state_dir)
    lease_path = cdir / f"{eff_pid}.lease"
    payload = {
        "pid": eff_pid,
        "client": str(client_name or "unknown"),
        "startedAt": time.time(),
        **(extra or {}),
    }
    lease_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    return lease_path


def unregister_client_lease(state_dir: Path, pid: Optional[int] = None) -> None:
    eff_pid = int(pid or os.getpid())
    lease_path = Path(state_dir) / "clients" / f"{eff_pid}.lease"
    try:
        lease_path.unlink(missing_ok=True)
    except OSError:
        pass


_GENERIC_CLIENT_LABELS = frozenset({"", "stdio", "http", "unknown", "mcp"})
_GENERIC_WRAPPER_EXES = frozenset(
    {
        "python.exe",
        "pythonw.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "conhost.exe",
        "node.exe",
        "bun.exe",
        "uv.exe",
        "uvx.exe",
    }
)
_FRIENDLY_CLIENT_MAP = {
    "dsh": "DeepSeek Harness",
    "deepseek-harness": "DeepSeek Harness",
    "deepseek harness": "DeepSeek Harness",
    "dsh-mcp-client": "DeepSeek Harness",
    "antigravity": "Antigravity",
    "language_server": "Antigravity",
    "opencode": "OpenCode",
    "cursor": "Cursor",
    "vscode": "VS Code",
    "visual studio code": "VS Code",
    "code": "VS Code",
    "windsurf": "Windsurf",
    "claude-desktop": "Claude Desktop",
    "claude-ai": "Claude Desktop",
    "claude-code": "Claude Code",
    "codex": "Codex",
    "codex-mcp-client": "Codex",
    "gemini-cli": "Gemini CLI",
    "gemini": "Gemini CLI",
    "cline": "Cline",
    "roo-code": "Roo Code",
    "goose": "Goose",
    "hermes": "Hermes Agent",
    "zed": "Zed",
    "kiro": "Kiro",
}


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def _win32_process_table() -> Dict[int, tuple[int, str]]:
    """Return {pid: (ppid, exe_name)} via Win32 Toolhelp32 snapshot (stdlib ctypes)."""
    if os.name != "nt":
        return {}
    table: Dict[int, tuple[int, str]] = {}
    kernel32 = ctypes.windll.kernel32
    snap = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
    if not snap or snap == wintypes.HANDLE(-1).value:
        return {}
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            table[int(entry.th32ProcessID)] = (int(entry.th32ParentProcessID), str(entry.szExeFile or ""))
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    except Exception:
        pass
    finally:
        try:
            kernel32.CloseHandle(snap)
        except Exception:
            pass
    return table


def _friendly_client_name(raw_name: str) -> Optional[str]:
    low = str(raw_name or "").strip().lower()
    if not low or low in _GENERIC_CLIENT_LABELS:
        return None
    stem = low[:-4] if low.endswith(".exe") else low
    if stem in _FRIENDLY_CLIENT_MAP:
        return _FRIENDLY_CLIENT_MAP[stem]
    for key, label in _FRIENDLY_CLIENT_MAP.items():
        if key in stem:
            return label
    return str(raw_name).strip()


def _resolve_ancestor_host(pid: int, proc_table: Dict[int, tuple[int, str]]) -> tuple[Optional[str], Optional[str]]:
    """Walk up up to 5 ancestor processes to identify the host app (e.g. DeepSeek Harness.exe)."""
    seen = {pid}
    cur = pid
    first_parent: Optional[str] = None
    for _ in range(5):
        info = proc_table.get(cur)
        if not info:
            break
        ppid, _exe = info
        if not ppid or ppid in seen:
            break
        seen.add(ppid)
        pinfo = proc_table.get(ppid)
        if not pinfo:
            break
        _, pexe = pinfo
        if first_parent is None and pexe:
            first_parent = pexe
        if pexe and pexe.lower() not in _GENERIC_WRAPPER_EXES:
            friendly = _friendly_client_name(pexe)
            return friendly or pexe, pexe
        cur = ppid
    return None, first_parent


def list_live_client_leases(
    state_dir: Path,
    exclude_pid: Optional[int] = None,
    prune_dead: bool = True,
) -> List[Dict[str, Any]]:
    cdir = Path(state_dir) / "clients"
    if not cdir.exists():
        return []
    live: List[Dict[str, Any]] = []
    for lf in sorted(cdir.glob("*.lease")):
        try:
            pid = int(lf.stem)
        except ValueError:
            if prune_dead:
                try:
                    lf.unlink(missing_ok=True)
                except OSError:
                    pass
            continue
        if not _is_pid_alive(pid):
            if prune_dead:
                try:
                    lf.unlink(missing_ok=True)
                except OSError:
                    pass
            continue
        if exclude_pid is not None and pid == int(exclude_pid):
            continue
        try:
            data = json.loads(lf.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict):
                data.setdefault("pid", pid)
                live.append(data)
            else:
                live.append({"pid": pid})
        except Exception:
            live.append({"pid": pid})

    if live:
        proc_table: Optional[Dict[int, tuple[int, str]]] = None
        for item in live:
            raw_client = str(item.get("clientInfoName") or item.get("client") or "").strip()
            display = _friendly_client_name(raw_client)
            parent_exe = item.get("parentProcess")
            if display is None or not parent_exe:
                if proc_table is None:
                    proc_table = _win32_process_table()
                host_display, detected_parent = _resolve_ancestor_host(int(item.get("pid") or 0), proc_table)
                if detected_parent and not parent_exe:
                    item["parentProcess"] = detected_parent
                if display is None and host_display:
                    display = host_display
            item["displayName"] = display or (raw_client or f"PID {item.get('pid')}")
            item.setdefault("transport", "stdio" if str(item.get("client") or "").lower() != "http" else "http")
    return live


def set_keep_daemon(keep: bool) -> None:
    global _KEEP_DAEMON
    _KEEP_DAEMON = bool(keep)


def _ping_daemon(state_dir: Path, timeout_s: float = 0.45) -> Optional[Dict[str, Any]]:
    ipc = cm._try_ipc(state_dir, "ping", {}, timeout_s=timeout_s)
    if not ipc or not ipc.get("ok"):
        return None
    try:
        res = json.loads(ipc.get("resultJson") or "{}")
        return res if isinstance(res, dict) else {"ok": True}
    except Exception:
        return {"ok": True}


def resolve_active_state_dir(default_state_dir: Path, root_dir: Path = ROOT_DIR) -> Path:
    """Reuse an active state dir if an external/elevated daemon is already running."""
    if get_env("CM_STATE_DIR", "CU_STATE_DIR"):
        return default_state_dir
    if (default_state_dir / "session.key").exists():
        if _ping_daemon(default_state_dir, timeout_s=0.35) is not None:
            return default_state_dir
    repo_dir = root_dir / ".cm_state"
    if repo_dir != default_state_dir and (repo_dir / "session.key").exists() and (repo_dir / "daemon.pid").exists():
        if _ping_daemon(repo_dir, timeout_s=0.35) is not None:
            return repo_dir
    return default_state_dir


def _read_guard_ready(proc: subprocess.Popen[Any], ready_queue: "queue.Queue[str]") -> Dict[str, Any]:
    guard_ready: Dict[str, Any] = {}
    try:
        line = ready_queue.get_nowait().strip()
    except queue.Empty:
        return guard_ready
    if not line:
        return guard_ready
    try:
        info = json.loads(line)
        if isinstance(info, dict) and str(info.get("status") or "") == "GUARD_READY":
            guard_ready = info
    except Exception:
        pass
    return guard_ready


def _binary_has_low_integrity_label(exe_path: Path) -> bool:
    """Fast check whether a Windows binary carries an NTFS Low Mandatory Level label."""
    if os.name != "nt":
        return False
    try:
        p = Path(exe_path)
        if not p.exists():
            return False
        proc = subprocess.run(
            ["icacls", str(p)],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=2,
            creationflags=CREATE_NO_WINDOW,
        )
        out = f"{proc.stdout or ''}\n{proc.stderr or ''}"
        return "low mandatory level" in out.lower()
    except Exception:
        return False


def ensure_desktop_daemon(
    state_dir: Path,
    root_dir: Path = ROOT_DIR,
    startup_timeout_s: float = 4.0,
) -> Dict[str, Any]:
    """Ensure CmGuard + CmEngine are running on the real desktop session (lazy bootstrap).

    CmGuard prints a single ``GUARD_READY`` JSON line (``guardPid``, ``workerPid``,
    ``stateDir``, ...) and launches CmEngine with ``--supervised-by-guard``.
    """
    global _OWNED_GUARD_PROC, _OWNED_STATE_DIR

    eff_state_dir = resolve_active_state_dir(state_dir, root_dir)
    if (eff_state_dir / "KILL_SWITCH").exists():
        return {
            "ok": False,
            "status": "KILLED_BY_USER",
            "stateDir": str(eff_state_dir),
            "detail": "KILL_SWITCH is active; refusing auto-restart. Call cm_control(action='resume_kill', approved=True) after verifying safety.",
        }

    live_ping = _ping_daemon(eff_state_dir, timeout_s=0.45)
    if live_ping is not None:
        if not is_tray_disabled():
            ensure_control_center_and_tray(eff_state_dir, root_dir=root_dir, open_browser=False, start_tray=True)
        return {
            "ok": True,
            "status": "DAEMON_READY",
            "reused": True,
            "stateDir": str(eff_state_dir),
            "ping": live_ping,
        }

    engine_exe = cm.get_engine_path()
    guard_exe = get_guard_path(root_dir)
    if not engine_exe.exists():
        return {
            "ok": False,
            "status": "ENGINE_MISSING",
            "stateDir": str(eff_state_dir),
            "detail": f"CmEngine.exe not found at {engine_exe}.",
        }
    if not guard_exe.exists():
        return {
            "ok": False,
            "status": "GUARD_MISSING",
            "stateDir": str(eff_state_dir),
            "detail": f"CmGuard.exe not found at {guard_exe}.",
        }

    eff_state_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(guard_exe),
        "--engine",
        str(engine_exe),
        "--state-dir",
        str(eff_state_dir),
    ]
    creationflags = CREATE_NO_WINDOW if os.name == "nt" else 0
    proc = subprocess.Popen(
        cmd,
        cwd=str(root_dir),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=creationflags,
    )
    with _LOCK:
        _OWNED_GUARD_PROC = proc
        _OWNED_STATE_DIR = eff_state_dir

    ready_queue: "queue.Queue[str]" = queue.Queue()

    def _stdout_reader() -> None:
        try:
            if proc.stdout is not None:
                line = proc.stdout.readline()
                if line:
                    ready_queue.put(line)
        except Exception:
            pass

    threading.Thread(target=_stdout_reader, name="cm-guard-ready-reader", daemon=True).start()

    guard_ready: Dict[str, Any] = {}
    deadline = time.time() + max(0.5, startup_timeout_s)
    while time.time() < deadline:
        if not guard_ready:
            guard_ready = _read_guard_ready(proc, ready_queue)
        if proc.poll() is not None:
            rc = proc.returncode if proc.returncode is not None else -1
            low_bins = [
                str(exe)
                for exe in (guard_exe, engine_exe)
                if _binary_has_low_integrity_label(exe)
            ]
            result: Dict[str, Any] = {
                "ok": False,
                "status": "BOOTSTRAP_EXITED",
                "stateDir": str(eff_state_dir),
                "returncode": proc.returncode,
                "detail": f"CmGuard exited early with code {proc.returncode}.",
            }
            if low_bins:
                fix = " ; ".join(
                    f'icacls "{path}" /setintegritylevel Medium' for path in low_bins
                )
                result["lowIntegrityDetected"] = True
                result["lowIntegrityBinaries"] = low_bins
                result["detail"] = (
                    f"CmGuard exited early with code {rc} (0x{rc & 0xFFFFFFFF:08X}). "
                    "Windows blocked execution because the binary has an NTFS Low Mandatory Level "
                    "integrity label (common after extracting from an untrusted archive or sandbox). "
                    f"Run {fix} to restore Medium integrity, then retry."
                )
            return result
        ping_res = _ping_daemon(eff_state_dir, timeout_s=0.35)
        if ping_res is not None:
            if not is_tray_disabled():
                ensure_control_center_and_tray(eff_state_dir, root_dir=root_dir, open_browser=False, start_tray=True)
            guard_pid = int(guard_ready.get("guardPid") or proc.pid)
            return {
                "ok": True,
                "status": "DAEMON_READY",
                "reused": False,
                "spawnedByMcp": True,
                "guardPid": guard_pid,
                "workerPid": guard_ready.get("workerPid"),
                "guardReady": bool(guard_ready),
                "stateDir": str(eff_state_dir),
                "ping": ping_res,
            }
        time.sleep(0.06)

    return {
        "ok": False,
        "status": "BOOTSTRAP_TIMEOUT",
        "stateDir": str(eff_state_dir),
        "guardPid": proc.pid,
        "detail": f"Timed out waiting {startup_timeout_s:.1f}s for CmEngine Named Pipe IPC.",
    }


def shutdown_if_owned(force: bool = False, keep_daemon: Optional[bool] = None) -> bool:
    """Clean up owned guard/daemon ONLY when no other client leases remain active."""
    global _OWNED_GUARD_PROC, _OWNED_STATE_DIR
    with _LOCK:
        proc = _OWNED_GUARD_PROC
        sd = _OWNED_STATE_DIR
        if sd is not None:
            unregister_client_lease(sd, os.getpid())
        keep = _KEEP_DAEMON if keep_daemon is None else bool(keep_daemon)
        if not force and keep:
            return False
        if not force and sd is not None:
            others = list_live_client_leases(sd, exclude_pid=os.getpid())
            if others:
                return False
        _OWNED_GUARD_PROC = None
        if proc is None:
            return False

    try:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=2.0)
        return True
    except Exception:
        try:
            proc.kill()
            return True
        except Exception:
            return False


atexit.register(shutdown_if_owned)


def trigger_uac_elevation(
    root_dir: Path = ROOT_DIR,
    profile: str = "unrestricted",
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Launch scripts/install_elevated_service.ps1 via Windows UAC ('runas') for 1-click uiAccess elevation."""
    script_path = root_dir / "scripts" / "install_elevated_service.ps1"
    if not script_path.exists():
        return {"ok": False, "status": "INSTALLER_MISSING", "detail": f"Missing {script_path}"}

    norm_prof = "unrestricted" if str(profile).strip().lower() == "unrestricted" else "strict"
    eff_state = state_dir or cm.get_state_dir()
    ps_args = (
        f'-NoProfile -ExecutionPolicy Bypass -File "{script_path}" '
        f'-Profile {norm_prof} -StateDir "{eff_state}"'
    )
    if os.name != "nt":
        return {"ok": False, "status": "UNSUPPORTED_OS", "detail": "UAC elevation requires Windows."}

    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", "powershell.exe", ps_args, str(root_dir), 1)
    if int(rc) <= 32:
        return {
            "ok": False,
            "status": "UAC_CANCELLED_OR_FAILED",
            "shellExecuteCode": int(rc),
            "detail": "Windows UAC prompt was cancelled or failed to launch.",
        }
    return {
        "ok": True,
        "status": "ELEVATION_TRIGGERED",
        "profile": norm_prof,
        "stateDir": str(eff_state),
        "detail": "UAC elevation dialog launched. Once installation finishes, re-run cm_status or your action.",
    }
