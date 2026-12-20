"""Per-user Windows logon auto-start manager (HKCU Run, no Admin/UAC, no console flash)."""

from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Any, Dict, Optional

from cu_mcp.paths import ROOT_DIR

try:  # pragma: no cover - platform specific stdlib module
    import winreg  # type: ignore
except Exception:  # pragma: no cover - non-Windows
    winreg = None  # type: ignore

RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME = "CompMasterControlCenter"


def resolve_pythonw_executable(py_exe: Optional[str] = None) -> str:
    """Prefer sibling ``pythonw.exe`` (windowless) next to the current interpreter."""
    base = py_exe or sys.executable or "python.exe"
    try:
        candidate = Path(base).with_name("pythonw.exe")
        if candidate.exists():
            return str(candidate)
    except (OSError, ValueError):
        pass
    return str(base)


def _quote_arg(value: str) -> str:
    s = str(value)
    if s.endswith("\\"):
        s = s + "\\"
    return '"' + s.replace('"', '\\"') + '"'


def build_autostart_command(
    root_dir: Path = ROOT_DIR,
    port: int = 38452,
    state_dir: Optional[Path] = None,
    no_tray: bool = False,
    py_exe: Optional[str] = None,
) -> str:
    """Build properly quoted command line for ``pythonw.exe .../cu_mcp/__main__.py``."""
    python_exe = resolve_pythonw_executable(py_exe)
    main_script = Path(root_dir) / "cu_mcp" / "__main__.py"
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        port_int = 38452
    parts = [
        _quote_arg(python_exe),
        _quote_arg(str(main_script)),
        "control-center",
        "--port",
        str(port_int),
    ]
    if state_dir is not None:
        parts.extend(["--state-dir", _quote_arg(str(state_dir))])
    if no_tray:
        parts.append("--no-tray")
    return " ".join(parts)


def _status_base(
    root_dir: Path,
    reg_key_path: str,
    value_name: str,
    *,
    supported: bool,
) -> Dict[str, Any]:
    return {
        "ok": True,
        "supported": supported,
        "enabled": False,
        "command": None,
        "expectedCommand": build_autostart_command(Path(root_dir)),
        "valueName": value_name,
        "registryPath": f"HKCU\\{reg_key_path}",
    }


def get_autostart_status(
    root_dir: Path = ROOT_DIR,
    *,
    reg_key_path: str = RUN_KEY_PATH,
    value_name: str = AUTOSTART_VALUE_NAME,
) -> Dict[str, Any]:
    """Read per-user HKCU Run status without modifying the registry."""
    if os.name != "nt" or winreg is None:
        return _status_base(root_dir, reg_key_path, value_name, supported=False)

    base = _status_base(root_dir, reg_key_path, value_name, supported=True)
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_key_path, 0, winreg.KEY_READ) as key:
            try:
                value, _value_type = winreg.QueryValueEx(key, value_name)
            except FileNotFoundError:
                return base
        cmd = value if isinstance(value, str) else None
        return {**base, "enabled": cmd is not None, "command": cmd}
    except FileNotFoundError:
        return base
    except Exception as exc:
        return {
            **base,
            "ok": False,
            "status": "AUTOSTART_ERROR",
            "detail": str(exc),
        }


def set_autostart(
    enabled: bool,
    root_dir: Path = ROOT_DIR,
    port: int = 38452,
    state_dir: Optional[Path] = None,
    no_tray: bool = False,
    *,
    reg_key_path: str = RUN_KEY_PATH,
    value_name: str = AUTOSTART_VALUE_NAME,
) -> Dict[str, Any]:
    """Enable or disable per-user logon auto-start in HKCU Run (no elevation required)."""
    registry_path = f"HKCU\\{reg_key_path}"
    if os.name != "nt" or winreg is None:
        return {
            "ok": False,
            "status": "AUTOSTART_UNSUPPORTED",
            "supported": False,
            "enabled": False,
            "command": None,
            "valueName": value_name,
            "registryPath": registry_path,
            "detail": "Windows per-user registry autostart is only supported on Windows.",
        }

    try:
        if enabled:
            cmd = build_autostart_command(
                Path(root_dir),
                port=port,
                state_dir=state_dir,
                no_tray=no_tray,
            )
            with winreg.CreateKeyEx(
                winreg.HKEY_CURRENT_USER,
                reg_key_path,
                0,
                winreg.KEY_SET_VALUE,
            ) as key:
                winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, cmd)
            return {
                "ok": True,
                "status": "AUTOSTART_ENABLED",
                "supported": True,
                "enabled": True,
                "command": cmd,
                "expectedCommand": cmd,
                "valueName": value_name,
                "registryPath": registry_path,
            }

        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                reg_key_path,
                0,
                winreg.KEY_SET_VALUE,
            ) as key:
                try:
                    winreg.DeleteValue(key, value_name)
                except FileNotFoundError:
                    pass
        except FileNotFoundError:
            pass
        return {
            "ok": True,
            "status": "AUTOSTART_DISABLED",
            "supported": True,
            "enabled": False,
            "command": None,
            "valueName": value_name,
            "registryPath": registry_path,
        }
    except Exception as exc:
        return {
            "ok": False,
            "status": "AUTOSTART_ERROR",
            "supported": True,
            "enabled": False,
            "command": None,
            "valueName": value_name,
            "registryPath": registry_path,
            "detail": str(exc),
        }
