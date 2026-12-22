"""Unified path & state directory resolution for standalone and plugin MCP modes."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

CM_MCP_DIR = Path(__file__).resolve().parent
ROOT_DIR = CM_MCP_DIR.parent
# Kept for backward-compatible attribute lookups; all CLI helpers now live in cm_mcp._cli.
CLI_DIR = CM_MCP_DIR / "_cli"


def ensure_sys_paths() -> None:
    """Backward-compatible no-op: all Python modules now live under the cm_mcp package."""
    return None


def get_env(cm_name: str, legacy_cu_name: Optional[str] = None, default: Optional[str] = None) -> Optional[str]:
    """Prefer the v3 CM_* env var, falling back to legacy CU_* only when unset/empty."""
    cm_value = os.environ.get(cm_name)
    if cm_value is not None and str(cm_value).strip() != "":
        return cm_value
    if legacy_cu_name:
        legacy_value = os.environ.get(legacy_cu_name)
        if legacy_value is not None and str(legacy_value).strip() != "":
            return legacy_value
    return default


def get_default_standalone_state_dir() -> Path:
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(local_app) / "CompMaster" / "state"
    xdg_data = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(xdg_data) / "compmaster" / "state"


def get_state_dir(override: Optional[str | Path] = None) -> Path:
    """Resolve runtime state directory across standalone MCP, plugin, and dev modes.

    Precedence:
      1. Explicit `override` or `CM_STATE_DIR` env var (legacy `CU_STATE_DIR` fallback)
      2. `PLUGIN_DATA/cm_state` (Antigravity plugin host)
      3. Existing repo/runtime `ROOT_DIR/.cm_state/session.key` (dev mode)
      4. Standalone universal state dir (`%LOCALAPPDATA%\\CompMaster\\state`)
    """
    if override:
        p = Path(override)
    else:
        env_state = get_env("CM_STATE_DIR", "CU_STATE_DIR")
        plugin_data = os.environ.get("PLUGIN_DATA")
        if env_state:
            p = Path(env_state)
        elif plugin_data:
            p = Path(plugin_data) / "cm_state"
        elif (ROOT_DIR / ".cm_state" / "session.key").exists():
            p = ROOT_DIR / ".cm_state"
        else:
            p = get_default_standalone_state_dir()

    p.mkdir(parents=True, exist_ok=True)
    (p / "snapshots").mkdir(parents=True, exist_ok=True)
    return p
