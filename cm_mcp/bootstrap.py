"""Backward-compatible bootstrap helpers re-exporting `cm_mcp.lifecycle` helpers."""

from __future__ import annotations

from cm_mcp.lifecycle import (
    CREATE_NO_WINDOW,
    _ping_daemon,
    ensure_desktop_daemon,
    get_guard_path,
    get_watchdog_path,
    list_live_client_leases,
    register_client_lease,
    resolve_active_state_dir,
    shutdown_if_owned,
    trigger_uac_elevation,
    unregister_client_lease,
)

__all__ = [
    "CREATE_NO_WINDOW",
    "_ping_daemon",
    "ensure_desktop_daemon",
    "get_guard_path",
    "get_watchdog_path",
    "list_live_client_leases",
    "register_client_lease",
    "resolve_active_state_dir",
    "shutdown_if_owned",
    "trigger_uac_elevation",
    "unregister_client_lease",
]
