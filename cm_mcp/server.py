"""Antigravity stdio MCP entrypoint delegating to `cm_mcp`."""

from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Any, Callable, Dict, Optional, Tuple

MCP_DIR = Path(__file__).resolve().parent
ROOT_DIR = MCP_DIR.parent
if __package__ in (None, ""):  # direct script execution (e.g. python cm_mcp/server.py)
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))

from cm_mcp import bootstrap
from cm_mcp._cli import cm  # noqa: F401 - legacy re-export
from cm_mcp.backends import WindowsDesktopBackend
from cm_mcp.paths import get_state_dir
from cm_mcp.protocol import McpServer, build_default_registry
from cm_mcp.transports.stdio import serve_stdio


def _ensure_ready(auto_start: bool = True) -> Tuple[Path, Optional[Dict[str, Any]]]:
    base_state = get_state_dir()
    eff_state = bootstrap.resolve_active_state_dir(base_state, ROOT_DIR)
    os.environ["CM_STATE_DIR"] = str(eff_state)
    if not auto_start:
        return eff_state, None
    boot = bootstrap.ensure_desktop_daemon(eff_state, ROOT_DIR)
    if not boot.get("ok"):
        return eff_state, boot
    resolved = Path(boot.get("stateDir") or str(eff_state))
    os.environ["CM_STATE_DIR"] = str(resolved)
    return resolved, None


_REGISTRY = build_default_registry()


def _ensure_ready_fn(auto_start: bool = True) -> Tuple[Path, Optional[Dict[str, Any]]]:
    return _ensure_ready(auto_start)


_BACKEND = WindowsDesktopBackend(
    root_dir=ROOT_DIR,
    ensure_ready_fn=_ensure_ready_fn,
)
_SERVER = McpServer(backend=_BACKEND, registry=_REGISTRY)
TOOLS = _REGISTRY.list_tools()


def _tool_dispatch_compat() -> Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]]:
    dispatch: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {}
    for name in _REGISTRY.tool_names():
        def _call(args: Dict[str, Any], _name: str = name) -> Dict[str, Any]:
            return _REGISTRY.call_tool(_BACKEND, _name, args)
        dispatch[name] = _call
    return dispatch


_TOOL_DISPATCH = _tool_dispatch_compat()


def handle_rpc_request(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    return _SERVER.handle_request(msg)


def main() -> int:
    return serve_stdio(_SERVER, keep_daemon=False, client_name="antigravity")


if __name__ == "__main__":
    sys.exit(main())
