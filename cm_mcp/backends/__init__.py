"""OS backend abstractions for CompMaster MCP."""

from __future__ import annotations

from cm_mcp.backends.base import DesktopBackend
from cm_mcp.backends.windows import WindowsDesktopBackend

__all__ = ["DesktopBackend", "WindowsDesktopBackend"]
