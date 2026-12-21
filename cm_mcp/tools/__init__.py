"""MCP Tool definitions organized by domain."""

from __future__ import annotations

from cm_mcp.registry import McpRegistry
from cm_mcp.tools.actions import register as register_actions
from cm_mcp.tools.core import register as register_core
from cm_mcp.tools.isolation import register as register_isolation
from cm_mcp.tools.skills import register as register_skills
from cm_mcp.tools.vision import register as register_vision


def register_all_tools(registry: McpRegistry) -> None:
    register_core(registry)
    register_actions(registry)
    register_vision(registry)
    register_skills(registry)
    register_isolation(registry)
