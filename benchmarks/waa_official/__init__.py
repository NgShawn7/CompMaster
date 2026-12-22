"""Official Microsoft WindowsAgentArena (WAA) adapter for CompMaster.

Pure Python 3.9+ standard library only.  The container-side agent talks to a
CompMaster MCP Streamable HTTP server running inside the WAA Windows 11 VM and
to an OpenAI-compatible Chat Completions endpoint (OpenCode Go /
``deepseek-v4.1-flash`` by default).
"""

from __future__ import annotations

__all__ = [
    "CompMasterWaaAgent",
    "McpHttpClient",
    "WaaLlmClient",
]
