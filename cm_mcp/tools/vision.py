"""Vision / ROI MCP tool: cm_crop."""

from __future__ import annotations

from cm_mcp.registry import McpRegistry, ToolSpec


def register(registry: McpRegistry) -> None:
    registry.register_tool(
        ToolSpec(
            name="cm_crop",
            description="Capture an L3-redacted Tier 3 ROI image crop by element ref or x,y,w,h.",
            input_schema={
                "type": "object",
                "properties": {
                    "ref": {"type": "string"},
                    "rect": {"type": "string", "description": "x,y,w,h"},
                    "pad": {"type": "integer", "default": 24},
                    "max_dim": {"type": "integer", "default": 1024},
                    "out": {"type": "string"},
                    "hwnd": {"type": "string"},
                    "app": {"type": "string"},
                },
            },
            handler=lambda backend, args: backend.crop(args),
            annotations={
                "title": "L3-Redacted ROI Screenshot",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        )
    )
