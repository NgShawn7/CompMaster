"""Action MCP tools: cm_act, cm_mouse, cm_key, cm_launch, cm_batch."""

from __future__ import annotations

from cm_mcp.registry import McpRegistry, ToolSpec


def register(registry: McpRegistry) -> None:
    registry.register_tool(
        ToolSpec(
            name="cm_act",
            description="Execute UIA Pattern, Mouse (click/right_click/double_click/hover), or Keyboard action on an element ref (e1..eN or v1..vN) from latest cm_state.",
            input_schema={
                "type": "object",
                "properties": {
                    "ref": {"type": "string", "description": "Element ref ID such as e3 or v2."},
                    "action": {
                        "type": "string",
                        "enum": ["invoke", "click", "right_click", "double_click", "hover", "set_value", "toggle", "select", "expand", "scroll_item", "scroll", "press_key", "hotkey", "type_text"],
                    },
                    "val": {"type": "string", "description": "Value or key spec for set_value/hotkey/type_text; scroll direction for scroll (down/up/left/right/page_down/page_up/page_left/page_right; default down)."},
                    "submit": {"type": "boolean", "default": False, "description": "When action is 'set_value', press Enter immediately after setting the value (1-turn Save As / form submit)."},
                    "approved": {"type": "boolean", "description": "Set true ONLY after explicit user approval for L2 commit actions."},
                    "require_foreground": {"type": "boolean"},
                    "background_only": {"type": "boolean", "default": False, "description": "Refuse actions that would require foreground focus, mouse fallback, or keyboard input instead of activating the window."},
                    "dry_run": {"type": "boolean", "default": False, "description": "Validate policy and predict execution method without sending IPC or changing UI state."},
                    "return_state": {"type": "boolean", "default": True, "description": "Append compact post-action <untrusted_ui> snapshot in the same response (default true)."},
                    "state_diff": {"type": "boolean", "default": False, "description": "If return_state is true, render only structural changes vs previous snapshot."},
                },
                "required": ["ref", "action"],
            },
            handler=lambda backend, args: backend.act(args),
            annotations={
                "title": "UI Element Action",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": False,
                "openWorldHint": True,
            },
        )
    )

    registry.register_tool(
        ToolSpec(
            name="cm_mouse",
            description="Control physical desktop mouse (move, hover, click, right_click, double_click, middle_click, drag, scroll) using DPI-aware screen coordinates with L3/UIPI/PiP safety.",
            input_schema={
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["move", "hover", "click", "left_click", "right_click", "double_click", "middle_click", "drag", "scroll"]},
                    "x": {"type": "integer", "description": "Screen X coordinate (physical desktop pixels)."},
                    "y": {"type": "integer", "description": "Screen Y coordinate (physical desktop pixels)."},
                    "end_x": {"type": "integer", "description": "Target X coordinate for drag."},
                    "end_y": {"type": "integer", "description": "Target Y coordinate for drag."},
                    "start_phrase": {"type": "string", "description": "Optional OCR word-span start/end phrases for action='drag' to select text on documents/PDFs without TextPattern."},
                    "end_phrase": {"type": "string", "description": "Optional OCR word-span start/end phrases for action='drag' to select text on documents/PDFs without TextPattern."},
                    "delta": {"type": "integer", "description": "Wheel notches for scroll (negative = scroll down, default -3)."},
                    "horizontal": {"type": "boolean", "description": "Horizontal wheel scroll."},
                    "steps": {"type": "integer", "description": "Interpolation steps for drag (2..30)."},
                    "hwnd": {"type": "string", "description": "Optional expected target HWND."},
                    "require_foreground": {"type": "boolean"},
                    "approved": {"type": "boolean"},
                    "return_state": {"type": "boolean", "default": True, "description": "Append compact post-action <untrusted_ui> snapshot in the same response (default true)."},
                    "state_diff": {"type": "boolean", "default": False},
                },
                "required": ["action"],
            },
            handler=lambda backend, args: backend.mouse(args),
            annotations={
                "title": "Physical Mouse Control",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": False,
                "openWorldHint": True,
            },
        )
    )

    registry.register_tool(
        ToolSpec(
            name="cm_key",
            description="Send hardware ScanCode hotkeys (supports both window-targeted and global system hotkeys like Ctrl+Shift+Esc) or UTF-16 Unicode text.",
            input_schema={
                "type": "object",
                "properties": {
                    "keys_or_text": {"type": "string", "description": "Hotkey combo (e.g. Ctrl+Shift+Esc, Ctrl+S, Enter) or text for type_text."},
                    "mode": {"type": "string", "enum": ["hotkey", "press_key", "type_text"], "default": "hotkey"},
                    "app": {"type": "string"},
                    "hwnd": {"type": "string"},
                    "global_hotkey": {"type": "boolean", "description": "Set true to send system-wide hotkey without requiring a target window."},
                    "browser": {"type": "boolean"},
                    "tab_id": {"type": "integer"},
                    "repeat": {"type": "integer", "default": 1},
                    "interval_ms": {"type": "integer", "default": 15},
                    "require_foreground": {"type": "boolean"},
                    "no_activate": {"type": "boolean"},
                    "background_only": {"type": "boolean", "default": False, "description": "Refuse if foreground focus or physical SendInput would be required."},
                    "approved": {"type": "boolean"},
                    "return_state": {"type": "boolean", "default": True, "description": "Append compact post-action <untrusted_ui> snapshot in the same response (default true)."},
                    "state_diff": {"type": "boolean", "default": False},
                },
                "required": ["keys_or_text"],
            },
            handler=lambda backend, args: backend.key(args),
            annotations={
                "title": "Keyboard & Hotkey Input",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": False,
                "openWorldHint": True,
            },
        )
    )

    registry.register_tool(
        ToolSpec(
            name="cm_launch",
            description="Launch a desktop application, system tool (taskmgr, notepad, calc), or URI on the real desktop.",
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "App name, executable path, or URI (e.g. taskmgr, notepad, ms-settings:display)."},
                    "args": {"type": "string"},
                    "working_dir": {"type": "string"},
                    "approved": {"type": "boolean", "description": "Set true after user confirmation when launching non-allowlisted executables in strict mode."},
                    "return_state": {"type": "boolean", "default": True, "description": "Append compact post-launch <untrusted_ui> snapshot in the same response (default true)."},
                    "state_diff": {"type": "boolean", "default": False},
                    "wait_ms": {"type": "integer", "default": 600, "description": "Settle wait in ms before capturing post-launch state (default 600)."},
                },
                "required": ["target"],
            },
            handler=lambda backend, args: backend.launch(args),
            annotations={
                "title": "Launch App or URI",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": False,
                "openWorldHint": True,
            },
        )
    )

    registry.register_tool(
        ToolSpec(
            name="cm_batch",
            description="Execute 1..5 speculative UI/key/wait_for steps in one round-trip.",
            input_schema={
                "type": "object",
                "properties": {
                    "actions": {
                        "type": "array",
                        "items": {"type": "object"},
                        "description": "List of 1..5 action step dicts. Supported shapes: UIA {'ref':'e1','action':'set_value|invoke|click|select|expand|scroll|scroll_item|toggle','val':'...'} (scroll val is a direction), Key {'key':'Ctrl+S','mode':'hotkey|press_key|type_text'} (or {'type':'key','keys_or_text':'...','mode':'...'}), Mouse {'type':'mouse','action':'click|drag','x':100,'y':200,'end_x':300,'end_y':400}, Wait {'wait_for':{'nameContains':'...','timeoutMs':2000}} (also supports 'gone':true or 'disappeared':true to wait for an element/modal/window to close, e.g. {'wait_for':{'nameContains':'Save as','gone':true,'timeoutMs':2000}} or {'wait_for':{'gone':true,'timeoutMs':2000}}), Idle {'wait_for_idle':{'stableMs':120,'timeoutMs':2000}}.",
                    },
                    "approved": {"type": "boolean"},
                    "background_only": {"type": "boolean", "default": False, "description": "Refuse if foreground focus or physical SendInput would be required."},
                    "return_state": {"type": "boolean", "default": True, "description": "Append compact post-batch <untrusted_ui> snapshot in the same response (default true)."},
                    "state_diff": {"type": "boolean", "default": False},
                },
                "required": ["actions"],
            },
            handler=lambda backend, args: backend.batch(args),
            annotations={
                "title": "Speculative Batch Actions",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": False,
                "openWorldHint": True,
            },
        )
    )
