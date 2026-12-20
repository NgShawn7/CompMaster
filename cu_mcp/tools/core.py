"""Core MCP tools: cu_status, cu_state, cu_control, cu_metrics."""

from __future__ import annotations

from cu_mcp.registry import McpRegistry, ToolSpec


def register(registry: McpRegistry) -> None:
    registry.register_tool(
        ToolSpec(
            name="cu_status",
            description="Check daemon/watchdog/policy status, effective appRules & pending app consents, active client leases, KILL_SWITCH latch, and token telemetry summary. Does not auto-start unless auto_start=true.",
            input_schema={
                "type": "object",
                "properties": {
                    "auto_start": {"type": "boolean", "description": "Optional. If true, starts CuWatchdog+CuEngine when not running (default false)."},
                },
            },
            handler=lambda backend, args: backend.status(args),
            annotations={
                "title": "Desktop Engine Status",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        )
    )

    registry.register_tool(
        ToolSpec(
            name="cu_state",
            description="List visible desktop windows or inspect compact UIA + Tier 2 OCR/Vision elements (<untrusted_ui>) for a window or browser tab. Auto-bootstraps desktop engine if needed.",
            input_schema={
                "type": "object",
                "properties": {
                    "app": {"type": "string", "description": "Substring of process name or window title."},
                    "hwnd": {"type": "string", "description": "Hex HWND (e.g. 0x001204A0)."},
                    "browser": {"type": "boolean", "description": "Inspect connected Chrome MV3 extension tab instead of desktop UIA."},
                    "tab_id": {"type": "integer", "description": "Specific Chrome tab ID."},
                    "diff": {"type": "boolean", "description": "Show only element changes vs previous snapshot."},
                    "vision": {"type": "boolean", "description": "Force Tier 2 local OCR/Vision fusion."},
                    "som": {"type": "boolean", "description": "Render Set-of-Marks overlay PNG."},
                    "include_shell": {"type": "boolean", "description": "Include Windows Taskbar/Shell windows in list-windows."},
                    "scope": {"type": "string", "enum": ["content", "window"], "default": "content", "description": "Browser UIA scope: 'content' focuses on page Document (RootWebArea); 'window' includes browser toolbar/tabs."},
                    "query": {"type": "string", "description": "Filter elements by case-insensitive substring on name/id/value/role."},
                    "interactive_only": {"type": "boolean", "description": "Show only actionable/interactive elements."},
                    "include_bounds": {"type": "boolean", "default": False, "description": "Include pixel bounding boxes (x,y,w,h) on every UIA node (default false to save tokens; cu_act uses ref IDs directly)."},
                    "max_inline": {"type": "integer", "description": "Maximum elements rendered inline (default 80, or 45 for dense Explorer/VS Code trees)."},
                    "ground": {"type": "string", "description": "Optional visual target description. Checks Tier 1 UIA -> Tier 2 WinRT OCR first, then falls back to opt-in Local Grounding VLM (CU_GROUNDING_URL) and injects a clickable vK ref."},
                },
            },
            handler=lambda backend, args: backend.state(args),
            annotations={
                "title": "Inspect Desktop / Browser UI",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": True,
            },
        )
    )

    registry.register_tool(
        ToolSpec(
            name="cu_control",
            description="Control safety latch, privileges, and per-app consent: emergency kill, resume, resume_kill (requires approved=true), set_profile, 1-click UAC elevate, list_apps, app_consent (allow/deny requires approved=true), or revoke_app.",
            input_schema={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "kill",
                            "resume",
                            "resume_kill",
                            "set_profile",
                            "elevate",
                            "list_apps",
                            "app_consent",
                            "revoke_app",
                        ],
                    },
                    "mode": {"type": "string", "enum": ["strict", "turbo", "unrestricted"]},
                    "auto_revert_minutes": {"type": "integer", "description": "Optional auto-revert timer in minutes when mode='unrestricted' (default 30; 0 disables timer)."},
                    "revert_on_reboot": {"type": "boolean", "default": True, "description": "When mode='unrestricted', revert back to strict after Windows reboot (default true)."},
                    "approved": {"type": "boolean"},
                    "reset_kill": {"type": "boolean"},
                    "decision": {"type": "string", "enum": ["allow", "deny"], "description": "Consent decision for action='app_consent'."},
                    "scope": {"type": "string", "enum": ["session", "persistent"], "description": "Consent scope for action='app_consent' (default 'session')."},
                    "request_id": {"type": "string", "description": "Pending consent requestId from CONSENT_REQUIRED detail for action='app_consent'."},
                    "grant_id": {"type": "string", "description": "Grant ID to revoke for action='revoke_app'."},
                    "hwnd": {"type": "string", "description": "Hex HWND of the target app window."},
                    "pid": {"type": "integer", "description": "Target process PID."},
                    "exe": {"type": "string", "description": "Target executable path (or normalized exe filter for revoke_app)."},
                    "aumid": {"type": "string", "description": "Optional AUMID filter for revoke_app."},
                    "publisher": {"type": "string", "description": "Optional publisher filter for revoke_app."},
                    "all_session": {"type": "boolean", "description": "Revoke all session-scoped grants (for action='revoke_app')."},
                    "clear_pending": {"type": "boolean", "description": "Also clear matching pending consent requests (for action='revoke_app')."},
                },
                "required": ["action"],
            },
            handler=lambda backend, args: backend.control(args),
            annotations={
                "title": "Watchdog & Policy Control",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": False,
                "openWorldHint": False,
            },
        )
    )

    registry.register_tool(
        ToolSpec(
            name="cu_metrics",
            description="Inspect token consumption & estimated savings telemetry across cu_* calls, or render an offline interactive HTML dashboard.",
            input_schema={
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["summary", "dashboard", "reset"], "default": "summary"},
                    "limit": {"type": "integer", "default": 100},
                    "since_hours": {"type": "number", "description": "Optional time window in hours."},
                    "out": {"type": "string", "description": "Optional custom output HTML path for dashboard."},
                    "open_browser": {"type": "boolean", "description": "Open the generated HTML dashboard in default browser."},
                    "approved": {"type": "boolean", "description": "Required when action='reset'."},
                },
            },
            handler=lambda backend, args: backend.metrics(args),
            annotations={
                "title": "Token Telemetry & Dashboard",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        )
    )
