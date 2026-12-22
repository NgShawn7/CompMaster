"""Single-Page Live Local Control Center web app & localhost API (`cm_mcp.control_center`).

Phase 4 split the original monolithic module into focused submodules while keeping
all legacy public/internal symbols re-exported from this package namespace.
"""

from __future__ import annotations

from collections import defaultdict
import contextlib
import hmac
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse
import urllib.request

from cm_mcp import __version__, lifecycle
from cm_mcp.autostart import get_autostart_status, set_autostart
from cm_mcp.logging_utils import get_logger, log_exception
from cm_mcp.paths import ROOT_DIR, ensure_sys_paths
from cm_mcp.setup_clients import (
    ALL_CLIENT_NAMES,
    CLIENT_DISPLAY_META,
    install_clients,
    run_doctor,
    sync_skills,
    uninstall_clients,
)
from cm_mcp.transports.http_local import is_allowed_host, is_allowed_origin
from cm_mcp.updater import (
    GITHUB_RELEASES_URL,
    apply_staged_update,
    check_for_updates,
    detect_install_kind,
    download_and_verify_release,
    get_update_status,
    has_system_profile,
)

ensure_sys_paths()

from cm_mcp._cli.audit_worm import WormAuditLog  # noqa: E402
from cm_mcp._daemon.skill_compiler import (  # noqa: E402
    SkillCompilationError,
    SkillStore,
    SkillTamperedError,
    TraceRecorder,
    compile_skill_from_traces,
    export_skill_pack,
    extract_structural_signature,
    import_skill_pack,
    inspect_skill_pack,
    mine_compilable_skills,
    validate_skill_id,
)
from cm_mcp._daemon.tier1_browser.human_takeover import clear_paused_for_human, get_paused_for_human  # noqa: E402
from cm_mcp._cli.policy_profile import (  # noqa: E402
    get_system_profile_path,
    load_policy_profile,
    update_local_app_rules,
    update_local_input_gap,
    write_local_policy_profile,
)
from cm_mcp._cli.token_telemetry import reset_metrics, summarize_metrics  # noqa: E402
from cm_mcp._cli import app_consent  # noqa: E402
from cm_mcp._cli import cm  # noqa: E402

from .common import (  # noqa: E402
    CONTROL_CENTER_INFO_FILE,
    DEFAULT_CONTROL_CENTER_PORT,
    DEFAULT_UI_LANGUAGE,
    SUPPORTED_LANGUAGES,
    UI_SETTINGS_FILE,
    _MAX_BODY_BYTES,
    normalize_language,
    _is_supported_language_input,
)
from .i18n.loader import load_i18n  # noqa: E402
from .renderer import (  # noqa: E402
    render_control_center_html as _render_control_center_html_impl,
    render_locked_control_center_html as _render_locked_control_center_html_impl,
)
from .settings import (  # noqa: E402
    _safe_update_status,
    _ui_settings_payload,
    read_ui_settings,
    write_ui_settings,
)
from .state import (  # noqa: E402
    _build_unified_log,
    _summarize_trace_steps,
    collect_control_center_state,
)
from .diagnostics import (  # noqa: E402
    _collect_pip_diagnostics,
    _collect_worm_status,
    _sanitize_doctor_summary,
    _summarize_binary_integrity,
    _summarize_skill_status,
    collect_app_consent_state,
    collect_skill_studio_state,
    collect_system_diagnostics,
)

logger = get_logger(__name__)

_CC_I18N, _LOCKED_I18N = load_i18n()


def _render_control_center_html(csrf_token: str) -> str:
    return _render_control_center_html_impl(csrf_token, _CC_I18N)


def _render_locked_control_center_html(language: str = DEFAULT_UI_LANGUAGE) -> str:
    return _render_locked_control_center_html_impl(language, _LOCKED_I18N)


from .auth import AuthMixin, handle_auth_get  # noqa: E402,F401
from .server import (  # noqa: E402
    _ExclusiveThreadingHTTPServer,
    _start_update_check_thread,
    create_control_center_server,
    ensure_control_center_process,
    read_live_control_center,
    serve_control_center,
)
