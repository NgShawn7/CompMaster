"""Shared constants, language helpers and per-server context for Control Center."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import threading
from typing import Any, Dict

DEFAULT_CONTROL_CENTER_PORT = 38452
CONTROL_CENTER_INFO_FILE = "control_center.json"
UI_SETTINGS_FILE = "ui_settings.json"
SUPPORTED_LANGUAGES = ("en", "vi", "zh")
DEFAULT_UI_LANGUAGE = "en"
_MAX_BODY_BYTES = 256 * 1024


def normalize_language(raw: Any, default: str = DEFAULT_UI_LANGUAGE) -> str:
    s = str(raw or "").strip().lower()
    if s.startswith("zh"):
        return "zh"
    if s.startswith("vi"):
        return "vi"
    if s.startswith("en"):
        return "en"
    d_raw = str(default or DEFAULT_UI_LANGUAGE).strip().lower()
    if d_raw.startswith("zh"):
        return "zh"
    if d_raw.startswith("vi"):
        return "vi"
    if d_raw.startswith("en"):
        return "en"
    return DEFAULT_UI_LANGUAGE


def _is_supported_language_input(raw: Any) -> bool:
    if not isinstance(raw, str):
        return False
    s = raw.strip().lower()
    if s in SUPPORTED_LANGUAGES:
        return True
    for code in SUPPORTED_LANGUAGES:
        if s.startswith(code + "-") or s.startswith(code + "_"):
            return True
    return False


@dataclass
class ControlCenterContext:
    """Per-server state captured by the request handler class."""

    sd: Path
    token: str
    bootstrap_state: Dict[str, Any]
    bootstrap_lock: threading.Lock
    session_token: str
    auth_html_bytes: bytes
