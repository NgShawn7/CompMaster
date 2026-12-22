"""UI settings and update-status helpers for the Control Center package."""

from __future__ import annotations

import contextlib
import json
import logging
import os
from pathlib import Path
import secrets
from typing import Any, Dict, Optional

from cm_mcp.logging_utils import get_logger, log_exception
from .common import DEFAULT_UI_LANGUAGE, SUPPORTED_LANGUAGES, UI_SETTINGS_FILE, normalize_language

logger = get_logger(__name__)


def read_ui_settings(state_dir: Path) -> Dict[str, Any]:
    sd = Path(state_dir)
    language = DEFAULT_UI_LANGUAGE
    auto_check = False
    auto_apply = False
    try:
        path = sd / UI_SETTINGS_FILE
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict):
                language = normalize_language(data.get("language"), DEFAULT_UI_LANGUAGE)
                if isinstance(data.get("autoCheckUpdates"), bool):
                    auto_check = data["autoCheckUpdates"]
                if isinstance(data.get("autoApplyUpdates"), bool):
                    auto_apply = data["autoApplyUpdates"]
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        log_exception(
            logger,
            "Failed to read UI settings; using defaults",
            exc,
            level=logging.WARNING,
        )
    return {
        "language": language,
        "autoCheckUpdates": auto_check,
        "autoApplyUpdates": auto_apply,
    }


def write_ui_settings(
    state_dir: Path,
    *,
    language: Optional[str] = None,
    auto_check_updates: Optional[bool] = None,
    auto_apply_updates: Optional[bool] = None,
) -> Dict[str, Any]:
    sd = Path(state_dir)
    current = read_ui_settings(sd)
    next_language = current["language"]
    if language is not None:
        next_language = normalize_language(language, current["language"])
    next_check = current["autoCheckUpdates"]
    if auto_check_updates is not None:
        next_check = bool(auto_check_updates)
    next_apply = current["autoApplyUpdates"]
    if auto_apply_updates is not None:
        next_apply = bool(auto_apply_updates)
    payload = {
        "language": next_language,
        "autoCheckUpdates": bool(next_check),
        "autoApplyUpdates": bool(next_apply),
    }
    sd.mkdir(parents=True, exist_ok=True)
    tmp_path = sd / f"{UI_SETTINGS_FILE}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp_path, sd / UI_SETTINGS_FILE)
    finally:
        with contextlib.suppress(OSError):
            if tmp_path.exists():
                tmp_path.unlink()
    return payload


def _ui_settings_payload(state_dir: Path) -> Dict[str, Any]:
    settings = read_ui_settings(state_dir)
    return {
        "language": settings["language"],
        "supportedLanguages": list(SUPPORTED_LANGUAGES),
        "autoCheckUpdates": settings["autoCheckUpdates"],
        "autoApplyUpdates": settings["autoApplyUpdates"],
    }


def _safe_update_status(state_dir: Path) -> Dict[str, Any]:
    from cm_mcp import control_center as cc

    try:
        return cc.get_update_status(Path(state_dir), cc.ROOT_DIR, cc.__version__)
    except Exception as exc:  # noqa: BLE001 - fallback status must never break the UI
        return {
            "ok": True,
            "status": "NEVER_CHECKED",
            "currentVersion": cc.__version__,
            "latestVersion": None,
            "latestTag": None,
            "updateAvailable": False,
            "releaseUrl": cc.GITHUB_RELEASES_URL,
            "publishedAt": None,
            "releaseNotes": "",
            "installKind": "mcp_zip",
            "checkedAt": None,
            "cached": False,
            "lastCheckOk": None,
            "error": str(exc)[:200],
        }
