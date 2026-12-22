"""Load Control Center translation tables from packaged JSON resources."""

from __future__ import annotations

from importlib import resources
import json
from typing import Dict, Tuple

SUPPORTED_LANGUAGE_CODES = ("en", "vi", "zh")


def _read_language(lang: str) -> Dict[str, Dict[str, str]]:
    resource = resources.files("cm_mcp.control_center").joinpath("i18n").joinpath(f"{lang}.json")
    raw = resource.read_bytes().decode("utf-8")
    data = json.loads(raw)
    return {
        "cc": {str(k): str(v) for k, v in data["cc"].items()},
        "locked": {str(k): str(v) for k, v in data["locked"].items()},
    }


def load_i18n() -> Tuple[Dict[str, Dict[str, str]], Dict[str, Dict[str, str]]]:
    """Return ``(cc_i18n, locked_i18n)`` tables for en/vi/zh."""
    cc_table: Dict[str, Dict[str, str]] = {}
    locked_table: Dict[str, Dict[str, str]] = {}
    for lang in SUPPORTED_LANGUAGE_CODES:
        data = _read_language(lang)
        cc_table[lang] = data["cc"]
        locked_table[lang] = data["locked"]
    return cc_table, locked_table
