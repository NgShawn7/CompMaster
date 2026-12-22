"""Render the Control Center HTML pages from packaged static resources."""

from __future__ import annotations

from importlib import resources
import json
from typing import Dict

from cm_mcp import __version__
from .common import DEFAULT_UI_LANGUAGE, normalize_language


def _read_static(name: str) -> str:
    resource = resources.files("cm_mcp.control_center").joinpath("static").joinpath(name)
    return resource.read_bytes().decode("utf-8")


def render_control_center_html(csrf_token: str, i18n: Dict[str, Dict[str, str]]) -> str:
    html = _read_static("index.html")
    html = html.replace("__STYLES__", _read_static("styles.css")).replace(
        "__APP_JS__", _read_static("app.js")
    )
    html = html.replace("__CSRF_JSON__", json.dumps(csrf_token)).replace(
        "__I18N_JSON__", json.dumps(i18n, ensure_ascii=False)
    )
    version_text = "v" + str(__version__)
    html = html.replace(
        'id="updCurrentVersion" class="kv-val mono">\u2014</span>',
        f'id="updCurrentVersion" class="kv-val mono">{version_text}</span>',
    )
    html = html.replace(
        'id="footVersion" class="mono">...</span>',
        f'id="footVersion" class="mono">{version_text}</span>',
    )
    return html


def render_locked_control_center_html(
    language: str, locked_i18n: Dict[str, Dict[str, str]]
) -> str:
    locked_lang = json.dumps(normalize_language(language, DEFAULT_UI_LANGUAGE))
    template = _read_static("locked.html")
    return template.replace("__LOCKED_LANG_JSON__", locked_lang).replace(
        "__LOCKED_I18N_JSON__", json.dumps(locked_i18n, ensure_ascii=False)
    )
