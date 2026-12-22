"""Compatibility shim: legacy path re-exports `cm_mcp._daemon.tier1_browser.aria_normalizer` (kept outside wheel packages)."""
from __future__ import annotations
import sys as _sys
from pathlib import Path as _Path
_ROOT = str(_Path(__file__).resolve().parents[2])
if _ROOT not in _sys.path:
    _sys.path.insert(0, _ROOT)
import importlib as _importlib
_impl = _importlib.import_module('cm_mcp._daemon.tier1_browser.aria_normalizer')
globals().update({k: v for k, v in vars(_impl).items() if not (k.startswith('__') and k.endswith('__'))})
_sys.modules[__name__] = _impl
