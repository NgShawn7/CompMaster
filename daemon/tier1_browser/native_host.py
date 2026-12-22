"""Compatibility shim: legacy path re-exports `cm_mcp._daemon.tier1_browser.native_host` (kept outside wheel packages)."""
from __future__ import annotations
import sys as _sys
from pathlib import Path as _Path
_ROOT = str(_Path(__file__).resolve().parents[2])
if _ROOT not in _sys.path:
    _sys.path.insert(0, _ROOT)

if __name__ == "__main__":
    import runpy
    runpy.run_module('cm_mcp._daemon.tier1_browser.native_host', run_name="__main__", alter_sys=True)
else:
    import importlib as _importlib
    _impl = _importlib.import_module('cm_mcp._daemon.tier1_browser.native_host')
    _sys.modules[__name__] = _impl
