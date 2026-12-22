"""Allow `python -m cm_mcp ...` and direct `pythonw .../cm_mcp/__main__.py ...` execution."""

from __future__ import annotations

import os
from pathlib import Path
import sys

_SCRIPT_DIR = Path(__file__).resolve().parent
_ROOT_DIR = str(_SCRIPT_DIR.parent)
_NORM_SCRIPT_DIR = os.path.normcase(os.path.abspath(str(_SCRIPT_DIR)))
# Direct script execution puts cm_mcp/ on sys.path[0]; insert the repo/install root
# instead so package imports resolve consistently for both -m and direct execution.
sys.path = [
    entry
    for entry in sys.path
    if entry and os.path.normcase(os.path.abspath(entry)) != _NORM_SCRIPT_DIR
]
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

# Under Windows pythonw.exe (logon autostart), sys.stdout/sys.stderr are None.
# Bind missing streams to os.devnull so startup banners or print() never crash.
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")

from cm_mcp.cli import main

if __name__ == "__main__":
    sys.exit(main())
