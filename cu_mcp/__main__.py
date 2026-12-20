"""Allow `python -m cu_mcp ...` and direct `pythonw .../cu_mcp/__main__.py ...` execution."""

from __future__ import annotations

import os
from pathlib import Path
import sys

_SCRIPT_DIR = Path(__file__).resolve().parent
_ROOT_DIR = str(_SCRIPT_DIR.parent)
_NORM_SCRIPT_DIR = os.path.normcase(os.path.abspath(str(_SCRIPT_DIR)))
# Direct script execution puts cu_mcp/ on sys.path[0]; cu_mcp/cli.py would otherwise
# shadow the top-level cli/ modules (e.g. `from cli.policy import ...`).
sys.path = [
    entry
    for entry in sys.path
    if entry and os.path.normcase(os.path.abspath(entry)) != _NORM_SCRIPT_DIR
]
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from cu_mcp.cli import main

if __name__ == "__main__":
    sys.exit(main())
