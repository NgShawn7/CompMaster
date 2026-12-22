import csv
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from policy import is_l3_sensitive_text
from policy_profile import get_env, load_policy_profile
try:
    import calc_helper
except ImportError:  # pragma: no cover - package-relative fallback
    from . import calc_helper

ROOT_DIR = Path(__file__).resolve().parent.parent


def _get_allowed_roots() -> List[Path]:
    roots = [ROOT_DIR.resolve(), Path.cwd().resolve(), Path(tempfile.gettempdir()).resolve()]
    extra = get_env("CM_ALLOWED_ROOTS", "CU_ALLOWED_ROOTS", "") or ""
    for item in extra.split(os.pathsep):
        item = item.strip()
        if item:
            try:
                roots.append(Path(item).resolve())
            except OSError:
                pass
    return roots


def _validate_tier0_path(target: str, state_dir: Optional[Path] = None) -> Tuple[Optional[Path], Optional[Dict[str, Any]]]:
    unrestricted = bool(load_policy_profile(state_dir).get("allowUnrestrictedTier0"))
    if not unrestricted and is_l3_sensitive_text(target):
        return (None, {"ok": False, "status": "L3_DENIED", "error": "Sensitive path blocked by L3 policy."})
    try:
        p = Path(target).resolve()
    except OSError as exc:
        return (None, {"ok": False, "status": "L3_DENIED", "error": f"Invalid path: {exc}"})

    if not unrestricted:
        if is_l3_sensitive_text(str(p)) or ".cm_state" in [part.lower() for part in p.parts]:
            return (None, {"ok": False, "status": "L3_DENIED", "error": "Sensitive path blocked by L3 policy."})

        allowed_roots = _get_allowed_roots()
        if not any(p == root or p.is_relative_to(root) for root in allowed_roots):
            return (None, {"ok": False, "status": "L3_DENIED", "error": "PATH_OUTSIDE_WORKSPACE: Access outside workspace is denied."})
    return (p, None)


def fs_list(target_dir: str, limit: int = 50, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    unrestricted = bool(load_policy_profile(state_dir).get("allowUnrestrictedTier0"))
    p, err = _validate_tier0_path(target_dir, state_dir=state_dir)
    if err is not None or p is None:
        return err or {"ok": False, "status": "L3_DENIED", "error": "Sensitive path blocked by L3 policy."}
    if not p.exists() or not p.is_dir():
        return {"ok": False, "status": "NOT_FOUND", "error": f"Directory not found: {p}"}

    items: List[Dict[str, Any]] = []
    for child in sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))[:limit]:
        if not unrestricted and (is_l3_sensitive_text(str(child)) or child.name.lower() == ".cm_state"):
            continue
        items.append({
            "name": child.name,
            "type": "dir" if child.is_dir() else "file",
            "size": child.stat().st_size if child.is_file() else 0,
        })
    return {"ok": True, "status": "OK", "path": str(p), "count": len(items), "items": items}


def fs_read(target_file: str, max_bytes: int = 8192, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p, err = _validate_tier0_path(target_file, state_dir=state_dir)
    if err is not None or p is None:
        return err or {"ok": False, "status": "L3_DENIED", "error": "Sensitive file blocked by L3 policy."}
    if not p.exists() or not p.is_file():
        return {"ok": False, "status": "NOT_FOUND", "error": f"File not found: {p}"}

    raw = p.read_bytes()[:max_bytes]
    return {
        "ok": True,
        "status": "OK",
        "path": str(p),
        "bytes_read": len(raw),
        "content": raw.decode("utf-8", errors="replace"),
    }


def csv_summary(target_file: str, sample_rows: int = 3, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p, err = _validate_tier0_path(target_file, state_dir=state_dir)
    if err is not None or p is None:
        return err or {"ok": False, "status": "L3_DENIED", "error": "Sensitive file blocked by L3 policy."}
    if not p.exists() or not p.is_file():
        return {"ok": False, "status": "NOT_FOUND", "error": f"CSV not found: {p}"}

    with p.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f)
        rows = list(reader)

    headers = rows[0] if rows else []
    data_rows = rows[1:] if len(rows) > 1 else []
    return {
        "ok": True,
        "status": "OK",
        "path": str(p.resolve()),
        "columns": headers,
        "row_count": len(data_rows),
        "sample": data_rows[:sample_rows],
    }


def calc_read(
    target_file: str,
    max_rows: int = 100,
    max_cols: int = 26,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    p, err = _validate_tier0_path(target_file, state_dir=state_dir)
    if err is not None or p is None:
        return err or {"ok": False, "status": "L3_DENIED", "error": "Sensitive file blocked by L3 policy."}
    if not p.exists() or not p.is_file():
        return {"ok": False, "status": "NOT_FOUND", "error": f"Spreadsheet not found: {p}"}
    suffix = p.suffix.lower()
    if suffix == ".ods":
        return calc_helper.read_ods_summary(p, max_rows=max_rows, max_cols=max_cols)
    if suffix == ".xlsx":
        return calc_helper.read_xlsx_summary(p, max_rows=max_rows, max_cols=max_cols)
    return {
        "ok": False,
        "status": "UNSUPPORTED_FORMAT",
        "error": f"Unsupported spreadsheet format '{suffix or '(none)'}'. Supported: .ods, .xlsx.",
    }


def calc_write(
    target_file: str,
    updates: Dict[str, Any],
    sheet: Optional[str] = None,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    p, err = _validate_tier0_path(target_file, state_dir=state_dir)
    if err is not None or p is None:
        return err or {"ok": False, "status": "L3_DENIED", "error": "Sensitive file blocked by L3 policy."}
    if not p.exists() or not p.is_file():
        return {"ok": False, "status": "NOT_FOUND", "error": f"Spreadsheet not found: {p}"}
    if p.suffix.lower() != ".ods":
        return {
            "ok": False,
            "status": "UNSUPPORTED_FORMAT",
            "error": "Structural calc write currently supports .ods only.",
        }
    if not isinstance(updates, dict) or not updates:
        return {
            "ok": False,
            "status": "INVALID_ARGS",
            "error": "updates must be a non-empty object mapping cell refs to values.",
        }
    return calc_helper.write_ods_cells(p, sheet, updates)


def com_probe(prog_id: str) -> Dict[str, Any]:
    safe_id = "".join(ch for ch in prog_id if ch.isalnum() or ch in "._-")
    ps_cmd = (
        f"$t = [Type]::GetTypeFromProgID('{safe_id}'); "
        f"if ($null -eq $t) {{ '{{\"available\":false}}' }} "
        f"else {{ '{{\"available\":true,\"clsid\":\"' + $t.GUID + '\"}}' }}"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_cmd],
        capture_output=True,
        text=True,
        timeout=8,
    )
    if proc.returncode != 0:
        return {"ok": False, "status": "COM_PROBE_FAILED", "error": proc.stderr.strip()}
    try:
        info = json.loads(proc.stdout.strip())
    except json.JSONDecodeError:
        info = {"available": False, "raw": proc.stdout.strip()}
    return {"ok": True, "status": "OK", "prog_id": safe_id, **info}
