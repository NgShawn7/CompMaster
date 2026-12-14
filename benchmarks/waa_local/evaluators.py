"""Deterministic evaluators for the local WAA benchmark tasks.

Pure Python 3.12 standard library only.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import struct
import sys
import tempfile
import time
import zlib
from pathlib import Path

# ---------------------------------------------------------------------------
# Import shared constants/helpers from .test_webapp with fallback handling so
# this module works both as a package module and as a standalone script.
# ---------------------------------------------------------------------------
try:  # pragma: no cover - import path depends on invocation style
    from .test_webapp import (  # type: ignore
        EXPECTED_DOWNLOAD_SHA256,
        compute_expected_top3_active_sum,
    )
except Exception:  # pragma: no cover
    try:
        _here = Path(__file__).resolve().parent
        if str(_here) not in sys.path:
            sys.path.insert(0, str(_here))
        from test_webapp import (  # type: ignore
            EXPECTED_DOWNLOAD_SHA256,
            compute_expected_top3_active_sum,
        )
    except Exception:
        # Last-resort fallbacks so the module remains importable.
        EXPECTED_DOWNLOAD_SHA256 = (
            "0000000000000000000000000000000000000000000000000000000000000000"
        )

        def compute_expected_top3_active_sum() -> int:  # type: ignore
            return 0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _result(passed: bool, detail: str) -> dict:
    return {"passed": bool(passed), "score": 1.0 if passed else 0.0, "detail": detail}


def _read_text(path: Path) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    for enc in ("utf-8-sig", "utf-8"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _calc_used(trace_meta: dict | None) -> bool:
    if not trace_meta:
        return False
    if trace_meta.get("used_calc"):
        return True
    tools = str(trace_meta.get("tools_used", "")).lower()
    return "calc" in tools


def _png_dimensions(data: bytes) -> tuple[int, int] | None:
    """Return (width, height) from a PNG IHDR chunk, or None if invalid."""
    if len(data) < 24:
        return None
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    # First chunk must be IHDR: length(4) type(4) data(13) crc(4)
    length = struct.unpack(">I", data[8:12])[0]
    ctype = data[12:16]
    if ctype != b"IHDR" or length != 13:
        return None
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def _png_has_valid_idat(data: bytes) -> bool:
    """Walk PNG chunks and try to decompress IDAT data."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return False
    pos = 8
    idat = bytearray()
    saw_idat = False
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        start = pos + 8
        end = start + length
        if end + 4 > len(data):
            break
        if ctype == b"IDAT":
            saw_idat = True
            idat.extend(data[start:end])
        pos = end + 4
        if ctype == b"IEND":
            break
    if not saw_idat or not idat:
        return False
    try:
        zlib.decompress(bytes(idat))
        return True
    except zlib.error:
        return False


# ---------------------------------------------------------------------------
# Individual task evaluators
# ---------------------------------------------------------------------------
def _eval_waa01(sandbox_dir: Path, webapp_state: dict, trace_meta: dict | None) -> dict:
    expected = "CompMaster Benchmark - Đánh giá #2026"
    text = _read_text(sandbox_dir / "note_vi.txt")
    if text is None:
        return _result(False, "note_vi.txt missing or unreadable")
    if text.strip() == expected:
        return _result(True, "note_vi.txt content matches expected Vietnamese text")
    return _result(False, f"note_vi.txt content mismatch: {text.strip()!r}")


def _eval_waa02(sandbox_dir: Path, webapp_state: dict, trace_meta: dict | None) -> dict:
    expected = "omega beta omega gamma omega"
    text = _read_text(sandbox_dir / "replace_src.txt")
    if text is None:
        return _result(False, "replace_src.txt missing or unreadable")
    stripped = text.strip()
    if stripped != expected:
        return _result(False, f"replace_src.txt content mismatch: {stripped!r}")
    if "alpha" in stripped:
        return _result(False, "replace_src.txt still contains 'alpha'")
    return _result(True, "replace_src.txt correctly replaced all 3 occurrences")


def _eval_waa03(sandbox_dir: Path, webapp_state: dict, trace_meta: dict | None) -> dict:
    if not _calc_used(trace_meta):
        return _result(False, "Calculator was not used according to trace_meta")
    result_text = _read_text(sandbox_dir / "calc_result.txt") or ""
    final_answer = str((trace_meta or {}).get("final_answer", ""))
    if "6080" in result_text or "6080" in final_answer:
        return _result(True, "Calculator used and result 6080 found")
    return _result(False, "Calculator used but result 6080 not found")


def _eval_waa04(sandbox_dir: Path, webapp_state: dict, trace_meta: dict | None) -> dict:
    csv_path = sandbox_dir / "sales.csv"
    text = _read_text(csv_path)
    if text is None:
        return _result(False, "sales.csv missing or unreadable")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return _result(False, "sales.csv is empty")
    header = [h.strip() for h in lines[0].split(",")]
    try:
        status_idx = header.index("status")
        amount_idx = header.index("amount")
    except ValueError:
        return _result(False, f"sales.csv missing required columns: {header}")
    gt_count = 0
    gt_total = 0.0
    for ln in lines[1:]:
        parts = [p.strip() for p in ln.split(",")]
        if len(parts) <= max(status_idx, amount_idx):
            continue
        if parts[status_idx] == "paid":
            gt_count += 1
            try:
                gt_total += float(parts[amount_idx])
            except ValueError:
                return _result(False, f"invalid amount in sales.csv: {parts[amount_idx]!r}")
    summary_text = _read_text(sandbox_dir / "sales_summary.json")
    if summary_text is None:
        return _result(False, "sales_summary.json missing or unreadable")
    try:
        data = json.loads(summary_text)
    except json.JSONDecodeError as exc:
        return _result(False, f"sales_summary.json invalid JSON: {exc}")
    if not isinstance(data, dict):
        return _result(False, "sales_summary.json is not a JSON object")
    try:
        got_count = int(data.get("count"))
        got_total = float(data.get("total"))
    except (TypeError, ValueError):
        return _result(False, "sales_summary.json missing numeric count/total")
    if got_count != gt_count:
        return _result(False, f"count mismatch: got {got_count}, expected {gt_count}")
    if abs(got_total - gt_total) > 1e-6:
        return _result(False, f"total mismatch: got {got_total}, expected {gt_total}")
    return _result(True, f"summary matches ground truth (count={gt_count}, total={gt_total})")


def _eval_waa05(sandbox_dir: Path, webapp_state: dict, trace_meta: dict | None) -> dict:
    expected = {
        "fullname": "Nguyen Van A",
        "email": "a@bench.local",
        "role": "Engineer",
        "notes": "WAA-05",
    }
    form = webapp_state.get("form")
    if form == expected:
        return _result(True, "form state matches expected values")
    return _result(False, f"form state mismatch: {form!r}")


def _eval_waa06(sandbox_dir: Path, webapp_state: dict, trace_meta: dict | None) -> dict:
    table = webapp_state.get("table")
    if not isinstance(table, dict):
        return _result(False, "table state missing")
    try:
        submitted = int(table.get("submitted_sum"))
    except (TypeError, ValueError):
        return _result(False, "table.submitted_sum missing or non-numeric")
    expected = int(compute_expected_top3_active_sum())
    if submitted == expected:
        return _result(True, f"submitted_sum matches expected {expected}")
    return _result(False, f"submitted_sum mismatch: got {submitted}, expected {expected}")


def _eval_waa07(sandbox_dir: Path, webapp_state: dict, trace_meta: dict | None) -> dict:
    expected = {"project": "CompMaster", "region": "APAC", "confirmed": True}
    wizard = webapp_state.get("wizard")
    if wizard == expected:
        return _result(True, "wizard state matches expected values")
    return _result(False, f"wizard state mismatch: {wizard!r}")


def _eval_waa08(sandbox_dir: Path, webapp_state: dict, trace_meta: dict | None) -> dict:
    target = sandbox_dir / "downloads" / "sample_report.txt"
    deadline = time.monotonic() + 1.0
    while not target.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    if not target.exists():
        return _result(False, "downloads/sample_report.txt not found")
    try:
        data = target.read_bytes()
    except OSError as exc:
        return _result(False, f"failed to read download: {exc}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != EXPECTED_DOWNLOAD_SHA256:
        return _result(False, f"download SHA-256 mismatch: {digest}")
    try:
        hits = int(webapp_state.get("download_hits", 0))
    except (TypeError, ValueError):
        hits = 0
    if hits < 1:
        return _result(False, f"download_hits too low: {hits}")
    return _result(True, "download verified (hash + hit count)")


def _eval_waa09(sandbox_dir: Path, webapp_state: dict, trace_meta: dict | None) -> dict:
    path = sandbox_dir / "config_target.py"
    src = _read_text(path)
    if src is None:
        return _result(False, "config_target.py missing or unreadable")
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return _result(False, f"config_target.py syntax error: {exc}")
    values: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id in ("VERSION", "MODE"):
                    try:
                        values[tgt.id] = ast.literal_eval(node.value)
                    except (ValueError, SyntaxError):
                        pass
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id in ("VERSION", "MODE") and node.value is not None:
                try:
                    values[node.target.id] = ast.literal_eval(node.value)
                except (ValueError, SyntaxError):
                    pass
    if values.get("VERSION") != "2.1.0":
        return _result(False, f"VERSION mismatch: {values.get('VERSION')!r}")
    if values.get("MODE") != "bench":
        return _result(False, f"MODE mismatch: {values.get('MODE')!r}")
    # Extra safety: ensure the file compiles.
    try:
        compile(src, str(path), "exec")
    except SyntaxError as exc:
        return _result(False, f"config_target.py failed to compile: {exc}")
    return _result(True, "config_target.py has VERSION=2.1.0 and MODE=bench")


def _eval_waa10(sandbox_dir: Path, webapp_state: dict, trace_meta: dict | None) -> dict:
    text = _read_text(sandbox_dir / "multi_app.txt")
    if text is None:
        return _result(False, "multi_app.txt missing or unreadable")
    stripped = text.strip()
    has_value = stripped == "6000" or re.search(r"(?<!\d)6000(?!\d)", text) is not None
    if not has_value:
        return _result(False, f"multi_app.txt does not contain 6000: {stripped!r}")
    if not _calc_used(trace_meta):
        return _result(False, "Calculator was not used according to trace_meta")
    return _result(True, "multi_app.txt contains 6000 and Calculator was used")


def _eval_waa11(sandbox_dir: Path, webapp_state: dict, trace_meta: dict | None) -> dict:
    meta = trace_meta or {}
    if meta.get("skill_replay_passed") is True:
        return _result(True, "skill replay passed (5/5)")
    if meta.get("w11_completed") is True:
        return _result(True, "w11_completed flag set")
    text = _read_text(sandbox_dir / "skill_output.txt")
    if text is not None:
        lowered = text.lower()
        if "skill" in lowered or "replay" in lowered or "passed" in lowered:
            return _result(True, "skill_output.txt contains expected text")
    return _result(False, "skill replay not verified")


def _eval_waa12(sandbox_dir: Path, webapp_state: dict, trace_meta: dict | None) -> dict:
    path = sandbox_dir / "drawing.png"
    if not path.exists():
        return _result(False, "drawing.png missing")
    try:
        data = path.read_bytes()
    except OSError as exc:
        return _result(False, f"failed to read drawing.png: {exc}")
    if len(data) <= 256:
        return _result(False, f"drawing.png too small: {len(data)} bytes")
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return _result(False, "drawing.png missing PNG signature")
    dims = _png_dimensions(data)
    if dims is None:
        return _result(False, "drawing.png has invalid IHDR")
    width, height = dims
    if width <= 0 or height <= 0:
        return _result(False, f"drawing.png invalid dimensions: {width}x{height}")
    if not _png_has_valid_idat(data):
        return _result(False, "drawing.png IDAT data could not be decompressed")
    return _result(True, f"drawing.png valid ({width}x{height}, {len(data)} bytes)")


_EVALUATORS = {
    "WAA-01": _eval_waa01,
    "WAA-02": _eval_waa02,
    "WAA-03": _eval_waa03,
    "WAA-04": _eval_waa04,
    "WAA-05": _eval_waa05,
    "WAA-06": _eval_waa06,
    "WAA-07": _eval_waa07,
    "WAA-08": _eval_waa08,
    "WAA-09": _eval_waa09,
    "WAA-10": _eval_waa10,
    "WAA-11": _eval_waa11,
    "WAA-12": _eval_waa12,
}


def evaluate_task(
    task_id: str,
    sandbox_dir: Path,
    webapp_state: dict,
    trace_meta: dict | None = None,
) -> dict:
    """Evaluate a single WAA task deterministically."""
    sandbox_dir = Path(sandbox_dir)
    webapp_state = webapp_state or {}
    evaluator = _EVALUATORS.get(task_id)
    if evaluator is None:
        return _result(False, f"unknown task_id: {task_id}")
    try:
        return evaluator(sandbox_dir, webapp_state, trace_meta)
    except Exception as exc:  # pragma: no cover - defensive
        return _result(False, f"evaluator error: {exc!r}")


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------
def _make_png(width: int = 64, height: int = 64) -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + ctype
            + data
            + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for x in range(width):
            raw.extend(((x * 7 + y * 3) & 0xFF, (y * 11) & 0xFF, (x * 5) & 0xFF))
    idat = zlib.compress(bytes(raw))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", idat)
        + chunk(b"IEND", b"")
    )


def _self_test() -> None:
    failures: list[str] = []

    def check(name: str, cond: bool) -> None:
        if not cond:
            failures.append(name)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # WAA-01
        d = root / "w01"
        d.mkdir()
        (d / "note_vi.txt").write_text(
            "CompMaster Benchmark - Đánh giá #2026\n", encoding="utf-8"
        )
        check("WAA-01 pass", evaluate_task("WAA-01", d, {})["passed"])
        (d / "note_vi.txt").write_text("wrong", encoding="utf-8")
        check("WAA-01 fail", not evaluate_task("WAA-01", d, {})["passed"])

        # WAA-02
        d = root / "w02"
        d.mkdir()
        (d / "replace_src.txt").write_text("omega beta omega gamma omega", encoding="utf-8")
        check("WAA-02 pass", evaluate_task("WAA-02", d, {})["passed"])
        (d / "replace_src.txt").write_text("alpha beta omega gamma omega", encoding="utf-8")
        check("WAA-02 fail", not evaluate_task("WAA-02", d, {})["passed"])

        # WAA-03
        d = root / "w03"
        d.mkdir()
        (d / "calc_result.txt").write_text("6080", encoding="utf-8")
        check(
            "WAA-03 pass",
            evaluate_task("WAA-03", d, {}, {"used_calc": True})["passed"],
        )
        check(
            "WAA-03 fail no calc",
            not evaluate_task("WAA-03", d, {}, {"used_calc": False})["passed"],
        )

        # WAA-04
        d = root / "w04"
        d.mkdir()
        (d / "sales.csv").write_text(
            "id,status,amount\n1,paid,10.5\n2,pending,99\n3,paid,20.0\n",
            encoding="utf-8",
        )
        (d / "sales_summary.json").write_text(
            json.dumps({"count": 2, "total": 30.5}), encoding="utf-8"
        )
        check("WAA-04 pass", evaluate_task("WAA-04", d, {})["passed"])
        (d / "sales_summary.json").write_text(
            json.dumps({"count": 3, "total": 30.5}), encoding="utf-8"
        )
        check("WAA-04 fail", not evaluate_task("WAA-04", d, {})["passed"])

        # WAA-05
        d = root / "w05"
        d.mkdir()
        good_form = {
            "fullname": "Nguyen Van A",
            "email": "a@bench.local",
            "role": "Engineer",
            "notes": "WAA-05",
        }
        check("WAA-05 pass", evaluate_task("WAA-05", d, {"form": good_form})["passed"])
        check("WAA-05 fail", not evaluate_task("WAA-05", d, {"form": {}})["passed"])

        # WAA-06
        d = root / "w06"
        d.mkdir()
        expected_sum = int(compute_expected_top3_active_sum())
        check(
            "WAA-06 pass",
            evaluate_task(
                "WAA-06", d, {"table": {"submitted_sum": expected_sum}}
            )["passed"],
        )
        check(
            "WAA-06 fail",
            not evaluate_task(
                "WAA-06", d, {"table": {"submitted_sum": expected_sum + 1}}
            )["passed"],
        )

        # WAA-07
        d = root / "w07"
        d.mkdir()
        good_wizard = {"project": "CompMaster", "region": "APAC", "confirmed": True}
        check("WAA-07 pass", evaluate_task("WAA-07", d, {"wizard": good_wizard})["passed"])
        check("WAA-07 fail", not evaluate_task("WAA-07", d, {"wizard": {}})["passed"])

        # WAA-08
        d = root / "w08"
        (d / "downloads").mkdir(parents=True)
        payload = b"sample report content for WAA-08\n"
        (d / "downloads" / "sample_report.txt").write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        # Patch module-level constant for the test.
        global EXPECTED_DOWNLOAD_SHA256
        saved = EXPECTED_DOWNLOAD_SHA256
        EXPECTED_DOWNLOAD_SHA256 = digest
        try:
            check(
                "WAA-08 pass",
                evaluate_task("WAA-08", d, {"download_hits": 1})["passed"],
            )
            check(
                "WAA-08 fail hits",
                not evaluate_task("WAA-08", d, {"download_hits": 0})["passed"],
            )
            EXPECTED_DOWNLOAD_SHA256 = "0" * 64
            check(
                "WAA-08 fail hash",
                not evaluate_task("WAA-08", d, {"download_hits": 1})["passed"],
            )
        finally:
            EXPECTED_DOWNLOAD_SHA256 = saved

        # WAA-09
        d = root / "w09"
        d.mkdir()
        (d / "config_target.py").write_text(
            'VERSION = "2.1.0"\nMODE = "bench"\n', encoding="utf-8"
        )
        check("WAA-09 pass", evaluate_task("WAA-09", d, {})["passed"])
        (d / "config_target.py").write_text(
            'VERSION = "1.0.0"\nMODE = "bench"\n', encoding="utf-8"
        )
        check("WAA-09 fail", not evaluate_task("WAA-09", d, {})["passed"])

        # WAA-10
        d = root / "w10"
        d.mkdir()
        (d / "multi_app.txt").write_text("6000", encoding="utf-8")
        check(
            "WAA-10 pass",
            evaluate_task("WAA-10", d, {}, {"used_calc": True})["passed"],
        )
        check(
            "WAA-10 fail no calc",
            not evaluate_task("WAA-10", d, {}, {"used_calc": False})["passed"],
        )

        # WAA-11
        d = root / "w11"
        d.mkdir()
        check(
            "WAA-11 pass replay",
            evaluate_task("WAA-11", d, {}, {"skill_replay_passed": True})["passed"],
        )
        check(
            "WAA-11 fail",
            not evaluate_task("WAA-11", d, {}, {})["passed"],
        )

        # WAA-12
        d = root / "w12"
        d.mkdir()
        (d / "drawing.png").write_bytes(_make_png())
        check("WAA-12 pass", evaluate_task("WAA-12", d, {})["passed"])
        (d / "drawing.png").write_bytes(b"not a png" * 100)
        check("WAA-12 fail", not evaluate_task("WAA-12", d, {})["passed"])

    if failures:
        print("SELF-TEST FAILURES:")
        for f in failures:
            print(f"  - {f}")
        raise SystemExit(1)
    print("All self-tests passed.")


if __name__ == "__main__":
    _self_test()
