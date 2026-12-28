"""Pure-stdlib structural helpers for ODS/XLSX spreadsheets (Tier 0).

No third-party dependencies: uses only ``zipfile``, ``xml.etree.ElementTree``,
``pathlib``, ``tempfile``, and ``os``.
"""

from __future__ import annotations

import contextlib
import copy
import os
from pathlib import Path
import posixpath
import re
import tempfile
from typing import Any, Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET
import zipfile

from cm_mcp.logging_utils import get_logger, log_exception

logger = get_logger(__name__)


# --- ODF namespaces -------------------------------------------------------
OFFICE_NS = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
TABLE_NS = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"
TEXT_NS = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
STYLE_NS = "urn:oasis:names:tc:opendocument:xmlns:style:1.0"
FO_NS = "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"
NUMBER_NS = "urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0"
DRAW_NS = "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"
XLINK_NS = "http://www.w3.org/1999/xlink"
DC_NS = "http://purl.org/dc/elements/1.1/"
META_NS = "urn:oasis:names:tc:opendocument:xmlns:meta:1.0"
LOEXT_NS = "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0"
CALCEXT_NS = "urn:org:documentfoundation:names:experimental:calc:xmlns:calcext:1.0"

_ODF_PREFIXES = {
    "office": OFFICE_NS,
    "table": TABLE_NS,
    "text": TEXT_NS,
    "style": STYLE_NS,
    "fo": FO_NS,
    "number": NUMBER_NS,
    "draw": DRAW_NS,
    "xlink": XLINK_NS,
    "dc": DC_NS,
    "meta": META_NS,
    "loext": LOEXT_NS,
    "calcext": CALCEXT_NS,
}
for _prefix, _uri in _ODF_PREFIXES.items():
    try:
        ET.register_namespace(_prefix, _uri)
    except ValueError as exc:
        log_exception(logger, f"Failed to register ODF XML namespace prefix {_prefix!r}", exc)


def _qn(ns: str, tag: str) -> str:
    return f"{{{ns}}}{tag}"


# --- OOXML namespaces -----------------------------------------------------
XLSX_MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
XLSX_REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"


# ODF attributes -----------------------------------------------------------
_A_TABLE_NAME = _qn(TABLE_NS, "name")
_A_TABLE_FORMULA = _qn(TABLE_NS, "formula")
_A_ROW_REPEAT = _qn(TABLE_NS, "number-rows-repeated")
_A_COL_REPEAT = _qn(TABLE_NS, "number-columns-repeated")
_A_VALUE_TYPE = _qn(OFFICE_NS, "value-type")
_A_VALUE = _qn(OFFICE_NS, "value")
_A_STRING_VALUE = _qn(OFFICE_NS, "string-value")
_A_BOOLEAN_VALUE = _qn(OFFICE_NS, "boolean-value")
_A_DATE_VALUE = _qn(OFFICE_NS, "date-value")
_A_TIME_VALUE = _qn(OFFICE_NS, "time-value")

_TAG_TABLE = _qn(TABLE_NS, "table")
_TAG_ROW = _qn(TABLE_NS, "table-row")
_TAG_CELL = _qn(TABLE_NS, "table-cell")
_TAG_COVERED_CELL = _qn(TABLE_NS, "covered-table-cell")
_TAG_P = _qn(TEXT_NS, "p")
_ROW_CONTAINER_TAGS = {
    _qn(TABLE_NS, "table-header-rows"),
    _qn(TABLE_NS, "table-rows"),
    _qn(TABLE_NS, "table-row-group"),
}
_ROW_GROUP_TAGS = {
    _qn(TABLE_NS, "table-header-rows"),
    _qn(TABLE_NS, "table-rows"),
    _qn(TABLE_NS, "table-row-group"),
}
_CELL_REF_RE = re.compile(r"^([A-Za-z]{1,3})([1-9][0-9]{0,6})$")


def _num_str(value: Any) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    num = float(value)
    if num.is_integer():
        return str(int(num))
    return repr(num)


def _coerce_number(raw: str) -> Any:
    try:
        num = float(raw)
    except (TypeError, ValueError):
        return raw
    if num.is_integer() and abs(num) < 1e15:
        return int(num)
    return num


def _int_attr(el: ET.Element, attr: str, default: int = 1) -> int:
    raw = el.attrib.get(attr)
    if raw is None:
        return default
    try:
        val = int(str(raw).strip())
        return val if val > 0 else default
    except (TypeError, ValueError):
        return default


def _col_letters_to_index(letters: str) -> int:
    """Convert column letters (A, B, ..., AA) to 0-based index."""
    idx = 0
    for ch in letters.upper():
        if "A" <= ch <= "Z":
            idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(0, idx - 1)


def parse_cell_ref(ref: str) -> Tuple[int, int]:
    """Parse an A1 cell reference into (1-based row, 0-based col)."""
    match = _CELL_REF_RE.match(str(ref or "").strip())
    if not match:
        raise ValueError(f"Invalid cell reference: {ref!r}")
    return int(match.group(2)), _col_letters_to_index(match.group(1))


# --- Lock detection -------------------------------------------------------

def check_spreadsheet_lock(path: Path) -> Optional[str]:
    """Return the lock filename if a LibreOffice/Excel owner file is present.

    Fail-closed: filesystem errors while probing the parent directory report a
    synthetic lock name so structural writes refuse to proceed.
    """
    p = Path(path)
    parent = p.parent
    candidates = [
        parent / f".~lock.{p.name}#",
        parent / f"~${p.name}",
    ]
    try:
        for cand in candidates:
            try:
                if cand.exists():
                    return cand.name
            except OSError:
                return cand.name
        # Case-insensitive fallback for filesystems where exists() is exact.
        try:
            entries = {c.name.lower(): c.name for c in parent.iterdir() if c.is_file()}
        except FileNotFoundError:
            return None
        except OSError:
            return candidates[0].name
        for cand in candidates:
            hit = entries.get(cand.name.lower())
            if hit:
                return hit
    except OSError:
        return candidates[0].name
    return None


# --- ODS reading ----------------------------------------------------------

def _ods_cell_text(cell: ET.Element) -> str:
    parts: List[str] = []
    for p in cell.findall(_TAG_P):
        # itertext preserves nested text:span runs.
        parts.append("".join(p.itertext()))
    return "\n".join(parts)


def _parse_ods_cell(cell: ET.Element) -> Any:
    vtype = str(cell.attrib.get(_A_VALUE_TYPE) or "").strip().lower()
    text = _ods_cell_text(cell)
    if vtype in {"float", "currency", "percentage"}:
        raw = cell.attrib.get(_A_VALUE)
        if raw is not None:
            return _coerce_number(str(raw))
        if text:
            return text
    elif vtype == "boolean":
        raw_b = str(cell.attrib.get(_A_BOOLEAN_VALUE, "")).strip().lower()
        if raw_b in {"true", "false"}:
            return raw_b == "true"
        if text:
            return text.strip().upper() == "TRUE"
    elif vtype in {"date", "time"}:
        return (
            cell.attrib.get(_A_DATE_VALUE)
            or cell.attrib.get(_A_TIME_VALUE)
            or text
        )
    if text:
        return text
    formula = cell.attrib.get(_A_TABLE_FORMULA)
    if formula:
        return _from_ods_formula(formula)
    string_val = cell.attrib.get(_A_STRING_VALUE)
    if string_val is not None:
        return string_val
    return None


def _parse_ods_row(row_el: ET.Element, max_cols: int) -> List[Any]:
    row: List[Any] = []
    if max_cols <= 0:
        return row
    for child in list(row_el):
        if child.tag not in (_TAG_CELL, _TAG_COVERED_CELL):
            continue
        rep = _int_attr(child, _A_COL_REPEAT, 1)
        if len(row) >= max_cols:
            break
        take = min(rep, max_cols - len(row))
        if child.tag == _TAG_COVERED_CELL:
            val = None
        else:
            val = _parse_ods_cell(child)
        row.extend([val] * take)
        if len(row) >= max_cols:
            break
    while row and row[-1] in (None, ""):
        row.pop()
    return row


def _trim_grid(grid: List[List[Any]]) -> List[List[Any]]:
    while grid and not grid[-1]:
        grid.pop()
    return grid


def _ods_table_rows(table_el: ET.Element):
    """Yield table:table-row elements in document order (skipping nested tables)."""
    def walk(container: ET.Element):
        for child in list(container):
            if child.tag == _TAG_ROW:
                yield child
            elif child.tag in _ROW_GROUP_TAGS:
                yield from walk(child)
    yield from walk(table_el)


def _ods_tables(root: ET.Element) -> List[ET.Element]:
    spreadsheet = root.find(f".//{_qn(OFFICE_NS, 'spreadsheet')}")
    if spreadsheet is not None:
        tables = [c for c in list(spreadsheet) if c.tag == _TAG_TABLE]
        if tables:
            return tables
    return [el for el in root.iter(_TAG_TABLE)]


def read_ods_summary(path: Path, max_rows: int = 100, max_cols: int = 26) -> Dict[str, Any]:
    """Read sheet names and bounded cell grids from an ODS file."""
    p = Path(path)
    max_rows = max(0, int(max_rows))
    max_cols = max(0, int(max_cols))
    if not p.exists() or not p.is_file():
        return {"ok": False, "status": "NOT_FOUND", "detail": f"Spreadsheet not found: {p}"}
    try:
        with zipfile.ZipFile(p, "r") as zf:
            try:
                content = zf.read("content.xml")
            except KeyError:
                return {"ok": False, "status": "INVALID_ODS", "detail": "content.xml missing from ODS archive."}
    except (zipfile.BadZipFile, OSError) as exc:
        return {"ok": False, "status": "INVALID_ODS", "detail": f"Failed to read ODS: {exc}"}

    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        return {"ok": False, "status": "INVALID_ODS", "detail": f"Malformed content.xml: {exc}"}

    sheets_out: List[Dict[str, Any]] = []
    sheet_names: List[str] = []
    for idx, table_el in enumerate(_ods_tables(root)):
        name = str(table_el.attrib.get(_A_TABLE_NAME) or f"Sheet{idx + 1}")
        sheet_names.append(name)
        grid: List[List[Any]] = []
        logical_rows = 0
        for row_el in _ods_table_rows(table_el):
            if logical_rows >= max_rows:
                break
            rep = _int_attr(row_el, _A_ROW_REPEAT, 1)
            # Cap repeated rows to the remaining bounded budget.
            take = min(rep, max_rows - logical_rows)
            parsed_row = _parse_ods_row(row_el, max_cols)
            for _ in range(take):
                grid.append(list(parsed_row))
            logical_rows += take
            if logical_rows >= max_rows:
                break
        grid = _trim_grid(grid)
        col_count = max((len(r) for r in grid), default=0)
        sheets_out.append(
            {
                "name": name,
                "rows": grid,
                "rowCount": len(grid),
                "colCount": col_count,
            }
        )

    lock = check_spreadsheet_lock(p)
    return {
        "ok": True,
        "status": "OK",
        "path": str(p),
        "format": "ods",
        "sheetNames": sheet_names,
        "sheets": sheets_out,
        "lockedBy": lock,
    }


# --- XLSX reading ---------------------------------------------------------

def _xlsx_shared_strings(zf: zipfile.ZipFile) -> List[str]:
    names = set(zf.namelist())
    if "xl/sharedStrings.xml" not in names:
        return []
    try:
        root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
    except ET.ParseError:
        return []
    strings: List[str] = []
    for si in root.findall(_qn(XLSX_MAIN_NS, "si")):
        parts = [str(t.text or "") for t in si.iter(_qn(XLSX_MAIN_NS, "t"))]
        strings.append("".join(parts))
    return strings


def _xlsx_sheet_targets(zf: zipfile.ZipFile) -> List[Tuple[str, str]]:
    names = set(zf.namelist())
    if "xl/workbook.xml" not in names:
        return []
    try:
        wb = ET.fromstring(zf.read("xl/workbook.xml"))
    except ET.ParseError:
        return []
    rel_map: Dict[str, str] = {}
    if "xl/_rels/workbook.xml.rels" in names:
        try:
            rels = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            for rel in rels:
                if str(rel.tag).endswith("Relationship") or rel.tag == _qn(PKG_REL_NS, "Relationship"):
                    rid = str(rel.attrib.get("Id") or "")
                    target = str(rel.attrib.get("Target") or "")
                    if rid and target:
                        rel_map[rid] = target
        except ET.ParseError:
            rel_map = {}
    result: List[Tuple[str, str]] = []
    sheets_el = wb.find(_qn(XLSX_MAIN_NS, "sheets"))
    candidates = list(sheets_el) if sheets_el is not None else []
    for idx, sheet in enumerate(candidates):
        if not str(sheet.tag).endswith("sheet"):
            continue
        name = str(sheet.attrib.get("name") or f"Sheet{idx + 1}")
        rid = str(sheet.attrib.get(_qn(XLSX_REL_NS, "id")) or "")
        target = rel_map.get(rid, "")
        member = ""
        if target:
            if target.startswith("/"):
                member = target.lstrip("/")
            else:
                member = posixpath.normpath(posixpath.join("xl", target))
        if not member or member not in names:
            # Fallback to conventional sheetN.xml path.
            fallback = f"xl/worksheets/sheet{idx + 1}.xml"
            member = fallback if fallback in names else member
        result.append((name, member))
    return result


def _parse_xlsx_cell(cell: ET.Element, shared_strings: List[str]) -> Any:
    ctype = str(cell.attrib.get("t") or "").strip()
    v_el = cell.find(_qn(XLSX_MAIN_NS, "v"))
    f_el = cell.find(_qn(XLSX_MAIN_NS, "f"))
    if ctype == "inlineStr":
        is_el = cell.find(_qn(XLSX_MAIN_NS, "is"))
        if is_el is not None:
            return "".join(str(t.text or "") for t in is_el.iter(_qn(XLSX_MAIN_NS, "t")))
        return ""
    if v_el is None or v_el.text is None:
        if f_el is not None and f_el.text:
            return "=" + str(f_el.text)
        return None
    raw = str(v_el.text)
    if ctype == "s":
        try:
            idx = int(raw)
            if 0 <= idx < len(shared_strings):
                return shared_strings[idx]
        except (TypeError, ValueError) as exc:
            log_exception(logger, f"Invalid shared string index {raw!r}; using literal cell text", exc)
        return raw
    if ctype == "b":
        return raw.strip().lower() in {"1", "true"}
    if ctype in {"str", "e"}:
        return raw
    if ctype == "d":
        return raw
    if f_el is not None and f_el.text:
        # Formula cell with cached numeric value: keep cached value.
        return _coerce_number(raw)
    return _coerce_number(raw)


def read_xlsx_summary(path: Path, max_rows: int = 100, max_cols: int = 26) -> Dict[str, Any]:
    """Read sheet names and bounded cell grids from an XLSX file."""
    p = Path(path)
    max_rows = max(0, int(max_rows))
    max_cols = max(0, int(max_cols))
    if not p.exists() or not p.is_file():
        return {"ok": False, "status": "NOT_FOUND", "detail": f"Spreadsheet not found: {p}"}
    try:
        with zipfile.ZipFile(p, "r") as zf:
            names = set(zf.namelist())
            if "xl/workbook.xml" not in names:
                return {"ok": False, "status": "INVALID_XLSX", "detail": "xl/workbook.xml missing from XLSX archive."}
            shared_strings = _xlsx_shared_strings(zf)
            targets = _xlsx_sheet_targets(zf)
            sheets_out: List[Dict[str, Any]] = []
            sheet_names: List[str] = []
            for name, member in targets:
                sheet_names.append(name)
                grid: List[List[Any]] = []
                if member and member in names:
                    try:
                        ws_root = ET.fromstring(zf.read(member))
                    except ET.ParseError as exc:
                        return {"ok": False, "status": "INVALID_XLSX", "detail": f"Malformed {member}: {exc}"}
                    sheet_data = ws_root.find(_qn(XLSX_MAIN_NS, "sheetData"))
                    row_elems = list(sheet_data) if sheet_data is not None else []
                    prev_row_idx = 0
                    for row_el in row_elems:
                        if not str(row_el.tag).endswith("row"):
                            continue
                        r_attr = row_el.attrib.get("r")
                        try:
                            row_idx = int(r_attr) if r_attr is not None else prev_row_idx + 1
                        except (TypeError, ValueError):
                            row_idx = prev_row_idx + 1
                        if row_idx <= 0:
                            row_idx = prev_row_idx + 1
                        prev_row_idx = row_idx
                        if row_idx > max_rows:
                            continue
                        while len(grid) < row_idx:
                            grid.append([])
                        cells_map: Dict[int, Any] = {}
                        next_col = 0
                        for c in list(row_el):
                            if c.tag != _qn(XLSX_MAIN_NS, "c"):
                                continue
                            ref = c.attrib.get("r")
                            if ref:
                                try:
                                    _, col_idx = parse_cell_ref(ref)
                                except ValueError:
                                    col_idx = next_col
                            else:
                                col_idx = next_col
                            next_col = col_idx + 1
                            if col_idx >= max_cols:
                                continue
                            cells_map[col_idx] = _parse_xlsx_cell(c, shared_strings)
                        if cells_map:
                            width = min(max_cols, max(cells_map) + 1)
                            row_arr = [cells_map.get(i) for i in range(width)]
                            while row_arr and row_arr[-1] in (None, ""):
                                row_arr.pop()
                            grid[row_idx - 1] = row_arr
                grid = _trim_grid(grid)
                col_count = max((len(r) for r in grid), default=0)
                sheets_out.append(
                    {
                        "name": name,
                        "rows": grid,
                        "rowCount": len(grid),
                        "colCount": col_count,
                    }
                )
    except (zipfile.BadZipFile, OSError) as exc:
        return {"ok": False, "status": "INVALID_XLSX", "detail": f"Failed to read XLSX: {exc}"}

    lock = check_spreadsheet_lock(p)
    return {
        "ok": True,
        "status": "OK",
        "path": str(p),
        "format": "xlsx",
        "sheetNames": sheet_names,
        "sheets": sheets_out,
        "lockedBy": lock,
    }


# --- ODS writing ----------------------------------------------------------

def _row_slots(table_el: ET.Element) -> List[Tuple[ET.Element, ET.Element]]:
    slots: List[Tuple[ET.Element, ET.Element]] = []

    def walk(container: ET.Element) -> None:
        for child in list(container):
            if child.tag == _TAG_ROW:
                slots.append((container, child))
            elif child.tag in _ROW_CONTAINER_TAGS:
                walk(child)

    walk(table_el)
    return slots


def _ensure_ods_row(table_el: ET.Element, target_row_0: int) -> ET.Element:
    """Return the row element for a 0-based row index, splitting repeats if needed."""
    logical = 0
    for container, row_el in _row_slots(table_el):
        rep = _int_attr(row_el, _A_ROW_REPEAT, 1)
        if target_row_0 < logical + rep:
            offset = target_row_0 - logical
            if rep == 1:
                return row_el
            pos = list(container).index(row_el)
            if offset == 0:
                row_el.attrib.pop(_A_ROW_REPEAT, None)
                if rep - 1 > 0:
                    rest = copy.deepcopy(row_el)
                    rest.attrib[_A_ROW_REPEAT] = str(rep - 1)
                    container.insert(pos + 1, rest)
                return row_el
            # Keep `offset` repeated rows before the target row.
            row_el.attrib[_A_ROW_REPEAT] = str(offset)
            target = copy.deepcopy(row_el)
            target.attrib.pop(_A_ROW_REPEAT, None)
            container.insert(pos + 1, target)
            remaining = rep - offset - 1
            if remaining > 0:
                rest = copy.deepcopy(row_el)
                rest.attrib[_A_ROW_REPEAT] = str(remaining)
                container.insert(pos + 2, rest)
            return target
        logical += rep
    # Append empty rows until reaching the requested index.
    while logical <= target_row_0:
        new_row = ET.Element(_TAG_ROW)
        table_el.append(new_row)
        if logical == target_row_0:
            return new_row
        logical += 1
    # Unreachable, kept for type checkers.
    new_row = ET.Element(_TAG_ROW)
    table_el.append(new_row)
    return new_row


def _ensure_ods_cell(row_el: ET.Element, target_col_0: int) -> ET.Element:
    """Return the cell element for a 0-based column index, splitting repeats if needed."""
    logical = 0
    cell_tags = (_TAG_CELL, _TAG_COVERED_CELL)
    for pos, child in enumerate(list(row_el)):
        if child.tag not in cell_tags:
            continue
        rep = _int_attr(child, _A_COL_REPEAT, 1)
        if target_col_0 < logical + rep:
            offset = target_col_0 - logical
            target: ET.Element
            if rep == 1:
                target = child
            elif offset == 0:
                child.attrib.pop(_A_COL_REPEAT, None)
                target = child
                if rep - 1 > 0:
                    rest = copy.deepcopy(child)
                    rest.attrib[_A_COL_REPEAT] = str(rep - 1)
                    row_el.insert(pos + 1, rest)
            else:
                child.attrib[_A_COL_REPEAT] = str(offset)
                target = copy.deepcopy(child)
                target.attrib.pop(_A_COL_REPEAT, None)
                row_el.insert(pos + 1, target)
                remaining = rep - offset - 1
                if remaining > 0:
                    rest = copy.deepcopy(child)
                    rest.attrib[_A_COL_REPEAT] = str(remaining)
                    row_el.insert(pos + 2, rest)
            if target.tag == _TAG_COVERED_CELL:
                target.tag = _TAG_CELL
            return target
        logical += rep
    while logical <= target_col_0:
        cell = ET.SubElement(row_el, _TAG_CELL)
        if logical == target_col_0:
            return cell
        logical += 1
    cell = ET.SubElement(row_el, _TAG_CELL)
    return cell


_STRING_LIT_RE = re.compile(r'"(?:""|[^"])*"')
_CELL_ATOM = r"\$?[A-Za-z]{1,3}\$?[1-9][0-9]{0,6}"
_SHEET_ATOM = r"\$?[A-Za-z_][A-Za-z0-9_]*"
_ODS_RANGE_RE = re.compile(
    rf"(?<![.\[A-Za-z0-9_:$])({_CELL_ATOM}):({_CELL_ATOM})(?![\].A-Za-z0-9_($])"
)
_ODS_SHEET_RANGE_RE = re.compile(
    rf"(?<![\[A-Za-z0-9_:$])({_SHEET_ATOM})\.({_CELL_ATOM}):(?:({_SHEET_ATOM})\.)?({_CELL_ATOM})(?![\].A-Za-z0-9_($])"
)
_ODS_SHEET_CELL_RE = re.compile(
    rf"(?<![\[A-Za-z0-9_:$])({_SHEET_ATOM})\.({_CELL_ATOM})(?![\].A-Za-z0-9_:($])"
)
_ODS_CELL_RE = re.compile(
    rf"(?<![.\[A-Za-z0-9_:$])({_CELL_ATOM})(?![\].A-Za-z0-9_:($])"
)


def _convert_formula_chunk(chunk: str) -> str:
    chunk = _ODS_SHEET_RANGE_RE.sub(
        lambda m: f"[{m.group(1)}.{m.group(2)}:{m.group(3) or ''}.{m.group(4)}]",
        chunk,
    )
    chunk = _ODS_RANGE_RE.sub(lambda m: f"[.{m.group(1)}:.{m.group(2)}]", chunk)
    chunk = _ODS_SHEET_CELL_RE.sub(lambda m: f"[{m.group(1)}.{m.group(2)}]", chunk)
    chunk = _ODS_CELL_RE.sub(lambda m: f"[.{m.group(1)}]", chunk)
    return chunk


def _to_ods_formula(formula: str) -> str:
    expr = formula[1:] if formula.startswith("=") else formula
    out: List[str] = []
    pos = 0
    for m in _STRING_LIT_RE.finditer(expr):
        if m.start() > pos:
            out.append(_convert_formula_chunk(expr[pos : m.start()]))
        out.append(m.group(0))
        pos = m.end()
    if pos < len(expr):
        out.append(_convert_formula_chunk(expr[pos:]))
    return "of:=" + "".join(out)


def _strip_ods_brackets(chunk: str) -> str:
    chunk = re.sub(
        rf"\[\.({_CELL_ATOM}):\.({_CELL_ATOM})\]",
        r"\1:\2",
        chunk,
    )
    chunk = re.sub(rf"\[\.({_CELL_ATOM})\]", r"\1", chunk)
    chunk = re.sub(
        rf"\[({_SHEET_ATOM}\.{_CELL_ATOM}(?::(?:{_SHEET_ATOM})?\.{_CELL_ATOM})?)\]",
        lambda m: m.group(1).replace(":.", ":"),
        chunk,
    )
    return chunk


def _from_ods_formula(raw: str) -> str:
    text = str(raw or "").strip()
    if text.lower().startswith("of:="):
        text = text[3:]
    elif text.lower().startswith("oooc:="):
        text = text[5:]
    out: List[str] = []
    pos = 0
    for m in _STRING_LIT_RE.finditer(text):
        if m.start() > pos:
            out.append(_strip_ods_brackets(text[pos : m.start()]))
        out.append(m.group(0))
        pos = m.end()
    if pos < len(text):
        out.append(_strip_ods_brackets(text[pos:]))
    return "".join(out)


def _set_ods_cell_value(cell: ET.Element, value: Any) -> None:
    for child in list(cell):
        cell.remove(child)
    for attr in (
        _A_VALUE_TYPE,
        _A_VALUE,
        _A_STRING_VALUE,
        _A_BOOLEAN_VALUE,
        _A_DATE_VALUE,
        _A_TIME_VALUE,
        _A_TABLE_FORMULA,
    ):
        cell.attrib.pop(attr, None)
    if value is None:
        return
    if isinstance(value, bool):
        cell.attrib[_A_VALUE_TYPE] = "boolean"
        cell.attrib[_A_BOOLEAN_VALUE] = "true" if value else "false"
        p = ET.SubElement(cell, _TAG_P)
        p.text = "TRUE" if value else "FALSE"
        return
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        text = _num_str(value)
        cell.attrib[_A_VALUE_TYPE] = "float"
        cell.attrib[_A_VALUE] = text
        p = ET.SubElement(cell, _TAG_P)
        p.text = text
        return
    text = str(value)
    if text.startswith("=") and len(text) > 1:
        cell.attrib[_A_TABLE_FORMULA] = _to_ods_formula(text)
        return
    cell.attrib[_A_VALUE_TYPE] = "string"
    p = ET.SubElement(cell, _TAG_P)
    p.text = text


def _select_ods_table(root: ET.Element, sheet_name: Optional[str]) -> Optional[ET.Element]:
    tables = _ods_tables(root)
    if not tables:
        return None
    if not sheet_name:
        return tables[0]
    for table in tables:
        if str(table.attrib.get(_A_TABLE_NAME) or "") == sheet_name:
            return table
    lowered = sheet_name.strip().lower()
    for table in tables:
        if str(table.attrib.get(_A_TABLE_NAME) or "").strip().lower() == lowered:
            return table
    return None


def write_ods_cells(
    path: Path,
    sheet_name: Optional[str],
    cell_updates: Dict[str, Any],
) -> Dict[str, Any]:
    """Update targeted cells in an ODS file atomically, refusing when locked."""
    p = Path(path)
    lock = check_spreadsheet_lock(p)
    if lock is not None:
        return {
            "ok": False,
            "status": "FILE_LOCKED_BY_APP",
            "detail": f"Spreadsheet is currently open/locked by an application (lock file: {lock}). Close the app before structural edits.",
            "lockFile": lock,
        }
    if not p.exists() or not p.is_file():
        return {"ok": False, "status": "NOT_FOUND", "detail": f"Spreadsheet not found: {p}"}
    if not isinstance(cell_updates, dict) or not cell_updates:
        return {"ok": False, "status": "INVALID_ARGS", "detail": "cell_updates must be a non-empty object."}

    parsed_updates: List[Tuple[int, int, str, Any]] = []
    try:
        for ref, value in cell_updates.items():
            row_num, col_idx = parse_cell_ref(str(ref))
            parsed_updates.append((row_num - 1, col_idx, str(ref), value))
    except ValueError as exc:
        return {"ok": False, "status": "INVALID_ARGS", "detail": str(exc)}
    parsed_updates.sort(key=lambda item: (item[0], item[1]))

    try:
        with zipfile.ZipFile(p, "r") as zf:
            infos = zf.infolist()
            if "content.xml" not in zf.namelist():
                return {"ok": False, "status": "INVALID_ODS", "detail": "content.xml missing from ODS archive."}
            content_bytes = zf.read("content.xml")
            entry_data = [(info, zf.read(info.filename)) for info in infos]
    except (zipfile.BadZipFile, OSError) as exc:
        return {"ok": False, "status": "INVALID_ODS", "detail": f"Failed to read ODS: {exc}"}

    try:
        root = ET.fromstring(content_bytes)
    except ET.ParseError as exc:
        return {"ok": False, "status": "INVALID_ODS", "detail": f"Malformed content.xml: {exc}"}

    table_el = _select_ods_table(root, sheet_name)
    if table_el is None:
        return {
            "ok": False,
            "status": "SHEET_NOT_FOUND",
            "detail": f"Sheet not found: {sheet_name!r}",
        }
    actual_sheet = str(table_el.attrib.get(_A_TABLE_NAME) or "")
    for row_0, col_0, _ref, value in parsed_updates:
        row_el = _ensure_ods_row(table_el, row_0)
        cell_el = _ensure_ods_cell(row_el, col_0)
        _set_ods_cell_value(cell_el, value)

    new_content = ET.tostring(root, encoding="utf-8", xml_declaration=True)

    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=f".{p.stem}.",
        suffix=".tmp.ods",
        dir=str(p.parent),
    )
    os.close(tmp_fd)
    try:
        with zipfile.ZipFile(tmp_name, "w") as zout:
            wrote_content = False
            for info, data in entry_data:
                if info.filename == "content.xml":
                    data = new_content
                    wrote_content = True
                zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                if info.filename == "mimetype":
                    zi.compress_type = zipfile.ZIP_STORED
                else:
                    zi.compress_type = info.compress_type or zipfile.ZIP_DEFLATED
                zi.external_attr = info.external_attr
                zout.writestr(zi, data)
            if not wrote_content:
                return {"ok": False, "status": "INVALID_ODS", "detail": "content.xml entry was not written."}
        # Fail-closed: re-check the lock right before replacing the file.
        lock2 = check_spreadsheet_lock(p)
        if lock2 is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            return {
                "ok": False,
                "status": "FILE_LOCKED_BY_APP",
                "detail": f"Spreadsheet is currently open/locked by an application (lock file: {lock2}). Close the app before structural edits.",
                "lockFile": lock2,
            }
        os.replace(tmp_name, p)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        return {"ok": False, "status": "WRITE_FAILED", "detail": f"Failed to write ODS atomically: {exc}"}
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise

    return {
        "ok": True,
        "status": "OK",
        "path": str(p),
        "format": "ods",
        "sheet": actual_sheet,
        "updatedCells": len(parsed_updates),
        "updated": [ref for _r, _c, ref, _v in parsed_updates],
    }
