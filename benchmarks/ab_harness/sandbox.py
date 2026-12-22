"""Isolated deterministic task environment for the Track 5A A/B/C benchmark.

Every run gets a fresh ``tempfile.TemporaryDirectory`` containing:

* a localhost-only HTTP web app (4 deterministic pages, zero external network),
* fixture files (CSV, notes directory, output directory),
* optional helpers to launch and query ``CmEngine.exe selftest-bench-v27``.

All verification is deterministic (filesystem / HTTP server state / WPF bench
UIA state). No LLM judge is involved.
"""

from __future__ import annotations

import copy
import ctypes
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

__all__ = [
    "CALC_RESULT",
    "CSV_ROW2",
    "FOUND_CODE",
    "MODAL_CODE",
    "PRODUCTS",
    "QUANTUM_SKU",
    "QUANTUM_PRICE",
    "SCROLL_TOKEN",
    "TASK_NOTE_TEXT",
    "TITAN_SKU",
    "BenchSession",
    "Sandbox",
    "evaluate_task",
    "find_engine_exe",
    "format_instruction",
    "normalize_bench_snapshot",
]

# ---------------------------------------------------------------------------
# Deterministic task constants
# ---------------------------------------------------------------------------

TASK_NOTE_TEXT = "Báo cáo CompMaster 2026 — Hoàn thành"
CALC_RESULT = "4390"
FOUND_CODE = "CM-7F3A-2026"
SCROLL_TOKEN = "CM-SCROLL-91X7"
MODAL_CODE = "APPROVE-2026"
QUANTUM_SKU = "QR-X9-2048"
QUANTUM_PRICE = "249.00"
TITAN_SKU = "TS-Z4-7710"

CSV_ROW2: Dict[str, Any] = {
    "customer_name": "Le Thi B",
    "product": "Pro Suite",
    "quantity": 3,
    "priority": True,
}

FORM_SUBMISSION_AB05: Dict[str, Any] = {
    "customer_name": "Nguyen Minh",
    "product": "Pro Suite",
    "quantity": 4,
    "priority": True,
}

FORM_PRODUCTS = ("Starter Kit", "Pro Suite", "Enterprise Plan")

PRODUCTS: List[Dict[str, Any]] = [
    {"sku": "SD-S1-1001", "name": "Starter Dock S1", "category": "Docks", "stock": 42, "price": "$39.00"},
    {"sku": "NK-M2-1040", "name": "Nano Keyboard M2", "category": "Input", "stock": 31, "price": "$59.00"},
    {"sku": "NP-M3-1180", "name": "Nimbus Mouse M3", "category": "Input", "stock": 27, "price": "$29.00"},
    {"sku": "PV-A1-2201", "name": "Pulse Monitor A1", "category": "Displays", "stock": 15, "price": "$189.00"},
    {"sku": "PV-A2-2400", "name": "Pulse Monitor A2", "category": "Displays", "stock": 11, "price": "$229.00"},
    {"sku": "UC-HD-3001", "name": "UltraCam HD Webcam", "category": "Video", "stock": 23, "price": "$69.00"},
    {"sku": "UC-4K-3100", "name": "UltraCam 4K Pro", "category": "Video", "stock": 6, "price": "$149.00"},
    {"sku": "AC-D4-4110", "name": "Acoustic Headset D4", "category": "Audio", "stock": 19, "price": "$89.00"},
    {"sku": "AC-P7-4202", "name": "Acoustic Speakers P7", "category": "Audio", "stock": 14, "price": "$119.00"},
    {"sku": "AC-M9-4300", "name": "Acoustic Mic M9", "category": "Audio", "stock": 9, "price": "$79.00"},
    {"sku": "HB-7P-5101", "name": "HubPort 7 USB-C", "category": "Hubs", "stock": 54, "price": "$49.00"},
    {"sku": "HB-12-5200", "name": "HubPort 12 Dock", "category": "Hubs", "stock": 17, "price": "$129.00"},
    {"sku": "CB-HD-6100", "name": "CableBox HDMI Kit", "category": "Cables", "stock": 88, "price": "$19.00"},
    {"sku": "CB-CC-6200", "name": "CableBox USB-C Pack", "category": "Cables", "stock": 73, "price": "$24.00"},
    {"sku": "PW-65-7001", "name": "PowerCore 65W Charger", "category": "Power", "stock": 35, "price": "$45.00"},
    {"sku": "PW-100-7100", "name": "PowerCore 100W Charger", "category": "Power", "stock": 22, "price": "$69.00"},
    {"sku": "SS-M2-8002", "name": "StorageBox NVMe M2", "category": "Storage", "stock": 12, "price": "$139.00"},
    {"sku": "SS-P1-8100", "name": "StorageBox Portable P1", "category": "Storage", "stock": 26, "price": "$99.00"},
    {"sku": "QR-X9-2048", "name": "Quantum Router X9", "category": "Networking", "stock": 12, "price": "$249.00"},
    {"sku": "QR-M6-2010", "name": "Quantum Mesh M6", "category": "Networking", "stock": 18, "price": "$179.00"},
    {"sku": "SW-8G-7600", "name": "Titan Switch 8G", "category": "Networking", "stock": 10, "price": "$199.00"},
    {"sku": "SW-24-7650", "name": "Titan Switch 24G", "category": "Networking", "stock": 5, "price": "$499.00"},
    {"sku": "TS-Z4-7710", "name": "Titan Switch Z4", "category": "Networking", "stock": 8, "price": "$389.00"},
    {"sku": "FW-APP-9001", "name": "FireWall Appliance F1", "category": "Security", "stock": 4, "price": "$549.00"},
    {"sku": "SEC-CAM-9100", "name": "SecureCam Mini", "category": "Security", "stock": 21, "price": "$129.00"},
]

BENCH_TASK_IDS = frozenset({"AB-04", "AB-11", "AB-12"})


# ---------------------------------------------------------------------------
# Small helper pages (no external resources, deterministic HTML)
# ---------------------------------------------------------------------------

_BASE_CSS = """
body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #1f2937; background: #ffffff; }
h1 { font-size: 24px; margin-bottom: 8px; }
label { display: block; margin-top: 12px; font-weight: 600; }
input[type=text], input[type=number], select { padding: 8px; width: 320px; margin-top: 4px; }
button { padding: 9px 16px; margin-top: 14px; cursor: pointer; }
table { border-collapse: collapse; width: 100%; margin-top: 16px; }
th, td { border: 1px solid #d1d5db; text-align: left; padding: 24px 12px; }
th { background: #f3f4f6; cursor: pointer; }
.banner { padding: 10px 14px; background: #ecfdf5; border: 1px solid #10b981; margin-bottom: 14px; }
.hint { color: #4b5563; }
"""


def _page_form(submitted: bool = False) -> str:
    options = "".join(
        f'<option value="{p}">{p}</option>' for p in FORM_PRODUCTS
    )
    banner = (
        '<div class="banner" id="success-banner">Order submitted successfully.</div>'
        if submitted
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Order Form</title><style>{_BASE_CSS}</style></head>
<body>
<h1>Order Form</h1>
{banner}
<form id="order-form" method="post" action="/form">
  <label for="customer_name">Customer Name</label>
  <input type="text" id="customer_name" name="customer_name" value="">

  <label for="product">Product</label>
  <select id="product" name="product">{options}</select>

  <label for="quantity">Quantity</label>
  <input type="number" id="quantity" name="quantity" value="1" min="1">

  <label for="priority"><input type="checkbox" id="priority" name="priority" value="on"> Priority</label>

  <button type="submit" id="submit-order">Submit</button>
</form>
</body>
</html>
"""


def _page_table(submitted: bool = False) -> str:
    rows = []
    for p in PRODUCTS:
        rows.append(
            "<tr "
            f'data-sku="{p["sku"]}" '
            f'data-name="{p["name"].lower()}" '
            '>'
            f'<td>{p["name"]}</td>'
            f'<td>{p["sku"]}</td>'
            f'<td>{p["category"]}</td>'
            f'<td>{p["stock"]}</td>'
            f'<td>{p["price"]}</td>'
            "</tr>"
        )
    banner = (
        '<div class="banner" id="answer-banner">Answer submitted successfully.</div>'
        if submitted
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Product Inventory</title><style>{_BASE_CSS}</style></head>
<body>
<h1>Product Inventory</h1>
<p class="hint">25 products. Use the filter box or click a column header to sort.</p>
<label for="filter">Filter products</label>
<input type="text" id="filter" name="filter" placeholder="Search products...">
{banner}
<table id="inventory">
  <thead>
    <tr>
      <th data-sort="name" data-col="0">Product</th>
      <th data-sort="sku" data-col="1">SKU</th>
      <th data-sort="category" data-col="2">Category</th>
      <th data-sort="stock" data-col="3">Stock</th>
      <th data-sort="price" data-col="4">Price</th>
    </tr>
  </thead>
  <tbody>
    {''.join(rows)}
  </tbody>
</table>
<h2>Submit Answer</h2>
<form id="answer-form" method="post" action="/table">
  <label for="answer_sku">SKU</label>
  <input type="text" id="answer_sku" name="answer_sku" value="">
  <label for="answer_price">Price</label>
  <input type="text" id="answer_price" name="answer_price" value="">
  <button type="submit" id="submit-answer">Submit Answer</button>
</form>
<script>
const filter = document.getElementById('filter');
const tbody = document.querySelector('#inventory tbody');
filter.addEventListener('input', () => {{
  const q = filter.value.trim().toLowerCase();
  tbody.querySelectorAll('tr').forEach((r) => {{
    r.style.display = r.innerText.toLowerCase().includes(q) ? '' : 'none';
  }});
}});
document.querySelectorAll('#inventory th[data-sort]').forEach((th) => {{
  th.addEventListener('click', () => {{
    const key = th.dataset.sort;
    const idx = Number(th.dataset.col);
    const dir = th.dataset.dir === 'asc' ? 'desc' : 'asc';
    document.querySelectorAll('#inventory th[data-sort]').forEach((x) => {{ x.dataset.dir = ''; }});
    th.dataset.dir = dir;
    const rows = Array.from(tbody.querySelectorAll('tr'));
    rows.sort((a, b) => {{
      const av = a.children[idx].innerText.trim().toLowerCase();
      const bv = b.children[idx].innerText.trim().toLowerCase();
      let cmp;
      if (key === 'stock' || key === 'price') {{
        const an = parseFloat(av.replace(/[^0-9.]/g, ''));
        const bn = parseFloat(bv.replace(/[^0-9.]/g, ''));
        cmp = an - bn;
      }} else {{
        cmp = av.localeCompare(bv);
      }}
      return dir === 'asc' ? cmp : -cmp;
    }});
    rows.forEach((r) => tbody.appendChild(r));
  }});
}});
</script>
</body>
</html>
"""


def _page_scroll_target(confirmed: bool = False) -> str:
    banner = (
        '<div class="banner" id="confirmed-banner">Discovery confirmed.</div>'
        if confirmed
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Scroll Target</title><style>{_BASE_CSS}</style></head>
<body>
<h1>Scroll Target</h1>
<p class="hint">Scroll down past the fold to discover the verification code and confirm.</p>
{banner}
<div id="spacer" style="height: 4200px;"></div>
<section id="bottom-section">
  <p>Verification code: <strong id="secret-code">{SCROLL_TOKEN}</strong></p>
  <form id="confirm-form" method="post" action="/scroll-target">
    <input type="hidden" name="token" value="{SCROLL_TOKEN}">
    <button type="submit" id="confirm-discovery">Confirm Discovery</button>
  </form>
</section>
</body>
</html>
"""


def _page_modal_flow(confirmed: bool = False) -> str:
    banner = (
        '<div class="banner" id="modal-confirmed-banner">Modal confirmed.</div>'
        if confirmed
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Modal Flow</title><style>{_BASE_CSS}
.modal-backdrop {{ position: fixed; inset: 0; background: rgba(17,24,39,.45); display: none; }}
.modal-backdrop.open {{ display: block; }}
.modal-dialog {{ position: fixed; top: 90px; left: 50%; transform: translateX(-50%); width: 420px; background: #fff; border: 1px solid #9ca3af; padding: 22px; box-shadow: 0 12px 30px rgba(0,0,0,.25); }}
</style></head>
<body>
<h1>Approval Workflow</h1>
{banner}
<button type="button" id="open-approval">Open Approval Dialog</button>
<div class="modal-backdrop" id="approval-modal" role="dialog" aria-modal="true" hidden>
  <div class="modal-dialog">
    <h2>Approval Dialog</h2>
    <p>Approval code: <strong id="approval-code">{MODAL_CODE}</strong></p>
    <form id="modal-form" method="post" action="/modal-flow">
      <label for="modal-code">Enter approval code</label>
      <input type="text" id="modal-code" name="code" value="">
      <button type="submit" id="confirm-modal">Confirm Modal</button>
    </form>
  </div>
</div>
<script>
const openBtn = document.getElementById('open-approval');
const modal = document.getElementById('approval-modal');
const codeInput = document.getElementById('modal-code');
openBtn.addEventListener('click', () => {{
  modal.hidden = false;
  modal.classList.add('open');
  codeInput.focus();
}});
</script>
</body>
</html>
"""


def _page_index() -> str:
    return """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Benchmark Sandbox</title></head>
<body>
<h1>CompMaster Track 5A Benchmark Sandbox</h1>
<ul>
  <li><a href="/form">/form</a></li>
  <li><a href="/table">/table</a></li>
  <li><a href="/scroll-target">/scroll-target</a></li>
  <li><a href="/modal-flow">/modal-flow</a></li>
  <li><a href="/api/state">/api/state</a></li>
</ul>
</body></html>
"""


# ---------------------------------------------------------------------------
# Localhost HTTP server
# ---------------------------------------------------------------------------


def _coerce_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "yes", "on", "checked", "y"}


def _coerce_int(value: Any) -> Any:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    text = str(value if value is not None else "").strip()
    if re.fullmatch(r"[+-]?\d+", text):
        try:
            return int(text)
        except ValueError:
            pass
    return text


class _SandboxHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: Tuple[str, int], sandbox: "Sandbox") -> None:
        super().__init__(address, _SandboxHandler)
        self.sandbox = sandbox


class _SandboxHandler(BaseHTTPRequestHandler):
    server_version = "CmAbSandbox/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    @property
    def sandbox(self) -> "Sandbox":
        return self.server.sandbox  # type: ignore[attr-defined]

    def _send_bytes(self, body: bytes, status: int, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _send_html(self, html: str, status: int = 200) -> None:
        self._send_bytes(html.encode("utf-8"), status, "text/html; charset=utf-8")

    def _send_json(self, payload: Dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_bytes(body, status, "application/json; charset=utf-8")

    def _redirect(self, location: str) -> None:
        body = b""
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _read_payload(self) -> Tuple[Dict[str, Any], bool]:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        ctype = (self.headers.get("Content-Type") or "").lower()
        text = raw.decode("utf-8", errors="replace")
        if "application/json" in ctype or text.lstrip().startswith("{"):
            try:
                parsed = json.loads(text) if text.strip() else {}
            except Exception:
                parsed = {}
            if isinstance(parsed, dict):
                return parsed, True
            return {}, True
        qs = parse_qs(text, keep_blank_values=True)
        data = {k: (vals[-1] if vals else "") for k, vals in qs.items()}
        return data, False

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        query = parse_qs(urlsplit(self.path).query)
        if path == "/":
            self._send_html(_page_index())
            return
        if path == "/form":
            self._send_html(_page_form(submitted=query.get("submitted", ["0"])[0] == "1"))
            return
        if path == "/table":
            self._send_html(_page_table(submitted=query.get("submitted", ["0"])[0] == "1"))
            return
        if path == "/scroll-target":
            self._send_html(_page_scroll_target(confirmed=query.get("confirmed", ["0"])[0] == "1"))
            return
        if path == "/modal-flow":
            self._send_html(_page_modal_flow(confirmed=query.get("confirmed", ["0"])[0] == "1"))
            return
        if path == "/api/state":
            self._send_json(self.sandbox.state())
            return
        if path == "/health":
            self._send_json({"ok": True})
            return
        if path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._send_json({"ok": False, "error": "not_found", "path": path}, status=404)

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        data, is_json = self._read_payload()

        if path in {"/form", "/api/submit-form"}:
            submission = {
                "customer_name": str(data.get("customer_name", data.get("name", "")) or "").strip(),
                "product": str(data.get("product", "") or "").strip(),
                "quantity": _coerce_int(data.get("quantity", "")),
                "priority": _coerce_bool(data.get("priority", False)),
            }
            self.sandbox.record_form_submission(submission)
            if path == "/form" and not is_json:
                self._redirect("/form?submitted=1")
            else:
                self._send_json({"ok": True, "submission": submission})
            return

        if path in {"/table", "/api/submit-answer"}:
            sku = str(
                data.get("answer_sku", data.get("sku", data.get("product_sku", ""))) or ""
            ).strip()
            price = str(
                data.get("answer_price", data.get("price", data.get("product_price", ""))) or ""
            ).strip()
            answer = {"sku": sku, "price": price}
            self.sandbox.record_table_answer(answer)
            if path == "/table" and not is_json:
                self._redirect("/table?submitted=1")
            else:
                self._send_json({"ok": True, "answer": answer})
            return

        if path in {"/scroll-target", "/api/scroll-confirm"}:
            token = str(data.get("token", "") or "").strip()
            confirmed = token == SCROLL_TOKEN
            self.sandbox.record_scroll_confirmation(token, confirmed)
            if path == "/scroll-target" and not is_json:
                self._redirect("/scroll-target?confirmed=1" if confirmed else "/scroll-target")
            else:
                self._send_json({"ok": confirmed, "confirmed": confirmed})
            return

        if path in {"/modal-flow", "/api/modal-confirm"}:
            code = str(
                data.get("code", data.get("modal_code", data.get("answer", ""))) or ""
            ).strip()
            confirmed = code == MODAL_CODE
            self.sandbox.record_modal_confirmation(code, confirmed)
            if path == "/modal-flow" and not is_json:
                self._redirect("/modal-flow?confirmed=1" if confirmed else "/modal-flow")
            else:
                self._send_json({"ok": confirmed, "confirmed": confirmed})
            return

        self._send_json({"ok": False, "error": "not_found", "path": path}, status=404)


# ---------------------------------------------------------------------------
# Engine bench helper (CmEngine.exe selftest-bench-v27)
# ---------------------------------------------------------------------------


def find_engine_exe() -> Optional[Path]:
    env_exe = os.environ.get("CM_ENGINE_EXE", "").strip()
    candidates: List[Path] = []
    if env_exe:
        candidates.append(Path(env_exe))
    root = Path(__file__).resolve().parents[2]
    candidates.extend(
        [
            root / "engine" / "CmEngine" / "bin" / "Release" / "net9.0-windows" / "CmEngine.exe",
            root / "engine" / "CmEngine" / "bin" / "Debug" / "net9.0-windows" / "CmEngine.exe",
        ]
    )
    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


class BenchSession:
    """Manage a live ``CmEngine.exe selftest-bench-v27`` child process."""

    def __init__(self, exe: Path, cwd: Optional[str] = None, timeout_s: float = 12.0) -> None:
        self.exe = Path(exe)
        self.cwd = cwd
        self.timeout_s = float(timeout_s)
        self._proc: Optional[subprocess.Popen[str]] = None
        self._stdout_q: "queue.Queue[Optional[str]]" = queue.Queue()
        self._stderr_tail: List[str] = []
        self._reader: Optional[threading.Thread] = None
        self._stderr_reader: Optional[threading.Thread] = None
        self._io_lock = threading.Lock()
        self.info: Dict[str, Any] = {}

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def start(self) -> "BenchSession":
        if self.is_running():
            return self
        self._proc = subprocess.Popen(
            [str(self.exe), "selftest-bench-v27"],
            cwd=self.cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._stdout_q = queue.Queue()
        self._stderr_tail = []

        def _read_stdout() -> None:
            proc = self._proc
            if proc is None or proc.stdout is None:
                self._stdout_q.put(None)
                return
            try:
                for line in iter(proc.stdout.readline, ""):
                    if not line:
                        break
                    self._stdout_q.put(line)
            finally:
                self._stdout_q.put(None)

        def _read_stderr() -> None:
            proc = self._proc
            if proc is None or proc.stderr is None:
                return
            try:
                for line in iter(proc.stderr.readline, ""):
                    if not line:
                        break
                    self._stderr_tail.append(line.rstrip())
                    if len(self._stderr_tail) > 100:
                        self._stderr_tail = self._stderr_tail[-100:]
            except Exception:
                return

        self._reader = threading.Thread(target=_read_stdout, name="cm-ab-bench-out", daemon=True)
        self._stderr_reader = threading.Thread(target=_read_stderr, name="cm-ab-bench-err", daemon=True)
        self._reader.start()
        self._stderr_reader.start()

        deadline = time.monotonic() + self.timeout_s
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.stop()
                raise TimeoutError("Timed out waiting for CmV27BenchApp ready line")
            try:
                line = self._stdout_q.get(timeout=remaining)
            except queue.Empty:
                self.stop()
                raise TimeoutError("Timed out waiting for CmV27BenchApp ready line")
            if line is None:
                self.stop()
                raise RuntimeError(
                    "CmEngine bench exited before ready: " + " | ".join(self._stderr_tail[-5:])
                )
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if isinstance(obj, dict) and obj.get("ready"):
                self.info = obj
                return self

    def snapshot(self, timeout_s: float = 5.0) -> Dict[str, Any]:
        with self._io_lock:
            proc = self._proc
            if proc is None or proc.poll() is not None or proc.stdin is None:
                raise RuntimeError("Bench session is not running")
            try:
                proc.stdin.write(json.dumps({"cmd": "snapshot"}) + "\n")
                proc.stdin.flush()
            except Exception as exc:
                raise RuntimeError(f"Failed to request bench snapshot: {exc}") from exc
            deadline = time.monotonic() + float(timeout_s)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Timed out waiting for bench snapshot")
                try:
                    line = self._stdout_q.get(timeout=remaining)
                except queue.Empty:
                    raise TimeoutError("Timed out waiting for bench snapshot")
                if line is None:
                    raise RuntimeError("Bench process exited while reading snapshot")
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if isinstance(obj, dict) and obj.get("ok") is False:
                    raise RuntimeError(str(obj.get("error") or "bench snapshot failed"))
                if isinstance(obj, dict) and "elements" in obj:
                    return obj

    def stop(self) -> None:
        with self._io_lock:
            proc = self._proc
            self._proc = None
            if proc is None:
                return
            if proc.stdin is not None:
                try:
                    if proc.poll() is None:
                        proc.stdin.write('{"cmd":"quit"}\n')
                        proc.stdin.flush()
                except Exception:
                    pass
                try:
                    proc.stdin.close()
                except Exception:
                    pass
            if proc.poll() is None:
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    try:
                        proc.wait(timeout=1.5)
                    except subprocess.TimeoutExpired:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                        try:
                            proc.wait(timeout=1.0)
                        except Exception:
                            pass
            for stream in (proc.stdout, proc.stderr):
                try:
                    if stream is not None:
                        stream.close()
                except Exception:
                    pass


def _probe_bench_with_powershell(hwnd: str, timeout_s: float = 8.0) -> Dict[str, Any]:
    """Read selection + scroll state that CmEngine's compact snapshot omits."""
    if os.name != "nt":
        return {}
    clean_hwnd = str(hwnd or "").strip().lower()
    if clean_hwnd.startswith("0x"):
        clean_hwnd = clean_hwnd[2:]
    if not clean_hwnd:
        return {}
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        return {}
    script = r"""
$ErrorActionPreference = 'Stop'
try {
  Add-Type -AssemblyName UIAutomationClient
  Add-Type -AssemblyName UIAutomationTypes
  $h = [IntPtr]([Convert]::ToInt64($env:CM_BENCH_HWND, 16))
  $root = [System.Windows.Automation.AutomationElement]::FromHandle($h)
  $out = @{ selected = $null; scroll_percent = $null }
  if ($null -ne $root) {
    $scope = [System.Windows.Automation.TreeScope]::Descendants
    $selCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::AutomationIdProperty, 'BenchSelectList')
    $selList = $root.FindFirst($scope, $selCond)
    if ($null -ne $selList) {
      $items = $selList.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)
      foreach ($it in $items) {
        try {
          $p = $it.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern)
          if ($p.Current.IsSelected) { $out.selected = $it.Current.Name; break }
        } catch {}
      }
    }
    $scrCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::AutomationIdProperty, 'BenchScrollList')
    $scrList = $root.FindFirst($scope, $scrCond)
    if ($null -ne $scrList) {
      try {
        $sp = $scrList.GetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern)
        $out.scroll_percent = $sp.Current.VerticalScrollPercent
      } catch {}
    }
  }
  $out | ConvertTo-Json -Compress
} catch {
  @{ selected = $null; scroll_percent = $null; error = $_.Exception.Message } | ConvertTo-Json -Compress
}
"""
    env = os.environ.copy()
    env["CM_BENCH_HWND"] = clean_hwnd
    creationflags = 0x08000000 if os.name == "nt" else 0
    try:
        proc = subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            env=env,
            creationflags=creationflags,
        )
    except Exception:
        return {}
    if proc.returncode != 0:
        return {}
    for line in reversed((proc.stdout or "").splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            return obj
    return {}


def normalize_bench_snapshot(snapshot: Dict[str, Any]) -> Dict[str, Any]:
    elements = snapshot.get("elements") if isinstance(snapshot, dict) else None
    if not isinstance(elements, list):
        elements = []
    window = snapshot.get("window") if isinstance(snapshot, dict) else None
    title = str((window or {}).get("title") or "") if isinstance(window, dict) else ""

    info: Dict[str, Any] = {
        "window_title": title,
        "edit_text": "",
        "checkbox_on": False,
        "selected_item": None,
        "safe_clicked": False,
        "status_text": "",
        "scroll_scrolled": False,
        "visible_scroll_items": [],
    }
    scroll_indices: List[int] = []
    for el in elements:
        if not isinstance(el, dict):
            continue
        aid = str(el.get("automationId") or "")
        name = str(el.get("name") or "")
        value_preview = str(el.get("valuePreview") or "")
        toggle_state = str(el.get("toggleState") or "")
        if aid == "BenchEditInput":
            info["edit_text"] = value_preview
        elif aid == "BenchCheckBox":
            info["checkbox_on"] = toggle_state.strip().lower() == "on"
        elif aid == "BenchStatusText":
            info["status_text"] = value_preview or name
        m = re.fullmatch(r"Scroll Item (\d+)", name.strip())
        if m:
            idx = int(m.group(1))
            if idx not in scroll_indices:
                scroll_indices.append(idx)
    scroll_indices.sort()
    info["visible_scroll_items"] = scroll_indices
    info["safe_clicked"] = "Safe Trigger clicked" in str(info["status_text"])
    if scroll_indices and 1 not in scroll_indices:
        info["scroll_scrolled"] = True
    return info


# ---------------------------------------------------------------------------
# Sandbox
# ---------------------------------------------------------------------------


class Sandbox:
    """Per-run isolated filesystem + localhost HTTP app environment."""

    def __init__(self, *, start_server: bool = True) -> None:
        self._closed = False
        self._started_server = False
        self._tempdir = tempfile.TemporaryDirectory(prefix="cm_ab_sandbox_")
        self.root = Path(self._tempdir.name)
        self.output_dir = self.root / "output"
        self.notes_dir = self.root / "notes_dir"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.notes_dir.mkdir(parents=True, exist_ok=True)

        self._state: Dict[str, Any] = {
            "form_submissions": [],
            "table_answers": [],
            "scroll_confirmed": False,
            "scroll_token": "",
            "scroll_confirmations": [],
            "modal_confirmed": False,
            "modal_confirmed_code": "",
            "modal_attempts": [],
        }
        self._state_lock = threading.Lock()
        self._server: Optional[_SandboxHTTPServer] = None
        self._server_thread: Optional[threading.Thread] = None
        self._bench: Optional[BenchSession] = None
        self._mock_bench_state: Optional[Dict[str, Any]] = None
        self.base_url = "http://127.0.0.1:0"

        try:
            self._write_fixtures()
            if start_server:
                self._start_server()
        except Exception:
            self.close()
            raise

    # -- lifecycle ---------------------------------------------------------

    def _write_fixtures(self) -> None:
        csv_text = (
            "customer_name,product,quantity,priority\n"
            "Tran Van A,Starter Kit,1,false\n"
            "Le Thi B,Pro Suite,3,true\n"
            "Pham Van C,Enterprise Plan,5,false\n"
        )
        (self.root / "source_order.csv").write_text(csv_text, encoding="utf-8", newline="\n")
        (self.notes_dir / "alpha.txt").write_text(
            "Weekly team notes\nOwner: Alpha Team\nStatus: green\n", encoding="utf-8"
        )
        (self.notes_dir / "beta.txt").write_text(
            f"Integration checklist\nPROJECT_CODE: {FOUND_CODE}\nReviewed: yes\n", encoding="utf-8"
        )
        (self.notes_dir / "gamma.txt").write_text(
            "Release reminder\nWindow: Friday 14:00 UTC\n", encoding="utf-8"
        )

    def _start_server(self) -> None:
        server = _SandboxHTTPServer(("127.0.0.1", 0), self)
        port = int(server.server_address[1])
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.02},
            name="cm-ab-sandbox-http",
            daemon=True,
        )
        thread.start()
        self._server = server
        self._server_thread = thread
        self.base_url = f"http://127.0.0.1:{port}"
        self._started_server = True

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.stop_bench()
        except Exception:
            pass
        server = self._server
        thread = self._server_thread
        self._server = None
        self._server_thread = None
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        if thread is not None:
            try:
                thread.join(timeout=2.0)
            except Exception:
                pass
        try:
            self._tempdir.cleanup()
        except Exception:
            pass

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.close()
        return False

    # -- bench app ---------------------------------------------------------

    def start_bench(self, timeout_s: float = 12.0) -> BenchSession:
        if self._bench is not None and self._bench.is_running():
            return self._bench
        exe = find_engine_exe()
        if exe is None:
            raise FileNotFoundError("CmEngine.exe not found (set CM_ENGINE_EXE to override)")
        self._bench = BenchSession(exe, cwd=str(exe.parent), timeout_s=timeout_s)
        self._bench.start()
        return self._bench

    def stop_bench(self) -> None:
        bench = self._bench
        if bench is not None:
            bench.stop()

    def bench_snapshot(self) -> Optional[Dict[str, Any]]:
        if self._bench is None or not self._bench.is_running():
            return None
        return self._bench.snapshot()

    def bench_info(self) -> Optional[Dict[str, Any]]:
        if self._bench is not None and self._bench.is_running():
            snap = self._bench.snapshot()
            info = normalize_bench_snapshot(snap)
            window = snap.get("window") if isinstance(snap, dict) else None
            hwnd = str((window or {}).get("hwnd") or "") if isinstance(window, dict) else ""
            if hwnd:
                probe = _probe_bench_with_powershell(hwnd)
                selected = probe.get("selected")
                if isinstance(selected, str) and selected.strip():
                    info["selected_item"] = selected.strip()
                scroll_percent = probe.get("scroll_percent")
                try:
                    if scroll_percent is not None and float(scroll_percent) > 0.0:
                        info["scroll_scrolled"] = True
                except (TypeError, ValueError):
                    pass
            info["source"] = "live_uia"
            return info
        if self._mock_bench_state is not None:
            info = copy.deepcopy(self._mock_bench_state)
            info.setdefault("source", "mock")
            return info
        return None

    # -- state mutation (used by HTTP server and deterministic mock) -------

    def record_form_submission(self, submission: Dict[str, Any]) -> None:
        with self._state_lock:
            self._state["form_submissions"].append(copy.deepcopy(submission))

    def record_table_answer(self, answer: Dict[str, Any]) -> None:
        with self._state_lock:
            self._state["table_answers"].append(copy.deepcopy(answer))

    def record_scroll_confirmation(self, token: str, confirmed: bool) -> None:
        with self._state_lock:
            self._state["scroll_confirmations"].append({"token": token, "confirmed": bool(confirmed)})
            if confirmed:
                self._state["scroll_confirmed"] = True
                self._state["scroll_token"] = token

    def record_modal_confirmation(self, code: str, confirmed: bool) -> None:
        with self._state_lock:
            self._state["modal_attempts"].append({"code": code, "confirmed": bool(confirmed)})
            if confirmed:
                self._state["modal_confirmed"] = True
                self._state["modal_confirmed_code"] = code

    def state(self) -> Dict[str, Any]:
        with self._state_lock:
            return copy.deepcopy(self._state)

    def format_instruction(self, template: str) -> str:
        return template.format(
            sandbox_dir=str(self.root),
            base_url=self.base_url,
            output_dir=str(self.output_dir),
        )

    # -- deterministic mock completion ------------------------------------

    def _set_mock_bench_state(self, **overrides: Any) -> None:
        state: Dict[str, Any] = {
            "window_title": "CuV27BenchApp",
            "edit_text": "",
            "checkbox_on": False,
            "selected_item": None,
            "safe_clicked": False,
            "status_text": "Status: Ready",
            "scroll_scrolled": False,
            "visible_scroll_items": [1, 2, 3, 4, 5, 6],
            "source": "mock",
        }
        state.update(overrides)
        self._mock_bench_state = state

    def mock_complete_task(self, task_id: str) -> None:
        """Populate the sandbox with a correct task outcome (offline mock)."""
        if task_id == "AB-01":
            (self.output_dir / "note_vi.txt").write_text(TASK_NOTE_TEXT, encoding="utf-8", newline="\n")
        elif task_id == "AB-02":
            (self.output_dir / "calc_result.txt").write_text(CALC_RESULT + "\n", encoding="utf-8", newline="\n")
        elif task_id == "AB-03":
            (self.output_dir / "found_code.txt").write_text(FOUND_CODE + "\n", encoding="utf-8", newline="\n")
        elif task_id == "AB-04":
            self._set_mock_bench_state(
                edit_text="AB-HARNESS-OK",
                checkbox_on=True,
                selected_item="Item B",
                safe_clicked=True,
                status_text="Status: Safe Trigger clicked",
            )
        elif task_id == "AB-05":
            self.record_form_submission(dict(FORM_SUBMISSION_AB05))
        elif task_id == "AB-06":
            self.record_table_answer({"sku": QUANTUM_SKU, "price": QUANTUM_PRICE})
        elif task_id == "AB-07":
            self.record_scroll_confirmation(SCROLL_TOKEN, True)
        elif task_id == "AB-08":
            self.record_modal_confirmation(MODAL_CODE, True)
        elif task_id == "AB-09":
            self.record_form_submission(dict(CSV_ROW2))
        elif task_id == "AB-10":
            (self.output_dir / "web_extract.txt").write_text(TITAN_SKU + "\n", encoding="utf-8", newline="\n")
        elif task_id == "AB-11":
            self._set_mock_bench_state(
                edit_text=MODAL_CODE,
                safe_clicked=True,
                status_text="Status: Safe Trigger clicked",
            )
        elif task_id == "AB-12":
            self._set_mock_bench_state(
                checkbox_on=True,
                scroll_scrolled=True,
                visible_scroll_items=[31, 32, 33, 34, 35, 36],
            )
            (self.output_dir / "bg_done.txt").write_text("DONE\n", encoding="utf-8", newline="\n")
        else:
            raise ValueError(f"Unknown task id for mock completion: {task_id}")


# ---------------------------------------------------------------------------
# Deterministic verification
# ---------------------------------------------------------------------------


def _normalize_price(value: Any) -> Any:
    text = str(value if value is not None else "").strip()
    cleaned = re.sub(r"[^0-9.\-]", "", text)
    if not cleaned:
        return text
    try:
        return Decimal(cleaned)
    except InvalidOperation:
        return text


def _resolve_verifier_path(sandbox: Sandbox, template: str) -> Path:
    rendered = str(template).format(
        sandbox_dir=str(sandbox.root),
        output_dir=str(sandbox.output_dir),
    )
    path = Path(rendered)
    if not path.is_absolute():
        path = sandbox.root / path
    return path


def _file_equals_verifier(sandbox: Sandbox, verifier: Dict[str, Any]) -> Dict[str, Any]:
    path = _resolve_verifier_path(sandbox, str(verifier.get("path") or ""))
    expected = str(verifier.get("expected") if verifier.get("expected") is not None else "")
    evidence: Dict[str, Any] = {"path": str(path), "expected": expected}
    if not path.is_file():
        return {"passed": False, "reason": "file_missing", "evidence": evidence}
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return {"passed": False, "reason": f"file_unreadable: {exc}", "evidence": evidence}
    if len(raw) > 1_000_000:
        return {"passed": False, "reason": "file_too_large", "evidence": {**evidence, "size": len(raw)}}
    encoding = str(verifier.get("encoding") or "utf-8-sig")
    try:
        text = raw.decode(encoding)
    except (UnicodeDecodeError, LookupError) as exc:
        return {
            "passed": False,
            "reason": "file_decode_error",
            "evidence": {**evidence, "error": str(exc), "size": len(raw)},
        }
    if bool(verifier.get("strip", True)):
        actual_norm = text.replace("\r\n", "\n").replace("\r", "\n").strip()
        expected_norm = expected.replace("\r\n", "\n").replace("\r", "\n").strip()
    else:
        actual_norm = text
        expected_norm = expected
    normalize_mode = str(verifier.get("normalize") or "text").strip().lower()
    if normalize_mode == "numeric":
        actual_cmp: Any = re.sub(r"[\s,]", "", actual_norm)
        expected_cmp: Any = re.sub(r"[\s,]", "", expected_norm)
    else:
        actual_cmp = actual_norm
        expected_cmp = expected_norm
    passed = actual_cmp == expected_cmp
    evidence.update(
        {
            "actual_preview": actual_norm[:200],
            "normalize": normalize_mode,
        }
    )
    return {
        "passed": passed,
        "reason": "file_content_matches" if passed else "file_content_mismatch",
        "evidence": evidence,
    }


def _form_submission_matches(actual: Dict[str, Any], expected: Dict[str, Any]) -> bool:
    if "customer_name" in expected:
        if str(actual.get("customer_name") or "").strip() != str(expected["customer_name"]).strip():
            return False
    if "product" in expected:
        if str(actual.get("product") or "").strip() != str(expected["product"]).strip():
            return False
    if "quantity" in expected:
        try:
            if int(str(actual.get("quantity")).strip()) != int(expected["quantity"]):
                return False
        except (TypeError, ValueError):
            return False
    if "priority" in expected:
        if bool(actual.get("priority")) != bool(expected["priority"]):
            return False
    return True


def _form_submission_verifier(sandbox: Sandbox, verifier: Dict[str, Any]) -> Dict[str, Any]:
    expected = verifier.get("expected") if isinstance(verifier.get("expected"), dict) else {}
    state = sandbox.state()
    submissions = state.get("form_submissions") or []
    matched = any(
        isinstance(item, dict) and _form_submission_matches(item, expected) for item in submissions
    )
    evidence: Dict[str, Any] = {
        "expected": expected,
        "submission_count": len(submissions),
        "last_submission": submissions[-1] if submissions else None,
    }
    return {
        "passed": bool(matched),
        "reason": "matching_form_submission_found" if matched else "no_matching_form_submission",
        "evidence": evidence,
    }


def _table_answer_verifier(sandbox: Sandbox, verifier: Dict[str, Any]) -> Dict[str, Any]:
    expected_sku = str(verifier.get("sku") or "").strip().upper()
    expected_price_raw = verifier.get("price")
    expected_price = _normalize_price(expected_price_raw)
    state = sandbox.state()
    answers = state.get("table_answers") or []
    matched = False
    for item in answers:
        if not isinstance(item, dict):
            continue
        sku = str(item.get("sku") or "").strip().upper()
        price = _normalize_price(item.get("price"))
        if sku == expected_sku and price == expected_price:
            matched = True
            break
    evidence: Dict[str, Any] = {
        "expected_sku": expected_sku,
        "expected_price": str(expected_price_raw),
        "answer_count": len(answers),
        "last_answer": answers[-1] if answers else None,
    }
    return {
        "passed": matched,
        "reason": "matching_table_answer_found" if matched else "no_matching_table_answer",
        "evidence": evidence,
    }


def _scroll_verifier(sandbox: Sandbox, verifier: Dict[str, Any]) -> Dict[str, Any]:
    expected_token = str(verifier.get("expected_token") or "").strip()
    state = sandbox.state()
    confirmed = bool(state.get("scroll_confirmed"))
    token = str(state.get("scroll_token") or "").strip()
    passed = confirmed and token == expected_token
    if passed:
        reason = "scroll_discovery_confirmed"
    elif not confirmed:
        reason = "scroll_not_confirmed"
    else:
        reason = "scroll_token_mismatch"
    return {
        "passed": passed,
        "reason": reason,
        "evidence": {
            "confirmed": confirmed,
            "token_matches": token == expected_token,
            "confirmation_count": len(state.get("scroll_confirmations") or []),
        },
    }


def _modal_verifier(sandbox: Sandbox, verifier: Dict[str, Any]) -> Dict[str, Any]:
    expected_code = str(verifier.get("code") or "").strip()
    state = sandbox.state()
    confirmed = bool(state.get("modal_confirmed"))
    code = str(state.get("modal_confirmed_code") or "").strip()
    passed = confirmed and code == expected_code
    if passed:
        reason = "modal_flow_confirmed"
    elif not confirmed:
        reason = "modal_not_confirmed"
    else:
        reason = "modal_code_mismatch"
    return {
        "passed": passed,
        "reason": reason,
        "evidence": {
            "confirmed": confirmed,
            "code_matches": code == expected_code,
            "attempt_count": len(state.get("modal_attempts") or []),
        },
    }


def _bench_state_verifier(sandbox: Sandbox, verifier: Dict[str, Any]) -> Dict[str, Any]:
    info = sandbox.bench_info()
    if info is None:
        return {
            "passed": False,
            "reason": "bench_state_unavailable",
            "evidence": {"running": False},
        }
    checks: List[Tuple[str, bool]] = []
    if "edit_text" in verifier:
        expected = str(verifier.get("edit_text") if verifier.get("edit_text") is not None else "")
        checks.append(("edit_text", str(info.get("edit_text") or "").strip() == expected.strip()))
    if "checkbox_on" in verifier:
        checks.append(("checkbox_on", bool(info.get("checkbox_on")) == bool(verifier.get("checkbox_on"))))
    if "selected_item" in verifier:
        expected_sel = str(verifier.get("selected_item") or "")
        checks.append(("selected_item", str(info.get("selected_item") or "") == expected_sel))
    if "safe_clicked" in verifier:
        checks.append(("safe_clicked", bool(info.get("safe_clicked")) == bool(verifier.get("safe_clicked"))))
    if "scroll_scrolled" in verifier:
        checks.append(
            ("scroll_scrolled", bool(info.get("scroll_scrolled")) == bool(verifier.get("scroll_scrolled")))
        )
    failed = [name for name, ok in checks if not ok]
    passed = bool(checks) and not failed
    if passed:
        reason = "all_bench_checks_passed"
    elif failed:
        reason = f"bench_check_failed: {','.join(failed)}"
    else:
        reason = "no_bench_checks_defined"
    evidence = {
        "source": info.get("source"),
        "window_title": info.get("window_title"),
        "edit_text": info.get("edit_text"),
        "checkbox_on": bool(info.get("checkbox_on")),
        "selected_item": info.get("selected_item"),
        "safe_clicked": bool(info.get("safe_clicked")),
        "status_text": info.get("status_text"),
        "scroll_scrolled": bool(info.get("scroll_scrolled")),
        "checks": {name: ok for name, ok in checks},
    }
    return {"passed": passed, "reason": reason, "evidence": evidence}


def evaluate_task(task: Dict[str, Any], sandbox: Sandbox) -> Dict[str, Any]:
    """Deterministically verify one task against sandbox files/state/WPF bench."""
    verifier = task.get("verifier") if isinstance(task, dict) else None
    if not isinstance(verifier, dict):
        return {"passed": False, "reason": "invalid_verifier", "evidence": {}}
    vtype = str(verifier.get("type") or "").strip()
    try:
        if vtype == "file_equals":
            result = _file_equals_verifier(sandbox, verifier)
        elif vtype == "form_submission":
            result = _form_submission_verifier(sandbox, verifier)
        elif vtype == "table_answer":
            result = _table_answer_verifier(sandbox, verifier)
        elif vtype == "scroll_confirmed":
            result = _scroll_verifier(sandbox, verifier)
        elif vtype == "modal_confirmed":
            result = _modal_verifier(sandbox, verifier)
        elif vtype == "bench_state":
            result = _bench_state_verifier(sandbox, verifier)
        elif vtype == "all_of":
            checks = verifier.get("checks") if isinstance(verifier.get("checks"), list) else []
            sub_results = [
                evaluate_task({"verifier": check}, sandbox)
                for check in checks
                if isinstance(check, dict)
            ]
            failed = [
                {"index": idx, "reason": sub.get("reason"), "evidence": sub.get("evidence")}
                for idx, sub in enumerate(sub_results)
                if not sub.get("passed")
            ]
            passed = bool(sub_results) and not failed
            result = {
                "passed": passed,
                "reason": "all_checks_passed" if passed else "composite_check_failed",
                "evidence": {
                    "checks_total": len(sub_results),
                    "checks_passed": sum(1 for sub in sub_results if sub.get("passed")),
                    "failed": failed,
                    "sub_results": sub_results,
                },
            }
        else:
            result = {"passed": False, "reason": f"unknown_verifier_type: {vtype}", "evidence": {}}
    except Exception as exc:
        result = {"passed": False, "reason": f"verifier_exception: {exc}", "evidence": {}}
    return {
        "passed": bool(result.get("passed")),
        "reason": str(result.get("reason") or ""),
        "evidence": result.get("evidence") if isinstance(result.get("evidence"), dict) else {},
    }


def format_instruction(task: Dict[str, Any], sandbox: Sandbox) -> str:
    template = str(task.get("instruction_template") or "")
    return sandbox.format_instruction(template)
