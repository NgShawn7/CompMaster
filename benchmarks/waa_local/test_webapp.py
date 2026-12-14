"""Local benchmark web application for WAA-Local style agent tasks.

Pure Python 3.12 standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


EXPECTED_DOWNLOAD_TEXT = (
    "CompMaster WAA-Local Sample Report v2.1\n"
    "Total Records: 42\n"
    "Status: VERIFIED\n"
)

EXPECTED_DOWNLOAD_SHA256 = hashlib.sha256(
    EXPECTED_DOWNLOAD_TEXT.encode("utf-8")
).hexdigest()


_ITEMS = [
    "Widget",
    "Gadget",
    "Sprocket",
    "Cog",
    "Lever",
    "Spring",
    "Bolt",
    "Nut",
    "Washer",
    "Gear",
]


def _build_inventory_rows() -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for i in range(1, 51):
        item = f"{_ITEMS[(i - 1) % len(_ITEMS)]}-{i:02d}"
        status = "active" if i % 2 == 1 else "archived"
        price = ((i * 37) % 500) + 10
        rows.append(
            {
                "id": i,
                "item": item,
                "status": status,
                "price": price,
            }
        )
    return rows


INVENTORY_ROWS: List[Dict[str, Any]] = _build_inventory_rows()


def compute_expected_top3_active_sum() -> int:
    active_prices = sorted(
        (row["price"] for row in INVENTORY_ROWS if row["status"] == "active"),
        reverse=True,
    )
    return int(sum(active_prices[:3]))


def _rows_to_html(rows: List[Dict[str, Any]]) -> str:
    parts = []
    for row in rows:
        parts.append(
            "<tr>"
            f"<td>{row['id']}</td>"
            f"<td>{row['item']}</td>"
            f"<td>{row['status']}</td>"
            f"<td>{row['price']}</td>"
            "</tr>"
        )
    return "".join(parts)


def _inventory_json() -> str:
    return json.dumps(INVENTORY_ROWS)


FORM_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CompMaster Bench - Registration Form</title>
<style>
body { font-family: Arial, sans-serif; background: #ffffff; color: #111111; margin: 2rem; }
label { display: block; margin-top: 1rem; font-weight: bold; }
input, select { padding: 0.4rem; font-size: 1rem; border: 2px solid #111111; }
button { margin-top: 1rem; padding: 0.5rem 1rem; font-size: 1rem; background: #111111; color: #ffffff; border: 2px solid #111111; cursor: pointer; }
#status { margin-top: 1rem; font-weight: bold; color: #005500; }
</style>
</head>
<body>
<h1>Registration Form</h1>
<form id="reg-form" onsubmit="return false;">
  <label for="fullname">Full Name</label>
  <input id="fullname" name="fullname" type="text">
  <label for="email">Email</label>
  <input id="email" name="email" type="email">
  <label for="role">Role</label>
  <select id="role" name="role">
    <option value="Developer">Developer</option>
    <option value="Engineer">Engineer</option>
    <option value="Designer">Designer</option>
    <option value="Manager">Manager</option>
  </select>
  <label for="notes">Notes</label>
  <input id="notes" name="notes" type="text">
  <button id="submit-btn" type="button">Submit Form</button>
</form>
<div id="status" role="status" aria-live="polite"></div>
<script>
document.getElementById('submit-btn').addEventListener('click', function () {
  var payload = {
    fullname: document.getElementById('fullname').value,
    email: document.getElementById('email').value,
    role: document.getElementById('role').value,
    notes: document.getElementById('notes').value
  };
  fetch('/api/submit/form', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  }).then(function () {
    document.getElementById('status').textContent = 'FORM_SUBMITTED_OK';
  }).catch(function () {
    document.getElementById('status').textContent = 'FORM_SUBMITTED_OK';
  });
});
</script>
</body>
</html>
"""


TABLE_PAGE_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CompMaster Bench - Inventory Table</title>
<style>
body { font-family: Arial, sans-serif; background: #ffffff; color: #111111; margin: 2rem; }
label { display: block; margin-top: 1rem; font-weight: bold; }
input, select { padding: 0.4rem; font-size: 1rem; border: 2px solid #111111; }
button { margin-top: 1rem; padding: 0.5rem 1rem; font-size: 1rem; background: #111111; color: #ffffff; border: 2px solid #111111; cursor: pointer; }
table { border-collapse: collapse; margin-top: 1rem; }
th, td { border: 2px solid #111111; padding: 0.4rem 0.8rem; text-align: left; }
th { background: #111111; color: #ffffff; }
#table-status { margin-top: 1rem; font-weight: bold; color: #005500; }
</style>
</head>
<body>
<h1>Inventory Table</h1>
<label for="status-filter">Status Filter</label>
<select id="status-filter">
  <option value="all">all</option>
  <option value="active">active</option>
  <option value="archived">archived</option>
</select>
<button id="sort-desc" type="button">Sort Price Desc</button>
<table id="inventory-table">
  <thead>
    <tr><th>ID</th><th>Item</th><th>Status</th><th>Price</th></tr>
  </thead>
  <tbody id="inventory-body">
__ROWS__
  </tbody>
</table>
<label for="answer-sum">Top 3 Active Sum</label>
<input id="answer-sum" type="text">
<button id="submit-sum" type="button">Submit Answer</button>
<div id="table-status" role="status" aria-live="polite"></div>
<script>
var ALL_ROWS = __DATA__;
var currentFilter = 'all';
var currentSortDesc = false;

function render() {
  var rows = ALL_ROWS.filter(function (r) {
    return currentFilter === 'all' || r.status === currentFilter;
  });
  if (currentSortDesc) {
    rows = rows.slice().sort(function (a, b) { return b.price - a.price; });
  }
  var body = document.getElementById('inventory-body');
  body.innerHTML = '';
  rows.forEach(function (r) {
    var tr = document.createElement('tr');
    [r.id, r.item, r.status, r.price].forEach(function (v) {
      var td = document.createElement('td');
      td.textContent = String(v);
      tr.appendChild(td);
    });
    body.appendChild(tr);
  });
}

document.getElementById('status-filter').addEventListener('change', function (e) {
  currentFilter = e.target.value;
  render();
});
document.getElementById('sort-desc').addEventListener('click', function () {
  currentSortDesc = true;
  render();
});
document.getElementById('submit-sum').addEventListener('click', function () {
  var payload = { submitted_sum: document.getElementById('answer-sum').value };
  fetch('/api/submit/table', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  }).then(function () {
    document.getElementById('table-status').textContent = 'ANSWER_SUBMITTED_OK';
  }).catch(function () {
    document.getElementById('table-status').textContent = 'ANSWER_SUBMITTED_OK';
  });
});
</script>
</body>
</html>
"""


WIZARD_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CompMaster Bench - Setup Wizard</title>
<style>
body { font-family: Arial, sans-serif; background: #ffffff; color: #111111; margin: 2rem; }
label { display: block; margin-top: 1rem; font-weight: bold; }
input, select { padding: 0.4rem; font-size: 1rem; border: 2px solid #111111; }
button { margin-top: 1rem; padding: 0.5rem 1rem; font-size: 1rem; background: #111111; color: #ffffff; border: 2px solid #111111; cursor: pointer; }
.step { margin-top: 1rem; padding: 1rem; border: 2px solid #111111; }
#wizard-status { margin-top: 1rem; font-weight: bold; color: #005500; }
</style>
</head>
<body>
<h1>Setup Wizard</h1>
<div id="step-1" class="step">
  <label for="proj-name">Project Name</label>
  <input id="proj-name" type="text">
  <button id="next-1" type="button">Next Step</button>
</div>
<div id="step-2" class="step" hidden>
  <label for="region">Region</label>
  <select id="region">
    <option value="US">US</option>
    <option value="EU">EU</option>
    <option value="APAC">APAC</option>
  </select>
  <button id="next-2" type="button">Next Step</button>
</div>
<div id="step-3" class="step" hidden>
  <p id="wizard-summary"></p>
  <button id="confirm-wizard" type="button">Confirm Setup</button>
</div>
<div id="wizard-status" role="status" aria-live="polite"></div>
<script>
document.getElementById('next-1').addEventListener('click', function () {
  document.getElementById('step-1').hidden = true;
  document.getElementById('step-2').hidden = false;
});
document.getElementById('next-2').addEventListener('click', function () {
  var project = document.getElementById('proj-name').value;
  var region = document.getElementById('region').value;
  document.getElementById('wizard-summary').textContent =
    'Project: ' + project + ' | Region: ' + region;
  document.getElementById('step-2').hidden = true;
  document.getElementById('step-3').hidden = false;
});
document.getElementById('confirm-wizard').addEventListener('click', function () {
  var payload = {
    project: document.getElementById('proj-name').value,
    region: document.getElementById('region').value,
    confirmed: true
  };
  fetch('/api/submit/wizard', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  }).then(function () {
    document.getElementById('wizard-status').textContent = 'SETUP_CONFIRMED_OK';
  }).catch(function () {
    document.getElementById('wizard-status').textContent = 'SETUP_CONFIRMED_OK';
  });
});
</script>
</body>
</html>
"""


DOWNLOAD_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CompMaster Bench - File Download</title>
<style>
body { font-family: Arial, sans-serif; background: #ffffff; color: #111111; margin: 2rem; }
a { color: #0000cc; font-weight: bold; font-size: 1.2rem; }
</style>
</head>
<body>
<h1>File Download</h1>
<a id="dl-link" href="/files/sample_report.txt" download="sample_report.txt">Download Sample Report</a>
</body>
</html>
"""


class LocalBenchWebApp:
    def __init__(self) -> None:
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._state: Dict[str, Any] = {
            "form": None,
            "table": None,
            "wizard": None,
            "download_hits": 0,
        }
        self._lock = threading.Lock()

    @property
    def state(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def reset_state(self) -> None:
        with self._lock:
            self._state = {
                "form": None,
                "table": None,
                "wizard": None,
                "download_hits": 0,
            }

    def _make_handler(self) -> type:
        app = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "CompMasterBench/1.0"

            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
                return

            def _send(
                self,
                status: int,
                body: bytes,
                content_type: str = "text/html; charset=utf-8",
                extra_headers: Optional[Dict[str, str]] = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _send_json(self, status: int, obj: Any) -> None:
                body = json.dumps(obj).encode("utf-8")
                self._send(status, body, "application/json; charset=utf-8")

            def do_GET(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                if path == "/form":
                    self._send(200, FORM_PAGE.encode("utf-8"))
                elif path == "/table":
                    page = TABLE_PAGE_TEMPLATE.replace(
                        "__ROWS__", _rows_to_html(INVENTORY_ROWS)
                    ).replace("__DATA__", _inventory_json())
                    self._send(200, page.encode("utf-8"))
                elif path == "/wizard":
                    self._send(200, WIZARD_PAGE.encode("utf-8"))
                elif path == "/download":
                    self._send(200, DOWNLOAD_PAGE.encode("utf-8"))
                elif path == "/files/sample_report.txt":
                    with app._lock:
                        app._state["download_hits"] = (
                            int(app._state.get("download_hits", 0)) + 1
                        )
                    self._send(
                        200,
                        EXPECTED_DOWNLOAD_TEXT.encode("utf-8"),
                        "text/plain; charset=utf-8",
                        {
                            "Content-Disposition": 'attachment; filename="sample_report.txt"'
                        },
                    )
                elif path == "/api/inventory":
                    self._send_json(200, INVENTORY_ROWS)
                elif path == "/":
                    self._send(
                        200,
                        b"<html><body><h1>CompMaster Bench</h1></body></html>",
                    )
                else:
                    self._send(404, b"Not Found", "text/plain; charset=utf-8")

            def do_POST(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length else b""
                try:
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                except (ValueError, UnicodeDecodeError):
                    payload = {}

                if path == "/api/submit/form":
                    with app._lock:
                        app._state["form"] = payload
                    self._send_json(200, {"ok": True})
                elif path == "/api/submit/table":
                    with app._lock:
                        app._state["table"] = payload
                    self._send_json(200, {"ok": True})
                elif path == "/api/submit/wizard":
                    with app._lock:
                        app._state["wizard"] = payload
                    self._send_json(200, {"ok": True})
                else:
                    self._send_json(404, {"ok": False, "error": "not found"})

        return Handler

    def start(self) -> str:
        if self._server is not None:
            raise RuntimeError("server already started")
        handler = self._make_handler()
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._server = server
        self._thread = thread
        host, port = server.server_address[:2]
        return f"http://{host}:{port}"

    def stop(self) -> None:
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5)


def _self_test() -> int:
    app = LocalBenchWebApp()
    base = app.start()
    failures: List[str] = []
    try:
        for path in ("/form", "/table", "/wizard", "/download"):
            url = base + path
            with urllib.request.urlopen(url, timeout=10) as resp:
                if resp.status != 200:
                    failures.append(f"{path}: status {resp.status}")
                body = resp.read()
                if not body:
                    failures.append(f"{path}: empty body")

        with urllib.request.urlopen(
            base + "/files/sample_report.txt", timeout=10
        ) as resp:
            if resp.status != 200:
                failures.append(f"/files/sample_report.txt: status {resp.status}")
            data = resp.read()
            digest = hashlib.sha256(data).hexdigest()
            if digest != EXPECTED_DOWNLOAD_SHA256:
                failures.append(
                    f"download sha mismatch: {digest} != {EXPECTED_DOWNLOAD_SHA256}"
                )
            if data.decode("utf-8") != EXPECTED_DOWNLOAD_TEXT:
                failures.append("download text mismatch")

        if app.state.get("download_hits") != 1:
            failures.append(
                f"download_hits expected 1, got {app.state.get('download_hits')}"
            )

        expected_sum = compute_expected_top3_active_sum()
        if not isinstance(expected_sum, int) or expected_sum <= 0:
            failures.append(f"invalid expected top3 sum: {expected_sum}")
    finally:
        app.stop()

    if failures:
        for f in failures:
            print("FAIL:", f)
        return 1
    print("SELF-TEST OK")
    print("EXPECTED_DOWNLOAD_SHA256 =", EXPECTED_DOWNLOAD_SHA256)
    print("EXPECTED_TOP3_ACTIVE_SUM =", compute_expected_top3_active_sum())
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CompMaster local bench web app")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run a quick self-test of all endpoints and exit.",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Start the server and block until interrupted.",
    )
    args = parser.parse_args()

    if args.self_test:
        return _self_test()

    if args.serve:
        app = LocalBenchWebApp()
        base = app.start()
        print(f"Serving on {base}")
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
        finally:
            app.stop()
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
