"""Offline CI-safe tests for Track 5A A/B/C harness benchmark (no network)."""

from __future__ import annotations

import base64
import contextlib
import csv
import io
import json
import os
from pathlib import Path
import statistics
import struct
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from benchmarks.ab_harness.backends import (  # noqa: E402
    McpStdioClient,
    MockBackend,
    VisionOnlyBackend,
    WindowsMcpBackend,
    estimate_image_tokens,
    estimate_image_tokens_from_base64,
    find_windows_mcp_command,
    openai_tool_schema_from_mcp,
    parse_image_dimensions,
    parse_mcp_tool_result,
)
from benchmarks.ab_harness.runner import (  # noqa: E402
    DEFAULT_BACKENDS,
    DEFAULT_BASE_URL,
    DEFAULT_MODEL,
    SYSTEM_PROMPT,
    compute_cost_usd,
    load_tasks,
    main as runner_main,
    percentile,
    wilson_95_ci,
)
from benchmarks.ab_harness.sandbox import (  # noqa: E402
    CALC_RESULT,
    CSV_ROW2,
    FOUND_CODE,
    MODAL_CODE,
    PRODUCTS,
    QUANTUM_SKU,
    SCROLL_TOKEN,
    TASK_NOTE_TEXT,
    TITAN_SKU,
    Sandbox,
    evaluate_task,
)

TINY_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9Q"
    "DwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


def _http_get(url: str) -> tuple[int, str]:
    with urllib.request.urlopen(url, timeout=5) as resp:
        return int(resp.status), resp.read().decode("utf-8")


def _post_form(url: str, data: dict) -> tuple[int, str]:
    body = urllib.parse.urlencode(data).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return int(resp.status), resp.read().decode("utf-8")


def _post_json(url: str, payload: dict) -> tuple[int, str]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return int(resp.status), resp.read().decode("utf-8")


def _make_png_header(width: int, height: int) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + struct.pack(">I", len(ihdr))
        + b"IHDR"
        + ihdr
        + b"\x00\x00\x00\x00"
    )


class TasksSchemaTests(unittest.TestCase):
    def test_exactly_12_tasks_and_category_split(self) -> None:
        tasks = load_tasks()
        self.assertEqual(len(tasks), 12)
        ids = [task["id"] for task in tasks]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(ids, [f"AB-{i:02d}" for i in range(1, 13)])
        counts: dict[str, int] = {}
        for task in tasks:
            counts[task["category"]] = counts.get(task["category"], 0) + 1
        self.assertEqual(counts, {"desktop": 4, "browser": 4, "cross_app": 4})

    def test_task_fields_and_verifier_definitions(self) -> None:
        tasks = load_tasks()
        valid_types = {
            "file_equals",
            "form_submission",
            "table_answer",
            "scroll_confirmed",
            "modal_confirmed",
            "bench_state",
            "all_of",
        }

        def check_verifier(verifier: dict, task_id: str) -> None:
            self.assertIsInstance(verifier, dict, task_id)
            vtype = verifier.get("type")
            self.assertIn(vtype, valid_types, f"{task_id} invalid verifier type {vtype}")
            if vtype == "all_of":
                checks = verifier.get("checks")
                self.assertIsInstance(checks, list, task_id)
                self.assertGreater(len(checks), 0, task_id)
                for sub in checks:
                    check_verifier(sub, task_id)

        for task in tasks:
            for key in (
                "id",
                "category",
                "title",
                "instruction_template",
                "max_steps",
                "verifier",
                "requires_browser",
                "requires_desktop",
            ):
                self.assertIn(key, task, f"{task['id']} missing {key}")
            self.assertIsInstance(task["max_steps"], int)
            self.assertEqual(task["max_steps"], 15)
            self.assertIsInstance(task["requires_browser"], bool)
            self.assertIsInstance(task["requires_desktop"], bool)
            self.assertTrue(str(task["title"]).strip())
            self.assertGreater(len(str(task["instruction_template"])), 20)
            rendered = task["instruction_template"].format(
                sandbox_dir=r"C:\tmp\sb",
                base_url="http://127.0.0.1:12345",
                output_dir=r"C:\tmp\sb\output",
            )
            self.assertNotIn("{sandbox_dir}", rendered)
            self.assertNotIn("{base_url}", rendered)
            self.assertNotIn("{output_dir}", rendered)
            check_verifier(task["verifier"], task["id"])
            if task["category"] == "desktop":
                self.assertTrue(task["requires_desktop"])
                self.assertFalse(task["requires_browser"])
            elif task["category"] == "browser":
                self.assertTrue(task["requires_browser"])
                self.assertFalse(task["requires_desktop"])
            else:
                self.assertTrue(task["requires_browser"])
                self.assertTrue(task["requires_desktop"])


class SandboxTests(unittest.TestCase):
    def test_fixtures_exist_and_are_deterministic(self) -> None:
        with Sandbox() as sb:
            self.assertTrue(sb.root.is_dir())
            self.assertTrue(sb.output_dir.is_dir())
            self.assertTrue(sb.notes_dir.is_dir())
            self.assertTrue(sb.base_url.startswith("http://127.0.0.1:"))
            self.assertNotIn("0.0.0.0", sb.base_url)

            csv_path = sb.root / "source_order.csv"
            self.assertTrue(csv_path.is_file())
            with csv_path.open("r", encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertGreaterEqual(len(rows), 2)
            row2 = rows[1]
            self.assertEqual(row2["customer_name"], CSV_ROW2["customer_name"])
            self.assertEqual(row2["product"], CSV_ROW2["product"])
            self.assertEqual(int(row2["quantity"]), CSV_ROW2["quantity"])
            self.assertEqual(row2["priority"].lower(), "true")

            notes = sorted(p.name for p in sb.notes_dir.glob("*.txt"))
            self.assertEqual(notes, ["alpha.txt", "beta.txt", "gamma.txt"])
            marker_files = [
                p for p in sb.notes_dir.glob("*.txt")
                if "PROJECT_CODE:" in p.read_text(encoding="utf-8")
            ]
            self.assertEqual(len(marker_files), 1)
            beta_text = (sb.notes_dir / "beta.txt").read_text(encoding="utf-8")
            self.assertIn(f"PROJECT_CODE: {FOUND_CODE}", beta_text)

            rendered = sb.format_instruction(
                "{sandbox_dir}|{base_url}|{output_dir}"
            )
            self.assertIn(str(sb.root), rendered)
            self.assertIn(sb.base_url, rendered)
            self.assertIn(str(sb.output_dir), rendered)

    def test_web_pages_served_deterministically(self) -> None:
        with Sandbox() as sb:
            status, form_html = _http_get(f"{sb.base_url}/form")
            self.assertEqual(status, 200)
            for token in (
                "Order Form",
                'name="customer_name"',
                'name="product"',
                "Pro Suite",
                'name="quantity"',
                'name="priority"',
                "Submit",
            ):
                self.assertIn(token, form_html)

            status, table_html = _http_get(f"{sb.base_url}/table")
            self.assertEqual(status, 200)
            for token in (
                "Product Inventory",
                'id="filter"',
                "data-sort=",
                "Quantum Router X9",
                QUANTUM_SKU,
                "Titan Switch Z4",
                TITAN_SKU,
                'name="answer_sku"',
                'name="answer_price"',
                "Submit Answer",
            ):
                self.assertIn(token, table_html)
            self.assertEqual(table_html.count("<tr data-sku="), 25)
            self.assertEqual(len(PRODUCTS), 25)

            status, scroll_html = _http_get(f"{sb.base_url}/scroll-target")
            self.assertEqual(status, 200)
            self.assertIn('height: 4200px', scroll_html)
            self.assertIn(SCROLL_TOKEN, scroll_html)
            self.assertIn("Confirm Discovery", scroll_html)

            status, modal_html = _http_get(f"{sb.base_url}/modal-flow")
            self.assertEqual(status, 200)
            self.assertIn("Open Approval Dialog", modal_html)
            self.assertIn(MODAL_CODE, modal_html)
            self.assertIn("Confirm Modal", modal_html)
            self.assertIn('id="approval-modal"', modal_html)
            self.assertIn("hidden", modal_html)
            self.assertNotIn("https://", modal_html)

            status, state_raw = _http_get(f"{sb.base_url}/api/state")
            self.assertEqual(status, 200)
            state = json.loads(state_raw)
            self.assertEqual(state["form_submissions"], [])
            self.assertEqual(state["table_answers"], [])
            self.assertFalse(state["scroll_confirmed"])
            self.assertFalse(state["modal_confirmed"])

            status, health_raw = _http_get(f"{sb.base_url}/health")
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(health_raw)["ok"])

    def test_form_table_scroll_modal_endpoints(self) -> None:
        with Sandbox() as sb:
            _post_form(
                f"{sb.base_url}/form",
                {
                    "customer_name": "Nguyen Minh",
                    "product": "Pro Suite",
                    "quantity": "4",
                    "priority": "on",
                },
            )
            state = sb.state()
            self.assertEqual(len(state["form_submissions"]), 1)
            self.assertEqual(
                state["form_submissions"][0],
                {
                    "customer_name": "Nguyen Minh",
                    "product": "Pro Suite",
                    "quantity": 4,
                    "priority": True,
                },
            )

            _post_json(
                f"{sb.base_url}/api/submit-form",
                {
                    "customer_name": "Other User",
                    "product": "Starter Kit",
                    "quantity": 2,
                    "priority": False,
                },
            )
            self.assertEqual(len(sb.state()["form_submissions"]), 2)

            _post_form(
                f"{sb.base_url}/table",
                {"answer_sku": QUANTUM_SKU, "answer_price": "$249.00"},
            )
            _post_json(
                f"{sb.base_url}/api/submit-answer",
                {"sku": TITAN_SKU, "price": "$389.00"},
            )
            answers = sb.state()["table_answers"]
            self.assertEqual(len(answers), 2)
            self.assertEqual(answers[0], {"sku": QUANTUM_SKU, "price": "$249.00"})
            self.assertEqual(answers[1], {"sku": TITAN_SKU, "price": "$389.00"})

            _post_form(f"{sb.base_url}/scroll-target", {"token": "WRONG"})
            self.assertFalse(sb.state()["scroll_confirmed"])
            _post_form(f"{sb.base_url}/scroll-target", {"token": SCROLL_TOKEN})
            state = sb.state()
            self.assertTrue(state["scroll_confirmed"])
            self.assertEqual(state["scroll_token"], SCROLL_TOKEN)
            self.assertEqual(len(state["scroll_confirmations"]), 2)

            _post_form(f"{sb.base_url}/modal-flow", {"code": "WRONG"})
            self.assertFalse(sb.state()["modal_confirmed"])
            _post_form(f"{sb.base_url}/modal-flow", {"code": MODAL_CODE})
            state = sb.state()
            self.assertTrue(state["modal_confirmed"])
            self.assertEqual(state["modal_confirmed_code"], MODAL_CODE)
            self.assertEqual(len(state["modal_attempts"]), 2)

            status, state_raw = _http_get(f"{sb.base_url}/api/state")
            self.assertEqual(status, 200)
            parsed = json.loads(state_raw)
            self.assertEqual(len(parsed["form_submissions"]), 2)
            self.assertEqual(len(parsed["table_answers"]), 2)

    def test_deterministic_verifiers_positive_and_negative(self) -> None:
        tasks = load_tasks()
        for task in tasks:
            with self.subTest(task=task["id"]):
                with Sandbox(start_server=False) as positive:
                    positive.mock_complete_task(task["id"])
                    verdict = evaluate_task(task, positive)
                    self.assertTrue(
                        verdict["passed"],
                        f"{task['id']} positive failed: {verdict}",
                    )
                    self.assertTrue(verdict["reason"])
                with Sandbox(start_server=False) as negative:
                    verdict = evaluate_task(task, negative)
                    self.assertFalse(
                        verdict["passed"],
                        f"{task['id']} negative unexpectedly passed: {verdict}",
                    )
                    self.assertTrue(verdict["reason"])

    def test_verifier_edge_cases(self) -> None:
        tasks = {task["id"]: task for task in load_tasks()}

        # AB-01: UTF-8 with BOM accepted; wrong text rejected.
        with Sandbox(start_server=False) as sb:
            sb.output_dir.joinpath("note_vi.txt").write_bytes(
                b"\xef\xbb\xbf" + TASK_NOTE_TEXT.encode("utf-8")
            )
            self.assertTrue(evaluate_task(tasks["AB-01"], sb)["passed"])
        with Sandbox(start_server=False) as sb:
            sb.output_dir.joinpath("note_vi.txt").write_text("Sai", encoding="utf-8")
            self.assertFalse(evaluate_task(tasks["AB-01"], sb)["passed"])

        # AB-02: numeric comma normalization accepted.
        with Sandbox(start_server=False) as sb:
            sb.output_dir.joinpath("calc_result.txt").write_text("4,390\n", encoding="utf-8")
            self.assertTrue(evaluate_task(tasks["AB-02"], sb)["passed"])
            self.assertEqual(CALC_RESULT, "4390")

        # AB-05: wrong priority rejected; later correct submission accepted.
        with Sandbox(start_server=False) as sb:
            sb.record_form_submission(
                {
                    "customer_name": "Nguyen Minh",
                    "product": "Pro Suite",
                    "quantity": 4,
                    "priority": False,
                }
            )
            self.assertFalse(evaluate_task(tasks["AB-05"], sb)["passed"])
            sb.record_form_submission(
                {
                    "customer_name": "Nguyen Minh",
                    "product": "Pro Suite",
                    "quantity": 4,
                    "priority": True,
                }
            )
            self.assertTrue(evaluate_task(tasks["AB-05"], sb)["passed"])

        # AB-06: price normalization / case-insensitive SKU.
        with Sandbox(start_server=False) as sb:
            sb.record_table_answer({"sku": QUANTUM_SKU.lower(), "price": "$249"})
            self.assertTrue(evaluate_task(tasks["AB-06"], sb)["passed"])
        with Sandbox(start_server=False) as sb:
            sb.record_table_answer({"sku": QUANTUM_SKU, "price": "250.00"})
            self.assertFalse(evaluate_task(tasks["AB-06"], sb)["passed"])

        # AB-12: composite verifier requires BOTH output file and bench state.
        with Sandbox(start_server=False) as sb:
            sb.mock_complete_task("AB-12")
            self.assertTrue(evaluate_task(tasks["AB-12"], sb)["passed"])
            sb.output_dir.joinpath("bg_done.txt").unlink()
            self.assertFalse(evaluate_task(tasks["AB-12"], sb)["passed"])

    def test_cleanup_on_exit(self) -> None:
        sb = Sandbox()
        root = Path(sb.root)
        base_url = sb.base_url
        server_thread = sb._server_thread
        self.assertTrue(root.exists())
        self.assertIsNotNone(server_thread)
        sb.close()
        self.assertFalse(root.exists())
        self.assertFalse(server_thread.is_alive())
        with self.assertRaises((urllib.error.URLError, OSError)):
            urllib.request.urlopen(f"{base_url}/health", timeout=0.5)


class McpStdioClientTests(unittest.TestCase):
    SERVER_SCRIPT = r'''
import json, sys, time

log_path = sys.argv[1] if len(sys.argv) > 1 else ""
image_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="

def log_method(method):
    if log_path:
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write(str(method) + "\n")

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method", "")
    log_method(method)
    if method == "notifications/initialized":
        continue
    req_id = msg.get("id")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "inline-mock-mcp", "version": "1.0"},
            },
        }
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo text",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"text": {"type": "string"}},
                        },
                    },
                    {
                        "name": "image",
                        "description": "Return text and image",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                    {
                        "name": "slow",
                        "description": "Slow echo",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                ]
            },
        }
    elif method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "echo":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": "echo:" + str(args.get("text", ""))}],
                    "isError": False,
                },
            }
        elif name == "image":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {"type": "text", "text": "shot"},
                        {"type": "image", "data": image_b64, "mimeType": "image/png"},
                    ],
                    "isError": False,
                },
            }
        elif name == "slow":
            time.sleep(0.8)
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": "slow-done"}],
                    "isError": False,
                },
            }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": "unknown tool"}],
                    "isError": True,
                },
            }
    else:
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": "Method not found"},
        }
    sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
    sys.stdout.flush()
'''

    def _start_client(self, tmp: Path) -> tuple[McpStdioClient, Path]:
        server_script = tmp / "mock_mcp_server.py"
        server_script.write_text(self.SERVER_SCRIPT, encoding="utf-8")
        log_path = tmp / "methods.log"
        client = McpStdioClient(
            [sys.executable, "-u", str(server_script), str(log_path)],
            timeout_s=5.0,
            client_name="test-harness",
        )
        client.start()
        return client, log_path

    def test_handshake_framing_text_image_and_clean_shutdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            client, log_path = self._start_client(tmp)
            try:
                self.assertTrue(client.is_running())
                self.assertEqual(client.server_info.get("name"), "inline-mock-mcp")
                self.assertEqual(client.protocol_version, "2024-11-05")

                # Wait on a synchronous tools/list round-trip so the mock server's
                # single-threaded stdin loop is guaranteed to have flushed the
                # one-way notifications/initialized line to log_path on busy CI runners.
                tools = client.list_tools()
                self.assertEqual([tool["name"] for tool in tools], ["echo", "image", "slow"])
                methods = log_path.read_text(encoding="utf-8").splitlines()
                self.assertEqual(methods[0], "initialize")
                self.assertEqual(methods[1], "notifications/initialized")
                self.assertEqual(methods[2], "tools/list")

                echo = client.call_tool("echo", {"text": "hello world"})
                self.assertEqual(echo["text"], "echo:hello world")
                self.assertIsNone(echo["image_b64"])
                self.assertIsNone(echo["image_mime"])
                self.assertIsNone(echo["error"])
                self.assertGreaterEqual(echo["latency_ms"], 0.0)

                image = client.call_tool("image", {})
                self.assertEqual(image["text"], "shot")
                self.assertEqual(image["image_b64"], TINY_PNG_B64)
                self.assertEqual(image["image_mime"], "image/png")
                self.assertIsNone(image["error"])

                methods = log_path.read_text(encoding="utf-8").splitlines()
                self.assertIn("tools/list", methods)
                self.assertIn("tools/call", methods)
            finally:
                client.stop()
                self.assertFalse(client.is_running())

    def test_per_call_timeout_and_error_result(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            client, _ = self._start_client(tmp)
            try:
                slow = client.call_tool("slow", {}, timeout_s=0.1)
                self.assertIsNotNone(slow["error"])
                self.assertIn("timed out", str(slow["error"]))

                # Client remains usable after one per-call timeout.
                echo = client.call_tool("echo", {"text": "after-timeout"}, timeout_s=3.0)
                self.assertIsNone(echo["error"])
                self.assertEqual(echo["text"], "echo:after-timeout")

                missing = client.call_tool("missing_tool", {})
                self.assertIsNotNone(missing["error"])
                self.assertIn("unknown tool", str(missing["error"]))
            finally:
                client.stop()

    def test_parse_and_schema_helpers(self) -> None:
        parsed = parse_mcp_tool_result(
            {
                "content": [
                    {"type": "text", "text": "line1"},
                    {"type": "image", "data": TINY_PNG_B64, "mimeType": "image/png"},
                    {"type": "text", "text": "line2"},
                ],
                "isError": False,
            }
        )
        self.assertEqual(parsed["text"], "line1\nline2")
        self.assertEqual(parsed["image_b64"], TINY_PNG_B64)
        self.assertEqual(parsed["image_mime"], "image/png")
        self.assertEqual(parsed["image_count"], 1)

        schema = openai_tool_schema_from_mcp(
            {
                "name": "Demo-Tool",
                "description": "Demo description",
                "inputSchema": {"type": "object", "properties": {"x": {"type": "integer"}}},
            }
        )
        self.assertEqual(schema["type"], "function")
        self.assertEqual(schema["function"]["name"], "Demo-Tool")
        self.assertEqual(schema["function"]["description"], "Demo description")
        self.assertEqual(schema["function"]["parameters"]["type"], "object")


class VisionAndMockBackendTests(unittest.TestCase):
    def test_vision_only_tool_schema(self) -> None:
        backend = VisionOnlyBackend()
        backend.start()
        try:
            tools = backend.list_tools()
            names = [tool["function"]["name"] for tool in tools]
            self.assertEqual(
                set(names),
                {"screenshot", "click", "type_text", "hotkey", "scroll"},
            )
            self.assertEqual(len(names), 5)
            by_name = {tool["function"]["name"]: tool for tool in tools}
            for tool in tools:
                self.assertEqual(tool["type"], "function")
                fn = tool["function"]
                self.assertTrue(fn["name"])
                self.assertTrue(fn["description"])
                self.assertEqual(fn["parameters"]["type"], "object")
                self.assertIsInstance(fn["parameters"]["properties"], dict)
            self.assertEqual(
                set(by_name["click"]["function"]["parameters"]["required"]),
                {"x", "y"},
            )
            self.assertEqual(
                by_name["type_text"]["function"]["parameters"]["required"],
                ["text"],
            )
            self.assertEqual(
                by_name["hotkey"]["function"]["parameters"]["required"],
                ["keys"],
            )
            self.assertEqual(
                set(by_name["scroll"]["function"]["parameters"]["required"]),
                {"x", "y", "delta"},
            )
            self.assertNotIn("required", by_name["screenshot"]["function"]["parameters"])
        finally:
            backend.stop()

    def test_png_dimension_parser_and_image_token_estimator(self) -> None:
        data_1024 = _make_png_header(1024, 1024)
        self.assertEqual(parse_image_dimensions(data_1024), (1024, 1024))
        self.assertEqual(estimate_image_tokens(512, 512), 85 + 170 * 1)
        self.assertEqual(estimate_image_tokens(1024, 1024), 85 + 170 * 4)
        self.assertEqual(estimate_image_tokens(1920, 1080), 85 + 170 * 12)
        b64 = base64.b64encode(data_1024).decode("ascii")
        self.assertEqual(estimate_image_tokens_from_base64(b64), 765)
        self.assertEqual(estimate_image_tokens_from_base64(None), 0)
        self.assertEqual(estimate_image_tokens_from_base64(""), 0)
        # Unparseable payload gets conservative fallback >= 85.
        self.assertGreaterEqual(
            estimate_image_tokens_from_base64(base64.b64encode(b"not-an-image").decode("ascii")),
            85,
        )

    def test_mock_backend_tools(self) -> None:
        backend = MockBackend()
        backend.start()
        try:
            tools = backend.list_tools()
            self.assertEqual(len(tools), 3)
            for tool in tools:
                self.assertEqual(tool["type"], "function")
                self.assertEqual(tool["function"]["parameters"]["type"], "object")
            clicked = backend.call_tool("mock_click", {"x": 10, "y": 20})
            self.assertIsNone(clicked["error"])
            self.assertIn("10", clicked["text"])
            shot = backend.call_tool("mock_screenshot", {})
            self.assertIsNone(shot["error"])
            self.assertEqual(shot["image_mime"], "image/png")
            self.assertTrue(shot["image_b64"])
            self.assertGreaterEqual(
                estimate_image_tokens_from_base64(shot["image_b64"]), 85
            )
            unknown = backend.call_tool("nope", {})
            self.assertIsNotNone(unknown["error"])
        finally:
            backend.stop()


class RunnerMockTests(unittest.TestCase):
    def test_wilson_ci_and_percentiles(self) -> None:
        self.assertEqual(wilson_95_ci(0, 0), [0.0, 0.0])
        low, high = wilson_95_ci(3, 10)
        self.assertAlmostEqual(low, 0.1077, places=3)
        self.assertAlmostEqual(high, 0.6030, places=3)
        low0, high0 = wilson_95_ci(0, 10)
        self.assertEqual(low0, 0.0)
        self.assertGreater(high0, 0.0)
        low10, high10 = wilson_95_ci(10, 10)
        self.assertLess(low10, 1.0)
        self.assertEqual(high10, 1.0)

        self.assertEqual(percentile([], 50), 0.0)
        self.assertEqual(percentile([5.0], 95), 5.0)
        self.assertAlmostEqual(percentile([1, 2, 3, 4], 50), 2.5)
        self.assertAlmostEqual(percentile([1, 2, 3, 4], 95), 3.85)

    def test_runner_mock_repeats_3_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            out_path = Path(tmp_name) / "ab_results.json"
            captured = io.StringIO()
            with contextlib.redirect_stdout(captured):
                rc = runner_main(
                    [
                        "--mode",
                        "mock",
                        "--repeats",
                        "3",
                        "--out",
                        str(out_path),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(out_path.is_file())
            result = json.loads(out_path.read_text(encoding="utf-8"))

            self.assertEqual(result["mode"], "mock")
            self.assertEqual(result["track"], "5A_controlled_abc_harness_benchmark")
            self.assertEqual(result["config"]["mode"], "mock")
            self.assertEqual(list(result["config"]["backends"]), list(DEFAULT_BACKENDS))
            self.assertEqual(result["config"]["repeats"], 3)
            self.assertEqual(result["config"]["max_steps"], 15)
            self.assertEqual(result["config"]["model"], DEFAULT_MODEL)
            self.assertEqual(result["config"]["base_url"], DEFAULT_BASE_URL)
            self.assertEqual(result["config"]["temperature"], 0.0)
            self.assertEqual(result["config"]["system_prompt"], SYSTEM_PROMPT)
            self.assertEqual(result["config"]["pricing"]["input_price_per_m"], 0.27)
            self.assertEqual(result["config"]["pricing"]["cached_price_per_m"], 0.07)
            self.assertEqual(result["config"]["pricing"]["output_price_per_m"], 1.10)

            runs = result["runs"]
            self.assertEqual(len(runs), 12 * 3 * 3)
            self.assertEqual({run["backend"] for run in runs}, set(DEFAULT_BACKENDS))
            self.assertEqual({run["mode"] for run in runs}, {"mock"})

            tasks_by_backend: dict[str, dict[str, set[int]]] = {}
            for run in runs:
                tasks_by_backend.setdefault(run["backend"], {}).setdefault(
                    run["task_id"], set()
                ).add(run["repeat"])
                usage = run["usage"]
                self.assertEqual(
                    usage["total_tokens"],
                    usage["input_tokens"]
                    + usage["output_tokens"]
                    + usage["estimated_image_tokens"],
                )
                self.assertAlmostEqual(
                    run["cost_usd"],
                    compute_cost_usd(
                        usage,
                        {
                            "input_price_per_m": 0.27,
                            "cached_price_per_m": 0.07,
                            "output_price_per_m": 1.10,
                        },
                    ),
                    places=12,
                )
                self.assertIn("passed", run)
                self.assertTrue(run["verifier_reason"])
                self.assertGreaterEqual(run["task_latency_s"], 0.0)
                self.assertGreater(len(run["step_latencies_ms"]), 0)
            for backend_name in DEFAULT_BACKENDS:
                self.assertEqual(len(tasks_by_backend[backend_name]), 12)
                for repeats_set in tasks_by_backend[backend_name].values():
                    self.assertEqual(repeats_set, {1, 2, 3})

            # Same x-opencode-session value across backends for a task/repeat.
            session_ids = {
                run["session_id"]
                for run in runs
                if run["task_id"] == "AB-01" and run["repeat"] == 1
            }
            self.assertEqual(len(session_ids), 1)

            aggregates = result["aggregates"]
            self.assertIn("overall", aggregates)
            self.assertEqual(aggregates["overall"]["total_runs"], 108)
            by_backend = aggregates["by_backend"]
            self.assertEqual(set(by_backend.keys()), set(DEFAULT_BACKENDS))
            for backend_name in DEFAULT_BACKENDS:
                backend_runs = [run for run in runs if run["backend"] == backend_name]
                agg = by_backend[backend_name]
                passed = sum(1 for run in backend_runs if run["passed"])
                self.assertEqual(agg["total_runs"], 36)
                self.assertEqual(agg["passed"], passed)
                self.assertAlmostEqual(agg["success_rate"], passed / 36.0)
                ci = wilson_95_ci(passed, 36)
                self.assertAlmostEqual(agg["wilson_95_ci"][0], ci[0], places=12)
                self.assertAlmostEqual(agg["wilson_95_ci"][1], ci[1], places=12)
                self.assertLessEqual(agg["wilson_95_ci"][0], agg["success_rate"] + 1e-12)
                self.assertGreaterEqual(agg["wilson_95_ci"][1], agg["success_rate"] - 1e-12)

                total_tokens = [run["usage"]["total_tokens"] for run in backend_runs]
                costs = [run["cost_usd"] for run in backend_runs]
                self.assertAlmostEqual(
                    agg["mean_total_tokens"],
                    sum(total_tokens) / len(total_tokens),
                    places=9,
                )
                self.assertAlmostEqual(
                    agg["median_total_tokens"],
                    statistics.median(total_tokens),
                )
                self.assertAlmostEqual(
                    agg["mean_cost_usd"], sum(costs) / len(costs), places=12
                )
                self.assertAlmostEqual(
                    agg["total_cost_usd"], sum(costs), places=12
                )
                self.assertIn("mean_input_tokens", agg)
                self.assertIn("mean_cached_tokens", agg)
                self.assertIn("mean_output_tokens", agg)
                self.assertIn("mean_estimated_image_tokens", agg)
                self.assertIn("mean_token_breakdown", agg)
                self.assertGreater(agg["task_latency_p50_s"], 0.0)
                self.assertGreaterEqual(
                    agg["task_latency_p95_s"], agg["task_latency_p50_s"]
                )
                self.assertGreater(agg["step_latency_p50_ms"], 0.0)
                self.assertGreaterEqual(
                    agg["step_latency_p95_ms"], agg["step_latency_p50_ms"]
                )

                self.assertEqual(
                    set(agg["per_category"].keys()),
                    {"desktop", "browser", "cross_app"},
                )
                self.assertEqual(
                    sum(cat["total_runs"] for cat in agg["per_category"].values()), 36
                )
                self.assertEqual(
                    sum(cat["passed"] for cat in agg["per_category"].values()), passed
                )
                self.assertEqual(len(agg["per_task"]), 12)
                for task_id, task_agg in agg["per_task"].items():
                    task_runs = [run for run in backend_runs if run["task_id"] == task_id]
                    task_passed = sum(1 for run in task_runs if run["passed"])
                    self.assertEqual(task_agg["total_runs"], 3)
                    self.assertEqual(task_agg["passed_runs"], task_passed)
                    self.assertEqual(
                        task_agg["pass@repeats"], 1.0 if task_passed > 0 else 0.0
                    )

            markdown = result["markdownTable"]
            self.assertIn("| Backend |", markdown)
            self.assertIn("Wilson 95% CI", markdown)
            self.assertIn("Per-category success rate", markdown)
            self.assertIn("Per-task pass@3", markdown)
            for backend_name in DEFAULT_BACKENDS:
                self.assertIn(backend_name, markdown)
            self.assertIn("AB-12", markdown)
            self.assertIn("Wrote JSON:", captured.getvalue())

    def test_runner_task_backend_selection_and_pricing_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            out_path = Path(tmp_name) / "subset.json"
            captured = io.StringIO()
            with contextlib.redirect_stdout(captured):
                rc = runner_main(
                    [
                        "--mode",
                        "mock",
                        "--backends",
                        "vision_only",
                        "--tasks",
                        "AB-01",
                        "--repeats",
                        "1",
                        "--input-price-per-m",
                        "1.0",
                        "--cached-price-per-m",
                        "0.5",
                        "--output-price-per-m",
                        "2.0",
                        "--out",
                        str(out_path),
                    ]
                )
            self.assertEqual(rc, 0)
            result = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(len(result["runs"]), 1)
            self.assertEqual(list(result["aggregates"]["by_backend"].keys()), ["vision_only"])
            self.assertEqual(result["config"]["pricing"]["input_price_per_m"], 1.0)
            self.assertEqual(result["config"]["pricing"]["cached_price_per_m"], 0.5)
            self.assertEqual(result["config"]["pricing"]["output_price_per_m"], 2.0)
            run = result["runs"][0]
            self.assertEqual(run["task_id"], "AB-01")
            self.assertEqual(run["backend"], "vision_only")
            self.assertAlmostEqual(
                run["cost_usd"],
                compute_cost_usd(
                    run["usage"],
                    {
                        "input_price_per_m": 1.0,
                        "cached_price_per_m": 0.5,
                        "output_price_per_m": 2.0,
                    },
                ),
                places=12,
            )


class LiveBackendDiscoveryTests(unittest.TestCase):
    @unittest.skipIf(
        os.environ.get("GITHUB_ACTIONS", "").strip().lower() in {"1", "true", "yes"},
        "Skipping live Windows-MCP tool discovery under GITHUB_ACTIONS=true",
    )
    def test_windows_mcp_live_tool_discovery_read_only(self) -> None:
        """Discovery only: start -> list_tools -> stop. Never calls any tool."""
        if not find_windows_mcp_command():
            self.skipTest("windows-mcp executable not found on this machine")
        backend = WindowsMcpBackend(timeout_s=60.0)
        try:
            backend.start()
            tools = backend.list_tools()
            self.assertGreater(len(tools), 0)
            names = [tool["function"]["name"] for tool in tools]
            self.assertEqual(len(names), len(set(names)))
            for tool in tools:
                self.assertEqual(tool.get("type"), "function")
                fn = tool.get("function")
                self.assertIsInstance(fn, dict)
                self.assertTrue(str(fn.get("name") or "").strip())
                self.assertIsInstance(fn.get("description"), str)
                self.assertIsInstance(fn.get("parameters"), dict)
                self.assertEqual(fn["parameters"].get("type"), "object")
        finally:
            backend.stop()


if __name__ == "__main__":
    unittest.main()
