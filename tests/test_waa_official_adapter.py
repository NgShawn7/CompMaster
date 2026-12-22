"""Offline unit tests for the official WAA adapter (no network, no VM)."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from benchmarks.waa_official.agent import (  # noqa: E402
    CompMasterWaaAgent,
    SYSTEM_PROMPT,
    state_needs_visual,
)
from benchmarks.waa_official.install_into_waa import (  # noqa: E402
    MARKER_BEGIN,
    MARKER_END,
    install_into_waa,
    patch_run_py_text,
)
from benchmarks.waa_official.llm_client import (  # noqa: E402
    DEFAULT_BASE_URL,
    DEFAULT_MODEL,
    LlmClientError,
    LlmResponse,
    WaaLlmClient,
    build_user_content,
    extract_usage,
)
from benchmarks.waa_official.mcp_http_client import McpHttpClient, McpHttpError  # noqa: E402
from benchmarks.waa_official.telemetry import (  # noqa: E402
    aggregate_results,
    load_results,
    parse_result_txt,
    render_markdown,
)


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeMcpTransport:
    def __init__(self) -> None:
        self.requests = []
        self.fail_next_reset = 0
        self.fail_health = False

    def __call__(self, method, url, headers, body, timeout):
        raw_body = json.loads(body.decode("utf-8")) if body else None
        self.requests.append(
            {
                "method": method,
                "url": url,
                "headers": {str(k).lower(): str(v) for k, v in headers.items()},
                "body": raw_body,
            }
        )
        if method == "GET" and url.endswith("/health"):
            if self.fail_health:
                return 503, {}, b'{"ok": false}'
            return 200, {"content-type": "application/json"}, b'{"ok": true}'
        if method == "DELETE":
            return 204, {}, b""
        rpc_method = raw_body.get("method") if isinstance(raw_body, dict) else None
        if self.fail_next_reset > 0 and rpc_method not in ("initialize", "notifications/initialized"):
            self.fail_next_reset -= 1
            raise ConnectionResetError("simulated VM connection reset")

        if rpc_method == "initialize":
            payload = {
                "jsonrpc": "2.0",
                "id": raw_body.get("id"),
                "result": {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": {"name": "compmaster", "version": "3.0.1"},
                    "instructions": "test instructions",
                },
            }
            return (
                200,
                {"mcp-session-id": "sess-123", "content-type": "application/json"},
                json.dumps(payload).encode("utf-8"),
            )
        if rpc_method == "notifications/initialized":
            return 202, {}, b""
        if rpc_method == "tools/list":
            payload = {
                "jsonrpc": "2.0",
                "id": raw_body.get("id"),
                "result": {"tools": [{"name": "cm_state"}, {"name": "cm_batch"}]},
            }
            return 200, {}, json.dumps(payload).encode("utf-8")
        if rpc_method == "tools/call":
            name = raw_body["params"]["name"]
            if name == "boom":
                payload = {
                    "jsonrpc": "2.0",
                    "id": raw_body.get("id"),
                    "error": {"code": -32603, "message": "boom"},
                }
                return 200, {}, json.dumps(payload).encode("utf-8")
            if name == "tool_error":
                result = {"content": [{"type": "text", "text": "nope"}], "isError": True}
            else:
                result = {
                    "content": [{"type": "text", "text": f"ok:{name}:{raw_body['params']['arguments'].get('x', '')}"}],
                    "isError": False,
                }
            payload = {"jsonrpc": "2.0", "id": raw_body.get("id"), "result": result}
            return 200, {}, json.dumps(payload).encode("utf-8")
        return 400, {}, b'{"error":"unexpected"}'


class FakeLlmTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": {str(k).lower(): str(v) for k, v in headers.items()},
                "body": json.loads(body.decode("utf-8")) if body else None,
            }
        )
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        status, payload = item
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        return status, {"content-type": "application/json"}, raw


class MockLlmClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.model = "deepseek-v4.1-flash"

    def chat(self, messages, tools=None, temperature=0.0, session_id=None, **kwargs):
        self.calls.append(
            {
                "messages": json.loads(json.dumps(messages)),
                "tools": tools,
                "temperature": temperature,
                "session_id": session_id,
            }
        )
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        usage = item.get(
            "usage",
            {
                "prompt_tokens": 10,
                "completion_tokens": 5,
                "cached_tokens": 0,
                "image_tokens": 0,
                "total_tokens": 15,
            },
        )
        return LlmResponse(
            content=item.get("content", ""),
            tool_calls=item.get("tool_calls", []),
            usage=usage,
            elapsed_ms=1.0,
        )


class MockMcpClient:
    def __init__(self, handlers):
        self.handlers = handlers
        self.calls = []
        self.initialized = False
        self.init_count = 0

    def initialize(self):
        self.initialized = True
        self.init_count += 1

    def ensure_initialized(self):
        if not self.initialized:
            self.initialize()

    def call_tool(self, name, arguments):
        self.calls.append((name, dict(arguments or {})))
        handler = self.handlers.get(name)
        if callable(handler):
            text, is_error = handler(arguments)
        elif isinstance(handler, tuple):
            text, is_error = handler
        else:
            text, is_error = (str(handler if handler is not None else ""), False)
        return {
            "result_obj": {
                "content": [{"type": "text", "text": text}],
                "isError": bool(is_error),
            },
            "is_error": bool(is_error),
            "elapsed_ms": 5.0,
            "text": text,
        }


def _tool_call(call_id, name, args):
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(args)},
    }


# ---------------------------------------------------------------------------
# Tests: MCP HTTP client
# ---------------------------------------------------------------------------


class TestMcpHttpClient(unittest.TestCase):
    def test_initialize_tracks_session_header_and_auth(self):
        transport = FakeMcpTransport()
        client = McpHttpClient(
            emulator_ip="192.168.56.10",
            port=38451,
            token="vm-token-xyz",
            transport=transport,
            retry_backoff_s=0,
        )
        result = client.initialize()
        self.assertEqual(result["serverInfo"]["name"], "compmaster")
        self.assertEqual(client.session_id, "sess-123")
        self.assertTrue(client.initialized)

        init_req = transport.requests[0]
        self.assertEqual(init_req["url"], "http://192.168.56.10:38451/mcp")
        self.assertEqual(init_req["headers"]["authorization"], "Bearer vm-token-xyz")
        self.assertEqual(init_req["headers"]["content-type"], "application/json")
        self.assertEqual(init_req["headers"]["accept"], "application/json")
        self.assertNotIn("mcp-session-id", init_req["headers"])

        # Initialized notification carries the captured session header.
        notif_req = transport.requests[1]
        self.assertEqual(notif_req["body"]["method"], "notifications/initialized")
        self.assertEqual(notif_req["headers"]["mcp-session-id"], "sess-123")

    def test_tools_list_and_call_tool(self):
        transport = FakeMcpTransport()
        client = McpHttpClient(emulator_ip="10.0.0.5", port=38451, token="t", transport=transport, retry_backoff_s=0)
        client.initialize()
        tools = client.tools_list()
        self.assertEqual([t["name"] for t in tools], ["cm_state", "cm_batch"])
        list_req = [r for r in transport.requests if r["body"] and r["body"].get("method") == "tools/list"][0]
        self.assertEqual(list_req["headers"]["mcp-session-id"], "sess-123")

        res = client.call_tool("cm_state", {"x": 7})
        self.assertFalse(res["is_error"])
        self.assertEqual(res["text"], "ok:cm_state:7")
        self.assertIsInstance(res["result_obj"], dict)
        self.assertGreaterEqual(res["elapsed_ms"], 0.0)
        call_req = [r for r in transport.requests if r["body"] and r["body"].get("method") == "tools/call"][-1]
        self.assertEqual(call_req["headers"]["mcp-session-id"], "sess-123")
        self.assertEqual(call_req["body"]["params"], {"name": "cm_state", "arguments": {"x": 7}})

    def test_error_propagation_and_retry(self):
        transport = FakeMcpTransport()
        client = McpHttpClient(emulator_ip="10.0.0.5", port=38451, token="t", transport=transport, retry_backoff_s=0)
        client.initialize()

        tool_err = client.call_tool("tool_error", {})
        self.assertTrue(tool_err["is_error"])
        self.assertEqual(tool_err["text"], "nope")

        with self.assertRaises(McpHttpError):
            client.call_tool("boom", {})

        # Transient connection reset during VM app launch is retried (2 retries).
        transport.fail_next_reset = 1
        before = len([r for r in transport.requests if r["body"] and r["body"].get("method") == "tools/call"])
        ok = client.call_tool("cm_state", {"x": 1})
        self.assertFalse(ok["is_error"])
        self.assertEqual(ok["text"], "ok:cm_state:1")
        after = len([r for r in transport.requests if r["body"] and r["body"].get("method") == "tools/call"])
        self.assertEqual(after - before, 2)

        # HTTP 401 propagates as McpHttpError.
        bad = FakeMcpTransport()

        def reject(method, url, headers, body, timeout):
            return 401, {}, b'{"ok": false, "error": "UNAUTHORIZED"}'

        client2 = McpHttpClient(emulator_ip="10.0.0.5", port=38451, token="bad", transport=reject, retry_backoff_s=0)
        with self.assertRaises(McpHttpError) as cm:
            client2.initialize()
        self.assertEqual(cm.exception.status, 401)
        del bad

    def test_wait_until_ready_health(self):
        transport = FakeMcpTransport()
        client = McpHttpClient(emulator_ip="10.0.0.5", port=38451, token="t", transport=transport, retry_backoff_s=0)
        self.assertTrue(client.wait_until_ready(timeout_s=0.2, poll_interval_s=0.01))
        health_reqs = [r for r in transport.requests if r["method"] == "GET"]
        self.assertTrue(any(r["url"] == "http://10.0.0.5:38451/health" for r in health_reqs))


# ---------------------------------------------------------------------------
# Tests: LLM client
# ---------------------------------------------------------------------------


class TestLlmClient(unittest.TestCase):
    def _ok_payload(self):
        return {
            "choices": [
                {
                    "message": {
                        "content": "hello",
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {"name": "cm_state", "arguments": '{"x": 1}'},
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 20,
                "total_tokens": 120,
                "prompt_tokens_details": {"cached_tokens": 40},
            },
        }

    def test_defaults_headers_and_usage_extraction(self):
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("WAA_LLM_BASE_URL", "WAA_LLM_MODEL", "WAA_LLM_API_KEY", "OPENCODE_API_KEY", "OPENAI_API_KEY")
        }
        transport = FakeLlmTransport([(200, self._ok_payload())])
        with mock.patch.dict(os.environ, clean_env, clear=True):
            client = WaaLlmClient(api_key="secret-key", transport=transport)
            self.assertEqual(client.base_url, DEFAULT_BASE_URL)
            self.assertEqual(client.base_url, "https://opencode.ai/zen/go/v1")
            self.assertEqual(client.model, DEFAULT_MODEL)
            self.assertEqual(client.model, "deepseek-v4.1-flash")
            resp = client.chat(
                [{"role": "user", "content": "hi"}],
                tools=[{"type": "function", "function": {"name": "cm_state", "parameters": {}}}],
                session_id="task-session-abc",
            )

        call = transport.calls[0]
        self.assertEqual(call["url"], "https://opencode.ai/zen/go/v1/chat/completions")
        self.assertEqual(call["headers"]["authorization"], "Bearer secret-key")
        self.assertEqual(call["headers"]["x-opencode-session"], "task-session-abc")
        self.assertEqual(call["headers"]["content-type"], "application/json")
        self.assertEqual(call["body"]["model"], "deepseek-v4.1-flash")
        self.assertEqual(call["body"]["stream"], False)
        self.assertIn("tools", call["body"])

        self.assertEqual(resp.content, "hello")
        self.assertEqual(resp.tool_calls[0]["function"]["name"], "cm_state")
        self.assertEqual(resp.usage["prompt_tokens"], 100)
        self.assertEqual(resp.usage["completion_tokens"], 20)
        self.assertEqual(resp.usage["cached_tokens"], 40)
        self.assertEqual(resp.usage["total_tokens"], 120)

    def test_retry_on_429_with_backoff(self):
        transport = FakeLlmTransport(
            [
                (429, {"error": {"message": "rate limited"}}),
                (429, {"error": {"message": "rate limited again"}}),
                (200, self._ok_payload()),
            ]
        )
        sleeps = []
        client = WaaLlmClient(
            api_key="k",
            base_url="https://opencode.ai/zen/go/v1",
            model="deepseek-v4.1-flash",
            transport=transport,
            max_retries=3,
            retry_backoff_s=0.25,
            sleep_fn=sleeps.append,
        )
        resp = client.chat([{"role": "user", "content": "hi"}])
        self.assertEqual(resp.content, "hello")
        self.assertEqual(len(transport.calls), 3)
        self.assertEqual(sleeps, [0.25, 0.5])

    def test_retry_exhaustion_raises(self):
        transport = FakeLlmTransport(
            [(500, {"error": "down"}), (500, {"error": "down"}), (500, {"error": "down"}), (500, {"error": "down"})]
        )
        client = WaaLlmClient(
            api_key="k",
            transport=transport,
            max_retries=3,
            retry_backoff_s=0.0,
            sleep_fn=lambda _s: None,
        )
        with self.assertRaises(LlmClientError) as cm:
            client.chat([{"role": "user", "content": "hi"}])
        self.assertEqual(cm.exception.status, 500)
        self.assertEqual(len(transport.calls), 4)

    def test_multimodal_data_uri_and_usage_helpers(self):
        content = build_user_content("look here", "QUJD", image_mime="image/png")
        self.assertIsInstance(content, list)
        self.assertEqual(content[0], {"type": "text", "text": "look here"})
        self.assertEqual(content[1]["image_url"]["url"], "data:image/png;base64,QUJD")
        self.assertEqual(build_user_content("text only"), "text only")

        usage = extract_usage(
            {
                "usage": {
                    "prompt_tokens": 50,
                    "completion_tokens": 7,
                    "prompt_tokens_details": {"cached_tokens": 12, "image_tokens": 8},
                }
            }
        )
        self.assertEqual(usage["cached_tokens"], 12)
        self.assertEqual(usage["image_tokens"], 8)
        self.assertEqual(usage["total_tokens"], 57)


# ---------------------------------------------------------------------------
# Tests: Agent
# ---------------------------------------------------------------------------


class TestCompMasterWaaAgent(unittest.TestCase):
    def test_semantic_multi_step_episode_and_screenshot_policy(self):
        png_bytes = b"\x89PNG\r\n\x1a\n" + b"fakepng" * 4
        png_b64 = base64.b64encode(png_bytes).decode("ascii")
        obs = {"screenshot": png_b64}

        mcp = MockMcpClient(
            {
                "cm_state": (
                    "<untrusted_ui>\n[e1] Window 'Document' button Save\n[e2] edit 'Hello'\n</untrusted_ui>",
                    False,
                ),
                "cm_batch": (
                    '{"ok": true, "snapshot": "<untrusted_ui>\\n[e1] Window \'Document\' (saved)\\n</untrusted_ui>"}',
                    False,
                ),
            }
        )
        llm = MockLlmClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        _tool_call("call_batch", "cm_batch", {"actions": [{"key": "Ctrl+S", "mode": "hotkey"}]})
                    ],
                    "usage": {
                        "prompt_tokens": 100,
                        "completion_tokens": 20,
                        "cached_tokens": 30,
                        "image_tokens": 0,
                        "total_tokens": 120,
                    },
                },
                {
                    "content": "",
                    "tool_calls": [
                        _tool_call(
                            "call_finish",
                            "waa_finish",
                            {"status": "DONE", "summary": "Saved the document"},
                        )
                    ],
                    "usage": {
                        "prompt_tokens": 150,
                        "completion_tokens": 10,
                        "cached_tokens": 100,
                        "image_tokens": 0,
                        "total_tokens": 160,
                    },
                },
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            agent = CompMasterWaaAgent(
                mcp_client=mcp,
                llm_client=llm,
                max_steps=5,
                telemetry_dir=tmp,
            )
            self.assertEqual(agent.action_space, "pyautogui")
            agent.reset({"task_id": "task_notepad_save"})
            self.assertEqual(mcp.init_count, 1)
            self.assertIsNotNone(agent._session_id)

            r1 = agent.predict("Save the document.", obs)
            self.assertEqual(len(r1), 4)
            resp1, actions1, logs1, update1 = r1
            self.assertEqual(actions1, ["WAIT"])
            self.assertEqual(update1, {})
            self.assertIsInstance(resp1, str)
            self.assertEqual(logs1["step"], 1)
            self.assertFalse(logs1["used_screenshot"])
            self.assertEqual(logs1["usage"]["prompt_tokens"], 100)
            self.assertEqual(logs1["cumulative_tokens"]["prompt_tokens"], 100)
            self.assertEqual([c["name"] for c in logs1["tool_calls"]], ["cm_state", "cm_batch"])
            json.dumps(logs1)  # must be JSON-serializable

            # Normal UIA turn: no image_url attached to LLM request.
            first_request = llm.calls[0]
            self.assertNotIn("image_url", json.dumps(first_request["messages"]))
            self.assertEqual(first_request["session_id"], agent._session_id)
            tool_names = [t["function"]["name"] for t in first_request["tools"]]
            for expected_tool in (
                "cm_state",
                "cm_act",
                "cm_batch",
                "cm_launch",
                "cm_key",
                "cm_mouse",
                "cm_crop",
                "cm_status",
                "waa_finish",
            ):
                self.assertIn(expected_tool, tool_names)
            self.assertIn("semantic-first", SYSTEM_PROMPT.lower())

            # Step 0 auto cm_state + model cm_batch, then waa_finish without re-fetching state.
            r2 = agent.predict("Save the document.", obs)
            resp2, actions2, logs2, update2 = r2
            self.assertEqual(actions2, ["DONE"])
            self.assertEqual(resp2, "Saved the document")
            self.assertEqual(update2, {})
            self.assertEqual(logs2["step"], 2)
            self.assertFalse(logs2["used_screenshot"])
            self.assertEqual(logs2["cumulative_tokens"]["prompt_tokens"], 250)
            self.assertEqual(logs2["cumulative_tokens"]["completion_tokens"], 30)
            self.assertEqual(logs2["cumulative_tokens"]["cached_tokens"], 130)
            self.assertEqual(logs2["cumulative_tokens"]["total_tokens"], 280)
            state_calls = [c for c in mcp.calls if c[0] == "cm_state"]
            self.assertEqual(len(state_calls), 1)
            self.assertEqual(mcp.calls[1][0], "cm_batch")

            summary = agent.get_task_summary()
            self.assertEqual(summary["status"], "DONE")
            self.assertTrue(summary["completed"])
            self.assertEqual(summary["steps"], 2)
            self.assertEqual(summary["task_id"], "task_notepad_save")
            self.assertEqual(summary["usage"]["prompt_tokens"], 250)
            self.assertEqual(summary["usage"]["completion_tokens"], 30)
            self.assertEqual(summary["usage"]["cached_tokens"], 130)
            self.assertEqual(summary["screenshots_attached"], 0)
            json.dumps(summary)

            metrics_path = Path(tmp) / "compmaster_metrics.jsonl"
            self.assertTrue(metrics_path.is_file())
            lines = [json.loads(ln) for ln in metrics_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["task_id"], "task_notepad_save")
            self.assertEqual(lines[0]["status"], "DONE")

    def test_empty_uia_fallback_attaches_screenshot(self):
        png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"canvas").decode("ascii")
        mcp = MockMcpClient(
            {
                "cm_state": ('{"ok": true, "note": "canvas-only: no accessible elements"}', False),
            }
        )
        llm = MockLlmClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        _tool_call("c1", "waa_finish", {"status": "DONE", "summary": "Painted the shape"})
                    ],
                }
            ]
        )
        agent = CompMasterWaaAgent(mcp_client=mcp, llm_client=llm, max_steps=5, include_screenshot_on_empty_uia=True)
        agent.reset({"task_id": "task_paint_1"})
        resp, actions, logs, _ = agent.predict("Paint a red square.", {"screenshot": png_b64})
        self.assertEqual(actions, ["DONE"])
        self.assertEqual(resp, "Painted the shape")
        self.assertTrue(logs["used_screenshot"])
        self.assertEqual(agent.get_task_summary()["screenshots_attached"], 1)

        sent_messages = llm.calls[0]["messages"]
        image_urls = []
        for msg in sent_messages:
            content = msg.get("content")
            if isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "image_url":
                        image_urls.append(part["image_url"]["url"])
        self.assertEqual(image_urls, [f"data:image/png;base64,{png_b64}"])

    def test_empty_uia_screenshot_disabled_flag(self):
        png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"canvas").decode("ascii")
        mcp = MockMcpClient({"cm_state": ("canvas-only with no accessible elements", False)})
        llm = MockLlmClient([{"tool_calls": [_tool_call("c1", "waa_finish", {"status": "FAIL", "summary": "no ui"})]}])
        agent = CompMasterWaaAgent(
            mcp_client=mcp,
            llm_client=llm,
            include_screenshot_on_empty_uia=False,
        )
        agent.reset({"task_id": "task_gimp_no_vision"})
        _, actions, logs, _ = agent.predict("Edit image.", {"screenshot": png_b64})
        self.assertEqual(actions, ["FAIL"])
        self.assertFalse(logs["used_screenshot"])
        self.assertNotIn("image_url", json.dumps(llm.calls[0]["messages"]))

    def test_cm_crop_triggers_visual_fallback_and_state_refresh(self):
        png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"gimp").decode("ascii")
        calls_counter = {"n": 0}

        def state_handler(_args):
            calls_counter["n"] += 1
            return (
                "<untrusted_ui>\n[e1] Window 'GIMP' menu File\n[e2] tool Paintbrush\n</untrusted_ui>",
                False,
            )

        mcp = MockMcpClient(
            {
                "cm_state": state_handler,
                "cm_crop": ('{"ok": true, "savedPath": "C:\\\\snapshots\\\\roi.png"}', False),
            }
        )
        llm = MockLlmClient(
            [
                {
                    "tool_calls": [
                        _tool_call("c_crop", "cm_crop", {"rect": "10,10,200,200"})
                    ]
                },
                {
                    "tool_calls": [
                        _tool_call("c_finish", "waa_finish", {"status": "DONE", "summary": "done"})
                    ]
                },
            ]
        )
        agent = CompMasterWaaAgent(mcp_client=mcp, llm_client=llm, max_steps=5)
        agent.reset({"task_id": "task_gimp_crop"})
        obs = {"screenshot": png_b64}
        _, actions1, logs1, _ = agent.predict("Inspect the image.", obs)
        self.assertEqual(actions1, ["WAIT"])
        self.assertFalse(logs1["used_screenshot"])
        self.assertEqual(calls_counter["n"], 1)

        _, actions2, logs2, _ = agent.predict("Inspect the image.", obs)
        self.assertEqual(actions2, ["DONE"])
        # Non-state-returning cm_crop forced an auto cm_state refresh on next turn.
        self.assertEqual(calls_counter["n"], 2)
        self.assertTrue(logs2["used_screenshot"])
        self.assertIn("image_url", json.dumps(llm.calls[1]["messages"]))

    def test_state_visual_heuristic(self):
        self.assertFalse(state_needs_visual("<untrusted_ui>[e1] button Save</untrusted_ui>"))
        self.assertTrue(state_needs_visual(""))
        self.assertTrue(state_needs_visual('{"ok": true, "note": "canvas-only"}'))
        self.assertTrue(state_needs_visual("engine not ready"))
        self.assertTrue(state_needs_visual("something", is_error=True))


# ---------------------------------------------------------------------------
# Tests: Telemetry
# ---------------------------------------------------------------------------


class TestTelemetry(unittest.TestCase):
    def _make_task(self, root: Path, task_id: str, result: str, steps: int, wall_ms: float,
                   prompt: int, completion: int, cached: int, image: int):
        task_dir = root / task_id
        task_dir.mkdir(parents=True, exist_ok=True)
        (task_dir / "result.txt").write_text(result, encoding="utf-8")
        traj_lines = [json.dumps({"task_id": task_id, "step": i}) for i in range(steps)]
        (task_dir / "traj.jsonl").write_text("\n".join(traj_lines) + "\n", encoding="utf-8")
        record = {
            "agent": "compmaster",
            "task_id": task_id,
            "status": "DONE",
            "steps": steps,
            "wall_time_ms": wall_ms,
            "usage": {
                "prompt_tokens": prompt,
                "completion_tokens": completion,
                "cached_tokens": cached,
                "image_tokens": image,
                "total_tokens": prompt + completion,
            },
            "screenshots_attached": 1 if image else 0,
            "ts": 1700000000.0,
        }
        with (task_dir / "compmaster_metrics.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    def test_multi_domain_aggregation_and_markdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "results"
            self._make_task(root, "task_chrome_1", "1", 3, 12000.0, 1000, 100, 400, 0)
            self._make_task(root, "task_libreoffice_calc_2", "0", 5, 20000.0, 2000, 200, 800, 0)
            self._make_task(root, "task_gimp_3", "1", 4, 15000.0, 1500, 150, 300, 500)

            results = load_results(root)
            self.assertEqual(len(results), 3)
            by_id = {r.task_id: r for r in results}
            self.assertTrue(by_id["task_chrome_1"].passed)
            self.assertFalse(by_id["task_libreoffice_calc_2"].passed)
            self.assertTrue(by_id["task_gimp_3"].passed)
            self.assertEqual(by_id["task_chrome_1"].domain, "Chrome")
            self.assertEqual(by_id["task_libreoffice_calc_2"].domain, "LibreOffice Calc")
            self.assertEqual(by_id["task_gimp_3"].domain, "GIMP")
            self.assertTrue(all(r.has_metrics for r in results))

            summary = aggregate_results(results)
            self.assertEqual(summary["total"], 3)
            self.assertEqual(summary["passed"], 2)
            self.assertEqual(summary["failed"], 1)
            self.assertEqual(summary["score_pct"], 66.67)
            self.assertEqual(summary["official_waa_score"], {"passed": 2, "total": 3, "pct": 66.67})
            self.assertEqual(summary["median_steps"], 4.0)
            self.assertAlmostEqual(summary["avg_wall_time_s"], 15.667, places=3)
            self.assertEqual(summary["total_tokens"]["prompt_tokens"], 4500)
            self.assertEqual(summary["total_tokens"]["completion_tokens"], 450)
            self.assertEqual(summary["total_tokens"]["cached_tokens"], 1500)
            self.assertEqual(summary["total_tokens"]["image_tokens"], 500)
            self.assertEqual(summary["total_tokens"]["total_tokens"], 4950)
            self.assertAlmostEqual(summary["avg_tokens"]["prompt_tokens"], 1500.0)
            self.assertAlmostEqual(summary["avg_tokens"]["image_tokens"], 166.67, places=2)
            self.assertEqual(summary["tasks_with_metrics"], 3)

            self.assertEqual(summary["breakdown"]["Chrome"]["passed"], 1)
            self.assertEqual(summary["breakdown"]["Chrome"]["total"], 1)
            self.assertEqual(summary["breakdown"]["Chrome"]["score_pct"], 100.0)
            self.assertEqual(summary["breakdown"]["LibreOffice Calc"]["passed"], 0)
            self.assertEqual(summary["breakdown"]["LibreOffice Calc"]["failed"], 1)
            self.assertEqual(summary["breakdown"]["GIMP"]["total_tokens"]["image_tokens"], 500)
            self.assertEqual([d["domain"] for d in summary["domains"]], ["Chrome", "LibreOffice Calc", "GIMP"])

            md = render_markdown(summary, results_dir=root, results=results)
            self.assertIn("2/3 (66.67%)", md)
            self.assertIn("| Chrome | 1 | 1 | 100.00% |", md)
            self.assertIn("| LibreOffice Calc | 0 | 1 | 0.00% |", md)
            self.assertIn("| GIMP | 1 | 1 | 100.00% |", md)
            self.assertIn("Navi", md)
            self.assertIn("19.5%", md)
            self.assertIn("Human", md)
            self.assertIn("74.5%", md)
            self.assertIn("4500", md)
            self.assertIn("500", md)
            self.assertIn("Microsoft WindowsAgentArena paper", md)

    def test_fallback_without_metrics_and_result_parsing(self):
        self.assertTrue(parse_result_txt("1"))
        self.assertTrue(parse_result_txt("1.0\n"))
        self.assertTrue(parse_result_txt("True"))
        self.assertFalse(parse_result_txt("0"))
        self.assertFalse(parse_result_txt("false"))
        self.assertFalse(parse_result_txt("0.0076462175806498375"))
        self.assertFalse(parse_result_txt("0.8988784147964262"))
        self.assertTrue(parse_result_txt('{"passed": true}'))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            task_dir = root / "task_os_notepad_1"
            task_dir.mkdir()
            (task_dir / "result.txt").write_text("1", encoding="utf-8")
            (task_dir / "traj.jsonl").write_text(
                "\n".join([json.dumps({"step": 0}), json.dumps({"step": 1}), json.dumps({"step": 2})]) + "\n",
                encoding="utf-8",
            )
            results = load_results(root)
            self.assertEqual(len(results), 1)
            r = results[0]
            self.assertTrue(r.passed)
            self.assertFalse(r.has_metrics)
            self.assertEqual(r.steps, 3)
            self.assertEqual(r.domain, "OS")
            summary = aggregate_results(results)
            self.assertEqual(summary["score_pct"], 100.0)
            self.assertEqual(summary["tasks_with_metrics"], 0)


# ---------------------------------------------------------------------------
# Tests: install_into_waa
# ---------------------------------------------------------------------------

_FAKE_RUN_PY = '''#!/usr/bin/env python3
from __future__ import annotations
import argparse
import json


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent_name", choices=["navi"], default="navi")
    parser.add_argument("--model", default="navi-model")
    args = parser.parse_args()
    print(json.dumps({"agent_name": args.agent_name, "model": args.model}))


if __name__ == "__main__":
    main()
'''


class TestInstallIntoWaa(unittest.TestCase):
    def test_dry_run_idempotent_patch_and_argparse_hook(self):
        with tempfile.TemporaryDirectory() as tmp:
            waa = Path(tmp) / "WAA"
            waa.mkdir()
            run_py = waa / "run.py"
            run_py.write_text(_FAKE_RUN_PY, encoding="utf-8")
            evaluator_dir = waa / "evaluation_examples"
            evaluator_dir.mkdir()
            evaluator_file = evaluator_dir / "task_chrome_1.json"
            evaluator_file.write_text('{"task_id": "task_chrome_1", "evaluator": "do_not_touch"}', encoding="utf-8")
            evaluator_before = evaluator_file.read_text(encoding="utf-8")

            # Dry run must not create or modify anything.
            dry_msgs = install_into_waa(waa, dry_run=True)
            self.assertTrue(any("would write mm_agents/compmaster/agent.py" in m for m in dry_msgs))
            self.assertTrue(any("would patch run.py" in m for m in dry_msgs))
            self.assertFalse((waa / "mm_agents").exists())
            self.assertEqual(run_py.read_text(encoding="utf-8"), _FAKE_RUN_PY)
            self.assertEqual(evaluator_file.read_text(encoding="utf-8"), evaluator_before)

            # Real install.
            msgs = install_into_waa(waa, dry_run=False)
            self.assertTrue(any("write mm_agents/compmaster/agent.py" in m for m in msgs))
            shim = waa / "mm_agents" / "compmaster" / "agent.py"
            self.assertTrue(shim.is_file())
            self.assertTrue((waa / "mm_agents" / "compmaster" / "__init__.py").is_file())
            self.assertTrue((waa / "mm_agents" / "compmaster" / "_adapter" / "agent.py").is_file())
            self.assertTrue((waa / "mm_agents" / "compmaster" / "_adapter" / "mcp_http_client.py").is_file())
            self.assertTrue((waa / "mm_agents" / "compmaster" / "_adapter" / "llm_client.py").is_file())
            self.assertIn("CompMasterWaaAgent", shim.read_text(encoding="utf-8"))

            patched = run_py.read_text(encoding="utf-8")
            self.assertEqual(patched.count(MARKER_BEGIN), 1)
            self.assertEqual(patched.count(MARKER_END), 1)
            self.assertLess(patched.index("from __future__ import annotations"), patched.index(MARKER_BEGIN))
            self.assertEqual(evaluator_file.read_text(encoding="utf-8"), evaluator_before)

            # Patched run.py accepts --agent_name compmaster at runtime.
            proc = subprocess.run(
                [sys.executable, str(run_py), "--agent_name", "compmaster", "--model", "deepseek-v4.1-flash"],
                cwd=str(waa),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertEqual(
                json.loads(proc.stdout.strip()),
                {"agent_name": "compmaster", "model": "deepseek-v4.1-flash"},
            )

            # Vendored shim imports cleanly and exposes the WAA agent class.
            imp = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import mm_agents.compmaster.agent as m; print(m.CompMasterWaaAgent.action_space)",
                ],
                cwd=str(waa),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(imp.returncode, 0, msg=imp.stderr)
            self.assertEqual(imp.stdout.strip(), "pyautogui")

            # Idempotent re-install: nothing changes, markers stay single.
            msgs2 = install_into_waa(waa, dry_run=False)
            self.assertIn("unchanged run.py", msgs2)
            self.assertEqual(run_py.read_text(encoding="utf-8"), patched)
            self.assertEqual(patch_run_py_text(patched), patched)
            self.assertEqual(evaluator_file.read_text(encoding="utf-8"), evaluator_before)

    def test_patch_requires_existing_run_py(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                install_into_waa(tmp, dry_run=True)


if __name__ == "__main__":
    unittest.main()
