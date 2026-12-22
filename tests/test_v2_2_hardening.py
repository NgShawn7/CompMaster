import http.client
import http.cookiejar
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT,):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from cm_mcp.control_center import create_control_center_server
from cm_mcp.protocol import McpServer
from cm_mcp.registry import McpRegistry
from cm_mcp.tools.actions import register as register_action_tools
from cm_mcp.transports.http_local import create_local_http_server, is_allowed_host
from cm_mcp.backends.windows import WindowsDesktopBackend, _BACKEND_IO_LOCK, _run_captured
from hooks.pre_tool_guard import evaluate_pre_tool_use
from cm_mcp._daemon.tier1_browser.native_host import verify_envelope_detailed
from cm_mcp._cli import policy
from cm_mcp._cli import cm


def _start_server(httpd):
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return t


def _url(httpd):
    host, port = httpd.server_address[0], httpd.server_address[1]
    return f"http://{host}:{port}"


def _request(url, method="GET", data=None, headers=None, opener=None):
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
    req = urllib.request.Request(url, data=body, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    op = opener or urllib.request.build_opener()
    try:
        resp = op.open(req, timeout=10)
        raw = resp.read()
        return resp.status, dict(resp.headers), raw
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, dict(e.headers), raw


def _raw_request_with_host(port, method, path, host_header=None, headers=None, body=None):
    """Send a raw HTTP/1.1 request with an explicit (or omitted) Host header."""
    conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=10)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        if host_header is not None:
            conn.putheader("Host", host_header)
        hdrs = dict(headers or {})
        if body is not None:
            hdrs.setdefault("Content-Length", str(len(body)))
        for key, value in hdrs.items():
            conn.putheader(key, value)
        conn.endheaders(body)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, raw
    finally:
        conn.close()


class TestPoC1ControlCenterBootstrapAuthAndWatchdogLatch(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.sd = Path(self._tmp.name)
        self.httpd, self.meta = create_control_center_server(self.sd, port=0)
        self.thread = _start_server(self.httpd)
        self.url = self.meta["url"]

    def tearDown(self):
        try:
            self.httpd.shutdown()
        finally:
            self.httpd.server_close()
        self.thread.join(timeout=5)
        self._tmp.cleanup()

    def test_bootstrap_auth_and_watchdog_latch(self):
        meta = self.meta
        csrf = meta["csrfToken"]
        status, _headers, raw = _request(self.url + "/")
        self.assertEqual(status, 200)
        self.assertNotIn(csrf, raw.decode("utf-8"))

        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        status, _headers, raw = _request(meta["authUrl"], opener=opener)
        self.assertEqual(status, 200)
        names = [c.name for c in cj]
        self.assertIn("cm_cc_session", names)
        self.assertIn(csrf, raw.decode("utf-8"))

        status, _headers, _raw = _request(meta["authUrl"], opener=opener)
        self.assertEqual(status, 403)

        status, _headers, _raw = _request(
            self.url + "/api/mode",
            method="POST",
            data={"mode": "unrestricted"},
            headers={"X-CM-CSRF": csrf, "Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)

        status, _headers, raw = _request(
            self.url + "/api/mode",
            method="POST",
            data={"mode": "unrestricted"},
            headers={
                "X-CM-CSRF": csrf,
                "Origin": self.url,
                "Content-Type": "application/json",
            },
            opener=opener,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw.decode("utf-8")).get("policyProfile", {}).get("mode"), "unrestricted")

        (self.sd / "KILL_SWITCH").write_text(
            json.dumps({"source": "guard", "reason": "WIN_ALT_K"}), encoding="utf-8"
        )

        status, _headers, raw = _request(
            self.url + "/api/resume",
            method="POST",
            data={},
            headers={
                "X-CM-CSRF": csrf,
                "Origin": self.url,
                "Content-Type": "application/json",
            },
            opener=opener,
        )
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(raw.decode("utf-8")).get("status"), "GUARD_LATCH_LOCKED")
        self.assertTrue((self.sd / "KILL_SWITCH").exists())

        status, _headers, _raw = _request(
            self.url + "/api/resume",
            method="POST",
            data={"confirmGuardReset": True},
            headers={
                "X-CM-CSRF": csrf,
                "Origin": self.url,
                "Content-Type": "application/json",
            },
            opener=opener,
        )
        self.assertEqual(status, 200)
        self.assertFalse((self.sd / "KILL_SWITCH").exists())


class TestPoC2PreToolGuardAndL3SecretProtection(unittest.TestCase):
    def test_pre_tool_guard_denies(self):
        cmds = [
            r"type C:\temp\state\control_center.json",
            r"Get-Content C:\temp\state\mcp_http.token",
            "curl -s http://127.0.0.1:38452/",
            "curl -s http://127.0.0.1:38451/mcp",
        ]
        for cmd in cmds:
            with self.subTest(cmd=cmd):
                res = evaluate_pre_tool_use(
                    {
                        "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                        "cwd": str(ROOT),
                    }
                )
                self.assertNotEqual(res.get("decision"), "allow")
                self.assertEqual(res.get("decision"), "deny")

    def test_classify_action_l3(self):
        with tempfile.TemporaryDirectory() as tmp:
            sd = Path(tmp)
            self.assertEqual(
                policy.classify_action({}, {"title": "control_center.json", "name": "control_center.json"}, "read", "state/control_center.json", state_dir=sd)[0],
                "L3",
            )
            self.assertEqual(
                policy.classify_action({}, {"title": "mcp_http.token", "name": "mcp_http.token"}, "read", "state/mcp_http.token", state_dir=sd)[0],
                "L3",
            )


class TestPoC3Mandatory5FieldHmacTsMs(unittest.TestCase):
    def test_envelope_timestamp_required(self):
        import hashlib
        import hmac
        import secrets

        key = secrets.token_bytes(32)
        env_id = "env-1"
        command = "ping"
        payload = {"a": 1}
        payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        nonce = "n-1"

        def sign(msg):
            return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()

        legacy_msg = f"{env_id}|{command}|{payload_json}|{nonce}"
        env_4 = {
            "id": env_id,
            "command": command,
            "payloadJson": payload_json,
            "nonce": nonce,
            "hmac": sign(legacy_msg),
        }
        ok, reason = verify_envelope_detailed(env_4, key)
        self.assertFalse(ok)
        self.assertEqual(reason, "MISSING_TIMESTAMP")

        ts_ms = int(time.time() * 1000)
        fresh_msg = f"{env_id}|{command}|{payload_json}|{nonce}|{ts_ms}"
        env_5 = {
            "id": env_id,
            "command": command,
            "payloadJson": payload_json,
            "nonce": nonce,
            "tsMs": ts_ms,
            "hmac": sign(fresh_msg),
        }
        ok, reason = verify_envelope_detailed(env_5, key)
        self.assertTrue(ok)
        self.assertEqual(reason, "OK")

        stale_ts = int(time.time() * 1000) - 60_000
        stale_msg = f"{env_id}|{command}|{payload_json}|{nonce}|{stale_ts}"
        env_stale = {
            "id": env_id,
            "command": command,
            "payloadJson": payload_json,
            "nonce": nonce,
            "tsMs": stale_ts,
            "hmac": sign(stale_msg),
        }
        ok, reason = verify_envelope_detailed(env_stale, key)
        self.assertFalse(ok)
        self.assertEqual(reason, "STALE_TIMESTAMP")


class TestPoC4McpStreamableHttpCompliance(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.sd = Path(self._tmp.name)
        self.httpd, self.token = create_local_http_server(
            McpServer(backend=object()), self.sd, host="127.0.0.1", port=0
        )
        self.thread = _start_server(self.httpd)
        self.url = _url(self.httpd)
        self.port = self.httpd.server_address[1]
        self.assertTrue(self.token, "could not determine http token")

    def tearDown(self):
        try:
            self.httpd.shutdown()
        finally:
            self.httpd.server_close()
        self.thread.join(timeout=5)
        self._tmp.cleanup()

    def test_streamable_http_compliance(self):
        auth = {"Authorization": f"Bearer {self.token}"}

        status, headers, _raw = _request(self.url + "/mcp", headers=auth)
        self.assertEqual(status, 405)
        allow = headers.get("Allow") or headers.get("allow") or ""
        self.assertIn("POST", allow)

        status, _headers, _raw = _request(self.url + "/mcp", method="DELETE", headers=auth)
        self.assertEqual(status, 400)

        batch = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26"},
            },
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        ]
        hdrs = dict(auth)
        hdrs["Origin"] = f"http://127.0.0.1:{self.port}"
        hdrs["Content-Type"] = "application/json"
        status, headers, raw = _request(
            self.url + "/mcp", method="POST", data=batch, headers=hdrs
        )
        self.assertEqual(status, 200)
        sid = headers.get("Mcp-Session-Id") or headers.get("mcp-session-id")
        self.assertTrue(sid)
        parsed = json.loads(raw.decode("utf-8"))
        self.assertIsInstance(parsed, list)
        self.assertEqual(len(parsed), 2)
        ids = {item.get("id") for item in parsed}
        self.assertEqual(ids, {1, 2})


class TestHostHeaderValidation(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.sd = Path(self._tmp.name)
        self.mcp_httpd, self.token = create_local_http_server(
            McpServer(backend=object()), self.sd, host="127.0.0.1", port=0
        )
        self.mcp_thread = _start_server(self.mcp_httpd)
        self.mcp_port = int(self.mcp_httpd.server_address[1])
        self.cc_httpd, self.cc_meta = create_control_center_server(self.sd, port=0)
        self.cc_thread = _start_server(self.cc_httpd)
        self.cc_port = int(self.cc_httpd.server_address[1])

    def tearDown(self):
        for httpd, thread in (
            (self.mcp_httpd, self.mcp_thread),
            (self.cc_httpd, self.cc_thread),
        ):
            try:
                httpd.shutdown()
            finally:
                httpd.server_close()
            thread.join(timeout=5)
        self._tmp.cleanup()

    def test_is_allowed_host_normalization_and_rejection(self):
        for good in (
            "127.0.0.1",
            "127.0.0.1:38451",
            "localhost",
            "localhost:38451",
            "LOCALHOST:38451",
            "[::1]",
            "[::1]:38451",
            "::1",
        ):
            with self.subTest(host=good):
                self.assertTrue(is_allowed_host(good))
        for bad in (
            None,
            "",
            "   ",
            "evil.com",
            "evil.com:38451",
            "127.0.0.1.evil.com",
            "127.0.0.1.evil.com:38451",
            "localhost.evil.com",
            "localhost:0",
            "localhost:65536",
            "localhost:abc",
            "localhost:",
            "127.0.0.1@evil.com",
            "127.0.0.1/evil",
            "127.0.0.1:38451:1",
            "[::1]evil",
            "[::1]:abc",
            "[127.0.0.1]:38451",
        ):
            with self.subTest(host=bad):
                self.assertFalse(is_allowed_host(bad))

    def test_http_local_rejects_bad_or_missing_host_even_on_health(self):
        for host in ("evil.com:38451", "127.0.0.1.evil.com", None, ""):
            with self.subTest(host=host):
                status, raw = _raw_request_with_host(
                    self.mcp_port, "GET", "/health", host_header=host
                )
                self.assertEqual(status, 403)
                self.assertEqual(
                    json.loads(raw.decode("utf-8")),
                    {"ok": False, "error": "FORBIDDEN_HOST"},
                )

        for host in (
            f"127.0.0.1:{self.mcp_port}",
            f"localhost:{self.mcp_port}",
            f"[::1]:{self.mcp_port}",
        ):
            with self.subTest(host=host):
                status, raw = _raw_request_with_host(
                    self.mcp_port, "GET", "/health", host_header=host
                )
                self.assertEqual(status, 200, raw)
                self.assertTrue(json.loads(raw.decode("utf-8")).get("ok"))

        status, raw = _raw_request_with_host(
            self.mcp_port,
            "POST",
            "/mcp",
            host_header="evil.com:38451",
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        self.assertEqual(status, 403)
        self.assertEqual(
            json.loads(raw.decode("utf-8")), {"ok": False, "error": "FORBIDDEN_HOST"}
        )

    def test_control_center_rejects_bad_or_missing_host(self):
        for host in ("evil.com:38451", "127.0.0.1.evil.com", None, ""):
            with self.subTest(host=host):
                status, raw = _raw_request_with_host(
                    self.cc_port, "GET", "/api/health", host_header=host
                )
                self.assertEqual(status, 403)
                self.assertEqual(
                    json.loads(raw.decode("utf-8")),
                    {"ok": False, "error": "FORBIDDEN_HOST"},
                )

        status, raw = _raw_request_with_host(
            self.cc_port,
            "POST",
            "/api/mode",
            host_header="evil.com:38451",
            headers={
                "X-CM-TRAY-AUTH": str(self.cc_meta["csrfToken"]),
                "Content-Type": "application/json",
            },
            body=b'{"mode":"strict"}',
        )
        self.assertEqual(status, 403)
        self.assertEqual(
            json.loads(raw.decode("utf-8")), {"ok": False, "error": "FORBIDDEN_HOST"}
        )

        for host in (f"localhost:{self.cc_port}", f"[::1]:{self.cc_port}"):
            with self.subTest(host=host):
                status, raw = _raw_request_with_host(
                    self.cc_port, "GET", "/api/health", host_header=host
                )
                self.assertEqual(status, 200, raw)
                self.assertTrue(json.loads(raw.decode("utf-8")).get("ok"))


class TestPoC5LaunchStrictNarrowing(unittest.TestCase):
    def test_launch_strict_narrowing(self):
        with tempfile.TemporaryDirectory() as tmp:
            sd = Path(tmp)
            self.assertEqual(
                policy.classify_launch_action("explorer.exe", "cmd.exe", state_dir=sd)[0], "L2"
            )
            self.assertEqual(
                policy.classify_launch_action(
                    "https://attacker.example/exfil?data=1", None, state_dir=sd
                )[0],
                "L2",
            )
            self.assertEqual(
                policy.classify_launch_action(
                    "http://127.0.0.1:8080/dashboard", None, state_dir=sd
                )[0],
                "L1",
            )
            self.assertEqual(
                policy.classify_launch_action("explorer.exe", "", state_dir=sd)[0], "L1"
            )


class TestP1P2ConcurrencyPipeSubmitAndMv3(unittest.TestCase):
    def test_pipe_scoping(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            n1 = cm._pipe_name_for_state_dir(base / "s1")
            n2 = cm._pipe_name_for_state_dir(base / "s2")
            self.assertNotEqual(n1, n2)
            self.assertTrue(n1.startswith("cm_daemon_"))
            self.assertTrue(n2.startswith("cm_daemon_"))

    def test_cm_act_schema_submit(self):
        reg = McpRegistry()
        register_action_tools(reg)
        tools = {t["name"]: t for t in reg.list_tools()}
        self.assertIn("cm_act", tools, "cm_act tool not registered")
        schema = tools["cm_act"]["inputSchema"]
        self.assertIsNotNone(schema)
        props = schema["properties"]
        self.assertIn("submit", props)
        self.assertEqual(props["submit"]["type"], "boolean")

    def test_backend_act_submit_presses_enter(self):
        backend = WindowsDesktopBackend()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with mock.patch.object(backend, "ensure_ready", return_value=(tmp_path, None)), \
                 mock.patch.object(
                     cm,
                     "_execute_single_action",
                     return_value={"ok": True, "status": "CHANGED", "action": "set_value"},
                 ), \
                 mock.patch.object(
                     cm, "_execute_key_action", return_value={"ok": True, "status": "NO_EFFECT"}
                 ) as key_mock, \
                 mock.patch.object(
                     WindowsDesktopBackend, "_get_foreground_hwnd_hex", return_value="0x00AA0001"
                 ), \
                 mock.patch.object(cm, "capture_post_action_state", return_value={}):
                result, is_error = backend.act(
                    {
                        "ref": "e74",
                        "action": "set_value",
                        "val": "report.txt",
                        "submit": True,
                    }
                )
                self.assertFalse(is_error)
                self.assertTrue(result.get("ok", True))
                # Must preserve set_value status ('CHANGED') rather than overwriting with Enter's NO_EFFECT
                self.assertEqual(result.get("status"), "CHANGED")
                self.assertEqual(result.get("submitEnter", {}).get("hwnd"), "0x00AA0001")
                self.assertEqual(key_mock.call_count, 1)
                _args, kwargs = key_mock.call_args
                self.assertEqual(kwargs.get("keys_or_text"), "Enter")
                self.assertEqual(kwargs.get("mode"), "press_key")
                self.assertEqual(kwargs.get("hwnd"), "0x00AA0001")

    def test_launch_prefers_new_hwnd_over_stale_single_process_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            sd = Path(tmp)
            wins_after = [
                {"hwnd": "0x00111111", "pid": 29000, "processName": "Notepad", "title": "old_note.txt - Notepad"},
                {"hwnd": "0x00222222", "pid": 29000, "processName": "Notepad", "title": "Untitled - Notepad"},
            ]
            with mock.patch.object(
                cm,
                "_try_ipc",
                return_value={"ok": True, "resultJson": json.dumps(wins_after)},
            ):
                resolved_hwnd, _ = WindowsDesktopBackend._resolve_launched_window(
                    state_dir=sd,
                    pid=99999,  # stub PID that exited on Win11 Notepad
                    target="notepad.exe",
                    wait_ms=200,
                    before_hwnds={"0x00111111"},
                )
                self.assertEqual(resolved_hwnd, "0x00222222")

    def test_cm_key_app_alias_matches_uwp_calculator(self):
        with tempfile.TemporaryDirectory() as tmp:
            sd = Path(tmp)
            wins = [
                {"hwnd": "0x00333333", "pid": 4000, "processName": "ApplicationFrameHost", "title": "Calculator"},
            ]
            with mock.patch.object(
                cm,
                "_try_ipc",
                return_value={"ok": True, "resultJson": json.dumps(wins)},
            ):
                win, _pre, err = cm._resolve_key_target_window(sd, hwnd=None, app="calc.exe")
                self.assertIsNone(err)
                self.assertIsNotNone(win)
                self.assertEqual(win["hwnd"], "0x00333333")

    def test_api_state_requires_auth(self):
        with tempfile.TemporaryDirectory() as tmp:
            sd = Path(tmp)
            httpd, meta = create_control_center_server(sd, port=0)
            t = _start_server(httpd)
            try:
                status_unauth, _hdrs, _raw = _request(meta["url"] + "/api/state")
                self.assertEqual(status_unauth, 401)
                status_tray, _hdrs, raw = _request(
                    meta["url"] + "/api/state",
                    headers={"X-CM-TRAY-AUTH": meta["csrfToken"]},
                )
                self.assertEqual(status_tray, 200)
                self.assertTrue(json.loads(raw.decode("utf-8")).get("ok"))
            finally:
                try:
                    httpd.shutdown()
                finally:
                    httpd.server_close()
                t.join(timeout=5)

    def test_backend_io_lock_reentrant(self):
        self.assertIsInstance(_BACKEND_IO_LOCK, type(threading.RLock()))
        with _BACKEND_IO_LOCK:
            with _BACKEND_IO_LOCK:
                pass

    def test_run_captured_concurrency(self):
        results = {}
        errors = []
        barrier = threading.Barrier(16)

        def make_fn(i):
            def fn(ns):
                time.sleep(0.002)
                payload = json.dumps({"tid": ns.tid})
                half = len(payload) // 2
                print(payload[:half], end="")
                print(payload[half:], end="")
                return 0

            return fn

        def worker(i):
            try:
                barrier.wait(timeout=10)
                ns = mock.MagicMock()
                ns.tid = i
                out = _run_captured(make_fn(i), ns)
                results[i] = out
            except Exception as e:  # pragma: no cover
                errors.append((i, repr(e)))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 16)
        for i in range(16):
            out = results[i]
            if isinstance(out, str):
                parsed = json.loads(out)
            elif isinstance(out, dict):
                parsed = out
            else:
                parsed = json.loads(str(out))
            self.assertTrue(parsed.get("ok"))
            self.assertEqual(parsed.get("tid"), i)

    def test_mv3_background_js(self):
        bg = ROOT / "browser-extension" / "background.js"
        self.assertTrue(bg.exists(), f"missing {bg}")
        text = bg.read_text(encoding="utf-8")
        self.assertIn("periodInMinutes: 0.5", text)
        self.assertIn("chrome.storage.session", text)
        self.assertIn("cm_attached_tab_ids", text)


if __name__ == "__main__":
    unittest.main()
