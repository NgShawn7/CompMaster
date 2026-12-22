import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT),):
    if p not in sys.path:
        sys.path.insert(0, p)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


class TestWatchdogInputReleaseSafety(unittest.TestCase):
    def test_watchdog_native_gates_mouse_up_on_get_async_key_state(self):
        src = _read(ROOT / "engine" / "CmGuard" / "GuardNative.cs")
        self.assertIn("ReleaseAllInputsSafely", src)
        idx = src.find("ReleaseAllInputsSafely")
        self.assertGreaterEqual(idx, 0)
        body = src[idx:]
        self.assertIn("GetAsyncKeyState", body)
        self.assertIn("0x8000", body)
        for flag in ("MOUSEEVENTF_LEFTUP", "MOUSEEVENTF_RIGHTUP", "MOUSEEVENTF_MIDDLEUP"):
            self.assertIn(flag, body)
        self.assertIn("inputs.Count == 0", body)
        self.assertIn("SendInput", body)


class TestCodexOceanBlueAuraAndUiaFilter(unittest.TestCase):
    def test_cmtray_self_check_reports_overlay_supported(self):
        exe = ROOT / "engine" / "CmTray" / "bin" / "Release" / "net9.0-windows" / "CmTray.exe"
        if not exe.exists():
            self.skipTest(f"CmTray.exe not built at {exe}")
        proc = subprocess.run(
            [str(exe), "--self-check"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        out = (proc.stdout or "").strip()
        self.assertTrue(out, f"no stdout; stderr={proc.stderr!r}")
        data = json.loads(out)
        self.assertIs(data.get("ok"), True)
        self.assertEqual(data.get("component"), "CmTray")
        self.assertIs(data.get("winForms"), True)
        self.assertIs(data.get("overlaySupported"), True)

    def test_windows_backend_touch_aura_writes_and_respects_disable(self):
        from cm_mcp.backends.windows import WindowsDesktopBackend

        backend_cls = WindowsDesktopBackend
        self.assertIsNotNone(backend_cls, "WindowsDesktopBackend missing")
        touch = getattr(backend_cls, "_touch_status_overlay", None)
        self.assertIsNotNone(touch, "_touch_status_overlay missing")

        saved = os.environ.pop("CM_DISABLE_STATUS_OVERLAY", None)
        try:
            with tempfile.TemporaryDirectory() as td:
                sd = Path(td)
                backend_cls._touch_status_overlay(sd, "cm_act", ttl_ms=2000)
                aura = sd / "status_overlay.json"
                self.assertTrue(aura.exists(), "status_overlay.json not written")
                data = json.loads(aura.read_text(encoding="utf-8"))
                self.assertIs(data.get("active"), True)
                self.assertEqual(data.get("state"), "active")
                self.assertEqual(data.get("tool"), "cm_act")
                self.assertGreater(int(data.get("expiresAtMs", 0)), int(time.time() * 1000))

            with tempfile.TemporaryDirectory() as td2:
                sd2 = Path(td2)
                with mock.patch.dict(os.environ, {"CM_DISABLE_STATUS_OVERLAY": "1"}):
                    backend_cls._touch_status_overlay(sd2, "cm_act")
                self.assertFalse((sd2 / "status_overlay.json").exists())
        finally:
            if saved is not None:
                os.environ["CM_DISABLE_STATUS_OVERLAY"] = saved
            else:
                os.environ.pop("CM_DISABLE_STATUS_OVERLAY", None)

    def test_uia_service_filters_aura_overlay_window(self):
        src = _read(ROOT / "engine" / "CmEngine" / "UiaService.cs")
        self.assertIn("ListTopWindows", src)
        idx = src.find("ListTopWindows")
        self.assertGreaterEqual(idx, 0)
        body = src[idx:]
        self.assertIn("__CmStatusOverlay", body)

    def test_aura_overlay_excludes_capture_by_default_with_opt_in_demo_env(self):
        src = _read(ROOT / "engine" / "CmTray" / "StatusOverlay.cs")
        self.assertIn("WDA_EXCLUDEFROMCAPTURE", src)
        self.assertIn("CM_OVERLAY_ALLOW_CAPTURE", src)
        self.assertIn("if (!allowCapture)", src)


class TestStatefulMcpSessionLifecycle(unittest.TestCase):
    def test_initialize_post_delete_and_revoked_session_404(self):
        import urllib.request
        import urllib.error

        from cm_mcp.protocol import McpServer
        from cm_mcp.transports.http_local import create_local_http_server

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            httpd, token = create_local_http_server(
                McpServer(backend=object()), sd, host="127.0.0.1", port=0
            )
            port = httpd.server_address[1]
            base = f"http://127.0.0.1:{port}"
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()

            def _req(method, path, body=None, extra_headers=None):
                headers = {
                    "Authorization": f"Bearer {token}",
                    "Origin": base,
                    "Content-Type": "application/json",
                }
                if extra_headers:
                    headers.update(extra_headers)
                data = None
                if body is not None:
                    data = json.dumps(body).encode("utf-8")
                req = urllib.request.Request(
                    base + path, data=data, headers=headers, method=method
                )
                try:
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        raw = resp.read()
                        return resp.status, dict(resp.headers), raw
                except urllib.error.HTTPError as e:
                    raw = e.read()
                    return e.code, dict(e.headers), raw

            try:
                status, headers, raw = _req(
                    "POST",
                    "/mcp",
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "test", "version": "0"},
                        },
                    },
                )
                self.assertEqual(status, 200, raw)
                sid = headers.get("Mcp-Session-Id") or headers.get("mcp-session-id")
                self.assertTrue(sid, f"missing Mcp-Session-Id in {headers}")

                status, _, raw = _req(
                    "POST",
                    "/mcp",
                    {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                    {"Mcp-Session-Id": sid},
                )
                self.assertEqual(status, 200, raw)

                status, _, raw = _req("DELETE", "/mcp")
                self.assertEqual(status, 400, raw)

                status, _, raw = _req("DELETE", "/mcp", None, {"Mcp-Session-Id": sid})
                self.assertEqual(status, 204, raw)

                status, _, raw = _req(
                    "POST",
                    "/mcp",
                    {"jsonrpc": "2.0", "id": 3, "method": "ping"},
                    {"Mcp-Session-Id": sid},
                )
                self.assertEqual(status, 404, raw)

                status, _, raw = _req("DELETE", "/mcp", None, {"Mcp-Session-Id": sid})
                self.assertEqual(status, 404, raw)
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(timeout=10)


class TestExpandedPreToolGuard(unittest.TestCase):
    def _guard(self):
        from hooks.pre_tool_guard import evaluate_pre_tool_use
        return evaluate_pre_tool_use

    def test_file_tools_blocked_on_protected_runtime_secrets(self):
        evaluate_pre_tool_use = self._guard()
        bad_paths = (
            r"C:\app\.cm_state\control_center.json",
            r"C:\app\.cm_state\mcp_http.token",
            r"C:\app\.cm_state\session.key",
            r"C:\app\.cu_state\control_center.json",
            r"C:\app\.cu_state\mcp_http.token",
            r"C:\app\.cu_state\session.key",
            r"C:\repo\.env",
            r"C:\Users\u\.ssh\id_rsa",
        )
        for tool in ("read_file", "view_file", "write_to_file", "edit_file"):
            for bad_path in bad_paths:
                res = evaluate_pre_tool_use(
                    {
                        "toolCall": {
                            "name": tool,
                            "args": {"Path": bad_path, "AbsolutePath": bad_path},
                        },
                        "cwd": str(ROOT),
                    }
                )
                self.assertEqual(
                    res.get("decision"),
                    "deny",
                    f"{tool} on {bad_path} -> {res}",
                )

    def test_file_tools_allowed_on_normal_source_files(self):
        evaluate_pre_tool_use = self._guard()
        res = evaluate_pre_tool_use(
            {
                "toolCall": {
                    "name": "view_file",
                    "args": {"AbsolutePath": str(ROOT / "cm_mcp" / "control_center.py")},
                },
                "cwd": str(ROOT),
            }
        )
        self.assertEqual(res.get("decision"), "allow", res)

    def test_dynamic_ports_from_env_and_control_center_blocked(self):
        evaluate_pre_tool_use = self._guard()
        with tempfile.TemporaryDirectory() as cwd:
            state_dir = Path(cwd) / ".cm_state"
            state_dir.mkdir(parents=True, exist_ok=True)
            (state_dir / "control_center.json").write_text(
                json.dumps({"port": 49123}), encoding="utf-8"
            )
            res = evaluate_pre_tool_use(
                {
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "curl http://127.0.0.1:49123/api/state"},
                    },
                    "cwd": cwd,
                }
            )
            self.assertEqual(res.get("decision"), "deny", res)

        with mock.patch.dict(os.environ, {"CM_MCP_PORT": "49222"}):
            res = evaluate_pre_tool_use(
                {
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "curl http://localhost:49222/mcp"},
                    },
                    "cwd": str(ROOT),
                }
            )
            self.assertEqual(res.get("decision"), "deny", res)


class TestUiaTokenOptimizationAndPolicyParity(unittest.TestCase):
    def test_compact_snapshot_omits_bounds_by_default_and_prioritizes_viewport(self):
        from cm_mcp._cli import cm

        elements = []
        for i in range(1, 31):
            elements.append(
                {
                    "refId": f"e{i}",
                    "name": f"Offscreen {i}",
                    "controlType": "Button",
                    "bounds": {"x": 0, "y": 2000, "w": 100, "h": 30},
                }
            )
        for i in range(31, 61):
            elements.append(
                {
                    "refId": f"e{i}",
                    "name": f"Visible {i}",
                    "controlType": "Button",
                    "bounds": {"x": 10, "y": 10, "w": 100, "h": 30},
                }
            )
        snap = {
            "window": {
                "processName": "explorer.exe",
                "title": "Explorer",
                "bounds": {"x": 0, "y": 0, "w": 1000, "h": 700},
            },
            "elements": elements,
        }

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            out_default = cm.format_compact_snapshot(snap, sd / "s1.yml", max_inline=None)
            self.assertNotIn("(10,10,100,30)", out_default)
            self.assertIn("more elements", out_default)
            pos_e31 = out_default.find('- e31: Button "Visible 31"')
            pos_e1 = out_default.find('- e1: Button "Offscreen 1"')
            self.assertGreaterEqual(pos_e31, 0, out_default)
            self.assertGreaterEqual(pos_e1, 0, out_default)
            self.assertLess(pos_e31, pos_e1, out_default)

            out_bounds = cm.format_compact_snapshot(
                snap, sd / "s1.yml", include_bounds=True
            )
            self.assertIn("(10,10,100,30)", out_bounds)

    def test_embedded_policy_rules_sha256_parity_with_cmengine(self):
        from cm_mcp._cli import policy

        exe = ROOT / "engine" / "CmEngine" / "bin" / "Release" / "net9.0-windows" / "CmEngine.exe"
        if not exe.exists():
            self.skipTest(f"CmEngine.exe not built at {exe}")
        proc = subprocess.run(
            [str(exe), "selftest-policy"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        out = (proc.stdout or "").strip()
        self.assertTrue(out, f"no stdout; stderr={proc.stderr!r}")
        res = json.loads(out)
        self.assertIs(res.get("ok"), True)
        self.assertEqual(res.get("rulesSha256"), policy.POLICY_RULES_SHA256)

    def test_version_parity_across_all_manifests(self):
        import re
        import cm_mcp

        expected = "3.2.0"
        pyproject_txt = _read(ROOT / "pyproject.toml")
        m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pyproject_txt)
        self.assertIsNotNone(m, "version missing in pyproject.toml")
        self.assertEqual(m.group(1), expected)

        pj = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8-sig"))
        self.assertEqual(pj.get("version"), expected)

        self.assertEqual(cm_mcp.__version__, expected)

        ext = json.loads((ROOT / "browser-extension" / "manifest.json").read_text(encoding="utf-8-sig"))
        self.assertEqual(ext.get("version"), expected)


if __name__ == "__main__":
    unittest.main()
