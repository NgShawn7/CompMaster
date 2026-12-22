"""v2.8.1 Suite #19: minimalist Control Center UI, polite naming, policy/export APIs & Windows autostart."""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cm_mcp._cli.audit_worm import WormAuditLog  # noqa: E402
from cm_mcp import autostart  # noqa: E402
import cm_mcp.control_center as control_center  # noqa: E402
from cm_mcp._cli import policy_profile as policy_profile_mod  # noqa: E402


class _FakeKey:
    def __init__(self, path: str) -> None:
        self.path = path

    def __enter__(self) -> "_FakeKey":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


class _FakeWinreg:
    HKEY_CURRENT_USER = "HKCU"
    KEY_READ = 1
    KEY_SET_VALUE = 2
    REG_SZ = 1

    def __init__(self) -> None:
        self.keys: dict[str, dict[str, str]] = {}

    def OpenKey(self, hive, path, reserved, access) -> _FakeKey:
        if path not in self.keys:
            raise FileNotFoundError(path)
        return _FakeKey(path)

    def QueryValueEx(self, key: _FakeKey, value_name: str):
        values = self.keys.get(key.path)
        if values is None or value_name not in values:
            raise FileNotFoundError(value_name)
        return values[value_name], self.REG_SZ

    def CreateKeyEx(self, hive, path, reserved, access) -> _FakeKey:
        self.keys.setdefault(path, {})
        return _FakeKey(path)

    def SetValueEx(self, key: _FakeKey, value_name: str, reserved, value_type, value: str) -> None:
        self.keys.setdefault(key.path, {})[value_name] = value

    def DeleteValue(self, key: _FakeKey, value_name: str) -> None:
        values = self.keys.get(key.path)
        if values is None or value_name not in values:
            raise FileNotFoundError(value_name)
        del values[value_name]


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    payload: dict | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        hdrs = dict(headers or {})
        if body is not None:
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {str(k).lower(): str(v) for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


class TestV281Autostart(unittest.TestCase):
    def test_autostart_command_builder_and_mocked_registry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "Comp Master Root"
            root.mkdir()
            py_dir = tmp / "Python Dir"
            py_dir.mkdir()
            py_exe = py_dir / "python.exe"
            py_exe.write_text("", encoding="utf-8")
            pyw_exe = py_dir / "pythonw.exe"
            pyw_exe.write_text("", encoding="utf-8")
            self.assertEqual(autostart.resolve_pythonw_executable(str(py_exe)), str(pyw_exe))

            fallback_dir = tmp / "No pythonw"
            fallback_dir.mkdir()
            fallback_py = fallback_dir / "python.exe"
            fallback_py.write_text("", encoding="utf-8")
            self.assertEqual(autostart.resolve_pythonw_executable(str(fallback_py)), str(fallback_py))

            state_dir = tmp / "state dir"
            main_script = root / "cm_mcp" / "__main__.py"
            cmd = autostart.build_autostart_command(
                root_dir=root,
                port=38452,
                state_dir=state_dir,
                no_tray=True,
                py_exe=str(py_exe),
            )
            self.assertTrue(cmd.startswith(f'"{pyw_exe}" '), cmd)
            self.assertIn(f'"{main_script}"', cmd)
            self.assertIn(" control-center --port 38452 ", cmd)
            self.assertIn(f'--state-dir "{state_dir}"', cmd)
            self.assertTrue(cmd.endswith("--no-tray"), cmd)

            basic_cmd = autostart.build_autostart_command(root_dir=root, port=40001, py_exe=str(py_exe))
            self.assertIn("--port 40001", basic_cmd)
            self.assertNotIn("--no-tray", basic_cmd)
            self.assertNotIn("--state-dir", basic_cmd)

            fake_reg = _FakeWinreg()
            reg_path = r"Software\CompMasterTestRun"
            value_name = "CompMasterControlCenterTest"
            with mock.patch.object(autostart, "os", SimpleNamespace(name="nt")), mock.patch.object(
                autostart, "winreg", fake_reg
            ):
                status = autostart.get_autostart_status(
                    root, reg_key_path=reg_path, value_name=value_name
                )
                self.assertIs(status["ok"], True)
                self.assertIs(status["supported"], True)
                self.assertIs(status["enabled"], False)
                self.assertIsNone(status["command"])
                self.assertIn(str(main_script), status["expectedCommand"])
                self.assertEqual(status["registryPath"], f"HKCU\\{reg_path}")

                enabled = autostart.set_autostart(
                    True,
                    root,
                    port=38452,
                    state_dir=state_dir,
                    no_tray=True,
                    reg_key_path=reg_path,
                    value_name=value_name,
                )
                self.assertIs(enabled["ok"], True)
                self.assertEqual(enabled["status"], "AUTOSTART_ENABLED")
                self.assertIs(enabled["enabled"], True)
                self.assertEqual(enabled["command"], enabled["expectedCommand"])
                self.assertIn(f'"{main_script}"', enabled["command"])
                self.assertEqual(fake_reg.keys[reg_path][value_name], enabled["command"])

                status_enabled = autostart.get_autostart_status(
                    root, reg_key_path=reg_path, value_name=value_name
                )
                self.assertIs(status_enabled["enabled"], True)
                self.assertEqual(status_enabled["command"], enabled["command"])

                disabled = autostart.set_autostart(
                    False,
                    root,
                    port=38452,
                    reg_key_path=reg_path,
                    value_name=value_name,
                )
                self.assertIs(disabled["ok"], True)
                self.assertEqual(disabled["status"], "AUTOSTART_DISABLED")
                self.assertIs(disabled["enabled"], False)
                self.assertIsNone(disabled["command"])
                self.assertNotIn(value_name, fake_reg.keys.get(reg_path, {}))

                status_disabled = autostart.get_autostart_status(
                    root, reg_key_path=reg_path, value_name=value_name
                )
                self.assertIs(status_disabled["enabled"], False)
                self.assertIsNone(status_disabled["command"])

    def test_main_entrypoint_runs_from_other_cwd(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "cm_mcp" / "__main__.py"), "--version"],
            cwd=tempfile.gettempdir(),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
        self.assertIn("3.2.0", proc.stdout or "")


class TestV281ControlCenterAPIs(unittest.TestCase):
    def test_control_center_v281_system_settings_policy_and_export_apis(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sd = tmp / "state"
            sd.mkdir()
            missing_sys = tmp / "missing_system_profile.json"
            fake_autostart_status = {
                "ok": True,
                "supported": True,
                "enabled": False,
                "command": None,
                "expectedCommand": '"pythonw.exe" "cm_mcp/__main__.py" control-center --port 38452',
                "valueName": "CompMasterControlCenter",
                "registryPath": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            }
            fake_doctor_raw = {
                "ok": True,
                "binaries": {"cmEngineExists": True, "cmGuardExists": True},
                "daemonRunning": False,
                "killSwitchActive": False,
                "chromeNativeHost": {
                    "supported": True,
                    "registered": False,
                    "manifestExists": False,
                },
                "groundingVlm": {
                    "configured": False,
                    "model": "",
                    "endpointHost": "",
                    "loopbackOnly": True,
                    "allowRemote": False,
                },
                "clients": {},
            }

            def _fake_set_autostart(enabled, root_dir, port=38452, **kwargs):
                return {
                    "ok": True,
                    "status": "AUTOSTART_ENABLED" if enabled else "AUTOSTART_DISABLED",
                    "supported": True,
                    "enabled": bool(enabled),
                    "command": "mocked-autostart-command" if enabled else None,
                    "valueName": "CompMasterControlCenter",
                    "registryPath": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "port": port,
                }

            mock_set_autostart = mock.MagicMock(side_effect=_fake_set_autostart)
            httpd, meta = control_center.create_control_center_server(sd, port=0)
            port = int(meta["port"])
            url = meta["url"]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                with mock.patch.object(
                    control_center, "get_autostart_status", return_value=fake_autostart_status
                ), mock.patch.object(
                    control_center, "run_doctor", return_value=fake_doctor_raw
                ), mock.patch.object(
                    control_center, "set_autostart", mock_set_autostart
                ), mock.patch.object(
                    control_center, "get_system_profile_path", return_value=missing_sys
                ), mock.patch.object(
                    policy_profile_mod, "get_system_profile_path", return_value=missing_sys
                ), mock.patch.dict(
                    os.environ,
                    {"CM_DEFAULT_APP_ACCESS": "", "CM_INPUT_GAP_ENABLED": ""},
                    clear=False,
                ):
                    # Unauthenticated protected GETs are rejected.
                    for protected_path in (
                        "/api/system",
                        "/api/settings/autostart",
                        "/api/audit/export",
                    ):
                        code, _hdrs, _raw = _http_request(port, "GET", protected_path)
                        self.assertEqual(code, 401, protected_path)

                    # One-time /auth bootstrap redirects safely and sets HttpOnly SameSite=Strict cookie.
                    token0 = str(meta["bootstrapToken"])
                    code, hdrs, _raw = _http_request(
                        port, "GET", f"/auth?token={token0}&next=settings"
                    )
                    self.assertEqual(code, 302)
                    self.assertEqual(hdrs.get("location"), "/#settings")
                    set_cookie = hdrs.get("set-cookie", "")
                    self.assertIn("cm_cc_session=", set_cookie)
                    self.assertIn("HttpOnly", set_cookie)
                    self.assertIn("SameSite=Strict", set_cookie)
                    session_cookie = set_cookie.split(";", 1)[0]

                    info_after_first = json.loads(
                        (sd / "control_center.json").read_text(encoding="utf-8-sig")
                    )
                    token1 = str(info_after_first["bootstrapToken"])
                    self.assertNotEqual(token1, token0)
                    code, hdrs, _raw = _http_request(
                        port, "GET", f"/auth?token={token1}&next=activity"
                    )
                    self.assertEqual(code, 302)
                    self.assertEqual(hdrs.get("location"), "/#activity")

                    token2 = str(
                        json.loads(
                            (sd / "control_center.json").read_text(encoding="utf-8-sig")
                        )["bootstrapToken"]
                    )
                    self.assertNotEqual(token2, token1)
                    code, hdrs, _raw = _http_request(
                        port, "GET", f"/auth?token={token2}&next=https://evil.example"
                    )
                    self.assertEqual(code, 302)
                    self.assertEqual(hdrs.get("location"), "/")

                    cookie_headers = {"Cookie": session_cookie}
                    csrf_headers = {
                        "Cookie": session_cookie,
                        "X-CM-CSRF": str(meta["csrfToken"]),
                        "Origin": url,
                    }

                    # Authenticated GET /api/system diagnostics snapshot.
                    code, _hdrs, raw = _http_request(
                        port, "GET", "/api/system", headers=cookie_headers
                    )
                    self.assertEqual(code, 200)
                    system_payload = json.loads(raw.decode("utf-8"))
                    for key in ("autostart", "doctor", "wormStatus", "systemLocked"):
                        self.assertIn(key, system_payload)
                    self.assertEqual(system_payload["autostart"], fake_autostart_status)
                    self.assertIs(system_payload["doctor"].get("ok"), True)
                    self.assertIs(system_payload["systemLocked"], False)
                    system_text = raw.decode("utf-8")
                    self.assertNotIn(str(meta["csrfToken"]), system_text)
                    self.assertNotIn(str(meta["bootstrapToken"]), system_text)
                    self.assertNotIn(token0, system_text)
                    self.assertNotIn("csrfToken", system_text)

                    # Mocked POST /api/settings/autostart requires CSRF and never touches real registry.
                    code, _hdrs, _raw = _http_request(
                        port,
                        "POST",
                        "/api/settings/autostart",
                        headers={"Cookie": session_cookie, "Origin": url},
                        payload={"enabled": True},
                    )
                    self.assertEqual(code, 403)
                    self.assertEqual(mock_set_autostart.call_count, 0)

                    code, _hdrs, raw = _http_request(
                        port,
                        "POST",
                        "/api/settings/autostart",
                        headers=csrf_headers,
                        payload={"enabled": True},
                    )
                    self.assertEqual(code, 200)
                    autostart_res = json.loads(raw.decode("utf-8"))
                    self.assertIs(autostart_res["ok"], True)
                    self.assertEqual(autostart_res["status"], "AUTOSTART_ENABLED")
                    self.assertIs(autostart_res["enabled"], True)
                    self.assertEqual(mock_set_autostart.call_count, 1)
                    self.assertIs(mock_set_autostart.call_args.args[0], True)

                    # Seed existing appRules, then POST input-gap: values clamp and appRules are preserved.
                    seeded_profile = {
                        "mode": "strict",
                        "inputGap": {
                            "enabled": False,
                            "activateQuietMs": 200,
                            "activateMaxWaitMs": 500,
                            "inputQuietMs": 200,
                            "inputMaxWaitMs": 500,
                        },
                        "appRules": {
                            "defaultAppAccess": "prompt",
                            "allowPersistentApproval": True,
                            "allowUnsignedPersistent": False,
                            "requireInteractiveConsent": False,
                            "rules": [
                                {
                                    "id": "seed-rule",
                                    "match": {"exe": "notepad.exe"},
                                    "access": "allow",
                                    "launch": None,
                                }
                            ],
                        },
                    }
                    (sd / "policy_profile.json").write_text(
                        json.dumps(seeded_profile, indent=2), encoding="utf-8"
                    )
                    code, _hdrs, raw = _http_request(
                        port,
                        "POST",
                        "/api/policy/input-gap",
                        headers=csrf_headers,
                        payload={
                            "enabled": True,
                            "activateQuietMs": 5,
                            "activateMaxWaitMs": 999999,
                            "inputQuietMs": 99999,
                            "inputMaxWaitMs": 1,
                        },
                    )
                    self.assertEqual(code, 200)
                    ig_res = json.loads(raw.decode("utf-8"))
                    self.assertIs(ig_res["ok"], True)
                    self.assertEqual(ig_res["status"], "INPUT_GAP_UPDATED")
                    prof_ig = ig_res["policyProfile"]
                    self.assertEqual(
                        prof_ig["inputGap"],
                        {
                            "enabled": True,
                            "activateQuietMs": 50,
                            "activateMaxWaitMs": 15000,
                            "inputQuietMs": 10000,
                            "inputMaxWaitMs": 50,
                        },
                    )
                    self.assertEqual(prof_ig["appRules"]["defaultAppAccess"], "prompt")
                    self.assertEqual(
                        [r["id"] for r in prof_ig["appRules"]["rules"]], ["seed-rule"]
                    )

                    # POST app-rules saves prompt + deny rule and preserves inputGap.
                    code, _hdrs, raw = _http_request(
                        port,
                        "POST",
                        "/api/policy/app-rules",
                        headers=csrf_headers,
                        payload={
                            "defaultAppAccess": "prompt",
                            "rules": [
                                {
                                    "id": "block-cmd",
                                    "match": {"exe": "cmd.exe"},
                                    "access": "deny",
                                    "launch": False,
                                }
                            ],
                        },
                    )
                    self.assertEqual(code, 200)
                    ar_res = json.loads(raw.decode("utf-8"))
                    self.assertIs(ar_res["ok"], True)
                    self.assertEqual(ar_res["status"], "APP_RULES_UPDATED")
                    prof_ar = ar_res["policyProfile"]
                    self.assertEqual(prof_ar["appRules"]["defaultAppAccess"], "prompt")
                    self.assertEqual(len(prof_ar["appRules"]["rules"]), 1)
                    rule = prof_ar["appRules"]["rules"][0]
                    self.assertEqual(rule["id"], "block-cmd")
                    self.assertEqual(rule["match"]["exe"], "cmd.exe")
                    self.assertEqual(rule["access"], "deny")
                    self.assertIs(rule["launch"], False)
                    self.assertEqual(
                        prof_ar["inputGap"],
                        {
                            "enabled": True,
                            "activateQuietMs": 50,
                            "activateMaxWaitMs": 15000,
                            "inputQuietMs": 10000,
                            "inputMaxWaitMs": 50,
                        },
                    )

                    # ProgramData system profile lock returns 409 for both policy edit endpoints.
                    sys_profile = tmp / "programdata_profile.json"
                    sys_profile.write_text('{"mode": "strict"}', encoding="utf-8")
                    with mock.patch.object(
                        policy_profile_mod,
                        "get_system_profile_path",
                        return_value=sys_profile,
                    ), mock.patch.object(
                        control_center,
                        "get_system_profile_path",
                        return_value=sys_profile,
                    ):
                        code, _hdrs, raw = _http_request(
                            port,
                            "POST",
                            "/api/policy/input-gap",
                            headers=csrf_headers,
                            payload={"enabled": False},
                        )
                        self.assertEqual(code, 409)
                        self.assertEqual(
                            json.loads(raw.decode("utf-8"))["status"], "SYSTEM_PROFILE_LOCKED"
                        )
                        code, _hdrs, raw = _http_request(
                            port,
                            "POST",
                            "/api/policy/app-rules",
                            headers=csrf_headers,
                            payload={"defaultAppAccess": "deny", "rules": []},
                        )
                        self.assertEqual(code, 409)
                        self.assertEqual(
                            json.loads(raw.decode("utf-8"))["status"], "SYSTEM_PROFILE_LOCKED"
                        )

                    # Authenticated audit export is an attachment JSON containing WORM rows.
                    WormAuditLog(sd).append(
                        "L2", "policy", "chrome", "click", "DENIED", {"reason": "strict"}
                    )
                    code, hdrs, raw = _http_request(
                        port, "GET", "/api/audit/export", headers=cookie_headers
                    )
                    self.assertEqual(code, 200)
                    self.assertTrue(
                        hdrs.get("content-disposition", "").startswith("attachment")
                    )
                    export_payload = json.loads(raw.decode("utf-8"))
                    self.assertIs(export_payload["ok"], True)
                    self.assertIsInstance(export_payload["audit"], list)
                    self.assertTrue(
                        any(str(r.get("status")) == "DENIED" for r in export_payload["audit"])
                    )
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(timeout=3)


class TestV281MinimalistHTML(unittest.TestCase):
    def test_control_center_minimalist_html_and_polite_naming(self) -> None:
        auth_html = control_center._render_control_center_html("csrf-tok")
        locked_html = control_center._render_locked_control_center_html()

        # Locked landing page carries no CSRF/session token and uses polite CompMaster title.
        self.assertNotIn("csrf-tok", locked_html)
        self.assertIn("CompMaster", locked_html)
        self.assertIn("<title>CompMaster", locked_html)
        self.assertIn("Local Control Center", locked_html)
        self.assertNotIn("Local-First Computer Use", locked_html)
        for lang in ("en", "vi", "zh"):
            self.assertIn(f'data-locked-lang="{lang}"', locked_html)
        self.assertIn("cm_cc_theme", locked_html)
        self.assertIn("cm_cc_lang", locked_html)

        # Authenticated HTML keeps the CSRF token and defaults to English UI.
        self.assertIn("csrf-tok", auth_html)
        self.assertNotIn("Local-First Computer Use", auth_html)
        self.assertNotIn("CHẾ ĐỘ TURBO", auth_html)
        self.assertIn("Local Control Center", auth_html)

        for label in (
            "Overview",
            "Activity & Audit",
            "App Permissions",
            "Automations",
            "System Settings",
        ):
            self.assertIn(label, auth_html)
        for mode_label in ("Standard", "Fast", "Extended"):
            self.assertIn(mode_label, auth_html)
        self.assertIn("Emergency Pause", auth_html)
        self.assertIn("Fast mode enabled", auth_html)
        self.assertEqual(len(control_center.ALL_CLIENT_NAMES), 16)

        # Dual dark/light theme hook and persisted language setting.
        self.assertIn("data-theme", auth_html)
        self.assertIn("cm_cc_theme", auth_html)
        self.assertIn("cm_cc_lang", auth_html)
        self.assertIn('data-theme="dark"', auth_html)
        self.assertIn('data-theme="light"', auth_html)

        # Zero emojis, zero inline event handlers, and zero "Aura" in visible markup.
        emoji_re = re.compile(r"[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF]")
        self.assertEqual(emoji_re.findall(auth_html), [])
        for attr in ("onclick=", "oninput=", "onchange=", "onsubmit="):
            self.assertNotIn(attr, auth_html)
        self.assertNotIn("Aura", auth_html)
        self.assertNotIn("aura", auth_html)
        self.assertNotIn("Aura", locked_html)

    def test_serve_control_center_survives_pythonw_none_stderr(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cm_pythonw_stderr_") as tmp:
            sd = Path(tmp)
            fake_httpd = mock.MagicMock()
            fake_httpd.serve_forever.side_effect = KeyboardInterrupt()
            fake_meta = {"url": "http://127.0.0.1:0", "port": 0, "pid": os.getpid()}
            with mock.patch.object(
                control_center,
                "create_control_center_server",
                return_value=(fake_httpd, fake_meta),
            ), mock.patch.object(sys, "stderr", None):
                rc = control_center.serve_control_center(sd, port=0, start_tray=False)
            self.assertEqual(rc, 0)
            fake_httpd.serve_forever.assert_called_once()
            fake_httpd.server_close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
