"""Suite #20 (v3.0.0): multi-language Control Center, 16 MCP harnesses, and opt-in safe self-updater.

CI-safe: all HTTP is localhost-only and mocked, GitHub network calls are never made,
and every client config write uses a temporary directory.
"""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
import zipfile
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
CLI_DIR = ROOT / "cm_mcp" / "_cli"
for _p in (str(ROOT),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cm_mcp._cli.audit_worm import WormAuditLog  # noqa: E402
from cm_mcp import __version__ as CM_VERSION  # noqa: E402
from cm_mcp import control_center, ed25519, lifecycle, paths, setup_clients, skill_sync, updater  # noqa: E402
from cm_mcp.protocol import McpServer, build_default_registry  # noqa: E402
from cm_mcp._cli import policy_profile as pp  # noqa: E402

EMOJI_RE = re.compile(r"[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF]")
NEW_HARNESSES = (
    "opencode",
    "dsh",
    "hermes",
    "gemini-cli",
    "cline",
    "roo-code",
    "goose",
    "zed",
    "kiro",
)


def _json(raw: bytes) -> dict:
    parsed = json.loads(raw.decode("utf-8"))
    assert isinstance(parsed, dict)
    return parsed


class _ControlCenterHarness:
    """Isolated localhost Control Center server on a TemporaryDirectory."""

    def __enter__(self) -> "_ControlCenterHarness":
        self._tmp = tempfile.TemporaryDirectory()
        self.sd = Path(self._tmp.name) / "state"
        self.sd.mkdir(parents=True, exist_ok=True)
        self.httpd, self.meta = control_center.create_control_center_server(self.sd, port=0)
        self.port = int(self.httpd.server_address[1])
        self.url = str(self.meta["url"])
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        # Bootstrap a valid HttpOnly session cookie (one-time token).
        code, headers, _raw = self.request(
            "GET", f"/auth?token={self.meta['bootstrapToken']}&next=settings"
        )
        if code != 302:
            raise AssertionError(f"bootstrap auth failed: {code} {headers}")
        set_cookie = headers.get("set-cookie", "")
        self.cookie = set_cookie.split(";", 1)[0]
        if not self.cookie.startswith("cm_cc_session="):
            raise AssertionError(f"missing session cookie: {set_cookie!r}")
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        try:
            self.httpd.shutdown()
        finally:
            self.httpd.server_close()
            self.thread.join(timeout=5)
            self._tmp.cleanup()
        return False

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        payload: dict | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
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

    def session_headers(self, *, csrf: bool = True) -> dict[str, str]:
        out = {"Cookie": self.cookie, "Origin": self.url}
        if csrf:
            out["X-CM-CSRF"] = str(self.meta["csrfToken"])
        return out

    def tray_headers(self) -> dict[str, str]:
        return {"X-CM-TRAY-AUTH": str(self.meta["csrfToken"]), "Origin": self.url}


def _extract_rendered_i18n(html: str) -> dict:
    marker = "var I18N = "
    idx = html.index(marker) + len(marker)
    obj, _end = json.JSONDecoder().raw_decode(html[idx:])
    assert isinstance(obj, dict)
    return obj


class TestV300MultiLanguageUI(unittest.TestCase):
    def test_i18n_keys_are_parity_complete_non_empty_and_emoji_free(self) -> None:
        table = control_center._CC_I18N
        self.assertEqual(set(table.keys()), {"en", "vi", "zh"})
        self.assertEqual(tuple(control_center.SUPPORTED_LANGUAGES), ("en", "vi", "zh"))
        en_keys = set(table["en"].keys())
        self.assertEqual(en_keys, set(table["vi"].keys()))
        self.assertEqual(en_keys, set(table["zh"].keys()))
        for lang in ("en", "vi", "zh"):
            for key, value in table[lang].items():
                self.assertIsInstance(value, str, f"{lang}.{key} not str")
                self.assertTrue(value.strip(), f"{lang}.{key} is empty")
                self.assertEqual(EMOJI_RE.findall(value), [], f"emoji in {lang}.{key}: {value!r}")

        auth_html = control_center._render_control_center_html("csrf-sentinel-token")
        rendered = _extract_rendered_i18n(auth_html)
        self.assertEqual(set(rendered.keys()), {"en", "vi", "zh"})
        self.assertEqual(set(rendered["en"].keys()), set(rendered["vi"].keys()))
        self.assertEqual(set(rendered["en"].keys()), set(rendered["zh"].keys()))
        for lang in ("en", "vi", "zh"):
            self.assertTrue(all(str(v).strip() for v in rendered[lang].values()), lang)
        self.assertIn("csrf-sentinel-token", auth_html)
        self.assertEqual(EMOJI_RE.findall(auth_html), [])
        for attr in ("onclick=", "oninput=", "onchange=", "onsubmit="):
            self.assertNotIn(attr, auth_html)
        self.assertIn("Local Control Center", auth_html)
        self.assertIn("cm_cc_theme", auth_html)
        self.assertIn("cm_cc_lang", auth_html)

    def test_locked_page_supports_three_languages_and_has_no_csrf_or_session_token(self) -> None:
        for lang in ("en", "vi", "zh"):
            html = control_center._render_locked_control_center_html(lang)
            self.assertIn("CompMaster", html)
            self.assertIn(f'var SERVER_LANG = "{lang}";', html)
            for other in ("en", "vi", "zh"):
                self.assertIn(f'data-locked-lang="{other}"', html)
            self.assertIn("LOCKED_I18N", html)
            self.assertIn(control_center._LOCKED_I18N[lang]["step1"], html)
            self.assertIn(control_center._LOCKED_I18N[lang]["hint"], html)
            for forbidden in (
                "__CM_CSRF__",
                "csrfToken",
                "bootstrapToken",
                "cm_cc_session",
                "X-CM-CSRF",
                "window.__CM_CSRF__",
            ):
                self.assertNotIn(forbidden, html, f"{forbidden} leaked in locked page ({lang})")
            self.assertEqual(EMOJI_RE.findall(html), [])
            for attr in ("onclick=", "oninput=", "onchange=", "onsubmit="):
                self.assertNotIn(attr, html)
        # Default English locked page renders English copy.
        default_html = control_center._render_locked_control_center_html()
        self.assertIn("Local Control Center", default_html)
        self.assertIn("Open a session from the system tray", default_html)

    def test_ui_settings_http_api_validation_persistence_and_state_reflection(self) -> None:
        with _ControlCenterHarness() as h:
            # Unauthenticated GET and POST are rejected with 401.
            code, _hdrs, _raw = h.request("GET", "/api/settings/ui")
            self.assertEqual(code, 401)
            code, _hdrs, _raw = h.request(
                "POST", "/api/settings/ui", payload={"language": "en"}
            )
            self.assertEqual(code, 401)

            # Authenticated session missing CSRF is rejected with 403.
            code, _hdrs, _raw = h.request(
                "POST",
                "/api/settings/ui",
                headers=h.session_headers(csrf=False),
                payload={"language": "en"},
            )
            self.assertEqual(code, 403)

            # Invalid language is rejected with 400 INVALID_LANGUAGE.
            code, _hdrs, raw = h.request(
                "POST",
                "/api/settings/ui",
                headers=h.session_headers(),
                payload={"language": "fr"},
            )
            self.assertEqual(code, 400)
            err = _json(raw)
            self.assertEqual(err.get("error"), "INVALID_LANGUAGE")
            self.assertEqual(err.get("status"), "INVALID_LANGUAGE")
            self.assertFalse((h.sd / "ui_settings.json").exists())

            # Valid languages persist atomically and reflect in /api/state and GET /api/settings/ui.
            for lang in ("en", "vi", "zh"):
                code, _hdrs, raw = h.request(
                    "POST",
                    "/api/settings/ui",
                    headers=h.session_headers(),
                    payload={"language": lang},
                )
                self.assertEqual(code, 200, raw)
                res = _json(raw)
                self.assertIs(res["ok"], True)
                self.assertEqual(res["language"], lang)
                self.assertEqual(res["supportedLanguages"], ["en", "vi", "zh"])
                self.assertIs(res["autoCheckUpdates"], False)
                self.assertIs(res["autoApplyUpdates"], False)

                settings_path = h.sd / "ui_settings.json"
                self.assertTrue(settings_path.exists())
                on_disk = json.loads(settings_path.read_text(encoding="utf-8"))
                self.assertEqual(on_disk["language"], lang)
                self.assertIs(on_disk["autoCheckUpdates"], False)
                self.assertIs(on_disk["autoApplyUpdates"], False)
                self.assertEqual(list(h.sd.glob("ui_settings.json.*.tmp")), [])

                code, _hdrs, raw = h.request(
                    "GET", "/api/settings/ui", headers=h.session_headers()
                )
                self.assertEqual(code, 200)
                self.assertEqual(_json(raw)["language"], lang)

                code, _hdrs, raw = h.request(
                    "GET", "/api/state", headers=h.session_headers()
                )
                self.assertEqual(code, 200)
                state = _json(raw)
                self.assertEqual(state["uiSettings"]["language"], lang)
                self.assertEqual(state["uiSettings"]["supportedLanguages"], ["en", "vi", "zh"])

            # Still writable even when a ProgramData system profile lock is active.
            sys_profile = h.sd.parent / "programdata_profile.json"
            sys_profile.write_text('{"mode": "strict"}', encoding="utf-8")
            with (
                mock.patch.object(control_center, "has_system_profile", return_value=True),
                mock.patch.object(
                    control_center, "get_system_profile_path", return_value=sys_profile
                ),
                mock.patch.object(pp, "get_system_profile_path", return_value=sys_profile),
            ):
                code, _hdrs, raw = h.request(
                    "POST",
                    "/api/settings/ui",
                    headers=h.tray_headers(),
                    payload={"language": "vi"},
                )
                self.assertEqual(code, 200, raw)
                self.assertEqual(_json(raw)["language"], "vi")
                self.assertEqual(
                    json.loads((h.sd / "ui_settings.json").read_text(encoding="utf-8"))["language"],
                    "vi",
                )
                code, _hdrs, raw = h.request(
                    "GET", "/api/state", headers=h.tray_headers()
                )
                self.assertEqual(code, 200)
                state = _json(raw)
                self.assertEqual(state["uiSettings"]["language"], "vi")
                self.assertIs(state["appConsentSummary"]["systemLocked"], True)

    def test_write_ui_settings_uses_atomic_replace(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            with mock.patch.object(
                control_center.os, "replace", wraps=os.replace
            ) as replace_mock:
                saved = control_center.write_ui_settings(sd, language="zh")
            self.assertEqual(saved["language"], "zh")
            replace_mock.assert_called_once()
            _src, target = replace_mock.call_args.args
            self.assertEqual(Path(target), sd / "ui_settings.json")
            self.assertEqual(list(sd.glob("*.tmp")), [])


class TestV300McpHarnesses(unittest.TestCase):
    def test_sixteen_clients_and_doctor_contract(self) -> None:
        self.assertEqual(len(setup_clients.ALL_CLIENT_NAMES), 16)
        self.assertEqual(set(setup_clients.ALL_CLIENT_NAMES), set(setup_clients.CLIENT_DISPLAY_META.keys()))
        for name in NEW_HARNESSES:
            self.assertIn(name, setup_clients.ALL_CLIENT_NAMES)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            state_dir = tmp / "state"
            state_dir.mkdir()
            base = tmp / "configs"
            base.mkdir()
            overrides = {
                name: base / name / "config.json" for name in setup_clients.ALL_CLIENT_NAMES
            }
            with mock.patch.dict(
                os.environ, {"CM_STATE_DIR": str(state_dir)}, clear=False
            ):
                doc = setup_clients.run_doctor(root_dir=ROOT, config_overrides=overrides)
            self.assertEqual(CM_VERSION, "3.2.0")
            self.assertEqual(doc["version"], "3.2.0")
            clients = doc["clients"]
            self.assertEqual(len(clients), 16)
            self.assertEqual(set(clients.keys()), set(setup_clients.ALL_CLIENT_NAMES))
            for name, info in clients.items():
                for field in ("displayName", "format", "category", "detected", "configured"):
                    self.assertIn(field, info, f"{name} missing {field}")
                self.assertEqual(
                    info["displayName"], setup_clients.CLIENT_DISPLAY_META[name]["displayName"]
                )
                self.assertIsInstance(info["detected"], bool)
                self.assertIsInstance(info["configured"], bool)
                self.assertTrue(str(info["displayName"]).strip())
                self.assertTrue(str(info["format"]).strip())
                self.assertTrue(str(info["category"]).strip())

    def test_new_harnesses_install_and_uninstall_preserve_existing_content(self) -> None:
        cases = {
            "opencode": {
                "file": "opencode.jsonc",
                "keep": "keep-opencode",
                "pre": (
                    "{\n"
                    "  // opencode comment\n"
                    '  "theme": "dark",\n'
                    '  "mcp": {\n'
                    '    "servers": {\n'
                    '      "keep-opencode": { "type": "local", "command": ["node", "keep.js"], },\n'
                    "    },\n"
                    "  },\n"
                    "}\n"
                ),
            },
            "zed": {
                "file": "settings.json",
                "keep": "keep-zed",
                "pre": (
                    "{\n"
                    "  // zed comment\n"
                    '  "theme": "One Dark",\n'
                    '  "context_servers": {\n'
                    '    "keep-zed": { "source": "custom", "command": { "path": "node", "args": ["x.js"] } },\n'
                    "  },\n"
                    "}\n"
                ),
            },
            "kiro": {
                "file": "mcp.json",
                "keep": "keep-kiro",
                "pre": (
                    "{\n"
                    "  // kiro comment\n"
                    '  "mcpServers": {\n'
                    '    "keep-kiro": { "command": "node", "args": ["kiro.js"], },\n'
                    "  },\n"
                    "}\n"
                ),
            },
            "gemini-cli": {
                "file": "settings.json",
                "keep": "keep-gemini",
                "pre": json.dumps(
                    {
                        "theme": "dark",
                        "mcpServers": {"keep-gemini": {"command": "node", "args": ["g.js"]}},
                    },
                    indent=2,
                ),
            },
            "cline": {
                "file": "cline_mcp_settings.json",
                "keep": "keep-cline",
                "pre": json.dumps(
                    {"mcpServers": {"keep-cline": {"command": "node", "args": ["c.js"]}}},
                    indent=2,
                ),
            },
            "roo-code": {
                "file": "mcp_settings.json",
                "keep": "keep-roo",
                "pre": json.dumps(
                    {"mcpServers": {"keep-roo": {"command": "node", "args": ["r.js"]}}},
                    indent=2,
                ),
            },
            "dsh": {
                "file": "cordis.patch.yml",
                "keep": "custom-dsh",
                "pre": (
                    "# existing dsh config\n"
                    "plugins:\n"
                    "  - id: custom-dsh\n"
                    "    config: !!js/function 'function() { return \"keep\"; }'\n"
                ),
                "extra_keep": "!!js/function",
            },
            "hermes": {
                "file": "config.yaml",
                "keep": "keep-hermes",
                "pre": (
                    "# hermes user comment\n"
                    "model: keep-model\n"
                    "mcp_servers:\n"
                    "  keep-hermes:\n"
                    '    command: "node"\n'
                    "    args:\n"
                    '      - "hermes.js"\n'
                    "other_section:\n"
                    "  enabled: true\n"
                ),
                "extra_keep": "# hermes user comment",
            },
            "goose": {
                "file": "config.yaml",
                "keep": "keep-goose",
                "pre": (
                    "# goose user comment\n"
                    "extensions:\n"
                    "  keep-goose:\n"
                    '    name: "Keep Goose"\n'
                    '    type: "stdio"\n'
                    '    cmd: "node"\n'
                    "    enabled: true\n"
                    "other_section:\n"
                    "  enabled: true\n"
                ),
                "extra_keep": "# goose user comment",
            },
        }
        self.assertEqual(set(cases.keys()), set(NEW_HARNESSES))

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for name in NEW_HARNESSES:
                with self.subTest(client=name):
                    spec = cases[name]
                    base = tmp / name
                    base.mkdir(parents=True, exist_ok=True)
                    cfg = base / spec["file"]
                    cfg.write_text(spec["pre"], encoding="utf-8")
                    overrides = {name: cfg}

                    before = cfg.read_text(encoding="utf-8")
                    inst = setup_clients.install_clients(
                        clients=[name], config_overrides=overrides
                    )
                    self.assertIs(inst.get("ok"), True, inst)
                    info = inst["clients"][name]
                    self.assertEqual(info["status"], "INSTALLED")
                    self.assertTrue(
                        setup_clients.is_client_configured(name, cfg),
                        f"{name} not detected as configured after install:\n{cfg.read_text(encoding='utf-8')}",
                    )
                    backup_path = info.get("backupPath")
                    self.assertTrue(backup_path, f"{name} install did not report backupPath")
                    self.assertTrue(Path(backup_path).exists(), f"{name} backup missing")
                    backups = list(base.glob(cfg.name + ".bak.*"))
                    self.assertTrue(backups, f"{name} no .bak.* created")
                    self.assertEqual(Path(backups[0]).read_text(encoding="utf-8"), before)
                    installed_text = cfg.read_text(encoding="utf-8")
                    self.assertIn(spec["keep"], installed_text)
                    if spec.get("extra_keep"):
                        self.assertIn(spec["extra_keep"], installed_text)
                    self.assertIn("compmaster", installed_text.lower())

                    uninst = setup_clients.uninstall_clients(
                        clients=[name], config_overrides=overrides
                    )
                    self.assertIs(uninst.get("ok"), True, uninst)
                    self.assertFalse(
                        setup_clients.is_client_configured(name, cfg),
                        f"{name} still configured after uninstall:\n{cfg.read_text(encoding='utf-8')}",
                    )
                    after_text = cfg.read_text(encoding="utf-8")
                    self.assertIn(spec["keep"], after_text)
                    if spec.get("extra_keep"):
                        self.assertIn(spec["extra_keep"], after_text)

    def test_http_clients_install_uninstall_auth_validation_and_worm_audit(self) -> None:
        with _ControlCenterHarness() as h:
            # Unauthenticated POST -> 401; authenticated but missing CSRF -> 403.
            for endpoint in ("/api/clients/install", "/api/clients/uninstall"):
                code, _hdrs, _raw = h.request(
                    "POST", endpoint, payload={"client": "opencode"}
                )
                self.assertEqual(code, 401, endpoint)
                code, _hdrs, _raw = h.request(
                    "POST",
                    endpoint,
                    headers=h.session_headers(csrf=False),
                    payload={"client": "opencode"},
                )
                self.assertEqual(code, 403, endpoint)

            with (
                mock.patch.object(
                    control_center,
                    "install_clients",
                    return_value={"ok": True, "clients": {"opencode": {"status": "INSTALLED"}}},
                ) as install_mock,
                mock.patch.object(
                    control_center,
                    "uninstall_clients",
                    return_value={"ok": True, "clients": {"opencode": {"status": "REMOVED"}}},
                ) as uninstall_mock,
                mock.patch.object(
                    control_center,
                    "run_doctor",
                    return_value={"ok": True, "binaries": {}, "clients": {}},
                ),
            ):
                # Unknown client rejected before touching installers.
                for endpoint in ("/api/clients/install", "/api/clients/uninstall"):
                    code, _hdrs, raw = h.request(
                        "POST",
                        endpoint,
                        headers=h.session_headers(),
                        payload={"client": "not-a-real-client"},
                    )
                    self.assertEqual(code, 400, raw)
                    err = _json(raw)
                    self.assertEqual(err.get("error"), "INVALID_CLIENT")
                    self.assertEqual(err.get("status"), "INVALID_CLIENT")
                    self.assertEqual(len(err.get("supportedClients") or []), 16)
                install_mock.assert_not_called()
                uninstall_mock.assert_not_called()

                code, _hdrs, raw = h.request(
                    "POST",
                    "/api/clients/install",
                    headers=h.session_headers(),
                    payload={"client": "opencode"},
                )
                self.assertEqual(code, 200, raw)
                inst = _json(raw)
                self.assertIs(inst["ok"], True)
                self.assertEqual(inst["status"], "INSTALLED")
                self.assertEqual(inst["client"], "opencode")
                install_mock.assert_called_once_with(["opencode"])

                code, _hdrs, raw = h.request(
                    "POST",
                    "/api/clients/uninstall",
                    headers=h.session_headers(),
                    payload={"client": "opencode"},
                )
                self.assertEqual(code, 200, raw)
                uninst = _json(raw)
                self.assertIs(uninst["ok"], True)
                self.assertEqual(uninst["status"], "UNINSTALLED")
                self.assertEqual(uninst["client"], "opencode")
                uninstall_mock.assert_called_once_with(["opencode"])

            rows = WormAuditLog(h.sd).list_recent(limit=100)
            inst_rows = [r for r in rows if r.get("action") == "install_mcp_client"]
            uninst_rows = [r for r in rows if r.get("action") == "uninstall_mcp_client"]
            self.assertEqual(len(inst_rows), 1, rows)
            self.assertEqual(inst_rows[0].get("target"), "opencode")
            self.assertEqual(inst_rows[0].get("status"), "INSTALLED")
            self.assertEqual(inst_rows[0].get("actor"), "control_center_ui")
            self.assertEqual(len(uninst_rows), 1, rows)
            self.assertEqual(uninst_rows[0].get("target"), "opencode")
            self.assertEqual(uninst_rows[0].get("status"), "REMOVED")
            self.assertEqual(uninst_rows[0].get("actor"), "control_center_ui")


class TestV301SkillAutoSyncAndIntegrity(unittest.TestCase):
    """v3.0.1: hash-verified skill auto-sync, shared ref-counting & NTFS integrity."""

    def test_install_sync_inspect_uninstall_lifecycle_and_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            # config_overrides without skill_overrides must stay isolated (never touch %USERPROFILE%).
            isolated = setup_clients.install_clients(
                ["dsh"],
                config_overrides={"dsh": tmp / "iso" / "cordis.patch.yml"},
                skill_overrides=None,
            )
            self.assertIs(isolated.get("ok"), True, isolated)
            iso_sync = isolated["clients"]["dsh"]["skillSync"]
            self.assertEqual(iso_sync["status"], "SKIPPED_ISOLATED")
            self.assertIs(iso_sync["supported"], False)

            cfg_overrides = {
                "dsh": tmp / "dsh" / "cordis.patch.yml",
                "claude-code": tmp / "claude" / ".claude.json",
            }
            skill_overrides = {
                "dsh": tmp / "skills" / "dsh",
                "claude-code": tmp / "skills" / "claude-code",
            }
            inst = setup_clients.install_clients(
                ["dsh", "claude-code"],
                config_overrides=cfg_overrides,
                skill_overrides=skill_overrides,
            )
            self.assertIs(inst.get("ok"), True, inst)
            for name in ("dsh", "claude-code"):
                with self.subTest(client=name):
                    info = inst["clients"][name]
                    self.assertEqual(info["status"], "INSTALLED")
                    self.assertEqual(info["skillSync"]["status"], "SYNCED")
                    sdir = skill_overrides[name]
                    skill_md = sdir / "SKILL.md"
                    self.assertTrue(skill_md.is_file())
                    text = skill_md.read_text(encoding="utf-8")
                    self.assertIn("mcp__compmaster__cm_*", text)
                    self.assertIn(str(ROOT / "cm.cmd"), text)
                    self.assertTrue((sdir / "references" / "cli-and-guardrails.md").is_file())
                    manifest = json.loads(
                        (sdir / ".compmaster-managed.json").read_text(encoding="utf-8")
                    )
                    self.assertEqual(manifest["managedBy"], "compmaster")
                    self.assertEqual(manifest["clients"], [name])
                    self.assertEqual(
                        skill_sync.inspect_client_skill(name, sdir, ROOT)["status"], "synced"
                    )

            uninst = setup_clients.uninstall_clients(
                ["dsh", "claude-code"],
                config_overrides=cfg_overrides,
                remove_skill=True,
                skill_overrides=skill_overrides,
            )
            self.assertIs(uninst.get("ok"), True, uninst)
            for name in ("dsh", "claude-code"):
                with self.subTest(uninstall=name):
                    self.assertEqual(
                        uninst["clients"][name]["skillSync"]["status"], "REMOVED"
                    )
                    sdir = skill_overrides[name]
                    self.assertFalse((sdir / "SKILL.md").exists())
                    self.assertFalse((sdir / "references" / "cli-and-guardrails.md").exists())
                    self.assertFalse((sdir / ".compmaster-managed.json").exists())

            # Unsupported harness has no native skill directory convention.
            unsupported = setup_clients.sync_skills(
                clients=["vscode"],
                config_overrides={"vscode": tmp / "vscode" / "mcp.json"},
                skill_overrides={"vscode": None},
            )
            vs = unsupported["clients"]["vscode"]
            self.assertEqual(vs["status"], "UNSUPPORTED")
            self.assertIs(vs["supported"], False)

    def test_user_modified_protection_backup_and_outdated_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sdir = Path(td) / "skill"
            first = skill_sync.sync_client_skill("claude-code", sdir, ROOT)
            self.assertEqual(first["status"], "SYNCED")
            skill_md = sdir / "SKILL.md"
            original = skill_md.read_text(encoding="utf-8")

            tampered = original + "\n<!-- user edit -->\n"
            skill_md.write_text(tampered, encoding="utf-8")
            self.assertEqual(
                skill_sync.inspect_client_skill("claude-code", sdir, ROOT)["status"],
                "custom_modified",
            )
            removal = skill_sync.remove_client_skill("claude-code", sdir)
            self.assertEqual(removal["status"], "SKIPPED_USER_MODIFIED")
            self.assertEqual(skill_md.read_text(encoding="utf-8"), tampered)
            self.assertTrue((sdir / ".compmaster-managed.json").is_file())

            resync = skill_sync.sync_client_skill("claude-code", sdir, ROOT)
            self.assertEqual(resync["status"], "SYNCED")
            backup_path = resync.get("backupPath")
            self.assertTrue(backup_path, resync)
            bak = Path(backup_path)
            self.assertTrue(bak.is_file())
            self.assertRegex(bak.name, r"^SKILL\.md\.bak\.\d{8}_\d{6}$")
            self.assertEqual(bak.read_text(encoding="utf-8"), tampered)
            self.assertEqual(skill_md.read_text(encoding="utf-8"), original)

            # Old managed version with matching content hash classifies as outdated.
            manifest_path = sdir / ".compmaster-managed.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["version"] = "3.0.0"
            manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            status = skill_sync.inspect_client_skill("claude-code", sdir, ROOT)
            self.assertEqual(status["status"], "outdated")
            self.assertEqual(status["installedVersion"], "3.0.0")

    def test_shared_agents_skill_reference_counting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            shared = tmp / ".agents" / "skills" / "computer-use"
            cfg_overrides = {
                "goose": tmp / "goose" / "config.yaml",
                "hermes": tmp / "hermes" / "config.yaml",
            }
            skill_overrides = {"goose": shared, "hermes": shared}

            inst = setup_clients.install_clients(
                ["goose", "hermes"],
                config_overrides=cfg_overrides,
                skill_overrides=skill_overrides,
            )
            self.assertIs(inst.get("ok"), True, inst)
            manifest = json.loads(
                (shared / ".compmaster-managed.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["clients"], ["goose", "hermes"])

            un_goose = setup_clients.uninstall_clients(
                ["goose"],
                config_overrides=cfg_overrides,
                remove_skill=True,
                skill_overrides=skill_overrides,
            )
            ss = un_goose["clients"]["goose"]["skillSync"]
            self.assertEqual(ss["status"], "KEPT_SHARED")
            self.assertEqual(ss["remainingClients"], ["hermes"])
            self.assertTrue((shared / "SKILL.md").is_file())
            manifest2 = json.loads(
                (shared / ".compmaster-managed.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest2["clients"], ["hermes"])

            un_hermes = setup_clients.uninstall_clients(
                ["hermes"],
                config_overrides=cfg_overrides,
                remove_skill=True,
                skill_overrides=skill_overrides,
            )
            self.assertEqual(
                un_hermes["clients"]["hermes"]["skillSync"]["status"], "REMOVED"
            )
            self.assertFalse((shared / "SKILL.md").exists())
            self.assertFalse((shared / ".compmaster-managed.json").exists())

    def test_harness_and_ntfs_integrity_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            (tmp / "pythonw.exe").write_bytes(b"")
            (tmp / "python.exe").write_bytes(b"")
            self.assertEqual(
                setup_clients._resolve_stdio_python(str(tmp / "pythonw.exe")),
                str(tmp / "python.exe"),
            )

            with mock.patch.dict(os.environ, {"DSH_HOME": ""}, clear=False):
                self.assertEqual(
                    setup_clients.default_client_paths(home=tmp)["dsh"],
                    tmp / ".dsh" / "cordis.patch.yml",
                )
            custom_dsh = tmp / "custom-dsh"
            with mock.patch.dict(os.environ, {"DSH_HOME": str(custom_dsh)}, clear=False):
                self.assertEqual(
                    setup_clients.default_client_paths(home=tmp)["dsh"],
                    custom_dsh / "cordis.patch.yml",
                )

            block = setup_clients._build_dsh_block(
                {
                    "command": "python.exe",
                    "args": ["-m", "cm_mcp", "serve"],
                    "env": {"PYTHONPATH": str(ROOT)},
                }
            )
            for marker in ("- insert:", "id: mcp-compmaster", "cwd:"):
                self.assertIn(marker, block)

            bin_root = tmp / "repo"
            engine = (
                bin_root
                / "engine"
                / "CmEngine"
                / "bin"
                / "Release"
                / "net9.0-windows"
                / "CmEngine.exe"
            )
            guard = (
                bin_root
                / "engine"
                / "CmGuard"
                / "bin"
                / "Release"
                / "net9.0-windows"
                / "CmGuard.exe"
            )
            tray = (
                bin_root
                / "engine"
                / "CmTray"
                / "bin"
                / "Release"
                / "net9.0-windows"
                / "CmTray.exe"
            )
            for exe in (engine, guard, tray):
                exe.parent.mkdir(parents=True, exist_ok=True)
                exe.write_bytes(b"")

            low_proc = mock.Mock(
                stdout="Mandatory Label\\Low Mandatory Level:(I)(NW)",
                stderr="",
                returncode=0,
            )
            with (
                mock.patch.object(lifecycle, "get_guard_path", return_value=guard),
                mock.patch.object(lifecycle, "get_tray_path", return_value=tray),
                mock.patch.object(setup_clients.subprocess, "run", return_value=low_proc),
            ):
                low = setup_clients.check_binary_integrity_labels(bin_root)
            self.assertIs(low["ok"], False)
            self.assertTrue(low["lowIntegrityBinaries"])
            self.assertIn(str(engine), low["lowIntegrityBinaries"])
            self.assertIn("/setintegritylevel Medium", low["remediation"])

            med_proc = mock.Mock(
                stdout="Mandatory Label\\Medium Mandatory Level:(I)(NW)",
                stderr="",
                returncode=0,
            )
            with (
                mock.patch.object(lifecycle, "get_guard_path", return_value=guard),
                mock.patch.object(lifecycle, "get_tray_path", return_value=tray),
                mock.patch.object(setup_clients.subprocess, "run", return_value=med_proc),
            ):
                med = setup_clients.check_binary_integrity_labels(bin_root)
            self.assertIs(med["ok"], True)
            self.assertEqual(med["lowIntegrityBinaries"], [])

            class _FakeProc:
                pid = 424242
                returncode = 3762504530
                stdout = None

                def poll(self) -> int:
                    return 3762504530

            state = tmp / "state"
            state.mkdir()
            low_report = {
                "supported": True,
                "ok": False,
                "lowIntegrityBinaries": [str(guard), str(engine)],
                "remediation": "icacls ... /setintegritylevel Medium",
            }
            with (
                mock.patch.object(lifecycle, "resolve_active_state_dir", return_value=state),
                mock.patch.object(lifecycle, "_ping_daemon", return_value=None),
                mock.patch.object(lifecycle.cm, "get_engine_path", return_value=engine),
                mock.patch.object(lifecycle, "get_guard_path", return_value=guard),
                mock.patch.object(lifecycle, "get_tray_path", return_value=tray),
                mock.patch.object(
                    lifecycle.subprocess, "Popen", return_value=_FakeProc()
                ),
                mock.patch.object(lifecycle, "_binary_has_low_integrity_label", return_value=True),
                mock.patch.object(
                    setup_clients, "check_binary_integrity_labels", return_value=low_report
                ),
                mock.patch.object(lifecycle, "_OWNED_GUARD_PROC", None),
                mock.patch.object(lifecycle, "_OWNED_STATE_DIR", None),
            ):
                res = lifecycle.ensure_desktop_daemon(
                    state, root_dir=bin_root, startup_timeout_s=0.5
                )
            self.assertIs(res.get("ok"), False)
            self.assertEqual(res.get("status"), "BOOTSTRAP_EXITED")
            self.assertEqual(res.get("returncode"), 3762504530)
            self.assertIs(res.get("lowIntegrityDetected"), True)
            self.assertIn("icacls", res.get("detail", ""))
            self.assertIn("/setintegritylevel Medium", res.get("detail", ""))

    def test_http_sync_skills_auth_validation_and_worm_audit(self) -> None:
        with _ControlCenterHarness() as h:
            code, _hdrs, _raw = h.request("POST", "/api/clients/sync-skills", payload={})
            self.assertEqual(code, 401)
            code, _hdrs, _raw = h.request(
                "POST",
                "/api/clients/sync-skills",
                headers=h.session_headers(csrf=False),
                payload={},
            )
            self.assertEqual(code, 403)

            with (
                mock.patch.object(
                    control_center,
                    "sync_skills",
                    return_value={
                        "ok": True,
                        "clients": {"opencode": {"status": "SYNCED"}},
                    },
                ) as sync_mock,
                mock.patch.object(
                    control_center,
                    "run_doctor",
                    return_value={"ok": True, "binaries": {}, "clients": {}},
                ),
            ):
                code, _hdrs, raw = h.request(
                    "POST",
                    "/api/clients/sync-skills",
                    headers=h.session_headers(),
                    payload={"client": "not-a-real-client"},
                )
                self.assertEqual(code, 400, raw)
                err = _json(raw)
                self.assertEqual(err.get("error"), "INVALID_CLIENT")
                self.assertEqual(err.get("status"), "INVALID_CLIENT")
                self.assertEqual(len(err.get("supportedClients") or []), 16)
                sync_mock.assert_not_called()

                code, _hdrs, raw = h.request(
                    "POST",
                    "/api/clients/sync-skills",
                    headers=h.session_headers(),
                    payload={"client": "opencode"},
                )
                self.assertEqual(code, 200, raw)
                body = _json(raw)
                self.assertIs(body.get("ok"), True)
                self.assertEqual(body.get("sync", {}).get("ok"), True)
                sync_mock.assert_called_once_with(["opencode"])

            rows = WormAuditLog(h.sd).list_recent(limit=100)
            sync_rows = [r for r in rows if r.get("action") == "sync_mcp_skills"]
            self.assertEqual(len(sync_rows), 1, rows)
            row = sync_rows[0]
            self.assertEqual(row.get("level"), "L1")
            self.assertEqual(row.get("actor"), "control_center_ui")
            self.assertEqual(row.get("target"), "opencode")
            self.assertEqual(row.get("status"), "SYNCED")


def _zip_bytes(members: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_member_zip(path: Path, name: str, *, symlink: bool = False) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo(name)
        if symlink:
            info.external_attr = (0o120777 << 16)
        zf.writestr(info, "target")
    assert path.exists()


class TestEd25519ReleaseSigning(unittest.TestCase):
    RFC8032_VECTORS = (
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    )

    def test_rfc8032_standard_vectors(self) -> None:
        for idx, (seed_hex, pub_hex, msg_hex, sig_hex) in enumerate(self.RFC8032_VECTORS, 1):
            with self.subTest(vector=idx):
                seed = bytes.fromhex(seed_hex)
                pub = bytes.fromhex(pub_hex)
                msg = bytes.fromhex(msg_hex)
                sig = bytes.fromhex(sig_hex)
                self.assertEqual(ed25519.public_key_from_seed(seed), pub)
                self.assertEqual(ed25519.sign(seed, msg), sig)
                self.assertTrue(ed25519.verify(pub, msg, sig))
                self.assertFalse(ed25519.verify(pub, msg + b"\x00", sig))
                bad_sig = bytearray(sig)
                bad_sig[0] ^= 0x01
                self.assertFalse(ed25519.verify(pub, msg, bytes(bad_sig)))
                self.assertFalse(ed25519.verify(b"\x00" * 32, msg, sig))

    def test_sign_release_cli_keygen_sign_verify(self) -> None:
        script = ROOT / "scripts" / "sign_release.py"
        keygen = subprocess.run(
            [sys.executable, str(script), "--keygen"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(keygen.returncode, 0, keygen.stderr)
        values = {}
        for line in keygen.stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
        self.assertIn("private_key_hex", values)
        self.assertIn("public_key_hex", values)
        seed_hex = values["private_key_hex"]
        public_key_hex = values["public_key_hex"]
        self.assertEqual(
            ed25519.public_key_from_seed(bytes.fromhex(seed_hex)).hex(), public_key_hex
        )

        with tempfile.TemporaryDirectory() as td:
            sums_path = Path(td) / "SHA256SUMS.txt"
            sums_path.write_bytes(b"payload checksums\n")
            env = dict(os.environ)
            env["UPDATER_SIGNING_KEY"] = seed_hex
            sign_proc = subprocess.run(
                [sys.executable, str(script), "--sign", str(sums_path)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(sign_proc.returncode, 0, sign_proc.stderr)
            sig_path = Path(str(sums_path) + ".sig")
            self.assertTrue(sig_path.exists())
            self.assertTrue(
                updater.verify_release_checksum_signature(
                    sums_path.read_bytes(),
                    sig_path.read_bytes(),
                    public_key_hex=public_key_hex,
                )
            )
            verify_proc = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--verify",
                    str(sums_path),
                    str(sig_path),
                    "--key",
                    public_key_hex,
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)
            sums_path.write_bytes(b"tampered payload checksums\n")
            verify_bad = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--verify",
                    str(sums_path),
                    str(sig_path),
                    "--key",
                    public_key_hex,
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertNotEqual(verify_bad.returncode, 0)


class TestV300Updater(unittest.TestCase):
    def test_semver_parsing_and_comparison(self) -> None:
        p = updater.parse_semver
        self.assertLess(p("2.8.1"), p("3.0.0"))
        self.assertLess(p("3.0.0"), p("3.10.0"))
        self.assertLess(p("3.0.0-rc.1"), p("3.0.0"))
        self.assertEqual(p("v3.0.0"), p("3.0.0"))
        self.assertEqual(p("V3.0.0"), p("3.0.0"))
        self.assertTrue(updater.is_newer_version("3.0.0", "2.8.1"))
        self.assertTrue(updater.is_newer_version("v3.0.0", "2.8.1"))
        self.assertTrue(updater.is_newer_version("3.10.0", "3.0.0"))
        self.assertFalse(updater.is_newer_version("3.0.0-rc.1", "3.0.0"))
        self.assertFalse(updater.is_newer_version("2.8.1", "3.0.0"))
        self.assertFalse(updater.is_newer_version("not-a-version", "3.0.0"))

    def test_download_host_allowlist_and_redirect_hop_rejection(self) -> None:
        ok_url = "https://github.com/NgShawn7/CompMaster/releases/download/v3.0.0/compmaster-v3.0.0.zip"
        self.assertEqual(updater.validate_download_url(ok_url), ok_url)
        self.assertEqual(
            updater.validate_download_url(
                "https://api.github.com/repos/NgShawn7/CompMaster/releases/latest"
            ),
            "https://api.github.com/repos/NgShawn7/CompMaster/releases/latest",
        )
        for bad in (
            "http://github.com/NgShawn7/CompMaster/releases/download/v3.0.0/x.zip",
            "https://evil.example/compmaster-v3.0.0.zip",
            "https://github.com.evil.example/x.zip",
            "https://user:pass@github.com/x.zip",
            "file:///C:/Windows/win.ini",
        ):
            with self.subTest(url=bad):
                with self.assertRaises(ValueError):
                    updater.validate_download_url(bad)

        req = urllib.request.Request(
            "https://api.github.com/repos/NgShawn7/CompMaster/releases/latest"
        )
        handler = updater._SafeRedirectHandler()
        with mock.patch.object(
            urllib.request.HTTPRedirectHandler,
            "redirect_request",
            return_value="ALLOWED",
        ) as parent:
            res = handler.redirect_request(
                req, None, 302, "Found", {}, "https://github.com/NgShawn7/CompMaster/releases"
            )
            self.assertEqual(res, "ALLOWED")
            parent.assert_called_once()
            parent.reset_mock()
            for bad_new in (
                "http://github.com/NgShawn7/CompMaster/releases",
                "https://evil.example/payload.zip",
            ):
                with self.assertRaises(ValueError):
                    handler.redirect_request(req, None, 302, "Found", {}, bad_new)
            parent.assert_not_called()

    def test_sha256_sums_verified_release_and_tampered_zip_rejected(self) -> None:
        orig_zip = _zip_bytes(
            {"compmaster-mcp-v3.0.0/README.md": "hello compmaster", "compmaster-mcp-v3.0.0/cm_mcp/__init__.py": "__version__='3.0.0'\n"}
        )
        digest = hashlib.sha256(orig_zip).hexdigest()
        sums_text = (
            f"{digest}  compmaster-mcp-v3.0.0.zip\n"
            f"{'0' * 64}  other-file.zip\n"
        ).encode("utf-8")
        seed = os.urandom(32)
        public_key_hex = ed25519.public_key_from_seed(seed).hex()
        sig_text = ed25519.encode_signature(ed25519.sign(seed, sums_text)).encode("ascii")
        zip_url = "https://github.com/NgShawn7/CompMaster/releases/download/v3.0.0/compmaster-mcp-v3.0.0.zip"
        sums_url = "https://github.com/NgShawn7/CompMaster/releases/download/v3.0.0/SHA256SUMS.txt"
        sums_sig_url = sums_url + ".sig"
        info = {
            "latestVersion": "3.0.0",
            "zipAssetName": "compmaster-mcp-v3.0.0.zip",
            "zipAssetUrl": zip_url,
            "sha256SumsUrl": sums_url,
            "sha256SumsSigUrl": sums_sig_url,
        }

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sd = tmp / "state"
            root = tmp / "root"
            root.mkdir()
            calls: list[str] = []

            def dl(url, *args, **kwargs):
                calls.append(url)
                if url == sums_url:
                    return sums_text
                if url == sums_sig_url:
                    return sig_text
                if url == zip_url:
                    return orig_zip
                raise AssertionError(f"unexpected URL {url}")

            res = updater.download_and_verify_release(
                sd, root, info, downloader=dl, public_key_hex=public_key_hex
            )
            self.assertIs(res.get("ok"), True, res)
            self.assertEqual(res.get("status"), "STAGED")
            self.assertIs(res.get("verified"), True)
            self.assertEqual(res.get("zipSha256"), digest)
            payload = Path(res["payloadDir"])
            self.assertTrue((payload / "README.md").exists())
            self.assertTrue((payload / "cm_mcp" / "__init__.py").exists())
            self.assertEqual(len(calls), 3)
            tmp_root = sd / "updates" / "tmp"
            self.assertTrue(not tmp_root.exists() or not any(tmp_root.iterdir()))

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sd = tmp / "state"
            root = tmp / "root"
            root.mkdir()
            tampered = bytearray(orig_zip)
            tampered[-1] ^= 0x01
            tampered_bytes = bytes(tampered)
            self.assertNotEqual(tampered_bytes, orig_zip)

            def dl_bad(url, *args, **kwargs):
                if url == sums_url:
                    return sums_text
                if url == sums_sig_url:
                    return sig_text
                if url == zip_url:
                    return tampered_bytes
                raise AssertionError(f"unexpected URL {url}")

            res_bad = updater.download_and_verify_release(
                sd, root, info, downloader=dl_bad, public_key_hex=public_key_hex
            )
            self.assertIs(res_bad.get("ok"), False)
            self.assertEqual(res_bad.get("status"), "CHECKSUM_MISMATCH")
            self.assertFalse((sd / "updates" / "staging").exists())
            leftover_files = [
                p for p in (sd / "updates").rglob("*") if p.is_file()
            ] if (sd / "updates").exists() else []
            self.assertEqual(leftover_files, [], f"temporary download not deleted: {leftover_files}")

    def test_updater_requires_valid_detached_signature_fail_closed(self) -> None:
        sums_bytes = (f"{'a' * 64}  compmaster-mcp-v3.0.0.zip\n").encode("utf-8")
        seed = os.urandom(32)
        public_key_hex = ed25519.public_key_from_seed(seed).hex()
        good_sig = ed25519.encode_signature(ed25519.sign(seed, sums_bytes)).encode("ascii")
        sums_url = "https://github.com/NgShawn7/CompMaster/releases/download/v3.0.0/SHA256SUMS.txt"
        sig_url = sums_url + ".sig"
        zip_url = "https://github.com/NgShawn7/CompMaster/releases/download/v3.0.0/compmaster-mcp-v3.0.0.zip"
        base_info = {
            "latestVersion": "3.0.0",
            "zipAssetName": "compmaster-mcp-v3.0.0.zip",
            "zipAssetUrl": zip_url,
            "sha256SumsUrl": sums_url,
            "sha256SumsSigUrl": sig_url,
        }

        def run_case(info, dl, *, public_key_arg):
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                sd = tmp / "state"
                root = tmp / "root"
                root.mkdir()
                res = updater.download_and_verify_release(
                    sd, root, info, downloader=dl, public_key_hex=public_key_arg
                )
                self.assertFalse((sd / "updates" / "staging").exists())
                leftovers = [
                    p for p in (sd / "updates").rglob("*") if p.is_file()
                ] if (sd / "updates").exists() else []
                self.assertEqual(leftovers, [])
                return res

        # 1. Signature asset URL absent from release metadata.
        info_no_sig = dict(base_info)
        info_no_sig.pop("sha256SumsSigUrl")
        calls: list[str] = []
        res = run_case(
            info_no_sig,
            lambda url, *a, **k: calls.append(url) or sums_bytes,
            public_key_arg=public_key_hex,
        )
        self.assertIs(res.get("ok"), False)
        self.assertEqual(res.get("status"), "SIGNATURE_MISSING")
        self.assertEqual(calls, [])

        # 2. Signature download failure (missing asset at release time).
        calls = []
        def dl_sig_missing(url, *a, **k):
            calls.append(url)
            if url == sums_url:
                return sums_bytes
            if url == sig_url:
                raise FileNotFoundError("404 signature asset missing")
            raise AssertionError(f"unexpected URL {url}")

        res = run_case(base_info, dl_sig_missing, public_key_arg=public_key_hex)
        self.assertIs(res.get("ok"), False)
        self.assertEqual(res.get("status"), "SIGNATURE_MISSING")
        self.assertEqual(calls, [sums_url, sig_url])

        # 3. Checksums tampered after signing -> SIGNATURE_INVALID, zip never fetched.
        tampered_sums = sums_bytes.replace(b"a" * 64, b"b" * 64)
        calls = []
        def dl_tampered_sums(url, *a, **k):
            calls.append(url)
            if url == sums_url:
                return tampered_sums
            if url == sig_url:
                return good_sig
            raise AssertionError(f"unexpected URL {url}")

        res = run_case(base_info, dl_tampered_sums, public_key_arg=public_key_hex)
        self.assertIs(res.get("ok"), False)
        self.assertEqual(res.get("status"), "SIGNATURE_INVALID")
        self.assertEqual(calls, [sums_url, sig_url])

        # 4. Corrupted signature bytes -> SIGNATURE_INVALID.
        calls = []
        def dl_bad_sig(url, *a, **k):
            calls.append(url)
            if url == sums_url:
                return sums_bytes
            if url == sig_url:
                return b"not-a-valid-signature!!!"
            raise AssertionError(f"unexpected URL {url}")

        res = run_case(base_info, dl_bad_sig, public_key_arg=public_key_hex)
        self.assertIs(res.get("ok"), False)
        self.assertEqual(res.get("status"), "SIGNATURE_INVALID")
        self.assertEqual(calls, [sums_url, sig_url])

        # 5. Missing/malformed public key fails closed even with a valid signature.
        calls = []
        def dl_valid(url, *a, **k):
            calls.append(url)
            if url == sums_url:
                return sums_bytes
            if url == sig_url:
                return good_sig
            raise AssertionError(f"unexpected URL {url}")

        for bad_key in ("", "00" * 31, "not-hex"):
            with self.subTest(bad_key=bad_key):
                calls = []
                res = run_case(base_info, dl_valid, public_key_arg=bad_key)
                self.assertIs(res.get("ok"), False)
                self.assertEqual(res.get("status"), "SIGNATURE_INVALID")
                self.assertEqual(calls, [sums_url, sig_url])

        # 6. Valid signature by a different key -> SIGNATURE_INVALID.
        other_key = ed25519.public_key_from_seed(os.urandom(32)).hex()
        calls = []
        res = run_case(base_info, dl_valid, public_key_arg=other_key)
        self.assertIs(res.get("ok"), False)
        self.assertEqual(res.get("status"), "SIGNATURE_INVALID")
        self.assertEqual(calls, [sums_url, sig_url])

    def test_select_release_assets_includes_detached_signature_url(self) -> None:
        base = "https://github.com/NgShawn7/CompMaster/releases/download/v3.0.0/"
        assets = [
            {"name": "SHA256SUMS.txt", "browser_download_url": base + "SHA256SUMS.txt"},
            {"name": "SHA256SUMS.txt.sig", "browser_download_url": base + "SHA256SUMS.txt.sig"},
            {"name": "compmaster-mcp-v3.0.0.zip", "browser_download_url": base + "compmaster-mcp-v3.0.0.zip"},
        ]
        zip_name, zip_url, sums_url, sig_url = updater._select_release_assets(
            assets, "mcp_zip", "v3.0.0"
        )
        self.assertEqual(zip_name, "compmaster-mcp-v3.0.0.zip")
        self.assertEqual(zip_url, base + "compmaster-mcp-v3.0.0.zip")
        self.assertEqual(sums_url, base + "SHA256SUMS.txt")
        self.assertEqual(sig_url, base + "SHA256SUMS.txt.sig")

    def test_zip_member_validation_rejects_zip_slip_absolute_symlink_and_forbidden_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            valid = tmp / "valid.zip"
            _make_member_zip(valid, "compmaster-v3.0.0/README.md")
            self.assertEqual(updater.validate_zip_members(valid), ["compmaster-v3.0.0/README.md"])

            bad_names = (
                "../../evil.txt",
                "/absolute/evil.txt",
                "C:/Windows/evil.txt",
                "nested/session.key",
                "nested/policy_profile.json",
                "nested/guard.pid",
                ".env",
                "nested/.env",
                ".cm_state/session.key",
                ".cu_state/state.json",
                ".git/config",
                "sub/.git/hooks/pre-commit",
            )
            for idx, bad in enumerate(bad_names):
                with self.subTest(member=bad):
                    zpath = tmp / f"bad_{idx}.zip"
                    _make_member_zip(zpath, bad)
                    with self.assertRaises(ValueError):
                        updater.validate_zip_members(zpath)

            symlink_zip = tmp / "symlink.zip"
            _make_member_zip(symlink_zip, "payload/link", symlink=True)
            with self.assertRaises(ValueError):
                updater.validate_zip_members(symlink_zip)

    def test_git_checkout_rejects_apply_staged_update(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            root = tmp / "root"
            (root / ".git").mkdir(parents=True)
            sd = tmp / "state"
            res = updater.apply_staged_update(sd, root, "3.0.0")
            self.assertIs(res.get("ok"), False)
            self.assertEqual(res.get("status"), "GIT_CHECKOUT_PROTECTED")
            self.assertEqual(updater.detect_install_kind(root), "git")
            # Ensure git checkout protected even if a staged payload directory exists.
            (sd / "updates" / "staging" / "v3.0.0" / "payload").mkdir(parents=True)
            (sd / "updates" / "staging" / "v3.0.0" / "payload" / "README.md").write_text(
                "x", encoding="utf-8"
            )
            res2 = updater.apply_staged_update(sd, root, "3.0.0")
            self.assertEqual(res2.get("status"), "GIT_CHECKOUT_PROTECTED")

    def test_http_updates_status_check_config_apply_lock_git_and_audit(self) -> None:
        with _ControlCenterHarness() as h:
            # GET status requires auth and performs zero network calls.
            code, _hdrs, _raw = h.request("GET", "/api/updates/status")
            self.assertEqual(code, 401)
            code, _hdrs, raw = h.request(
                "GET", "/api/updates/status", headers=h.session_headers()
            )
            self.assertEqual(code, 200)
            status = _json(raw)
            self.assertEqual(status.get("currentVersion"), "3.2.0")
            self.assertIn(status.get("status"), {"NEVER_CHECKED", "UP_TO_DATE", "UPDATE_AVAILABLE"})

            # POST check requires auth + CSRF and uses the mocked fetcher result (no network).
            code, _hdrs, _raw = h.request("POST", "/api/updates/check", payload={})
            self.assertEqual(code, 401)
            code, _hdrs, _raw = h.request(
                "POST",
                "/api/updates/check",
                headers=h.session_headers(csrf=False),
                payload={},
            )
            self.assertEqual(code, 403)
            fake_check = {
                "ok": True,
                "status": "UP_TO_DATE",
                "currentVersion": "3.0.1",
                "latestVersion": "3.0.1",
                "latestTag": "v3.0.1",
                "updateAvailable": False,
                "releaseUrl": updater.GITHUB_RELEASES_URL,
                "publishedAt": "",
                "releaseNotes": "",
                "installKind": "mcp_zip",
                "zipAssetName": None,
                "zipAssetUrl": None,
                "sha256SumsUrl": None,
                "checkedAt": time.time(),
                "cached": False,
            }
            with mock.patch.object(
                control_center, "check_for_updates", return_value=dict(fake_check)
            ) as check_mock:
                code, _hdrs, raw = h.request(
                    "POST",
                    "/api/updates/check",
                    headers=h.session_headers(),
                    payload={},
                )
            self.assertEqual(code, 200, raw)
            self.assertEqual(_json(raw).get("status"), "UP_TO_DATE")
            check_mock.assert_called_once()

            # POST config validation.
            code, _hdrs, raw = h.request(
                "POST",
                "/api/updates/config",
                headers=h.session_headers(),
                payload={"autoCheckUpdates": "yes"},
            )
            self.assertEqual(code, 400)
            self.assertEqual(_json(raw).get("error"), "INVALID_UPDATE_CONFIG")

            # ProgramData lock rejects enabling autoApplyUpdates with 409 SYSTEM_PROFILE_LOCKED.
            with (
                mock.patch.object(control_center, "has_system_profile", return_value=True),
                mock.patch.object(control_center, "detect_install_kind", return_value="mcp_zip"),
            ):
                code, _hdrs, raw = h.request(
                    "POST",
                    "/api/updates/config",
                    headers=h.session_headers(),
                    payload={"autoApplyUpdates": True},
                )
            self.assertEqual(code, 409, raw)
            self.assertEqual(_json(raw).get("status"), "SYSTEM_PROFILE_LOCKED")
            settings = control_center.read_ui_settings(h.sd)
            self.assertIs(settings["autoApplyUpdates"], False)

            # Git checkout rejects enabling autoApplyUpdates with 409 GIT_CHECKOUT_PROTECTED.
            with (
                mock.patch.object(control_center, "has_system_profile", return_value=False),
                mock.patch.object(control_center, "detect_install_kind", return_value="git"),
            ):
                code, _hdrs, raw = h.request(
                    "POST",
                    "/api/updates/config",
                    headers=h.session_headers(),
                    payload={"autoApplyUpdates": True},
                )
            self.assertEqual(code, 409, raw)
            self.assertEqual(_json(raw).get("status"), "GIT_CHECKOUT_PROTECTED")

            # Valid opt-in auto-check config persists (autoApply stays false).
            with (
                mock.patch.object(control_center, "has_system_profile", return_value=False),
                mock.patch.object(control_center, "detect_install_kind", return_value="mcp_zip"),
            ):
                code, _hdrs, raw = h.request(
                    "POST",
                    "/api/updates/config",
                    headers=h.session_headers(),
                    payload={"autoCheckUpdates": True},
                )
            self.assertEqual(code, 200, raw)
            cfg = _json(raw)
            self.assertIs(cfg["autoCheckUpdates"], True)
            self.assertIs(cfg["autoApplyUpdates"], False)
            settings = json.loads((h.sd / "ui_settings.json").read_text(encoding="utf-8"))
            self.assertIs(settings["autoCheckUpdates"], True)
            self.assertIs(settings["autoApplyUpdates"], False)

            # POST apply requires auth + CSRF + confirmation.
            code, _hdrs, _raw = h.request(
                "POST", "/api/updates/apply", payload={"confirmed": True}
            )
            self.assertEqual(code, 401)
            code, _hdrs, _raw = h.request(
                "POST",
                "/api/updates/apply",
                headers=h.session_headers(csrf=False),
                payload={"confirmed": True},
            )
            self.assertEqual(code, 403)
            code, _hdrs, raw = h.request(
                "POST",
                "/api/updates/apply",
                headers=h.session_headers(),
                payload={"confirmed": False},
            )
            self.assertEqual(code, 400, raw)
            self.assertEqual(_json(raw).get("status"), "CONFIRMATION_REQUIRED")
            self.assertEqual(_json(raw).get("error"), "CONFIRMATION_REQUIRED")

            # Mocked ProgramData lock rejects apply with 409 SYSTEM_PROFILE_LOCKED (no network).
            with (
                mock.patch.object(control_center, "has_system_profile", return_value=True),
                mock.patch.object(
                    control_center,
                    "check_for_updates",
                    side_effect=AssertionError("network call must not happen"),
                ),
            ):
                code, _hdrs, raw = h.request(
                    "POST",
                    "/api/updates/apply",
                    headers=h.session_headers(),
                    payload={"confirmed": True, "version": "9.9.9"},
                )
            self.assertEqual(code, 409, raw)
            self.assertEqual(_json(raw).get("status"), "SYSTEM_PROFILE_LOCKED")

            # Git checkout rejects apply with 409 GIT_CHECKOUT_PROTECTED (no network).
            with (
                mock.patch.object(control_center, "has_system_profile", return_value=False),
                mock.patch.object(control_center, "detect_install_kind", return_value="git"),
                mock.patch.object(
                    control_center,
                    "check_for_updates",
                    side_effect=AssertionError("network call must not happen"),
                ),
            ):
                code, _hdrs, raw = h.request(
                    "POST",
                    "/api/updates/apply",
                    headers=h.session_headers(),
                    payload={"confirmed": True},
                )
            self.assertEqual(code, 409, raw)
            self.assertEqual(_json(raw).get("status"), "GIT_CHECKOUT_PROTECTED")

            rows = WormAuditLog(h.sd).list_recent(limit=200)
            actions = {r.get("action") for r in rows}
            self.assertIn("check_updates", actions)
            self.assertIn("update_config", actions)
            self.assertIn("apply_update", actions)
            statuses = {r.get("status") for r in rows}
            self.assertIn("UP_TO_DATE", statuses)
            self.assertIn("SYSTEM_PROFILE_LOCKED", statuses)
            self.assertIn("GIT_CHECKOUT_PROTECTED", statuses)
            apply_rows = [r for r in rows if r.get("action") == "apply_update"]
            self.assertTrue(any(r.get("status") == "SYSTEM_PROFILE_LOCKED" for r in apply_rows))
            self.assertTrue(any(r.get("status") == "GIT_CHECKOUT_PROTECTED" for r in apply_rows))

    def test_updater_is_never_exposed_as_an_mcp_tool(self) -> None:
        reg = build_default_registry()
        server = McpServer(backend=object(), registry=reg)
        resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertIsNotNone(resp)
        tools = resp["result"]["tools"]
        names = [t["name"] for t in tools]
        self.assertEqual(len(names), 12, names)
        self.assertEqual(len(set(names)), 12)
        self.assertTrue(all(n.startswith("cm_") for n in names), names)
        self.assertFalse(any(n.startswith("cu_") for n in names), names)
        self.assertFalse(any("update" in n.lower() for n in names), names)
        self.assertEqual(
            set(names),
            {
                "cm_status",
                "cm_state",
                "cm_act",
                "cm_mouse",
                "cm_key",
                "cm_launch",
                "cm_batch",
                "cm_crop",
                "cm_skill",
                "cm_pip",
                "cm_control",
                "cm_metrics",
            },
        )


class TestV300RenameAndSecurityFallbackParity(unittest.TestCase):
    def test_cmtray_self_check_returns_v3_contract(self) -> None:
        exe = (
            ROOT
            / "engine"
            / "CmTray"
            / "bin"
            / "Release"
            / "net9.0-windows"
            / "CmTray.exe"
        )
        self.assertTrue(exe.exists(), f"CmTray.exe not built at {exe}")
        proc = subprocess.run(
            [str(exe), "--self-check"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout.strip())
        self.assertEqual(
            payload,
            {
                "ok": True,
                "component": "CmTray",
                "winForms": True,
                "overlaySupported": True,
            },
        )

    def test_cm_env_precedence_over_legacy_cu_fallback(self) -> None:
        cm_name = "CM_SUITE20_PRECEDENCE"
        legacy_name = "CU_SUITE20_PRECEDENCE"
        with mock.patch.dict(
            os.environ, {cm_name: "cm-value", legacy_name: "legacy-value"}, clear=False
        ):
            self.assertEqual(paths.get_env(cm_name, legacy_name), "cm-value")
            self.assertEqual(pp.get_env(cm_name, legacy_name), "cm-value")
        with mock.patch.dict(os.environ, {legacy_name: "legacy-only"}, clear=False):
            os.environ.pop(cm_name, None)
            self.assertEqual(paths.get_env(cm_name, legacy_name), "legacy-only")
            self.assertEqual(pp.get_env(cm_name, legacy_name), "legacy-only")
        with mock.patch.dict(
            os.environ, {cm_name: "   ", legacy_name: "legacy-after-empty"}, clear=False
        ):
            self.assertEqual(paths.get_env(cm_name, legacy_name), "legacy-after-empty")
        os.environ.pop(legacy_name, None)
        self.assertEqual(paths.get_env(cm_name, legacy_name, "fallback"), "fallback")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cm_guard = tmp / "CmGuard-custom.exe"
            legacy_guard = tmp / "CuWatchdog-legacy.exe"
            with mock.patch.dict(
                os.environ,
                {
                    "CM_GUARD_PATH": str(cm_guard),
                    "CU_WATCHDOG_PATH": str(legacy_guard),
                },
                clear=False,
            ):
                self.assertEqual(lifecycle.get_guard_path(ROOT), cm_guard)
            with mock.patch.dict(
                os.environ, {"CU_WATCHDOG_PATH": str(legacy_guard)}, clear=False
            ):
                os.environ.pop("CM_GUARD_PATH", None)
                self.assertEqual(lifecycle.get_guard_path(ROOT), legacy_guard)

            cm_state_dir = tmp / "cm-state"
            legacy_state_dir = tmp / "cu-state"
            with mock.patch.dict(
                os.environ,
                {
                    "CM_STATE_DIR": str(cm_state_dir),
                    "CU_STATE_DIR": str(legacy_state_dir),
                },
                clear=False,
            ):
                self.assertEqual(paths.get_state_dir(), cm_state_dir)
                self.assertTrue((cm_state_dir / "snapshots").is_dir())
            with mock.patch.dict(
                os.environ, {"CU_STATE_DIR": str(legacy_state_dir)}, clear=False
            ):
                os.environ.pop("CM_STATE_DIR", None)
                self.assertEqual(paths.get_state_dir(), legacy_state_dir)

    def test_policy_profile_primary_programdata_and_readonly_legacy_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            primary = tmp / "CompMaster" / "policy_profile.json"
            legacy = tmp / "LocalComputerUse" / "policy_profile.json"
            with mock.patch.dict(
                os.environ, {"PROGRAMDATA": str(tmp)}, clear=False
            ):
                self.assertEqual(pp.get_primary_system_profile_path(), primary)
                self.assertEqual(pp.get_legacy_system_profile_path(), legacy)
                self.assertEqual(pp.get_system_profile_path(), primary)

                # Read-only legacy fallback when only legacy file exists.
                legacy.parent.mkdir(parents=True, exist_ok=True)
                legacy_payload = json.dumps({"mode": "turbo"}, indent=2)
                legacy.write_text(legacy_payload, encoding="utf-8")
                legacy_bytes = legacy.read_bytes()
                self.assertEqual(pp.get_system_profile_path(), legacy)
                loaded_legacy = pp.load_policy_profile()
                self.assertEqual(loaded_legacy["mode"], "turbo")
                self.assertEqual(loaded_legacy["source"], str(legacy))
                self.assertEqual(legacy.read_bytes(), legacy_bytes)

                # Primary CompMaster path wins when both exist.
                primary.parent.mkdir(parents=True, exist_ok=True)
                primary.write_text(json.dumps({"mode": "strict"}), encoding="utf-8")
                self.assertEqual(pp.get_system_profile_path(), primary)
                loaded_primary = pp.load_policy_profile()
                self.assertEqual(loaded_primary["mode"], "strict")
                self.assertEqual(loaded_primary["source"], str(primary))
                self.assertEqual(legacy.read_bytes(), legacy_bytes)


if __name__ == "__main__":
    unittest.main()
