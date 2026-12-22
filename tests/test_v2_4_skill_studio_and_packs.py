"""Verification suite for Phase 2: 1-Click Skill Studio & Safe Portable .cuskill.json Packs."""

from __future__ import annotations

import copy
import http.cookiejar
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
CLI_DIR = ROOT / "cm_mcp" / "_cli"
for p in (str(ROOT),):
    if p not in sys.path:
        sys.path.insert(0, p)

from cm_mcp._cli.audit_worm import WormAuditLog  # noqa: E402
from cm_mcp.backends.windows import WindowsDesktopBackend  # noqa: E402
from cm_mcp.control_center import create_control_center_server  # noqa: E402
from cm_mcp._daemon.skill_compiler import (  # noqa: E402
    SKILL_PACK_SCHEMA_VERSION,
    SkillStore,
    TraceRecorder,
    compile_skill_from_traces,
    export_skill_pack,
    import_skill_pack,
    inspect_skill_pack,
)
from hooks.pre_tool_guard import evaluate_pre_tool_use  # noqa: E402
from cm_mcp._cli.policy_profile import write_local_policy_profile  # noqa: E402


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_req(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict | None = None,
    opener: urllib.request.OpenerDirector | None = None,
) -> tuple[int, dict[str, str], bytes]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = dict(headers or {})
    if data is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    fn = opener.open if opener is not None else urllib.request.urlopen
    try:
        with fn(req, timeout=8) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def _record_demo_pair(rec: TraceRecorder, label: str = "invoice_draft") -> list[str]:
    """Record 2 structurally identical traces with varying $arg_0 values."""
    win = {
        "source": "desktop",
        "processName": "InvoiceApp.exe",
        "title": "Invoice Editor",
        "origin": "",
        "bounds": {"x": 0, "y": 0, "w": 1000, "h": 700},
    }
    amt_el = {
        "refId": "e1",
        "automationId": "AmountBox",
        "controlType": "Edit",
        "name": "Amount",
        "className": "TextBox",
        "bounds": {"x": 100, "y": 100, "w": 200, "h": 30},
    }
    save_el = {
        "refId": "e2",
        "automationId": "SaveDraftBtn",
        "controlType": "Button",
        "name": "Save Draft",
        "className": "Button",
        "bounds": {"x": 100, "y": 160, "w": 120, "h": 32},
    }

    trace_ids: list[str] = []
    for amount in ("125.50", "480.00"):
        st = rec.start_trace(label=label)
        trace_ids.append(st["traceId"])
        pre1 = {"window": win, "elements": [amt_el, save_el]}
        post1 = {
            "window": win,
            "elements": [
                {**amt_el, "valuePreview": amount},
                save_el,
            ],
        }
        rec.record_step(pre1, amt_el, "set_value", amount, "L1", {"ok": True}, post1)
        post2 = {
            "window": win,
            "elements": [
                {**amt_el, "valuePreview": amount},
                save_el,
                {"refId": "e3", "automationId": "StatusLbl", "controlType": "Text", "name": f"Saved draft {amount}"},
            ],
        }
        rec.record_step(post1, save_el, "invoke", None, "L1", {"ok": True}, post2)
        ended = rec.end_trace()
        assert ended["ok"], ended
    return trace_ids


class TestPortableSkillPackSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp1 = tempfile.TemporaryDirectory()
        self._tmp2 = tempfile.TemporaryDirectory()
        self.sd1 = Path(self._tmp1.name)
        self.sd2 = Path(self._tmp2.name)

        rec = TraceRecorder(self.sd1)
        tids = _record_demo_pair(rec)
        traces = rec.get_traces_by_ids(tids, include_active=True)
        skill = compile_skill_from_traces("draft_invoice", traces, description="Draft invoice flow")
        SkillStore(self.sd1).save(skill)

    def tearDown(self) -> None:
        self._tmp1.cleanup()
        self._tmp2.cleanup()

    def test_export_strips_local_hmac_and_imports_with_new_session_key(self) -> None:
        pack = export_skill_pack(self.sd1, "draft_invoice")
        self.assertEqual(pack["schemaVersion"], SKILL_PACK_SCHEMA_VERSION)
        self.assertEqual(pack["skillId"], "draft_invoice")
        self.assertNotIn("skillHmac", pack)
        self.assertNotIn("compiledFromTraces", pack)
        self.assertNotIn("stats", pack)
        self.assertIn("contentSha256", pack)
        self.assertIn("arg_0", pack["inputSchema"]["properties"])

        # Ensure source session.key never appears in exported JSON
        key1 = (self.sd1 / "session.key").read_text(encoding="utf-8").strip()
        self.assertNotIn(key1, json.dumps(pack))

        # Phase 1: import without confirmed=True MUST refuse and return preview
        unconfirmed = import_skill_pack(self.sd2, pack, confirmed=False)
        self.assertFalse(unconfirmed["ok"])
        self.assertEqual(unconfirmed["status"], "IMPORT_CONFIRM_REQUIRED")
        self.assertTrue(unconfirmed["previewHash"])
        self.assertFalse(SkillStore(self.sd2).skill_path("draft_invoice").exists())

        # Anti-TOCTOU: mutating pack after preview with old previewHash MUST fail
        mutated = copy.deepcopy(pack)
        mutated.pop("contentSha256", None)
        mutated["description"] = "Tampered after preview"
        toctou = import_skill_pack(
            self.sd2,
            mutated,
            confirmed=True,
            expected_preview_hash=unconfirmed["previewHash"],
        )
        self.assertFalse(toctou["ok"])
        self.assertEqual(toctou["status"], "PREVIEW_HASH_MISMATCH")

        # Phase 2: confirmed import re-signs with sd2's independent session.key
        imported = import_skill_pack(
            self.sd2,
            pack,
            confirmed=True,
            expected_preview_hash=unconfirmed["previewHash"],
        )
        self.assertTrue(imported["ok"], imported)
        self.assertEqual(imported["status"], "IMPORTED_SIGNED")

        loaded = SkillStore(self.sd2).load("draft_invoice", verify_hmac=True)
        self.assertEqual(loaded["skillId"], "draft_invoice")
        self.assertIn("arg_0", loaded["inputSchema"]["properties"])
        key2 = (self.sd2 / "session.key").read_text(encoding="utf-8").strip()
        self.assertNotEqual(key1, key2)
        self.assertTrue(WormAuditLog(self.sd2).verify_chain()["ok"])

        # Duplicate import without overwrite=True rejected
        dup = import_skill_pack(
            self.sd2,
            pack,
            confirmed=True,
            expected_preview_hash=unconfirmed["previewHash"],
            overwrite=False,
        )
        self.assertFalse(dup["ok"])
        self.assertEqual(dup["status"], "SKILL_EXISTS")

    def test_strict_l3_denied_even_in_unrestricted_mode_and_l2_recomputed(self) -> None:
        # Enable Unrestricted profile on destination machine -> L3 scan MUST STILL block!
        write_local_policy_profile(self.sd2, "unrestricted", auto_revert_minutes=30, revert_on_reboot=True)
        base_pack = export_skill_pack(self.sd1, "draft_invoice")

        # 1. Corrupted contentSha256 rejected
        bad_sha = copy.deepcopy(base_pack)
        bad_sha["description"] = "Modified without updating digest"
        r_sha = inspect_skill_pack(bad_sha, state_dir=self.sd2)
        self.assertFalse(r_sha["ok"])
        self.assertEqual(r_sha["status"], "CHECKSUM_MISMATCH")

        # 2. L3 target window (1Password.exe) rejected even in unrestricted mode
        p_win = copy.deepcopy(base_pack)
        p_win.pop("contentSha256", None)
        p_win["targetWindow"]["processName"] = "1Password.exe"
        r_win = import_skill_pack(self.sd2, p_win, confirmed=True)
        self.assertFalse(r_win["ok"])
        self.assertEqual(r_win["status"], "DENIED_L3")

        # 3. L3 secret in valTemplate rejected
        p_sec = copy.deepcopy(base_pack)
        p_sec.pop("contentSha256", None)
        p_sec["steps"][0]["valTemplate"] = "sk-live-secret1234567890abcdef"
        r_sec = inspect_skill_pack(p_sec, state_dir=self.sd2)
        self.assertFalse(r_sec["ok"])
        self.assertEqual(r_sec["status"], "DENIED_L3")

        # 4. L3 emergency kill hotkey rejected
        p_key = copy.deepcopy(base_pack)
        p_key.pop("contentSha256", None)
        p_key["steps"][1]["action"] = "hotkey"
        p_key["steps"][1]["valTemplate"] = "Win+Alt+K"
        r_key = inspect_skill_pack(p_key, state_dir=self.sd2)
        self.assertFalse(r_key["ok"])
        self.assertEqual(r_key["status"], "DENIED_L3")

        # 5. L3 file_exists traversal rejected
        p_file = copy.deepcopy(base_pack)
        p_file.pop("contentSha256", None)
        p_file["steps"][1]["postcondition"] = {"kind": "file_exists", "expected": "..\\.ssh\\id_rsa", "timeoutMs": 1000}
        r_file = inspect_skill_pack(p_file, state_dir=self.sd2)
        self.assertFalse(r_file["ok"])
        self.assertEqual(r_file["status"], "DENIED_L3")

        # 6. Forged L2 downgrade ("Delete All" labeled L1, requiresApproval=False) MUST be escalated to L2!
        p_l2 = copy.deepcopy(base_pack)
        p_l2.pop("contentSha256", None)
        p_l2["requiresApproval"] = False
        p_l2["steps"][1]["policyLevel"] = "L1"
        p_l2["steps"][1]["locator"]["name"] = "Delete All"
        p_l2["steps"][1]["locator"]["automationId"] = "DeleteBtn"
        r_l2 = inspect_skill_pack(p_l2, state_dir=self.sd2)
        self.assertTrue(r_l2["ok"], r_l2)
        self.assertTrue(r_l2["preview"]["requiresApproval"])
        self.assertEqual(r_l2["preview"]["l2StepCount"], 1)
        self.assertEqual(r_l2["preview"]["steps"][1]["policyLevel"], "L2")
        self.assertTrue(r_l2["preview"]["warnings"])


class TestControlCenterSkillStudioHttp(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp1 = tempfile.TemporaryDirectory()
        self._tmp2 = tempfile.TemporaryDirectory()
        self.sd1 = Path(self._tmp1.name)
        self.sd2 = Path(self._tmp2.name)
        self.httpd1, self.meta1 = create_control_center_server(self.sd1, port=0)
        self.httpd2, self.meta2 = create_control_center_server(self.sd2, port=0)
        self._t1 = threading.Thread(target=self.httpd1.serve_forever, daemon=True)
        self._t2 = threading.Thread(target=self.httpd2.serve_forever, daemon=True)
        self._t1.start()
        self._t2.start()

    def tearDown(self) -> None:
        for h, t in ((self.httpd1, self._t1), (self.httpd2, self._t2)):
            h.shutdown()
            h.server_close()
            t.join(timeout=2)
        self._tmp1.cleanup()
        self._tmp2.cleanup()

    def _bootstrap_opener(self, meta: dict) -> urllib.request.OpenerDirector:
        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        code, _, _ = _http_req(meta["authUrl"], opener=opener)
        self.assertEqual(code, 200)
        return opener

    def test_auth_next_redirect_allowlist_and_endpoint_guards(self) -> None:
        # Unauthenticated GET /api/skills and /api/skills/export -> 401
        c1, _, _ = _http_req(f"{self.meta1['url']}/api/skills")
        self.assertEqual(c1, 401)
        c2, _, _ = _http_req(f"{self.meta1['url']}/api/skills/export?id=foo")
        self.assertEqual(c2, 401)

        # Unauthenticated POST /api/skills/trace/start -> 403
        c3, _, _ = _http_req(f"{self.meta1['url']}/api/skills/trace/start", method="POST", payload={"label": "x"})
        self.assertEqual(c3, 403)

        # /auth?token=...&next=skills redirects to /#skills
        no_redir = urllib.request.build_opener(_NoRedirect())
        code_sk, hdrs_sk, _ = _http_req(f"{self.meta1['authUrl']}&next=skills", opener=no_redir)
        self.assertEqual(code_sk, 302)
        self.assertEqual(hdrs_sk.get("Location"), "/#skills")

        # Open redirect attempt ?next=https://evil.example falls back strictly to /
        code_ev, hdrs_ev, _ = _http_req(f"{self.meta2['authUrl']}&next=https://evil.example", opener=no_redir)
        self.assertEqual(code_ev, 302)
        self.assertEqual(hdrs_ev.get("Location"), "/")

    def test_end_to_end_record_compile_export_import_and_delete_via_http(self) -> None:
        op1 = self._bootstrap_opener(self.meta1)
        op2 = self._bootstrap_opener(self.meta2)
        h1 = {"X-CM-CSRF": self.meta1["csrfToken"], "Origin": self.meta1["url"]}
        h2 = {"X-CM-CSRF": self.meta2["csrfToken"], "Origin": self.meta2["url"]}

        # 1. Start recording via HTTP API
        c_st, _, b_st = _http_req(
            f"{self.meta1['url']}/api/skills/trace/start",
            method="POST",
            headers=h1,
            payload={"label": "demo_flow"},
            opener=op1,
        )
        self.assertEqual(c_st, 200)
        self.assertTrue(json.loads(b_st.decode("utf-8"))["ok"])

        # Verify /api/state reflects recordingActive=True
        c_state, _, b_state = _http_req(f"{self.meta1['url']}/api/state", opener=op1)
        self.assertEqual(c_state, 200)
        self.assertTrue(json.loads(b_state.decode("utf-8"))["skillSummary"]["recordingActive"])

        # 2. Record 2 compatible traces into sd1
        tids = _record_demo_pair(TraceRecorder(self.sd1), label="demo_flow")

        # 3. GET /api/skills sees 1 ready candidate
        c_sk, _, b_sk = _http_req(f"{self.meta1['url']}/api/skills", opener=op1)
        self.assertEqual(c_sk, 200)
        sk_state = json.loads(b_sk.decode("utf-8"))
        self.assertEqual(len(sk_state["candidates"]), 1)
        cand = sk_state["candidates"][0]
        self.assertEqual(cand["traceCount"], 2)

        # 4. 1-click Compile via HTTP API
        c_comp, _, b_comp = _http_req(
            f"{self.meta1['url']}/api/skills/compile",
            method="POST",
            headers=h1,
            payload={"skillId": "studio_invoice", "traceIds": tids, "description": "Compiled from Studio"},
            opener=op1,
        )
        self.assertEqual(c_comp, 200, b_comp)
        self.assertTrue(json.loads(b_comp.decode("utf-8"))["ok"])

        # 5. Export .cuskill.json via HTTP GET
        c_exp, hdrs_exp, b_exp = _http_req(f"{self.meta1['url']}/api/skills/export?id=studio_invoice", opener=op1)
        self.assertEqual(c_exp, 200)
        self.assertIn("studio_invoice.cuskill.json", hdrs_exp.get("Content-Disposition", ""))
        pack = json.loads(b_exp.decode("utf-8"))
        self.assertNotIn("skillHmac", pack)

        # 6. Import into server 2: Preview -> Confirm
        c_prev, _, b_prev = _http_req(
            f"{self.meta2['url']}/api/skills/import/preview",
            method="POST",
            headers=h2,
            payload={"pack": pack},
            opener=op2,
        )
        self.assertEqual(c_prev, 200, b_prev)
        prev_data = json.loads(b_prev.decode("utf-8"))
        self.assertTrue(prev_data["ok"])
        prev_hash = prev_data["previewHash"]

        # Missing confirmed=True -> 409 IMPORT_CONFIRM_REQUIRED
        c_no, _, _ = _http_req(
            f"{self.meta2['url']}/api/skills/import/confirm",
            method="POST",
            headers=h2,
            payload={"pack": pack, "previewHash": prev_hash, "confirmed": False},
            opener=op2,
        )
        self.assertEqual(c_no, 409)

        # Confirmed import -> 200 IMPORTED_SIGNED
        c_ok, _, b_ok = _http_req(
            f"{self.meta2['url']}/api/skills/import/confirm",
            method="POST",
            headers=h2,
            payload={"pack": pack, "previewHash": prev_hash, "confirmed": True},
            opener=op2,
        )
        self.assertEqual(c_ok, 200, b_ok)
        self.assertEqual(json.loads(b_ok.decode("utf-8"))["status"], "IMPORTED_SIGNED")
        self.assertEqual(SkillStore(self.sd2).load("studio_invoice", verify_hmac=True)["skillId"], "studio_invoice")

        # 7. Delete via HTTP API
        c_del, _, b_del = _http_req(
            f"{self.meta2['url']}/api/skills/delete",
            method="POST",
            headers=h2,
            payload={"skillId": "studio_invoice"},
            opener=op2,
        )
        self.assertEqual(c_del, 200)
        self.assertEqual(json.loads(b_del.decode("utf-8"))["status"], "DELETED")
        self.assertTrue(WormAuditLog(self.sd1).verify_chain()["ok"])
        self.assertTrue(WormAuditLog(self.sd2).verify_chain()["ok"])


class TestMcpBackendCliAndGuardParity(unittest.TestCase):
    def test_windows_backend_skill_all_methods_fixed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            backend = WindowsDesktopBackend(ensure_ready_fn=lambda _auto: (sd, None))

            # trace_start / trace_end (fixed start_trace / end_trace)
            res_s, err_s = backend.skill({"action": "trace_start", "name": "mcp_demo"})
            self.assertFalse(err_s, res_s)
            self.assertEqual(res_s["status"], "TRACE_STARTED")

            tids = _record_demo_pair(TraceRecorder(sd), label="mcp_demo")

            # compile (fixed signature + SkillStore.save)
            res_c, err_c = backend.skill({"action": "compile", "name": "mcp_skill", "trace_ids": tids, "desc": "via mcp"})
            self.assertFalse(err_c, res_c)
            self.assertEqual(res_c["status"], "COMPILED")

            # show (fixed store.load)
            res_sh, err_sh = backend.skill({"action": "show", "skill_id": "mcp_skill"})
            self.assertFalse(err_sh, res_sh)
            self.assertEqual(res_sh["skill"]["skillId"], "mcp_skill")

            # export (read-only portable pack)
            res_ex, err_ex = backend.skill({"action": "export", "skill_id": "mcp_skill"})
            self.assertFalse(err_ex, res_ex)
            self.assertNotIn("skillHmac", res_ex["pack"])

            # delete (fixed store.delete)
            res_d, err_d = backend.skill({"action": "delete", "skill_id": "mcp_skill"})
            self.assertFalse(err_d, res_d)
            self.assertEqual(res_d["status"], "DELETED")

    def test_cli_export_import_and_pre_tool_guard_force_ask(self) -> None:
        # pre_tool_guard MUST return force_ask for cm skill import
        dec = evaluate_pre_tool_use(
            {
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": "cm skill import demo.cuskill.json --approved"},
                },
                "cwd": str(ROOT),
            }
        )
        self.assertEqual(dec["decision"], "force_ask", dec)

        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            sd1, sd2 = Path(td1), Path(td2)
            rec = TraceRecorder(sd1)
            tids = _record_demo_pair(rec)
            sk = compile_skill_from_traces("cli_demo", rec.get_traces_by_ids(tids, include_active=True))
            SkillStore(sd1).save(sk)

            env1 = {**os.environ, "CM_STATE_DIR": str(sd1)}
            p_exp = subprocess.run(
                [sys.executable, str(CLI_DIR / "cm.py"), "skill", "export", "cli_demo"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env1,
                timeout=15,
            )
            self.assertEqual(p_exp.returncode, 0, p_exp.stderr)
            pack_file = sd2 / "cli_demo.cuskill.json"
            pack_file.write_text(p_exp.stdout, encoding="utf-8")

            env2 = {**os.environ, "CM_STATE_DIR": str(sd2)}
            # Without --approved -> exit 2 IMPORT_CONFIRM_REQUIRED
            p_no = subprocess.run(
                [sys.executable, str(CLI_DIR / "cm.py"), "skill", "import", str(pack_file)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env2,
                timeout=15,
            )
            self.assertEqual(p_no.returncode, 2, p_no.stdout + p_no.stderr)
            self.assertEqual(json.loads(p_no.stdout)["status"], "IMPORT_CONFIRM_REQUIRED")

            # With --approved -> exit 0 IMPORTED_SIGNED
            p_ok = subprocess.run(
                [sys.executable, str(CLI_DIR / "cm.py"), "skill", "import", str(pack_file), "--approved"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env2,
                timeout=15,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            self.assertEqual(json.loads(p_ok.stdout)["status"], "IMPORTED_SIGNED")
            self.assertEqual(SkillStore(sd2).load("cli_demo", verify_hmac=True)["skillId"], "cli_demo")


if __name__ == "__main__":
    unittest.main()
