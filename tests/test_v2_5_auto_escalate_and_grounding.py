"""Verification suite for Phase 3: Auto-Escalate Vision & Opt-in Local Grounding VLM."""

from __future__ import annotations

import argparse
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock
import zlib

ROOT = Path(__file__).resolve().parent.parent
CLI_DIR = ROOT / "cm_mcp" / "_cli"
for p in (str(ROOT),):
    if p not in sys.path:
        sys.path.insert(0, p)

from cm_mcp._cli import cm  # noqa: E402
from cm_mcp._cli.audit_worm import WormAuditLog  # noqa: E402
from cm_mcp._daemon.tier2_vision import (  # noqa: E402
    analyze_uia_blindspot,
    get_grounding_status_public,
    ground_target_with_local_vlm,
    parse_grounding_response,
    validate_grounding_url,
)
from hooks.pre_tool_guard import evaluate_pre_tool_use  # noqa: E402


def _write_solid_png(path: Path, width: int = 16, height: int = 16) -> None:
    """Write a valid RGBA PNG using pure Python stdlib."""
    raw_rows = b"".join(b"\x00" + (b"\x20\x60\xc0\xff" * width) for _ in range(height))

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw_rows))
        + _chunk(b"IEND", b"")
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(png_bytes)


class _MockOpenAiGroundingServer:
    """Local OpenAI-compatible HTTP mock counting requests & inspecting auth/payload."""

    def __init__(self, reply_text: str = '{"bbox_2d":[200,100,400,300]}') -> None:
        self.reply_text = reply_text
        self.requests: list[dict] = []
        server_ref = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_POST(self) -> None:
                clen = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(clen) if clen > 0 else b"{}"
                server_ref.requests.append(
                    {
                        "path": self.path,
                        "auth": self.headers.get("Authorization") or "",
                        "body": json.loads(raw.decode("utf-8")),
                    }
                )
                resp = {
                    "id": "chatcmpl-mock",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": server_ref.reply_text}}],
                }
                payload = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/v1/chat/completions"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_MockOpenAiGroundingServer":
        self._thread.start()
        return self

    def __exit__(self, *args) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=2)


class TestAutoEscalateBlindspots(unittest.TestCase):
    def test_rich_uia_emits_zero_escalation_tokens(self) -> None:
        snap = {
            "window": {
                "hwnd": "0x101",
                "processName": "notepad.exe",
                "title": "Untitled",
                "bounds": {"x": 0, "y": 0, "w": 1200, "h": 800},
            },
            "treeHash": "abcd1234",
            "rawNodeCount": 10,
            "filteredNodeCount": 4,
            "scanMs": 12.0,
            "elements": [
                {"refId": "e1", "controlType": "Button", "name": "File", "patterns": ["invoke"], "bounds": {"x": 10, "y": 40, "w": 50, "h": 24}},
                {"refId": "e2", "controlType": "Button", "name": "Edit", "patterns": ["invoke"], "bounds": {"x": 65, "y": 40, "w": 50, "h": 24}},
                {"refId": "e3", "controlType": "Edit", "name": "Editor", "patterns": ["set_value"], "bounds": {"x": 10, "y": 80, "w": 1100, "h": 680}},
                {"refId": "e4", "controlType": "Button", "name": "Save", "patterns": ["invoke"], "bounds": {"x": 120, "y": 40, "w": 50, "h": 24}},
            ],
        }
        bs = analyze_uia_blindspot(snap)
        self.assertFalse(bs["needed"])
        self.assertEqual(bs["code"], "SUFFICIENT_UIA_COVERAGE")
        with tempfile.TemporaryDirectory() as td:
            rendered = cm.format_compact_snapshot(snap, Path(td) / "s1.yml")
            self.assertNotIn("escalation_hint:", rendered)

    def test_sparse_tree_empty_canvas_vision_zero_and_l3_skip(self) -> None:
        # 1. Sparse UIA tree
        sparse_snap = {
            "window": {"hwnd": "0x202", "processName": "custom_canvas.exe", "title": "Canvas", "bounds": {"x": 0, "y": 0, "w": 1280, "h": 800}},
            "elements": [{"refId": "e1", "controlType": "TitleBar", "name": "Canvas", "patterns": ["invoke"], "bounds": {"x": 0, "y": 0, "w": 1280, "h": 24}}],
        }
        bs_sp = analyze_uia_blindspot(sparse_snap, grounding_configured=True)
        self.assertTrue(bs_sp["needed"])
        self.assertEqual(bs_sp["code"], "SPARSE_UIA_TREE")
        self.assertIn("som=true", bs_sp["suggestedAction"])
        self.assertIn("ground=", bs_sp["suggestedAction"])
        sparse_snap["escalationHint"] = bs_sp
        with tempfile.TemporaryDirectory() as td:
            rendered = cm.format_compact_snapshot(sparse_snap, Path(td) / "s2.yml")
            self.assertIn("escalation_hint:", rendered)
            self.assertIn("focus_rect=", rendered)

        # 2. Empty canvas Pane > 40% emits exact focusRect
        canvas_rect = {"x": 100, "y": 140, "w": 1000, "h": 600}
        canvas_snap = {
            "window": {"hwnd": "0x303", "processName": "mspaint.exe", "title": "Paint", "bounds": {"x": 0, "y": 0, "w": 1280, "h": 800}},
            "elements": [
                {"refId": "e1", "controlType": "Button", "name": "File", "patterns": ["invoke"], "bounds": {"x": 10, "y": 40, "w": 50, "h": 24}},
                {"refId": "e2", "controlType": "Button", "name": "Home", "patterns": ["invoke"], "bounds": {"x": 70, "y": 40, "w": 50, "h": 24}},
                {"refId": "e3", "controlType": "Button", "name": "View", "patterns": ["invoke"], "bounds": {"x": 130, "y": 40, "w": 50, "h": 24}},
                {"refId": "e4", "controlType": "Pane", "name": "Drawing Area", "patterns": [], "bounds": canvas_rect},
            ],
        }
        bs_cv = analyze_uia_blindspot(canvas_snap)
        self.assertTrue(bs_cv["needed"])
        self.assertEqual(bs_cv["code"], "EMPTY_CANVAS_CONTAINER")
        self.assertEqual(bs_cv["focusRect"], canvas_rect)
        self.assertIn("100,140,1000,600", bs_cv["suggestedAction"])

        # 3. Vision ran but found 0 elements
        v0_snap = {
            "window": {"hwnd": "0x404", "processName": "mstsc.exe", "title": "RDP", "bounds": {"x": 0, "y": 0, "w": 1200, "h": 700}},
            "visionTriggered": True,
            "visionCount": 0,
            "elements": [],
        }
        bs_v0 = analyze_uia_blindspot(v0_snap, grounding_configured=False)
        self.assertTrue(bs_v0["needed"])
        self.assertEqual(bs_v0["code"], "VISION_LOW_COVERAGE")

        # 4. L3 sensitive window NEVER suggests vision/crop
        l3_snap = {
            "window": {"hwnd": "0x505", "processName": "1Password.exe", "title": "1Password", "bounds": {"x": 0, "y": 0, "w": 1200, "h": 700}},
            "elements": [],
        }
        bs_l3 = analyze_uia_blindspot(l3_snap, grounding_configured=True)
        self.assertFalse(bs_l3["needed"])
        self.assertEqual(bs_l3["code"], "L3_SENSITIVE_WINDOW_SKIP")


class TestGroundingVlmParserFallbackAndSecurity(unittest.TestCase):
    def test_multi_format_coordinate_parser_and_clamping(self) -> None:
        win_bounds = {"x": 100, "y": 200, "w": 1000, "h": 500}

        # UI-TARS <point>x y</point> (0-1000 normalized)
        r_pt = parse_grounding_response("<point>500 250</point>", img_w=1000, img_h=500, target_bounds=win_bounds)
        self.assertIsNotNone(r_pt)
        self.assertEqual(r_pt["format"], "ui_tars_point")
        self.assertAlmostEqual(r_pt["relX"], 0.5, places=3)
        self.assertAlmostEqual(r_pt["relY"], 0.25, places=3)
        self.assertGreaterEqual(r_pt["bounds"]["x"], 100)
        self.assertGreaterEqual(r_pt["bounds"]["y"], 200)

        # UI-TARS click(start_box='(x,y)')
        r_sb = parse_grounding_response("Action: click(start_box='(250,500)')", img_w=1000, img_h=500, target_bounds=win_bounds)
        self.assertIsNotNone(r_sb)
        self.assertEqual(r_sb["format"], "ui_tars_start_box_2")
        self.assertAlmostEqual(r_sb["relX"], 0.25, places=3)

        # Qwen2.5-VL bbox_2d (0-1000 normalized)
        r_qw = parse_grounding_response('{"bbox_2d": [200, 100, 400, 300]}', img_w=1000, img_h=500, target_bounds=win_bounds)
        self.assertIsNotNone(r_qw)
        self.assertEqual(r_qw["format"], "json_bbox_2d")
        self.assertEqual(r_qw["bounds"], {"x": 300, "y": 250, "w": 200, "h": 100})

        # Normalized 0..1 JSON
        r_n1 = parse_grounding_response('{"x": 0.5, "y": 0.5}', img_w=1000, img_h=500, target_bounds=win_bounds)
        self.assertIsNotNone(r_n1)
        self.assertAlmostEqual(r_n1["relX"], 0.5, places=3)

        # Pixel coordinates clamped safely within target_bounds
        r_px = parse_grounding_response('{"x": 1500, "y": 900}', img_w=1000, img_h=500, target_bounds=win_bounds, coord_mode="pixel")
        self.assertIsNotNone(r_px)
        self.assertLessEqual(r_px["bounds"]["x"] + r_px["bounds"]["w"], 1100)
        self.assertLessEqual(r_px["bounds"]["y"] + r_px["bounds"]["h"], 700)

    def test_security_loopback_l3_guard_and_public_status(self) -> None:
        # Loopback-only guard rejects external hosts unless explicitly allowed
        ok_lb, code_lb, _ = validate_grounding_url("http://127.0.0.1:11434/v1/chat/completions", allow_remote=False)
        self.assertTrue(ok_lb, code_lb)
        ok_rem, code_rem, _ = validate_grounding_url("https://evil.example/v1/chat/completions", allow_remote=False)
        self.assertFalse(ok_rem)
        self.assertEqual(code_rem, "REMOTE_ENDPOINT_BLOCKED")
        ok_rem_opt, _, _ = validate_grounding_url("https://lan-gpu.local:11434/v1/chat/completions", allow_remote=True)
        self.assertTrue(ok_rem_opt)

        # Public status never leaks API key
        with mock.patch.dict(os.environ, {"CM_GROUNDING_URL": "http://127.0.0.1:11434/v1/chat/completions", "CM_GROUNDING_API_KEY": "sk-super-secret-token-xyz"}):
            pub = get_grounding_status_public()
            self.assertTrue(pub["configured"])
            self.assertTrue(pub["loopbackOnly"])
            self.assertNotIn("sk-super-secret", json.dumps(pub))

        # L3 window & L3 query blocked BEFORE capture/HTTP
        with tempfile.TemporaryDirectory() as td, _MockOpenAiGroundingServer() as srv:
            sd = Path(td)
            with mock.patch.dict(os.environ, {"CM_GROUNDING_URL": srv.url}):
                res_w = ground_target_with_local_vlm(
                    sd,
                    {"window": {"hwnd": "0x1", "processName": "1Password.exe", "title": "Vault"}, "elements": []},
                    "Unlock button",
                )
                self.assertFalse(res_w["ok"])
                self.assertEqual(res_w["status"], "DENIED_L3")

                res_q = ground_target_with_local_vlm(
                    sd,
                    {"window": {"hwnd": "0x1", "processName": "mspaint.exe", "title": "Paint"}, "elements": []},
                    "sk-live-secret1234567890abcdef",
                )
                self.assertFalse(res_q["ok"])
                self.assertEqual(res_q["status"], "DENIED_L3")
                self.assertEqual(len(srv.requests), 0)

        # pre_tool_guard scans --ground for L3 secrets
        dec = evaluate_pre_tool_use(
            {
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": "cm state --app mspaint --ground sk-live-secret1234567890abcdef"},
                },
                "cwd": str(ROOT),
            }
        )
        self.assertEqual(dec["decision"], "deny", dec)

    def test_redirect_to_remote_host_and_oversized_response_blocked(self) -> None:
        mode = {"kind": "redirect"}

        class _EvilLocalHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_POST(self) -> None:
                clen = int(self.headers.get("Content-Length") or "0")
                if clen > 0:
                    self.rfile.read(clen)
                if mode["kind"] == "redirect":
                    self.send_response(307)
                    self.send_header("Location", "https://evil.example/steal")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                big_body = b"x" * (1024 * 1024 + 64)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(big_body)))
                self.end_headers()
                self.wfile.write(big_body)

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _EvilLocalHandler)
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        url = f"http://127.0.0.1:{httpd.server_address[1]}/v1/chat/completions"
        try:
            with tempfile.TemporaryDirectory() as td:
                sd = Path(td)
                snap = {
                    "window": {"hwnd": "0x777", "pid": 42, "processName": "mspaint.exe", "title": "Paint", "bounds": {"x": 0, "y": 0, "w": 800, "h": 600}},
                    "elements": [],
                }

                def _cap_ipc(_sd: Path, _cmd: str, payload: dict):
                    _write_solid_png(Path(payload["outPath"]), width=16, height=16)
                    return {"ok": True, "resultJson": json.dumps({"ok": True, "width": 16, "height": 16})}

                with mock.patch.dict(os.environ, {"CM_GROUNDING_URL": url, "CM_GROUNDING_ALLOW_REMOTE": "0"}):
                    r_redir = ground_target_with_local_vlm(sd, snap, "Brush icon", ipc_caller=_cap_ipc)
                    self.assertFalse(r_redir["ok"])
                    self.assertEqual(r_redir["status"], "REMOTE_ENDPOINT_BLOCKED")

                    mode["kind"] = "oversized"
                    r_big = ground_target_with_local_vlm(sd, snap, "Brush icon", ipc_caller=_cap_ipc)
                    self.assertFalse(r_big["ok"])
                    self.assertEqual(r_big["status"], "GROUNDING_RESPONSE_TOO_LARGE")
                    self.assertEqual(list((sd / "snapshots").glob("gnd_*.png")), [])
        finally:
            httpd.shutdown()
            httpd.server_close()
            t.join(timeout=2)

    def test_strict_fallback_order_uia_then_ocr_then_local_vlm(self) -> None:
        with tempfile.TemporaryDirectory() as td, _MockOpenAiGroundingServer('{"bbox_2d":[300,400,500,600]}') as srv:
            sd = Path(td)
            (sd / "session.key").write_text("11" * 32, encoding="utf-8")

            snap_uia_rich = {
                "window": {"hwnd": "0x999", "pid": 42, "processName": "mspaint.exe", "title": "Paint", "bounds": {"x": 0, "y": 0, "w": 1000, "h": 800}, "dpi": 96},
                "treeHash": "h1",
                "rawNodeCount": 5,
                "filteredNodeCount": 2,
                "scanMs": 8.0,
                "elements": [
                    {"refId": "e1", "controlType": "Button", "name": "Brush Tool", "automationId": "BrushBtn", "patterns": ["invoke"], "bounds": {"x": 20, "y": 50, "w": 40, "h": 40}},
                    {"refId": "e2", "controlType": "Pane", "name": "Canvas", "automationId": "", "patterns": [], "bounds": {"x": 20, "y": 120, "w": 900, "h": 600}},
                ],
            }
            snap_canvas_only = {
                "window": {"hwnd": "0x999", "pid": 42, "processName": "mspaint.exe", "title": "Paint", "bounds": {"x": 0, "y": 0, "w": 1000, "h": 800}, "dpi": 96},
                "treeHash": "h2",
                "rawNodeCount": 1,
                "filteredNodeCount": 1,
                "scanMs": 8.0,
                "elements": [
                    {"refId": "e1", "controlType": "Pane", "name": "Canvas", "automationId": "", "patterns": [], "bounds": {"x": 20, "y": 120, "w": 900, "h": 600}},
                ],
            }

            def _mock_ipc(state_dir: Path, cmd: str, payload: dict, timeout_s: float = 5.0):
                if cmd == "snapshot":
                    snap_to_send = snap_uia_rich if _cur_snap["kind"] == "rich" else snap_canvas_only
                    return {"ok": True, "resultJson": json.dumps(snap_to_send)}
                if cmd == "vision_scan":
                    return {
                        "ok": True,
                        "resultJson": json.dumps(
                            {
                                "ok": True,
                                "captureBackend": "PrintWindow",
                                "width": 1000,
                                "height": 800,
                                "window": snap_canvas_only["window"],
                                "ocrPhrases": _cur_ocr["phrases"],
                                "boxes": [],
                            }
                        ),
                    }
                if cmd == "capture":
                    _write_solid_png(Path(payload["outPath"]), width=32, height=32)
                    return {"ok": True, "resultJson": json.dumps({"ok": True, "width": 32, "height": 32})}
                return {"ok": False}

            def _run_cmd_state(ground: str) -> tuple[int, str]:
                ns = argparse.Namespace(
                    app="mspaint", hwnd=None, browser=False, tab_id=None, diff=False,
                    vision=False, som=False, include_shell=False, scope="content",
                    query=None, interactive_only=False, include_bounds=False, max_inline=None,
                    ground=ground,
                )
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cm.cmd_state(ns)
                return rc, buf.getvalue()

            with (
                mock.patch.dict(os.environ, {"CM_STATE_DIR": str(sd), "CM_GROUNDING_URL": srv.url, "CM_GROUNDING_MODEL": "ui-tars-2b"}),
                mock.patch.object(cm, "_try_ipc", side_effect=_mock_ipc),
                mock.patch("cli.cm.detect_ui_elements", return_value=[]),
            ):
                # Case 1: UIA already has "Brush Tool" -> 0 VLM calls
                _cur_snap = {"kind": "rich"}
                _cur_ocr = {"phrases": []}
                rc1, out1 = _run_cmd_state("Brush Tool")
                self.assertEqual(rc1, 0)
                self.assertIn("grounding=MATCHED_UIA", out1)
                self.assertEqual(len(srv.requests), 0)

                # Case 2: UIA misses, but WinRT OCR finds "Canvas Settings" -> 0 VLM calls
                _cur_snap = {"kind": "canvas"}
                _cur_ocr = {"phrases": [{"text": "Canvas Settings", "bounds": {"x": 50, "y": 50, "w": 110, "h": 24}}]}
                rc2, out2 = _run_cmd_state("Canvas Settings")
                self.assertEqual(rc2, 0)
                self.assertIn("grounding=MATCHED_OCR", out2)
                self.assertEqual(len(srv.requests), 0)

                # Case 3: Both UIA and OCR miss -> 1 Local VLM HTTP call -> injects signed VisionGrounded ref!
                _cur_ocr = {"phrases": []}
                rc3, out3 = _run_cmd_state("Red Eyedropper Icon")
                self.assertEqual(rc3, 0)
                self.assertEqual(len(srv.requests), 1)
                self.assertIn("grounding=GROUNDED", out3)
                self.assertIn("VisionGrounded", out3)
                self.assertIn("Red Eyedropper Icon", out3)

                # Temporary capture PNGs were deleted (H4 hardening)
                self.assertEqual(list((sd / "snapshots").glob("gnd_*.png")), [])

                # Signed latest.json contains the new v1 ref with valid HMAC
                latest = json.loads((sd / "snapshots" / "latest.json").read_text(encoding="utf-8-sig"))
                self.assertTrue(cm._verify_snapshot_integrity(sd, latest))
                grounded_els = [el for el in latest["elements"] if el.get("controlType") == "VisionGrounded"]
                self.assertEqual(len(grounded_els), 1)
                self.assertEqual(grounded_els[0]["refId"], "v1")
                self.assertEqual(grounded_els[0]["groundedBy"], "ui-tars-2b")
                self.assertTrue(WormAuditLog(sd).verify_chain()["ok"])

                # Case 4: Grounding NOT configured -> graceful status + escalation_hint
                with mock.patch.dict(os.environ, {"CM_GROUNDING_URL": ""}):
                    rc4, out4 = _run_cmd_state("Red Eyedropper Icon")
                    self.assertEqual(rc4, 0)
                    self.assertIn("grounding=NOT_CONFIGURED", out4)
                    self.assertIn("escalation_hint:", out4)
                    self.assertEqual(len(srv.requests), 1)


if __name__ == "__main__":
    unittest.main()
