"""Suite #25 (v3.2.0): Wave 2A/2B core, OCR word-span drag, background_only parity & Azure WAA sharding."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT),):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


class TestAutoRoiTerminalExclusion(unittest.TestCase):
    def test_auto_roi_excludes_text_terminals_and_triggers_for_calc_canvas(self):
        from cm_mcp._daemon.tier2_vision.router import analyze_uia_blindspot

        def make_snapshot(process_name: str) -> dict:
            elements = [
                {
                    "controlType": "Pane",
                    "name": "",
                    "bounds": {"x": 0, "y": 28, "w": 1200, "h": 600},
                    "patterns": [],
                }
            ]
            for i in range(9):
                elements.append(
                    {
                        "controlType": "Button",
                        "name": f"Button {i}",
                        "bounds": {"x": 20 + i * 40, "y": 660, "w": 30, "h": 20},
                        "patterns": ["invoke"],
                    }
                )
            assert len(elements) == 10
            return {
                "window": {
                    "processName": process_name,
                    "title": "Untitled - Test",
                    "hwnd": "0x00001234",
                    "bounds": {"x": 0, "y": 0, "w": 1200, "h": 800},
                    "clientTopOffset": 28,
                },
                "elements": elements,
                "maxEmptyContainerRatio": 0.75,
            }

        for process_name in ("notepad.exe", "WindowsTerminal.exe"):
            result = analyze_uia_blindspot(make_snapshot(process_name))
            self.assertIs(result.get("needed"), False, f"{process_name}: {result}")
            self.assertEqual(result.get("code"), "SUFFICIENT_UIA_COVERAGE", process_name)

        for process_name in ("soffice.bin", "vlc.exe"):
            result = analyze_uia_blindspot(make_snapshot(process_name))
            self.assertIs(result.get("needed"), True, f"{process_name}: {result}")
            self.assertEqual(result.get("code"), "EMPTY_CANVAS_CONTAINER", process_name)
            focus_rect = result.get("focusRect")
            self.assertIsInstance(focus_rect, dict, f"{process_name}: {result}")
            for key in ("x", "y", "w", "h"):
                self.assertIn(key, focus_rect)
            self.assertGreater(int(focus_rect["w"]), 0)
            self.assertGreater(int(focus_rect["h"]), 0)


class TestHybridOverlapDedup(unittest.TestCase):
    def test_hybrid_overlap_ratio_dedup_suppresses_gt_10pct_only_when_enabled(self):
        from cm_mcp._daemon.tier2_vision.fusion import fuse_uia_and_vision, overlap_ratio

        disjoint_a = {"x": 0, "y": 0, "w": 10, "h": 10}
        disjoint_b = {"x": 50, "y": 50, "w": 10, "h": 10}
        self.assertAlmostEqual(overlap_ratio(disjoint_a, disjoint_b), 0.0, places=6)

        partial_a = {"x": 0, "y": 0, "w": 20, "h": 20}
        partial_b = {"x": 15, "y": 0, "w": 20, "h": 20}
        self.assertAlmostEqual(overlap_ratio(partial_a, partial_b), 0.25, places=6)

        outer = {"x": 0, "y": 0, "w": 100, "h": 100}
        inner = {"x": 10, "y": 10, "w": 20, "h": 20}
        self.assertAlmostEqual(overlap_ratio(outer, inner), 1.0, places=6)

        snapshot = {
            "window": {
                "hwnd": "0x00000042",
                "title": "Document",
                "bounds": {"x": 0, "y": 0, "w": 600, "h": 500},
                "clientTopOffset": 30,
            },
            "elements": [
                {
                    "refId": "e1",
                    "controlType": "Button",
                    "name": "Save Copy",
                    "bounds": {"x": 100, "y": 100, "w": 100, "h": 40},
                    "patterns": ["invoke"],
                }
            ],
        }
        # Overlaps the interactive UIA button by 800 / (100*40) = 20% while
        # staying well below the legacy IoU >= 0.6 / containment >= 0.80 gates.
        ocr_phrases = [
            {
                "text": "Save label",
                "bounds": {"x": 180, "y": 100, "w": 100, "h": 40},
                "confidence": 0.9,
            }
        ]

        legacy = fuse_uia_and_vision(
            snapshot, ocr_phrases, [], uia_overlap_threshold=None
        )
        self.assertEqual(legacy.get("visionCount"), 1, legacy)
        self.assertEqual(int(legacy.get("deduped_by_overlap", -1)), 0, legacy)

        deduped = fuse_uia_and_vision(
            snapshot, ocr_phrases, [], uia_overlap_threshold=0.10
        )
        self.assertEqual(deduped.get("visionCount"), 0, deduped)
        self.assertGreaterEqual(int(deduped.get("deduped_by_overlap", 0)), 1, deduped)
        self.assertEqual(
            int(deduped.get("dedupedByOverlap", 0)),
            int(deduped.get("deduped_by_overlap", 0)),
            deduped,
        )

    def test_container_roles_do_not_suppress_inner_ocr(self):
        from cm_mcp._daemon.tier2_vision.fusion import fuse_uia_and_vision

        for control_type, patterns in (
            ("Document", ["grid", "table"]),
            ("Document", ["scroll"]),
            ("Pane", ["grid", "table"]),
            ("Pane", ["scroll"]),
        ):
            with self.subTest(controlType=control_type, patterns=patterns):
                snapshot = {
                    "window": {
                        "hwnd": "0x00000043",
                        "title": "Sheet",
                        "bounds": {"x": 0, "y": 0, "w": 800, "h": 600},
                        "clientTopOffset": 30,
                    },
                    "elements": [
                        {
                            "refId": "e1",
                            "controlType": control_type,
                            "name": "",
                            "bounds": {"x": 0, "y": 30, "w": 800, "h": 570},
                            "patterns": patterns,
                        }
                    ],
                }
                ocr_phrases = [
                    {
                        "text": "Inner Cell",
                        "bounds": {"x": 100, "y": 120, "w": 90, "h": 24},
                        "confidence": 0.9,
                    }
                ]
                for threshold in (None, 0.35):
                    fused = fuse_uia_and_vision(
                        snapshot, ocr_phrases, [], uia_overlap_threshold=threshold
                    )
                    self.assertEqual(
                        fused.get("visionCount"),
                        1,
                        (control_type, patterns, threshold, fused),
                    )
                    self.assertEqual(
                        int(fused.get("deduped_by_overlap", -1)), 0, fused
                    )

    def test_overlap_threshold_035_keeps_20pct_and_suppresses_50pct_button_overlap(
        self,
    ):
        from cm_mcp._daemon.tier2_vision.fusion import fuse_uia_and_vision

        def run(ocr_bounds):
            snapshot = {
                "window": {
                    "hwnd": "0x00000044",
                    "title": "Document",
                    "bounds": {"x": 0, "y": 0, "w": 600, "h": 500},
                    "clientTopOffset": 30,
                },
                "elements": [
                    {
                        "refId": "e1",
                        "controlType": "Button",
                        "name": "Save Copy",
                        "bounds": {"x": 100, "y": 100, "w": 100, "h": 40},
                        "patterns": ["invoke"],
                    }
                ],
            }
            ocr_phrases = [
                {"text": "Save label", "bounds": ocr_bounds, "confidence": 0.9}
            ]
            return fuse_uia_and_vision(
                snapshot, ocr_phrases, [], uia_overlap_threshold=0.35
            )

        kept = run({"x": 180, "y": 100, "w": 100, "h": 40})
        self.assertEqual(kept.get("visionCount"), 1, kept)
        self.assertEqual(int(kept.get("deduped_by_overlap", -1)), 0, kept)

        suppressed = run({"x": 150, "y": 100, "w": 100, "h": 40})
        self.assertEqual(suppressed.get("visionCount"), 0, suppressed)
        self.assertGreaterEqual(
            int(suppressed.get("deduped_by_overlap", 0)), 1, suppressed
        )


class TestTier2RouterTextTerminalExclusion(unittest.TestCase):
    def test_should_trigger_tier2_skips_empty_container_for_text_terminals(self):
        from cm_mcp._daemon.tier2_vision.router import should_trigger_tier2

        def make_snapshot(process_name: str) -> dict:
            elements = []
            for i in range(4):
                elements.append(
                    {
                        "controlType": "Button",
                        "name": f"Button {i}",
                        "bounds": {"x": 20 + i * 80, "y": 100, "w": 40, "h": 24},
                        "patterns": ["invoke"],
                    }
                )
            return {
                "window": {
                    "processName": process_name,
                    "title": "Untitled - Test",
                    "hwnd": "0x00001235",
                    "bounds": {"x": 0, "y": 0, "w": 1200, "h": 800},
                    "clientTopOffset": 28,
                },
                "elements": elements,
                "maxEmptyContainerRatio": 0.75,
            }

        for process_name in ("notepad.exe", "WindowsTerminal.exe"):
            triggered, reason = should_trigger_tier2(make_snapshot(process_name))
            self.assertIs(triggered, False, f"{process_name}: {reason}")
            self.assertEqual(reason, "SUFFICIENT_UIA_COVERAGE", process_name)

        triggered, reason = should_trigger_tier2(make_snapshot("soffice.bin"))
        self.assertIs(triggered, True, reason)
        self.assertIn("EMPTY_CANVAS_CONTAINER", reason)


class TestOcrWordSpanDrag(unittest.TestCase):
    def test_ocr_word_span_grounding_and_mouse_drag_integration(self):
        from cm_mcp._daemon.tier2_vision.word_span import (
            find_phrase_box,
            normalize_ocr_tokens,
            resolve_word_span_drag,
        )

        line_boxes = [
            {"text": "Hello brave world", "bounds": {"x": 10, "y": 20, "w": 150, "h": 20}},
            {"text": "Second line here", "bounds": {"x": 10, "y": 60, "w": 150, "h": 20}},
        ]
        tokens = normalize_ocr_tokens(line_boxes)
        self.assertEqual(
            [t["text"] for t in tokens],
            ["Hello", "brave", "world", "Second", "line", "here"],
        )
        for token in tokens:
            self.assertGreater(float(token["bounds"]["w"]), 0.0)
            self.assertGreater(float(token["bounds"]["h"]), 0.0)
        self.assertLessEqual(tokens[0]["bounds"]["x"], tokens[1]["bounds"]["x"])
        self.assertLessEqual(tokens[1]["bounds"]["x"], tokens[2]["bounds"]["x"])
        self.assertAlmostEqual(
            float(tokens[2]["bounds"]["x"]) + float(tokens[2]["bounds"]["w"]),
            160.0,
            delta=0.05,
        )

        phrase_box = find_phrase_box(line_boxes, "brave world")
        self.assertIsNotNone(phrase_box)
        self.assertEqual(phrase_box["text"], "brave world")
        self.assertAlmostEqual(float(phrase_box["x"]), float(tokens[1]["bounds"]["x"]), delta=0.05)
        self.assertAlmostEqual(
            float(phrase_box["x"]) + float(phrase_box["w"]),
            160.0,
            delta=0.05,
        )
        self.assertIsNone(find_phrase_box(line_boxes, "missing phrase"))

        repeated = [
            {
                "text": "alpha target beta target gamma",
                "bounds": {"x": 0, "y": 0, "w": 300, "h": 20},
            }
        ]
        first_target = find_phrase_box(repeated, "target")
        self.assertIsNotNone(first_target)
        self.assertEqual(first_target["text"], "target")
        self.assertLess(float(first_target["x"]), 150.0)

        # "beta" -> "target" must skip the earlier "target" and pick the later one.
        span = resolve_word_span_drag(repeated, "beta", "target")
        self.assertIs(span.get("ok"), True, span)
        self.assertGreater(span["end"]["x"], span["start"]["x"], span)
        self.assertGreater(
            float(span["endBox"]["x"]), float(span["startBox"]["x"]), span
        )
        self.assertEqual(span["endBox"]["text"].lower(), "target")

        missing_start = resolve_word_span_drag(repeated, "does-not-exist", "beta")
        self.assertIs(missing_start.get("ok"), False, missing_start)
        self.assertEqual(missing_start.get("status"), "PHRASE_NOT_FOUND", missing_start)

        missing_end = resolve_word_span_drag(repeated, "alpha", "does-not-exist")
        self.assertIs(missing_end.get("ok"), False, missing_end)
        self.assertEqual(missing_end.get("status"), "PHRASE_NOT_FOUND", missing_end)

        from cm_mcp.backends import windows as win_backend
        from cm_mcp.backends.windows import WindowsDesktopBackend

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            backend = WindowsDesktopBackend(
                root_dir=ROOT,
                ensure_ready_fn=lambda auto_start=True: (state_dir, None),
            )
            exec_result = {
                "ok": True,
                "status": "CHANGED",
                "effect": "changed",
                "verifiedBy": "tree_hash",
            }
            with mock.patch.dict(os.environ, {"CM_DISABLE_STATUS_OVERLAY": "1"}), \
                    mock.patch.object(
                        backend,
                        "_resolve_ocr_word_span",
                        return_value={
                            "ok": True,
                            "start": {"x": 15, "y": 25},
                            "end": {"x": 115, "y": 225},
                        },
                    ) as mock_resolve, \
                    mock.patch.object(
                        win_backend.cm,
                        "_execute_mouse_action",
                        return_value=dict(exec_result),
                    ) as mock_exec:
                payload, is_err = backend.mouse(
                    {
                        "action": "drag",
                        "x": 1,
                        "y": 2,
                        "end_x": 3,
                        "end_y": 4,
                        "start_phrase": "alpha",
                        "end_phrase": "target",
                        "hwnd": "0x00000042",
                        "return_state": False,
                    }
                )
                self.assertIsInstance(payload, dict, payload)
                self.assertIs(payload.get("ok"), True, payload)
                self.assertIs(is_err, False)
                self.assertEqual(mock_resolve.call_count, 1)
                self.assertEqual(mock_exec.call_count, 1)
                kwargs = mock_exec.call_args.kwargs
                self.assertEqual(kwargs.get("action"), "drag")
                self.assertEqual(
                    (
                        kwargs.get("x"),
                        kwargs.get("y"),
                        kwargs.get("end_x"),
                        kwargs.get("end_y"),
                    ),
                    (15, 25, 115, 225),
                )

            with mock.patch.dict(os.environ, {"CM_DISABLE_STATUS_OVERLAY": "1"}), \
                    mock.patch.object(
                        backend,
                        "_resolve_ocr_word_span",
                        return_value={
                            "ok": False,
                            "status": "PHRASE_NOT_FOUND",
                            "detail": "Phrase missing from OCR.",
                        },
                    ) as mock_resolve_missing, \
                    mock.patch.object(
                        win_backend.cm,
                        "_execute_mouse_action",
                        return_value=dict(exec_result),
                    ) as mock_exec_missing:
                payload, is_err = backend.mouse(
                    {
                        "action": "drag",
                        "x": 1,
                        "y": 2,
                        "end_x": 3,
                        "end_y": 4,
                        "start_phrase": "alpha",
                        "end_phrase": "target",
                        "hwnd": "0x00000042",
                        "return_state": False,
                    }
                )
                self.assertIsInstance(payload, dict, payload)
                self.assertIs(payload.get("ok"), False, payload)
                self.assertEqual(payload.get("status"), "PHRASE_NOT_FOUND", payload)
                self.assertEqual(payload.get("effect"), "refused", payload)
                self.assertTrue(str(payload.get("hint") or "").strip(), payload)
                self.assertIs(is_err, True)
                self.assertEqual(mock_resolve_missing.call_count, 1)
                self.assertEqual(mock_exec_missing.call_count, 0)


class TestBackgroundOnlyParity(unittest.TestCase):
    def test_background_only_parity_for_cm_key_and_cm_batch(self):
        from cm_mcp.backends import windows as win_backend
        from cm_mcp.backends.windows import WindowsDesktopBackend

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            backend = WindowsDesktopBackend(
                root_dir=ROOT,
                ensure_ready_fn=lambda auto_start=True: (state_dir, None),
            )

            with mock.patch.dict(os.environ, {"CM_DISABLE_STATUS_OVERLAY": "1"}), \
                    mock.patch.object(win_backend.cm, "_execute_key_action") as mock_key_exec:
                payload, is_err = backend.key(
                    {
                        "keys_or_text": "Ctrl+S",
                        "mode": "hotkey",
                        "background_only": True,
                        "return_state": False,
                    }
                )
                self.assertIsInstance(payload, dict, payload)
                self.assertIs(payload.get("ok"), False, payload)
                self.assertEqual(payload.get("status"), "NEEDS_FOREGROUND", payload)
                self.assertEqual(payload.get("effect"), "refused", payload)
                self.assertTrue(str(payload.get("hint") or "").strip(), payload)
                self.assertIs(is_err, True)
                self.assertEqual(mock_key_exec.call_count, 0)

            with mock.patch.dict(os.environ, {"CM_DISABLE_STATUS_OVERLAY": "1"}), \
                    mock.patch.object(win_backend, "_run_captured") as mock_run_batch:
                mouse_batch = [
                    {"type": "mouse", "action": "click", "x": 100, "y": 200}
                ]
                payload, is_err = backend.batch(
                    {
                        "actions": mouse_batch,
                        "background_only": True,
                        "return_state": False,
                    }
                )
                self.assertIsInstance(payload, dict, payload)
                self.assertIs(payload.get("ok"), False, payload)
                self.assertEqual(payload.get("status"), "NEEDS_FOREGROUND", payload)
                self.assertEqual(payload.get("effect"), "refused", payload)
                self.assertTrue(str(payload.get("hint") or "").strip(), payload)
                self.assertIs(is_err, True)

                key_batch = [{"key": "Ctrl+S", "mode": "hotkey"}]
                payload, is_err = backend.batch(
                    {
                        "actions": key_batch,
                        "background_only": True,
                        "return_state": False,
                    }
                )
                self.assertIsInstance(payload, dict, payload)
                self.assertIs(payload.get("ok"), False, payload)
                self.assertEqual(payload.get("status"), "NEEDS_FOREGROUND", payload)
                self.assertEqual(payload.get("effect"), "refused", payload)
                self.assertTrue(str(payload.get("hint") or "").strip(), payload)
                self.assertIs(is_err, True)
                self.assertEqual(mock_run_batch.call_count, 0)


class TestBackgroundOnlyImplicitMouseAndOcrWords(unittest.TestCase):
    def test_background_only_batch_refuses_implicit_mouse_step(self):
        from cm_mcp.backends import windows as win_backend
        from cm_mcp.backends.windows import WindowsDesktopBackend

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            backend = WindowsDesktopBackend(
                root_dir=ROOT,
                ensure_ready_fn=lambda auto_start=True: (state_dir, None),
            )
            with mock.patch.dict(os.environ, {"CM_DISABLE_STATUS_OVERLAY": "1"}), \
                    mock.patch.object(
                        win_backend.cm, "_execute_mouse_action"
                    ) as mock_mouse_exec, \
                    mock.patch.object(win_backend, "_run_captured") as mock_run_batch:
                payload, is_err = backend.batch(
                    {
                        "actions": [{"action": "click", "x": 100, "y": 200}],
                        "background_only": True,
                        "return_state": False,
                    }
                )
                self.assertIsInstance(payload, dict, payload)
                self.assertIs(payload.get("ok"), False, payload)
                self.assertEqual(payload.get("status"), "NEEDS_FOREGROUND", payload)
                self.assertEqual(payload.get("effect"), "refused", payload)
                self.assertTrue(str(payload.get("hint") or "").strip(), payload)
                self.assertIs(is_err, True)
                self.assertEqual(mock_mouse_exec.call_count, 0)
                self.assertEqual(mock_run_batch.call_count, 0)

    def test_mouse_requires_x_and_y_and_refuses_invalid_args(self):
        from cm_mcp.backends import windows as win_backend
        from cm_mcp.backends.windows import WindowsDesktopBackend

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            backend = WindowsDesktopBackend(
                root_dir=ROOT,
                ensure_ready_fn=lambda auto_start=True: (state_dir, None),
            )
            with mock.patch.dict(os.environ, {"CM_DISABLE_STATUS_OVERLAY": "1"}), \
                    mock.patch.object(
                        win_backend.cm, "_execute_mouse_action"
                    ) as mock_mouse_exec:
                payload, is_err = backend.mouse({"action": "click"})
                self.assertIsInstance(payload, dict, payload)
                self.assertIs(payload.get("ok"), False, payload)
                self.assertEqual(payload.get("status"), "INVALID_ARGS", payload)
                self.assertEqual(payload.get("effect"), "refused", payload)
                self.assertIs(is_err, True)
                self.assertEqual(mock_mouse_exec.call_count, 0)

                payload, is_err = backend.mouse(
                    {
                        "action": "drag",
                        "x": 10,
                        "y": 10,
                        "end_x": True,
                        "end_y": 20,
                    }
                )
                self.assertIsInstance(payload, dict, payload)
                self.assertIs(payload.get("ok"), False, payload)
                self.assertEqual(payload.get("status"), "INVALID_ARGS", payload)
                self.assertEqual(payload.get("effect"), "refused", payload)
                self.assertIs(is_err, True)
                self.assertEqual(mock_mouse_exec.call_count, 0)

    def test_resolve_ocr_word_span_cli_fallback_requests_ocr_words_without_boxes(self):
        from cm_mcp.backends import windows as win_backend
        from cm_mcp.backends.windows import WindowsDesktopBackend

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            backend = WindowsDesktopBackend(
                root_dir=ROOT,
                ensure_ready_fn=lambda auto_start=True: (state_dir, None),
            )
            cli_result = {
                "ok": True,
                "ocrWords": [
                    {"text": "alpha", "bounds": {"x": 10, "y": 20, "w": 40, "h": 20}},
                    {"text": "target", "bounds": {"x": 100, "y": 20, "w": 50, "h": 20}},
                ],
            }
            with mock.patch.object(
                win_backend.cm, "_try_ipc", return_value=None
            ), mock.patch.object(
                win_backend.cm, "_run_engine", return_value=cli_result
            ) as mock_run_engine:
                span = backend._resolve_ocr_word_span(
                    state_dir, "alpha", "target", hwnd="0x00000042"
                )
            self.assertEqual(mock_run_engine.call_count, 1)
            argv = mock_run_engine.call_args.args[0]
            self.assertEqual(argv[0], "capture")
            self.assertIn("--include-ocr-words", argv)
            self.assertIn("--no-boxes", argv)
            self.assertIs(span.get("ok"), True, span)

    def test_resolve_ocr_word_span_requests_words_and_prefers_ocr_words(self):
        from cm_mcp.backends import windows as win_backend
        from cm_mcp.backends.windows import WindowsDesktopBackend

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            backend = WindowsDesktopBackend(
                root_dir=ROOT,
                ensure_ready_fn=lambda auto_start=True: (state_dir, None),
            )
            ipc_result = {
                "ok": True,
                "resultJson": json.dumps(
                    {
                        "ok": True,
                        "ocrWords": [
                            {
                                "text": "alpha",
                                "bounds": {"x": 10, "y": 20, "w": 40, "h": 20},
                            },
                            {
                                "text": "beta",
                                "bounds": {"x": 60, "y": 20, "w": 30, "h": 20},
                            },
                            {
                                "text": "target",
                                "bounds": {"x": 100, "y": 20, "w": 50, "h": 20},
                            },
                        ],
                        "ocrPhrases": [
                            {
                                "text": "unrelated text",
                                "bounds": {"x": 400, "y": 400, "w": 100, "h": 20},
                            }
                        ],
                    }
                ),
            }
            with mock.patch.object(
                win_backend.cm, "_try_ipc", return_value=ipc_result
            ) as mock_ipc:
                span = backend._resolve_ocr_word_span(
                    state_dir, "alpha", "target", hwnd="0x00000042"
                )
            self.assertEqual(mock_ipc.call_count, 1)
            _state_dir, method, payload = mock_ipc.call_args.args[:3]
            self.assertEqual(method, "vision_scan")
            self.assertIs(payload.get("includeOcrWords"), True, payload)
            self.assertIs(payload.get("detectBoxes"), False, payload)
            self.assertIs(span.get("ok"), True, span)
            self.assertEqual(span.get("start"), {"x": 10, "y": 30}, span)
            self.assertEqual(span.get("end"), {"x": 150, "y": 30}, span)


class TestPureStdlibCalcHelper(unittest.TestCase):
    def test_pure_stdlib_calc_helper_ods_xlsx_and_lockfile_fail_closed(self):
        from cm_mcp._cli import calc_helper, tier0

        ods_content = """<?xml version="1.0" encoding="UTF-8"?>
<office:document-content
    xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
    xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"
    xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"
    office:version="1.2">
  <office:body>
    <office:spreadsheet>
      <table:table table:name="Sheet1">
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>Header</text:p></table:table-cell>
        </table:table-row>
      </table:table>
    </office:spreadsheet>
  </office:body>
</office:document-content>
"""

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ods_path = tmp / "book.ods"
            with zipfile.ZipFile(ods_path, "w") as zf:
                zi = zipfile.ZipInfo("mimetype")
                zi.compress_type = zipfile.ZIP_STORED
                zf.writestr(zi, "application/vnd.oasis.opendocument.spreadsheet")
                zf.writestr("content.xml", ods_content.encode("utf-8"))

            write_res = calc_helper.write_ods_cells(
                ods_path,
                "Sheet1",
                {"A1": "Total", "B2": 42, "B3": "=SUM(B1:B2)"},
            )
            self.assertIs(write_res.get("ok"), True, write_res)
            self.assertEqual(write_res.get("status"), "OK", write_res)
            self.assertEqual(write_res.get("updatedCells"), 3, write_res)

            summary = calc_helper.read_ods_summary(ods_path)
            self.assertIs(summary.get("ok"), True, summary)
            self.assertEqual(summary.get("status"), "OK", summary)
            self.assertEqual(summary.get("format"), "ods", summary)
            self.assertEqual(summary.get("sheetNames"), ["Sheet1"], summary)
            rows = summary["sheets"][0]["rows"]
            self.assertEqual(rows[0][0], "Total", rows)
            self.assertEqual(rows[1][1], 42, rows)
            self.assertEqual(rows[2][1], "=SUM(B1:B2)", rows)
            with zipfile.ZipFile(ods_path, "r") as zf:
                xml_text = zf.read("content.xml").decode("utf-8")
            self.assertIn("table:formula", xml_text)
            self.assertIn("SUM([.B1:.B2])", xml_text)

            # LibreOffice owner lock file must fail closed without touching bytes.
            lock_path = tmp / ".~lock.book.ods#"
            lock_path.write_text("locked", encoding="utf-8")
            before_bytes = ods_path.read_bytes()
            self.assertEqual(calc_helper.check_spreadsheet_lock(ods_path), lock_path.name)
            locked_res = calc_helper.write_ods_cells(
                ods_path, "Sheet1", {"A1": "Changed"}
            )
            self.assertIs(locked_res.get("ok"), False, locked_res)
            self.assertEqual(locked_res.get("status"), "FILE_LOCKED_BY_APP", locked_res)
            self.assertEqual(locked_res.get("lockFile"), lock_path.name, locked_res)
            self.assertEqual(ods_path.read_bytes(), before_bytes)
            lock_path.unlink()

            # Excel owner-file detection (~$<name>).
            xlsx_path = tmp / "sheet.xlsx"
            xlsx_path.write_bytes(b"placeholder")
            excel_lock = tmp / "~$sheet.xlsx"
            excel_lock.write_text("", encoding="utf-8")
            self.assertEqual(
                calc_helper.check_spreadsheet_lock(xlsx_path), excel_lock.name
            )
            excel_lock.unlink()

            workbook_xml = """<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>
</workbook>
"""
            rels_xml = """<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>
"""
            sheet_xml = """<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="inlineStr"><is><t>Name</t></is></c>
      <c r="B1"><v>42</v></c>
    </row>
    <row r="2">
      <c r="A2" t="inlineStr"><is><t>Total</t></is></c>
      <c r="B2"><f>B1*2</f><v>84</v></c>
    </row>
  </sheetData>
</worksheet>
"""
            with zipfile.ZipFile(xlsx_path, "w") as zf:
                zf.writestr("xl/workbook.xml", workbook_xml)
                zf.writestr("xl/_rels/workbook.xml.rels", rels_xml)
                zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)

            xlsx_summary = calc_helper.read_xlsx_summary(xlsx_path)
            self.assertIs(xlsx_summary.get("ok"), True, xlsx_summary)
            self.assertEqual(xlsx_summary.get("status"), "OK", xlsx_summary)
            self.assertEqual(xlsx_summary.get("format"), "xlsx", xlsx_summary)
            self.assertEqual(xlsx_summary.get("sheetNames"), ["Sheet1"], xlsx_summary)
            xrows = xlsx_summary["sheets"][0]["rows"]
            self.assertEqual(xrows[0], ["Name", 42], xrows)
            self.assertEqual(xrows[1], ["Total", 84], xrows)

            # Tier 0 calc read/write still enforce L3_DENIED on forbidden paths.
            policy_state = tmp / "policy_state"
            policy_state.mkdir()
            forbidden_reads = [
                (tier0.calc_read, str(tmp / ".env")),
                (tier0.calc_read, str(tmp / ".cm_state" / "secret.ods")),
            ]
            for fn, target in forbidden_reads:
                denied = fn(target, state_dir=policy_state)
                self.assertIs(denied.get("ok"), False, denied)
                self.assertEqual(denied.get("status"), "L3_DENIED", denied)

            forbidden_writes = [
                (tier0.calc_write, str(tmp / ".env"), {"A1": "x"}),
                (
                    tier0.calc_write,
                    str(tmp / ".cm_state" / "secret.ods"),
                    {"A1": "x"},
                ),
            ]
            for fn, target, updates in forbidden_writes:
                denied = fn(target, updates, state_dir=policy_state)
                self.assertIs(denied.get("ok"), False, denied)
                self.assertEqual(denied.get("status"), "L3_DENIED", denied)

            # Valid temp paths remain readable through the same tier0 wrapper.
            tier0_read = tier0.calc_read(str(ods_path), state_dir=policy_state)
            self.assertIs(tier0_read.get("ok"), True, tier0_read)
            self.assertEqual(tier0_read.get("status"), "OK", tier0_read)


class TestAzureWaaSharding(unittest.TestCase):
    def test_azure_waa_sharding_exact_partition_and_balance(self):
        module_path = ROOT / "scripts" / "azure_waa" / "provision_and_run.py"
        self.assertTrue(module_path.is_file(), f"missing {module_path}")
        module_name = "compmaster_test_azure_waa_provision_and_run"
        spec = importlib.util.spec_from_file_location(module_name, module_path)
        self.assertIsNotNone(spec, f"could not load spec for {module_path}")
        self.assertIsNotNone(spec.loader, f"missing loader for {module_path}")
        module = importlib.util.module_from_spec(spec)
        previous = sys.modules.get(module_name)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
        finally:
            if previous is None:
                sys.modules.pop(module_name, None)
            else:
                sys.modules[module_name] = previous

        shard_tasks = getattr(module, "shard_tasks", None) or getattr(module, "split_tasks", None)
        self.assertTrue(callable(shard_tasks), "shard_tasks/split_tasks missing")
        self.assertTrue(callable(getattr(module, "cmd_shard_tasks", None)))

        domain_sizes = {
            "libreoffice_calc": 30,
            "vs_code": 28,
            "vlc": 20,
            "file_explorer": 20,
            "libreoffice_writer": 16,
            "msedge": 15,
            "notepad": 10,
            "settings": 8,
            "chrome": 7,
        }
        task_map = {
            domain: [f"{domain}_{i:03d}" for i in range(1, size + 1)]
            for domain, size in domain_sizes.items()
        }
        self.assertEqual(sum(len(tasks) for tasks in task_map.values()), 154)

        shards = shard_tasks(task_map, 4)
        self.assertEqual(len(shards), 4)

        all_pairs = []
        shard_totals = []
        for shard in shards:
            self.assertIsInstance(shard, dict)
            shard_total = 0
            for domain, tasks in shard.items():
                shard_total += len(tasks)
                for task_id in tasks:
                    all_pairs.append((domain, task_id))
            shard_totals.append(shard_total)

        expected_pairs = {
            (domain, task_id)
            for domain, tasks in task_map.items()
            for task_id in tasks
        }
        self.assertEqual(len(all_pairs), 154)
        self.assertEqual(len(set(all_pairs)), 154)
        self.assertEqual(set(all_pairs), expected_pairs)
        self.assertEqual(sum(shard_totals), 154)
        self.assertLessEqual(max(shard_totals) - min(shard_totals), 1)

        for domain in (
            "libreoffice_calc",
            "vs_code",
            "vlc",
            "file_explorer",
            "libreoffice_writer",
        ):
            counts = [len(shard.get(domain, [])) for shard in shards]
            self.assertEqual(sum(counts), domain_sizes[domain], domain)
            self.assertLessEqual(
                max(counts) - min(counts),
                1,
                f"heavy domain {domain} unbalanced across shards: {counts}",
            )

        # Deterministic output for identical input.
        self.assertEqual(shard_tasks(task_map, 4), shards)


class TestWave2McpAndUiaInvariants(unittest.TestCase):
    def test_exact_12_mcp_tools_and_uia_pattern_probing_source_invariants(self):
        from cm_mcp.protocol import build_default_registry

        registry = build_default_registry()
        tools = registry.list_tools()
        expected = sorted(
            [
                "cm_act",
                "cm_batch",
                "cm_control",
                "cm_crop",
                "cm_key",
                "cm_launch",
                "cm_metrics",
                "cm_mouse",
                "cm_pip",
                "cm_skill",
                "cm_state",
                "cm_status",
            ]
        )
        names = sorted(str(t.get("name") or "") for t in tools)
        self.assertEqual(len(tools), 12, names)
        self.assertEqual(names, expected)

        by_name = {str(t.get("name")): t for t in tools}
        mouse_props = by_name["cm_mouse"]["inputSchema"]["properties"]
        self.assertIn("start_phrase", mouse_props)
        self.assertIn("end_phrase", mouse_props)

        for tool_name in ("cm_key", "cm_batch"):
            props = by_name[tool_name]["inputSchema"]["properties"]
            self.assertIn("background_only", props, tool_name)
            self.assertIs(props["background_only"].get("default"), False, tool_name)

        uia_src = _read(ROOT / "engine" / "CmEngine" / "UiaService.cs")
        self.assertIn("HasNonInformationalPattern", uia_src)
        for prop in (
            "IsGridPatternAvailableProperty",
            "IsTablePatternAvailableProperty",
            "IsTextPatternAvailableProperty",
        ):
            self.assertIn(f"req.Add(AutomationElement.{prop});", uia_src, prop)
            self.assertIn(
                f"GetCachedPropertyValue(AutomationElement.{prop})", uia_src, prop
            )


class TestWave2OdsFormulaConversion(unittest.TestCase):
    def test_ods_formula_conversion_strings_functions_and_sheet_ranges(self):
        from cm_mcp._cli import calc_helper

        self.assertEqual(calc_helper._to_ods_formula("=LOG10(100)"), "of:=LOG10(100)")
        self.assertEqual(
            calc_helper._to_ods_formula('="Room A1"&B1'),
            'of:="Room A1"&[.B1]',
        )
        self.assertEqual(
            calc_helper._to_ods_formula("=SUM(Sheet2.A1:Sheet2.A5)"),
            "of:=SUM([Sheet2.A1:Sheet2.A5])",
        )
        self.assertEqual(
            calc_helper._to_ods_formula("=SUM($A$1:$B$2)"),
            "of:=SUM([.$A$1:.$B$2])",
        )
        self.assertEqual(
            calc_helper._to_ods_formula("=$Sheet2.$A$1+A$2+$B3"),
            "of:=[$Sheet2.$A$1]+[.A$2]+[.$B3]",
        )
        for formula in (
            "=SUM($A$1:$B$2)",
            "=$Sheet2.$A$1+A$2+$B3",
            "=$Sheet2.$A$1:$B$2",
        ):
            with self.subTest(formula=formula):
                self.assertEqual(
                    calc_helper._from_ods_formula(
                        calc_helper._to_ods_formula(formula)
                    ),
                    formula,
                )

    def test_ods_formula_cell_round_trip_and_xml_shape(self):
        import xml.etree.ElementTree as ET

        from cm_mcp._cli import calc_helper

        table_ns = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"
        text_ns = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
        office_ns = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
        ods_content = """<?xml version="1.0" encoding="UTF-8"?>
<office:document-content
    xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
    xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"
    xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"
    office:version="1.2">
  <office:body>
    <office:spreadsheet>
      <table:table table:name="Sheet1">
        <table:table-row>
          <table:table-cell office:value-type="string"><text:p>Header</text:p></table:table-cell>
        </table:table-row>
      </table:table>
    </office:spreadsheet>
  </office:body>
</office:document-content>
"""
        with tempfile.TemporaryDirectory() as td:
            ods_path = Path(td) / "formula.ods"
            with zipfile.ZipFile(ods_path, "w") as zf:
                zi = zipfile.ZipInfo("mimetype")
                zi.compress_type = zipfile.ZIP_STORED
                zf.writestr(zi, "application/vnd.oasis.opendocument.spreadsheet")
                zf.writestr("content.xml", ods_content.encode("utf-8"))

            write_res = calc_helper.write_ods_cells(
                ods_path, "Sheet1", {"B3": "=SUM(B1:B2)"}
            )
            self.assertIs(write_res.get("ok"), True, write_res)
            self.assertEqual(write_res.get("status"), "OK", write_res)

            with zipfile.ZipFile(ods_path, "r") as zf:
                root = ET.fromstring(zf.read("content.xml"))

            tables = root.findall(f".//{{{table_ns}}}table")
            self.assertTrue(tables, "content.xml missing table:table")
            b3_cell = None
            row_idx = 0
            for row in tables[0].findall(f"{{{table_ns}}}table-row"):
                row_rep = int(row.attrib.get(f"{{{table_ns}}}number-rows-repeated", "1"))
                col_idx = 0
                for cell in list(row):
                    if cell.tag not in (
                        f"{{{table_ns}}}table-cell",
                        f"{{{table_ns}}}covered-table-cell",
                    ):
                        continue
                    col_rep = int(
                        cell.attrib.get(
                            f"{{{table_ns}}}number-columns-repeated", "1"
                        )
                    )
                    if row_idx <= 2 < row_idx + row_rep and col_idx <= 1 < col_idx + col_rep:
                        b3_cell = cell
                    col_idx += col_rep
                if b3_cell is not None:
                    break
                row_idx += row_rep

            self.assertIsNotNone(b3_cell, "B3 cell not found in content.xml")
            assert b3_cell is not None
            self.assertEqual(
                b3_cell.attrib.get(f"{{{table_ns}}}formula"),
                "of:=SUM([.B1:.B2])",
            )
            self.assertNotIn(f"{{{office_ns}}}value-type", b3_cell.attrib)
            self.assertEqual(list(b3_cell.findall(f"{{{text_ns}}}p")), [])

            summary = calc_helper.read_ods_summary(ods_path)
            self.assertIs(summary.get("ok"), True, summary)
            rows = summary["sheets"][0]["rows"]
            self.assertEqual(rows[2][1], "=SUM(B1:B2)", rows)


class TestWave2SendKeysKeySpecNormalization(unittest.TestCase):
    def test_wrapped_caret_and_percent_rejected_as_unwrapped_tokens(self):
        from cm_mcp._cli.policy import normalize_key_combo

        for raw, token in (("{^}", "^"), ("{%}", "%")):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError) as ctx:
                    normalize_key_combo(raw)
                msg = str(ctx.exception)
                self.assertIn(f"Unknown key token '{token}'", msg)
                self.assertNotIn("'{Ctrl", msg)
                self.assertNotIn("'{Alt", msg)

    def test_existing_sendkeys_and_caret_percent_combos_still_work(self):
        from cm_mcp._cli.policy import normalize_key_combo

        self.assertEqual(normalize_key_combo("^h")[0], "Ctrl+H")
        self.assertEqual(normalize_key_combo("%{UP}")[0], "Alt+Up")
        self.assertEqual(normalize_key_combo("{ENTER}")[0], "Enter")
        self.assertEqual(normalize_key_combo("^w")[0], "Ctrl+W")
        self.assertEqual(normalize_key_combo("{+}")[0], "Plus")
        self.assertEqual(normalize_key_combo("Ctrl+{+}")[0], "Ctrl+Plus")


class TestWave3PreToolGuardRegressions(unittest.TestCase):
    def _evaluate(self, cmd_line: str, cwd: str) -> dict:
        from hooks.pre_tool_guard import evaluate_pre_tool_use

        return evaluate_pre_tool_use(
            {
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": cmd_line},
                },
                "cwd": cwd,
            }
        )

    def test_direct_unified_internal_imports_are_denied(self):
        blocked = (
            'python -c "import cm_mcp._cli.cm"',
            'python -c "import cm_mcp._daemon.tier2_vision"',
            'python -c "from cm_mcp._cli.cm import cmd_state"',
            'python -c "from cm_mcp import _cli"',
            'python -c "from cm_mcp import _daemon"',
            'python -c "import cm_mcp._cli"',
            'python -c "import cm_mcp._daemon"',
        )
        for cmd_line in blocked:
            with self.subTest(cmd_line=cmd_line):
                res = self._evaluate(cmd_line, str(ROOT))
                self.assertEqual(res.get("decision"), "deny", res)
        allowed = self._evaluate('python -c "import cm_mcp"', str(ROOT))
        self.assertEqual(allowed.get("decision"), "allow", allowed)

    def test_cwd_control_center_port_blocked_when_state_dir_differs(self):
        with tempfile.TemporaryDirectory() as cwd, tempfile.TemporaryDirectory() as other_state:
            cwd_state = Path(cwd) / ".cm_state"
            cwd_state.mkdir(parents=True, exist_ok=True)
            (cwd_state / "control_center.json").write_text(
                json.dumps({"port": 49333}), encoding="utf-8"
            )
            with mock.patch.dict(os.environ, {"CM_STATE_DIR": other_state}, clear=False):
                res = self._evaluate(
                    "curl http://127.0.0.1:49333/api/state", cwd
                )
            self.assertEqual(res.get("decision"), "deny", res)
            self.assertIn("HOOK_BYPASS_BLOCKED", str(res.get("reason") or ""), res)


if __name__ == "__main__":
    unittest.main()
