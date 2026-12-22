"""Suite #24 (v3.1.0): Wave 1 reliability, guards, hints, layout fence & loop breaker."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT), str(ROOT / "cli")):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


class TestWaitForGoneClosedHwnd(unittest.TestCase):
    def test_wait_for_gone_and_disappeared_on_closed_hwnd(self):
        exe = ROOT / "engine" / "CmEngine" / "bin" / "Release" / "net9.0-windows" / "CmEngine.exe"
        if not exe.exists():
            self.skipTest(f"CmEngine.exe not built at {exe}")

        with tempfile.TemporaryDirectory() as td:
            pred_path = Path(td) / "predicate.json"

            def run_wait(pred: dict) -> dict:
                pred_path.write_text(json.dumps(pred), encoding="utf-8")
                proc = subprocess.run(
                    [
                        str(exe),
                        "wait-for",
                        "--hwnd",
                        "0x00000001",
                        "--predicate-json",
                        str(pred_path),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                out = (proc.stdout or "").strip()
                self.assertTrue(out, f"no stdout; stderr={proc.stderr!r}")
                return json.loads(out)

            res_gone = run_wait({"gone": True, "timeoutMs": 200})
            self.assertIs(res_gone.get("ok"), True, res_gone)
            self.assertEqual(res_gone.get("status"), "WAIT_SATISFIED", res_gone)
            self.assertEqual(res_gone.get("effect"), "confirmed", res_gone)
            self.assertEqual(res_gone.get("verifiedBy"), "window_closed", res_gone)

            res_disappeared = run_wait({"disappeared": True, "timeoutMs": 200})
            self.assertIs(res_disappeared.get("ok"), True, res_disappeared)
            self.assertEqual(res_disappeared.get("status"), "WAIT_SATISFIED", res_disappeared)

            res_plain = run_wait({"nameContains": "Anything", "timeoutMs": 200})
            self.assertIs(res_plain.get("ok"), False, res_plain)
            self.assertEqual(res_plain.get("status"), "TOCTOU_WINDOW_SWAPPED", res_plain)


class TestPreToolGuardWave1StateDirRules(unittest.TestCase):
    def _evaluate(self, cmd_line: str) -> dict:
        from hooks.pre_tool_guard import evaluate_pre_tool_use

        return evaluate_pre_tool_use(
            {
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": cmd_line},
                },
                "cwd": str(ROOT),
            }
        )

    def test_pre_tool_guard_allows_cm_key_delete_with_state_dir_but_blocks_mutations(self):
        allowed_key = self._evaluate(r'cm key "Delete" --state-dir "C:\tmp\.cm_state"')
        self.assertEqual(allowed_key.get("decision"), "force_ask", allowed_key)

        blocked = (
            r'del "C:\tmp\.cm_state\audit_worm.sqlite"',
            "rm -rf .cm_state",
            "powershell Remove-Item .cm_state",
            r'cm key "Delete" --state-dir "C:\tmp\.cm_state"; del .cm_state\session.key',
        )
        for cmd_line in blocked:
            res = self._evaluate(cmd_line)
            self.assertEqual(
                res.get("decision"),
                "deny",
                f"expected deny for {cmd_line!r} -> {res}",
            )


class TestStructuredActionHints(unittest.TestCase):
    def test_structured_action_hints_for_recoverable_statuses(self):
        from cm_mcp.backends.windows import attach_action_hint

        statuses = (
            "REF_NOT_FOUND",
            "NO_SNAPSHOT",
            "TOCTOU_WINDOW_SWAPPED",
            "TOCTOU_FOCUS_CHANGED",
            "NEEDS_FOREGROUND",
            "NO_EFFECT",
            "INVALID_BATCH",
            "UIPI_DENIED",
            "LAYOUT_STALE",
            "INVALID_SCROLL_DIRECTION",
        )
        for status in statuses:
            payload = attach_action_hint({"ok": False, "status": status})
            self.assertIn("hint", payload, f"missing hint for {status}")
            self.assertIsInstance(payload["hint"], str)
            self.assertTrue(payload["hint"].strip(), f"empty hint for {status}")

        preserved = attach_action_hint(
            {"ok": False, "status": "REF_NOT_FOUND", "hint": "existing hint"}
        )
        self.assertEqual(preserved.get("hint"), "existing hint")

        untouched = attach_action_hint(
            {"ok": True, "status": "CHANGED", "effect": "changed"}
        )
        self.assertNotIn("hint", untouched)

        from cli import cm

        for status in ("REF_NOT_FOUND", "NEEDS_FOREGROUND"):
            refused = cm._refused_action_result(status, f"detail for {status}")
            self.assertIn("hint", refused, refused)
            self.assertTrue(str(refused.get("hint") or "").strip(), refused)


class TestCrossChannelGuiLayoutGuard(unittest.TestCase):
    def test_cross_channel_gui_layout_guard_blocks_stale_mouse_and_allows_small_jitter(self):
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
            mock_exec = mock.Mock(return_value=dict(exec_result))
            mock_rect = mock.Mock(return_value=None)
            layout_hwnd = "0x00012345"

            with mock.patch.dict(os.environ, {"CM_DISABLE_STATUS_OVERLAY": "1"}), \
                    mock.patch.object(backend, "ensure_ready", return_value=(state_dir, None)) as mock_ready, \
                    mock.patch.object(win_backend.cm, "_execute_mouse_action", mock_exec), \
                    mock.patch.object(win_backend, "_get_window_rect", mock_rect):
                base_args = {
                    "action": "click",
                    "x": 120,
                    "y": 120,
                    "hwnd": layout_hwnd,
                    "return_state": False,
                }

                def mark_dirty_layout() -> None:
                    backend._last_visual_layout = {
                        "hwnd": layout_hwnd,
                        "rect": (100, 100, 500, 500),
                        "dirty": False,
                    }
                    backend._mark_visual_layout_dirty()

                # Case A: window moved by > 12px after an intervening action -> refuse, zero input.
                mark_dirty_layout()
                mock_exec.reset_mock()
                mock_rect.reset_mock()
                mock_rect.return_value = (125, 100, 525, 500)
                payload, is_err = backend.mouse(dict(base_args))
                self.assertIsInstance(payload, dict, payload)
                self.assertIs(payload.get("ok"), False, payload)
                self.assertEqual(payload.get("status"), "LAYOUT_STALE", payload)
                self.assertEqual(payload.get("effect"), "refused", payload)
                self.assertTrue(str(payload.get("hint") or "").strip(), payload)
                self.assertIs(is_err, True)
                self.assertEqual(mock_exec.call_count, 0)
                self.assertIs(mock_ready.called, True)

                # Case B: window closed -> refuse, zero input.
                mark_dirty_layout()
                mock_exec.reset_mock()
                mock_rect.reset_mock()
                mock_rect.return_value = None
                payload, is_err = backend.mouse(dict(base_args))
                self.assertIs(payload.get("ok"), False, payload)
                self.assertEqual(payload.get("status"), "LAYOUT_STALE", payload)
                self.assertTrue(str(payload.get("hint") or "").strip(), payload)
                self.assertIs(is_err, True)
                self.assertEqual(mock_exec.call_count, 0)

                # Case C: jitter <= 12px -> clears dirty and executes normally.
                mark_dirty_layout()
                mock_exec.reset_mock()
                mock_rect.reset_mock()
                mock_rect.return_value = (108, 100, 508, 500)
                payload, is_err = backend.mouse(dict(base_args))
                self.assertIsInstance(payload, dict, payload)
                self.assertIs(payload.get("ok"), True, payload)
                self.assertEqual(mock_exec.call_count, 1)
                self.assertIs(backend._last_visual_layout.get("dirty"), False)
                self.assertIs(is_err, False)

                # Case D: caller explicitly targets a different HWND -> skip guard entirely.
                mark_dirty_layout()
                mock_exec.reset_mock()
                mock_rect.reset_mock()
                mock_rect.return_value = None
                other_args = dict(base_args)
                other_args["hwnd"] = "0x00099999"
                payload, is_err = backend.mouse(other_args)
                self.assertIs(payload.get("ok"), True, payload)
                self.assertEqual(mock_exec.call_count, 1)
                self.assertIs(is_err, False)

                # Case E: after _refresh_layout_after_state clears dirty, mouse proceeds.
                mark_dirty_layout()
                mock_exec.reset_mock()
                mock_rect.reset_mock()
                mock_rect.return_value = (200, 200, 600, 600)
                snap = {
                    "window": {
                        "hwnd": layout_hwnd,
                        "bounds": {"x": 200, "y": 200, "w": 400, "h": 400},
                    }
                }
                with mock.patch.object(
                    backend, "_load_latest_snapshot", return_value=snap
                ):
                    backend._refresh_layout_after_state(state_dir)
                self.assertIs(backend._last_visual_layout.get("dirty"), False)
                payload, is_err = backend.mouse(dict(base_args))
                self.assertIs(payload.get("ok"), True, payload)
                self.assertEqual(mock_exec.call_count, 1)
                self.assertIs(is_err, False)


class TestAdvisoryLoopCircuitBreaker(unittest.TestCase):
    def test_advisory_loop_circuit_breaker_warns_at_repeat_2_and_resets_on_change(self):
        from cm_mcp.backends.windows import WindowsDesktopBackend

        backend = WindowsDesktopBackend(root_dir=ROOT)
        no_effect = {"ok": False, "status": "NO_EFFECT", "effect": "none", "postHash": "h1"}

        # Repeat #1: tracked silently, no loopWarning.
        r1 = backend._update_loop_breaker("cm_act", "e1", "click", dict(no_effect))
        self.assertFalse(r1.get("loopWarning"), r1)

        # Repeat #2: warns, exposes repeat count & escalation hint.
        r2 = backend._update_loop_breaker("cm_act", "e1", "click", dict(no_effect))
        self.assertIs(r2.get("loopWarning"), True, r2)
        self.assertEqual(r2.get("loopRepeatCount"), 2, r2)
        self.assertTrue(str(r2.get("hint") or "").strip(), r2)

        # State change resets the tracker.
        r3 = backend._update_loop_breaker(
            "cm_act",
            "e1",
            "click",
            {"ok": True, "status": "CHANGED", "effect": "changed", "postHash": "h2"},
        )
        self.assertFalse(r3.get("loopWarning"), r3)
        self.assertEqual(backend._loop_tracker.get("count"), 0)

        # Fresh NO_EFFECT sequence on the new hash restarts at count 1.
        fresh = {"ok": False, "status": "NO_EFFECT", "effect": "none", "postHash": "h2"}
        r4 = backend._update_loop_breaker("cm_act", "e1", "click", dict(fresh))
        self.assertFalse(r4.get("loopWarning"), r4)
        self.assertEqual(backend._loop_tracker.get("count"), 1)

        # Non-recoverable / gated statuses never trigger loopWarning.
        for status in ("HALTED_L2_CONFIRM_REQUIRED", "CONSENT_REQUIRED", "DRY_RUN"):
            b = WindowsDesktopBackend(root_dir=ROOT)
            for attempt in range(1, 4):
                res = b._update_loop_breaker(
                    "cm_act",
                    "e1",
                    "click",
                    {"ok": False, "status": status, "postHash": "h1"},
                )
                self.assertFalse(
                    res.get("loopWarning"),
                    f"{status} attempt #{attempt} unexpectedly warned: {res}",
                )


class TestWave1McpSurfaceContract(unittest.TestCase):
    def test_exact_12_mcp_tools_and_wait_for_gone_schema_documented(self):
        from cm_mcp.protocol import build_default_registry

        registry = build_default_registry()
        tools = registry.list_tools()
        names = sorted(str(t.get("name") or "") for t in tools)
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
        self.assertEqual(len(tools), 12, names)
        self.assertEqual(names, expected)

        batch_tool = next(t for t in tools if t.get("name") == "cm_batch")
        actions_schema = batch_tool["inputSchema"]["properties"]["actions"]
        self.assertIn("gone", str(actions_schema.get("description") or ""))


class TestDaemonSourceInvariantsWave1(unittest.TestCase):
    def test_daemon_source_invariants_heartbeat_and_chromium_flag(self):
        src = _read(ROOT / "engine" / "CmEngine" / "DaemonServer.cs")

        while_idx = src.find("while (!cts.IsCancellationRequested)")
        foreach_idx = src.find("foreach (var file in files)", while_idx if while_idx >= 0 else 0)
        self.assertGreaterEqual(while_idx, 0, "queue drain while loop missing")
        self.assertGreater(foreach_idx, while_idx, "queue drain foreach loop missing")
        heartbeat_idx = src.find(
            "TryRefreshHeartbeat(heartbeatPath, ref lastHeartbeatMs)", foreach_idx
        )
        sleep_idx = src.find("Thread.Sleep(25)", heartbeat_idx if heartbeat_idx >= 0 else 0)
        self.assertGreater(
            heartbeat_idx,
            foreach_idx,
            "TryRefreshHeartbeat must be called inside the queue drain loop",
        )
        self.assertGreater(
            sleep_idx,
            heartbeat_idx,
            "heartbeat refresh must occur before the queue drain loop sleeps",
        )

        norm_idx = src.find("NormalizeBrowserLaunchArgs")
        self.assertGreaterEqual(norm_idx, 0, "NormalizeBrowserLaunchArgs missing")
        method_idx = src.find("internal static string NormalizeBrowserLaunchArgs")
        self.assertGreaterEqual(method_idx, 0, "NormalizeBrowserLaunchArgs definition missing")
        exec_idx = src.find("public static LaunchResult ExecuteLaunch", method_idx)
        body = src[method_idx : exec_idx if exec_idx > method_idx else method_idx + 1400]
        self.assertIn("--force-renderer-accessibility", body)
        self.assertIn("--disable-renderer-accessibility", body)
        self.assertIn("Contains", body)
        self.assertIn("OrdinalIgnoreCase", body)
        self.assertIn("return rawArgs;", body)
        self.assertIn('trimmed + " --force-renderer-accessibility"', body)
        # Guard checks both flags before appending, so the flag is never duplicated.
        self.assertEqual(body.count("--disable-renderer-accessibility"), 1)


if __name__ == "__main__":
    unittest.main()
