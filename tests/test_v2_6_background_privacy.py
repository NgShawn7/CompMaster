"""v2.6 background/privacy suite: password redaction, scroll, background_only, dry_run."""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT_DIR = Path(__file__).resolve().parent.parent
CLI_DIR = ROOT_DIR / "cm_mcp" / "_cli"
for _p in (str(ROOT_DIR),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cm_mcp._cli import cm  # noqa: E402
from cm_mcp._cli.audit_worm import WormAuditLog  # noqa: E402
from cm_mcp.backends import windows as win_backend  # noqa: E402
from cm_mcp._daemon.skill_compiler.trace_recorder import TraceRecorder  # noqa: E402
from cm_mcp._daemon.tier1_browser.aria_normalizer import normalize_cdp_snapshot  # noqa: E402
from cm_mcp._daemon.tier1_browser.human_takeover import detect_human_takeover  # noqa: E402
from cm_mcp._cli.policy import classify_action, strip_password_values  # noqa: E402
from cm_mcp._cli.policy_profile import write_local_policy_profile  # noqa: E402

ENGINE_EXE = ROOT_DIR / "engine" / "CmEngine" / "bin" / "Release" / "net9.0-windows" / "CmEngine.exe"
SECRET = "SuperSecret#2026!"


def _desktop_window(title: str = "Note") -> dict:
    return {
        "hwnd": "0x00000123",
        "pid": 1,
        "processName": "notepad.exe",
        "title": title,
        "dpi": 96,
        "integrityLevel": "Medium",
        "bounds": {"x": 0, "y": 0, "w": 800, "h": 600},
        "source": "desktop",
    }


def _element(
    ref: str,
    name: str,
    auto_id: str = "",
    *,
    control_type: str = "Button",
    patterns: list | None = None,
    source: str = "",
    is_password: bool = False,
    value_preview: str = "",
) -> dict:
    el = {
        "refId": ref,
        "controlType": control_type,
        "name": name,
        "automationId": auto_id,
        "className": control_type,
        "bounds": {"x": 10, "y": 10, "w": 80, "h": 30},
        "isEnabled": True,
        "patterns": list(patterns or []),
        "valuePreview": value_preview,
    }
    if source:
        el["source"] = source
    if is_password:
        el["isPassword"] = True
    return el


def _write_latest(state_dir: Path, elements: list, window: dict | None = None) -> dict:
    snap_dir = state_dir / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    snap = {
        "window": window or _desktop_window(),
        "rawNodeCount": len(elements),
        "filteredNodeCount": len(elements),
        "scanMs": 1.0,
        "cached": True,
        "treeHash": "hash",
        "elements": elements,
    }
    (snap_dir / "latest.json").write_text(json.dumps(snap, ensure_ascii=False), encoding="utf-8")
    return snap


def _backend(state_dir: Path):
    return win_backend.WindowsDesktopBackend(
        root_dir=ROOT_DIR,
        ensure_ready_fn=lambda auto_start=True: (state_dir, None),
    )


def _parse_payload(payload):
    if isinstance(payload, str):
        try:
            return json.loads(payload.split("\n", 1)[0])
        except Exception:
            return {}
    return payload if isinstance(payload, dict) else {}


class TestPasswordPrivacyUnits(unittest.TestCase):
    def test_strip_password_values_clears_both_fields_without_mutating_input(self) -> None:
        elements = [
            {"refId": "e1", "name": "Access Code", "isPassword": True, "valuePreview": SECRET, "value": SECRET},
            {"refId": "e2", "name": "Plain", "valuePreview": "ok"},
        ]
        stripped = strip_password_values(elements)
        self.assertEqual(stripped[0]["valuePreview"], "")
        self.assertEqual(stripped[0]["value"], "")
        self.assertEqual(elements[0]["valuePreview"], SECRET)
        self.assertEqual(elements[0]["value"], SECRET)
        self.assertEqual(stripped[1]["valuePreview"], "ok")

    def test_unrestricted_profile_still_strips_password_from_saved_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            snap = _write_latest(sd, [_element("e1", "Access Code", "BenchSecretInput", control_type="Edit", patterns=["value"], is_password=True, value_preview=SECRET)])
            snap["elements"][0]["value"] = SECRET
            with mock.patch.object(cm, "load_policy_profile", return_value={"allowL3Targets": True}):
                rendered = cm.save_snapshot_and_render(sd, snap)
            latest_path = sd / "snapshots" / "latest.json"
            latest_text = latest_path.read_text(encoding="utf-8")
            latest = json.loads(latest_text)
            el = next(e for e in latest["elements"] if e.get("automationId") == "BenchSecretInput")
            self.assertEqual(el.get("valuePreview", ""), "")
            self.assertEqual(el.get("value", ""), "")
            self.assertNotIn(SECRET, latest_text)
            self.assertNotIn(SECRET, rendered)
            for yml in (sd / "snapshots").glob("s*.yml"):
                self.assertNotIn(SECRET, yml.read_text(encoding="utf-8"))

    def test_aria_normalizer_marks_protected_ax_node(self) -> None:
        node = {
            "role": {"value": "textbox"},
            "name": {"value": "Access Code"},
            "value": {"value": SECRET},
            "properties": [{"name": "protected", "value": {"type": "boolean", "value": True}}],
            "backendDOMNodeId": 1,
        }
        snap = normalize_cdp_snapshot(
            {"tabId": 1, "title": "Neutral", "url": "https://example.test", "origin": "https://example.test", "dpi": 96},
            [node],
            box_models={},
        )
        el = snap["elements"][0]
        self.assertIs(el.get("isPassword"), True)
        self.assertEqual(el.get("value", ""), "")
        self.assertNotIn(SECRET, json.dumps(snap, ensure_ascii=False))

    def test_human_takeover_detects_ispassword_with_neutral_name(self) -> None:
        result = detect_human_takeover(
            "https://example.test",
            "Neutral",
            [{"isPassword": True, "name": "Access Code", "controlType": "Edit", "value": ""}],
        )
        self.assertIsNotNone(result)
        self.assertEqual(result.get("reason_code"), "LOGIN")

    def test_trace_recorder_skips_password_element(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            recorder = TraceRecorder(Path(td))
            self.assertIsNone(
                recorder.record_step(
                    {"window": _desktop_window()},
                    {"refId": "e1", "isPassword": True, "name": "Access Code", "controlType": "Edit"},
                    "set_value",
                    SECRET,
                    "L1",
                    {"ok": True},
                    None,
                )
            )


class TestActDryRunAndBackgroundUnits(unittest.TestCase):
    def test_dry_run_l1_l2_l3_no_side_effects_and_submit_skips_enter(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            backend = _backend(sd)
            latest = sd / "snapshots" / "latest.json"

            # L1 set_value + submit: dry_run must not execute Enter or IPC.
            _write_latest(sd, [_element("e1", "Name", "NameInput", control_type="Edit", patterns=["value"])])
            before = latest.read_text(encoding="utf-8")
            with mock.patch.object(cm, "_try_ipc", side_effect=AssertionError("dry_run must not send IPC")), mock.patch.object(
                cm, "_execute_key_action", side_effect=AssertionError("dry_run must not press Enter")
            ):
                out, err = backend.act(
                    {"ref": "e1", "action": "set_value", "val": "Hello", "submit": True, "dry_run": True}
                )
            self.assertFalse(err)
            self.assertEqual(out.get("status"), "DRY_RUN")
            self.assertEqual(out.get("policyLevel"), "L1")
            self.assertFalse(out.get("wouldRequireApproval"))
            self.assertEqual(out.get("method"), "uia_pattern")
            self.assertTrue(out.get("wouldActivateWindow"))
            self.assertTrue(out.get("wouldBlockBackgroundOnly"))
            self.assertTrue(out.get("submit"))
            self.assertEqual(latest.read_text(encoding="utf-8"), before)

            # L2 dry_run reports approval requirement without executing.
            _write_latest(sd, [_element("e1", "Delete Account", "DeleteBtn", control_type="Button", patterns=["invoke"])])
            before = latest.read_text(encoding="utf-8")
            with mock.patch.object(cm, "_try_ipc", side_effect=AssertionError("dry_run must not send IPC")):
                out, err = backend.act({"ref": "e1", "action": "invoke", "dry_run": True})
            self.assertFalse(err)
            self.assertEqual(out.get("status"), "DRY_RUN")
            self.assertEqual(out.get("policyLevel"), "L2")
            self.assertTrue(out.get("wouldRequireApproval"))
            self.assertEqual(latest.read_text(encoding="utf-8"), before)

            # L3 is still denied by policy even in dry_run.
            _write_latest(
                sd,
                [_element("e1", "Button", "Btn", control_type="Button", patterns=["invoke"])],
                window=_desktop_window("1Password Vault"),
            )
            with mock.patch.object(cm, "_try_ipc", side_effect=AssertionError("dry_run must not send IPC")):
                out, err = backend.act({"ref": "e1", "action": "click", "dry_run": True})
            self.assertTrue(err)
            self.assertEqual(out.get("status"), "DENIED_L3")

    def test_background_only_vision_and_submit_are_rejected_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            backend = _backend(sd)

            _write_latest(sd, [_element("v1", "OK", control_type="VisionButton", patterns=["invoke"], source="vision")])
            with mock.patch.object(cm, "_try_ipc", side_effect=AssertionError("vision background_only must not send IPC")):
                out, err = backend.act({"ref": "v1", "action": "click", "background_only": True})
            self.assertTrue(err)
            self.assertEqual(out.get("status"), "NEEDS_FOREGROUND")

            _write_latest(sd, [_element("e1", "Name", "NameInput", control_type="Edit", patterns=["value"])])
            with mock.patch.object(
                cm, "_execute_single_action", side_effect=AssertionError("background_only submit must be rejected before execution")
            ):
                out, err = backend.act(
                    {"ref": "e1", "action": "set_value", "val": "Hello", "submit": True, "background_only": True}
                )
            self.assertTrue(err)
            self.assertEqual(out.get("status"), "NEEDS_FOREGROUND")

    def test_scroll_non_uia_unsupported_and_policy_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            backend = _backend(sd)

            _write_latest(sd, [_element("v1", "OK", control_type="VisionButton", patterns=["invoke"], source="vision")])
            with mock.patch.object(cm, "_try_ipc", side_effect=AssertionError("vision scroll must not send IPC")):
                out, err = backend.act({"ref": "v1", "action": "scroll", "val": "down"})
            self.assertTrue(err)
            self.assertEqual(out.get("status"), "UNSUPPORTED_ACTION")

            browser_win = _desktop_window("Browser")
            browser_win.update({"source": "browser", "hwnd": "tab:1", "pid": 0, "processName": "chrome.exe"})
            _write_latest(sd, [_element("e1", "Link", "L1", patterns=["invoke"])], window=browser_win)
            with mock.patch.object(cm, "_try_browser_ipc", side_effect=AssertionError("browser scroll must not send IPC")):
                out, err = backend.act({"ref": "e1", "action": "scroll", "val": "down"})
            self.assertTrue(err)
            self.assertEqual(out.get("status"), "UNSUPPORTED_ACTION")

            level, _reason = classify_action(_desktop_window(), _element("e1", "List", "List", control_type="List", patterns=["scroll"]), "scroll", "down")
            self.assertIn(level, {"L0", "L1"})
            guard_src = (ROOT_DIR / "engine" / "CmEngine" / "PolicyGuard.cs").read_text(encoding="utf-8")
            self.assertRegex(
                guard_src,
                r'if \(act is [^\)]*"scroll"[^\)]*\)\s*\{\s*return \("L0", "L0_READ_ONLY"\);',
            )


def _start_bench_and_daemon(state_dir: Path):
    state_dir.mkdir(parents=True, exist_ok=True)
    bench = subprocess.Popen(
        [str(ENGINE_EXE), "selftest-bench-v26"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
    )
    ready_line = bench.stdout.readline() if bench.stdout else ""
    ready = json.loads(ready_line)
    if not ready.get("ready"):
        bench.kill()
        bench.wait(timeout=5)
        raise RuntimeError(f"CuV26BenchApp failed to start: {ready_line}")

    daemon = subprocess.Popen(
        [str(ENGINE_EXE), "daemon", "--state-dir", str(state_dir)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
    )
    daemon_line = daemon.stdout.readline() if daemon.stdout else ""
    daemon_info = json.loads(daemon_line)
    if daemon_info.get("status") != "DAEMON_READY":
        daemon.kill()
        daemon.wait(timeout=5)
        bench.kill()
        bench.wait(timeout=5)
        raise RuntimeError(f"CmEngine daemon failed to start: {daemon_line}")
    return bench, ready, daemon


def _stop_bench_and_daemon(bench, daemon) -> None:
    if bench is not None:
        try:
            if bench.stdin:
                bench.stdin.write(json.dumps({"cmd": "quit"}) + "\n")
                bench.stdin.flush()
            bench.wait(timeout=3)
        except Exception:
            try:
                bench.kill()
                bench.wait(timeout=3)
            except Exception:
                pass
        finally:
            for stream in (bench.stdin, bench.stdout, bench.stderr):
                if stream:
                    try:
                        stream.close()
                    except Exception:
                        pass
    if daemon is not None:
        try:
            daemon.terminate()
            daemon.wait(timeout=4)
        except Exception:
            try:
                daemon.kill()
                daemon.wait(timeout=3)
            except Exception:
                pass
        finally:
            for stream in (daemon.stdin, daemon.stdout, daemon.stderr):
                if stream:
                    try:
                        stream.close()
                    except Exception:
                        pass


def _refresh_snapshot(state_dir: Path, hwnd: str) -> dict:
    env = cm._try_ipc(state_dir, "snapshot", {"hwnd": hwnd})
    if not env or not env.get("ok"):
        raise AssertionError(f"snapshot failed: {env}")
    snap = json.loads(env["resultJson"])
    cm.save_snapshot_and_render(state_dir, snap)
    return snap


class _POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


_USER32 = ctypes.windll.user32 if os.name == "nt" else None


def _cursor_pos() -> tuple[int, int]:
    pt = _POINT()
    _USER32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _foreground_hwnd() -> int:
    return int(_USER32.GetForegroundWindow())


@unittest.skipUnless(
    os.name == "nt" and ENGINE_EXE.exists() and os.environ.get("GITHUB_ACTIONS", "").lower() != "true",
    "requires Windows desktop session and CmEngine build",
)
class TestBackgroundPrivacyLive(unittest.TestCase):
    def test_live_bench_password_redaction_cached_and_uncached(self) -> None:
        cm._close_cached_pipe()
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            bench = daemon = None
            try:
                bench, ready, daemon = _start_bench_and_daemon(sd)
                hwnd = ready["hwnd"]
                for mode in ("strict", "unrestricted"):
                    profile_res = write_local_policy_profile(sd, mode)
                    self.assertTrue(profile_res.get("ok"), profile_res)
                    for uncached in (False, True):
                        payload = {"hwnd": hwnd}
                        if uncached:
                            payload["uncached"] = True
                        env = cm._try_ipc(sd, "snapshot", payload)
                        self.assertTrue(env and env.get("ok"), env)
                        result_text = env.get("resultJson") or ""
                        self.assertNotIn(SECRET, result_text)
                        snap = json.loads(result_text)
                        secret_el = next(e for e in snap["elements"] if e.get("automationId") == "BenchSecretInput")
                        self.assertEqual(secret_el.get("isPassword"), True)
                        self.assertEqual(secret_el.get("valuePreview", ""), "")
                        self.assertEqual(secret_el.get("value", ""), "")

                        rendered = cm.save_snapshot_and_render(sd, snap)
                        self.assertNotIn(SECRET, rendered)
                        latest_text = (sd / "snapshots" / "latest.json").read_text(encoding="utf-8")
                        self.assertNotIn(SECRET, latest_text)
                        latest = json.loads(latest_text)
                        saved_el = next(e for e in latest["elements"] if e.get("automationId") == "BenchSecretInput")
                        self.assertEqual(saved_el.get("isPassword"), True)
                        self.assertEqual(saved_el.get("valuePreview", ""), "")
                        self.assertEqual(saved_el.get("value", ""), "")
                        for yml in (sd / "snapshots").glob("s*.yml"):
                            self.assertNotIn(SECRET, yml.read_text(encoding="utf-8"))
            finally:
                cm._close_cached_pipe()
                _stop_bench_and_daemon(bench, daemon)

    def test_live_scroll_directions_boundary_and_zero_cursor_movement(self) -> None:
        cm._close_cached_pipe()
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            bench = daemon = None
            try:
                bench, ready, daemon = _start_bench_and_daemon(sd)
                hwnd = ready["hwnd"]
                backend = _backend(sd)

                def scroll_once(direction: str):
                    snap = _refresh_snapshot(sd, hwnd)
                    el = next(e for e in snap["elements"] if e.get("automationId") == "BenchScrollList")
                    out, err = backend.act(
                        {"ref": el["refId"], "action": "scroll", "val": direction, "return_state": False}
                    )
                    return _parse_payload(out), err

                cursor_before = _cursor_pos()
                out, err = scroll_once("down")
                self.assertFalse(err)
                self.assertEqual(out.get("status"), "CHANGED")
                out, err = scroll_once("page_down")
                self.assertFalse(err)
                self.assertEqual(out.get("status"), "CHANGED")
                out, err = scroll_once("up")
                self.assertFalse(err)
                self.assertEqual(out.get("status"), "CHANGED")

                out, err = scroll_once("diagonal")
                self.assertTrue(err)
                self.assertEqual(out.get("status"), "INVALID_SCROLL_DIRECTION")

                final_out = {}
                for _ in range(30):
                    final_out, err = scroll_once("up")
                    if final_out.get("status") == "NO_EFFECT":
                        break
                self.assertFalse(err)
                self.assertEqual(final_out.get("status"), "NO_EFFECT")
                self.assertIn("boundary", str(final_out.get("detail") or "").lower())
                self.assertEqual(_cursor_pos(), cursor_before)
            finally:
                cm._close_cached_pipe()
                _stop_bench_and_daemon(bench, daemon)

    def test_live_background_only_click_and_right_click(self) -> None:
        cm._close_cached_pipe()
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            bench = daemon = None
            try:
                bench, ready, daemon = _start_bench_and_daemon(sd)
                hwnd = ready["hwnd"]
                backend = _backend(sd)

                snap = _refresh_snapshot(sd, hwnd)
                btn = next(e for e in snap["elements"] if e.get("automationId") == "BenchSafeBtn")
                out, err = backend.act(
                    {"ref": btn["refId"], "action": "click", "background_only": True, "return_state": False}
                )
                out = _parse_payload(out)
                self.assertFalse(err)
                self.assertEqual(out.get("status"), "CHANGED")
                snap = _refresh_snapshot(sd, hwnd)
                status = next(e for e in snap["elements"] if e.get("automationId") == "BenchStatusText")
                self.assertIn("Safe Trigger clicked", str(status.get("name") or ""))

                snap = _refresh_snapshot(sd, hwnd)
                tile = next(e for e in snap["elements"] if e.get("automationId") == "NonInvokeTile")
                fg_before = _foreground_hwnd()
                out, err = backend.act(
                    {"ref": tile["refId"], "action": "click", "background_only": True, "return_state": False}
                )
                out = _parse_payload(out)
                self.assertTrue(err)
                self.assertEqual(out.get("status"), "NEEDS_FOREGROUND")
                self.assertEqual(_foreground_hwnd(), fg_before)

                snap = _refresh_snapshot(sd, hwnd)
                btn = next(e for e in snap["elements"] if e.get("automationId") == "BenchSafeBtn")
                fg_before = _foreground_hwnd()
                out, err = backend.act(
                    {"ref": btn["refId"], "action": "right_click", "background_only": True, "return_state": False}
                )
                out = _parse_payload(out)
                self.assertTrue(err)
                self.assertEqual(out.get("status"), "NEEDS_FOREGROUND")
                self.assertEqual(_foreground_hwnd(), fg_before)
            finally:
                cm._close_cached_pipe()
                _stop_bench_and_daemon(bench, daemon)


if __name__ == "__main__":
    unittest.main()
