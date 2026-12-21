"""Performance hardening tests (v2.6): diff baseline, post-state reuse guards, persistent IPC."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT_DIR = Path(__file__).resolve().parent.parent
CLI_DIR = ROOT_DIR / "cli"
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))

from cli import cm  # noqa: E402
from cm_mcp.backends import windows as win_backend  # noqa: E402

ENGINE_EXE = ROOT_DIR / "engine" / "CmEngine" / "bin" / "Release" / "net9.0-windows" / "CmEngine.exe"


def _make_snapshot(hwnd: str, elements: list) -> dict:
    return {
        "window": {
            "hwnd": hwnd,
            "pid": 1,
            "processName": "notepad.exe",
            "title": "Notepad",
            "dpi": 96,
            "integrityLevel": "Medium",
            "bounds": {"x": 0, "y": 0, "w": 800, "h": 600},
        },
        "rawNodeCount": len(elements),
        "filteredNodeCount": len(elements),
        "scanMs": 1.0,
        "cached": True,
        "treeHash": "hash-" + str(len(elements)),
        "elements": elements,
    }


def _element(ref: str, name: str, auto_id: str, bounds: dict) -> dict:
    return {
        "refId": ref,
        "controlType": "Button",
        "name": name,
        "automationId": auto_id,
        "className": "",
        "bounds": bounds,
        "isEnabled": True,
        "patterns": ["invoke"],
        "valuePreview": "",
        "depth": 1,
        "toggleState": "",
    }


class TestPostStateReuseAndDiff(unittest.TestCase):
    def test_state_diff_uses_explicit_prev_snapshot_even_when_latest_is_new(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            snap_dir = state_dir / "snapshots"
            snap_dir.mkdir(parents=True)
            prev = _make_snapshot("0x001", [_element("e1", "Save", "SaveBtn", {"x": 0, "y": 0, "w": 10, "h": 10})])
            cur = _make_snapshot(
                "0x001",
                [
                    _element("e1", "Save", "SaveBtn", {"x": 0, "y": 0, "w": 10, "h": 10}),
                    _element("e2", "Cancel", "CancelBtn", {"x": 20, "y": 0, "w": 10, "h": 10}),
                ],
            )
            # Simulate the post snapshot already having been written to latest.json.
            (snap_dir / "latest.json").write_text(json.dumps(cur), encoding="utf-8")
            rendered = cm.save_snapshot_and_render(state_dir, cur, diff_only=True, prev_snapshot=prev)
            self.assertIn("Cancel", rendered)
            self.assertNotIn("no structural element changes", rendered)

            # Without the explicit baseline, latest == cur and diff is empty.
            rendered_same = cm.save_snapshot_and_render(state_dir, cur, diff_only=True)
            self.assertIn("no structural element changes", rendered_same)

    def test_attach_post_state_reuse_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            res = {"ok": True, "status": "CHANGED"}
            win = {
                "hwnd": "0x001",
                "pid": 1,
                "processName": "notepad.exe",
                "title": "Notepad",
                "source": "desktop",
                "dpi": 96,
                "integrityLevel": "Medium",
                "bounds": {"x": 0, "y": 0, "w": 800, "h": 600},
            }
            post = {"window": dict(win), "elements": []}
            prev = {"window": {}}
            with mock.patch.object(cm, "finalize_post_action_snapshot", return_value="REUSED") as fin, mock.patch.object(
                cm, "capture_post_action_state", return_value="CAPTURED"
            ) as cap:
                # Normal reuse
                out = win_backend.WindowsDesktopBackend._attach_post_state(
                    res, state_dir, post_snapshot=post, prev_snapshot=prev
                )
                self.assertTrue(out.endswith("REUSED"))
                fin.assert_called_once()
                cap.assert_not_called()
                self.assertIs(fin.call_args.kwargs.get("prev_snapshot"), prev)

                fin.reset_mock()
                cap.reset_mock()
                # BLOCKED_MODAL must rescan the modal window, never reuse the parent snapshot.
                modal_res = {"ok": True, "status": "BLOCKED_MODAL"}
                with mock.patch.object(win_backend.WindowsDesktopBackend, "_get_foreground_hwnd_hex", return_value="0x002"):
                    out = win_backend.WindowsDesktopBackend._attach_post_state(
                        modal_res, state_dir, post_snapshot=post
                    )
                self.assertTrue(out.endswith("CAPTURED"))
                fin.assert_not_called()
                cap.assert_called_once()
                self.assertEqual(cap.call_args.kwargs.get("scope"), "window")

                fin.reset_mock()
                cap.reset_mock()
                # wait_ms > 0 must rescan
                with mock.patch.object(win_backend.time, "sleep"):
                    out = win_backend.WindowsDesktopBackend._attach_post_state(
                        res, state_dir, post_snapshot=post, wait_ms=10
                    )
                self.assertTrue(out.endswith("CAPTURED"))
                fin.assert_not_called()

                fin.reset_mock()
                cap.reset_mock()
                # scope override must rescan
                out = win_backend.WindowsDesktopBackend._attach_post_state(
                    res, state_dir, post_snapshot=post, scope="window"
                )
                self.assertTrue(out.endswith("CAPTURED"))
                fin.assert_not_called()

                fin.reset_mock()
                cap.reset_mock()
                # hwnd mismatch must rescan
                out = win_backend.WindowsDesktopBackend._attach_post_state(
                    res, state_dir, post_snapshot=post, hwnd="0x999"
                )
                self.assertTrue(out.endswith("CAPTURED"))
                fin.assert_not_called()

                fin.reset_mock()
                cap.reset_mock()
                # app mismatch must rescan; matching app may reuse
                out = win_backend.WindowsDesktopBackend._attach_post_state(
                    res, state_dir, post_snapshot=post, app="calculator"
                )
                self.assertTrue(out.endswith("CAPTURED"))
                fin.assert_not_called()
                cap.reset_mock()
                out = win_backend.WindowsDesktopBackend._attach_post_state(
                    res, state_dir, post_snapshot=post, app="notepad"
                )
                self.assertTrue(out.endswith("REUSED"))
                cap.assert_not_called()

                fin.reset_mock()
                cap.reset_mock()
                browser_post = {"window": {**win, "source": "browser", "hwnd": "tab:7"}, "elements": []}
                out = win_backend.WindowsDesktopBackend._attach_post_state(
                    res, state_dir, post_snapshot=browser_post, browser_tab_id=7
                )
                self.assertTrue(out.endswith("REUSED"))
                cap.assert_not_called()
                fin.reset_mock()
                cap.reset_mock()
                out = win_backend.WindowsDesktopBackend._attach_post_state(
                    res, state_dir, post_snapshot=browser_post, browser_tab_id=8
                )
                self.assertTrue(out.endswith("CAPTURED"))
                fin.assert_not_called()
                cap.assert_called_once()

    def test_pip_rejection_never_falls_back_to_unchecked_save(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            res = {"ok": True, "status": "CHANGED"}
            post = {"window": {"hwnd": "0x001", "pid": 1, "processName": "notepad.exe", "source": "desktop"}, "elements": []}
            with mock.patch.object(cm, "finalize_post_action_snapshot", return_value=None), mock.patch.object(
                cm, "validate_pip_window_py", return_value=(False, "PIP_ISOLATION_VIOLATION", "outside fence")
            ), mock.patch.object(cm, "save_snapshot_and_render") as save_mock:
                out = win_backend.WindowsDesktopBackend._attach_post_state(
                    res, state_dir, post_snapshot=post
                )
                self.assertIs(out, res)
                save_mock.assert_not_called()

            with mock.patch.object(cm, "finalize_post_action_snapshot", return_value=None), mock.patch.object(
                cm, "validate_pip_window_py", return_value=(True, "OK", "")
            ), mock.patch.object(cm, "save_snapshot_and_render", return_value="SAVED") as save_mock:
                out = win_backend.WindowsDesktopBackend._attach_post_state(
                    res, state_dir, post_snapshot=post
                )
                self.assertTrue(out.endswith("SAVED"))
                save_mock.assert_called_once()


class TestPersistentPipeCache(unittest.TestCase):
    def test_cached_pipe_reused_and_closed_on_pid_change(self) -> None:
        class _FakeKernel:
            def __init__(self) -> None:
                self.closed: list = []

            def CloseHandle(self, handle) -> None:  # noqa: N802
                self.closed.append(handle)

        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            fake = _FakeKernel()
            state_key = str(state_dir.resolve()).lower()
            pipe_name = cm._pipe_name_for_state_dir(state_dir)
            cm._PIPE_CACHE = {
                "kernel32": fake,
                "handle": 111,
                "state_key": state_key,
                "expected_pid": 42,
                "pipe_name": pipe_name,
                "buffer": b"",
            }
            try:
                with mock.patch.object(cm, "_get_pipe_kernel32", return_value=fake), mock.patch.object(
                    cm, "_pipe_exchange", return_value=({"ok": True}, b"", True)
                ) as exchange, mock.patch.object(cm, "_open_pipe_handle") as open_handle, mock.patch.dict(
                    os.environ, {"CM_IPC_PERSISTENT": "1"}
                ):
                    resp = cm._try_named_pipe_ipc({"id": "1"}, expected_pid=42, state_dir=state_dir)
                    self.assertEqual(resp, {"ok": True})
                    exchange.assert_called_once()
                    self.assertEqual(exchange.call_args.args[1], 111)
                    open_handle.assert_not_called()
                    self.assertIsNotNone(cm._PIPE_CACHE)
                    self.assertEqual(cm._PIPE_CACHE["handle"], 111)

                    # A different expected PID invalidates the cache. With no fresh
                    # pipe available the old handle is closed and None is returned.
                    open_handle.return_value = cm._INVALID_HANDLE_VALUE
                    resp2 = cm._try_named_pipe_ipc({"id": "2"}, expected_pid=43, state_dir=state_dir)
                    self.assertIsNone(resp2)
                    self.assertIn(111, fake.closed)
                    self.assertIsNone(cm._PIPE_CACHE)
            finally:
                cm._PIPE_CACHE = None


class TestWaitForIdleBatchStep(unittest.TestCase):
    def test_batch_maps_wait_for_idle_to_stable_predicate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            snap_dir = state_dir / "snapshots"
            snap_dir.mkdir(parents=True)
            snap = _make_snapshot("0x00AB", [])
            (snap_dir / "latest.json").write_text(json.dumps(snap), encoding="utf-8")
            steps_file = state_dir / "steps.json"
            steps_file.write_text(
                json.dumps([{"wait_for_idle": {"timeoutMs": 1500, "stableMs": 0}}]),
                encoding="utf-8",
            )
            captured: list = []

            def fake_try_ipc(sd, command, payload, timeout_s=5.0):
                captured.append((command, payload))
                if command == "wait_for":
                    return {"ok": True, "resultJson": json.dumps({"ok": True, "status": "WAIT_SATISFIED"})}
                return {"ok": False}

            args = argparse.Namespace(file=str(steps_file), approved=False)
            buf = io.StringIO()
            with mock.patch.dict(os.environ, {"CM_STATE_DIR": str(state_dir)}), mock.patch.object(
                cm, "_try_ipc", side_effect=fake_try_ipc
            ):
                with contextlib.redirect_stdout(buf):
                    rc = cm.cmd_batch(args)
            self.assertEqual(rc, 0)
            self.assertTrue(captured)
            command, payload = captured[0]
            self.assertEqual(command, "wait_for")
            pred = payload["predicate"]
            self.assertEqual(pred["stableMs"], 120)
            self.assertEqual(pred["timeoutMs"], 1500)


def _start_wpf_and_daemon(state_dir: Path):
    state_dir.mkdir(parents=True, exist_ok=True)
    app_proc = subprocess.Popen(
        [str(ENGINE_EXE), "selftest-e2e"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
    )
    ready_line = app_proc.stdout.readline() if app_proc.stdout else ""
    ready = json.loads(ready_line)
    if not ready.get("ready"):
        app_proc.kill()
        app_proc.wait(timeout=5)
        raise RuntimeError(f"WpfTestBench failed to start: {ready_line}")

    daemon_proc = subprocess.Popen(
        [str(ENGINE_EXE), "daemon", "--state-dir", str(state_dir)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
    )
    daemon_line = daemon_proc.stdout.readline() if daemon_proc.stdout else ""
    daemon_info = json.loads(daemon_line)
    if daemon_info.get("status") != "DAEMON_READY":
        daemon_proc.kill()
        daemon_proc.wait(timeout=5)
        app_proc.kill()
        app_proc.wait(timeout=5)
        raise RuntimeError(f"CmEngine daemon failed to start: {daemon_line}")
    return app_proc, ready, daemon_proc, daemon_info


def _stop_wpf_and_daemon(app_proc, daemon_proc) -> None:
    if app_proc is not None:
        try:
            if app_proc.stdin:
                app_proc.stdin.write(json.dumps({"cmd": "quit"}) + "\n")
                app_proc.stdin.flush()
            app_proc.wait(timeout=3)
        except Exception:
            try:
                app_proc.kill()
                app_proc.wait(timeout=3)
            except Exception:
                pass
        finally:
            for stream in (app_proc.stdin, app_proc.stdout, app_proc.stderr):
                if stream:
                    try:
                        stream.close()
                    except Exception:
                        pass
    if daemon_proc is not None:
        try:
            daemon_proc.terminate()
            daemon_proc.wait(timeout=4)
        except Exception:
            try:
                daemon_proc.kill()
                daemon_proc.wait(timeout=3)
            except Exception:
                pass
        finally:
            for stream in (daemon_proc.stdin, daemon_proc.stdout, daemon_proc.stderr):
                if stream:
                    try:
                        stream.close()
                    except Exception:
                        pass


@unittest.skipUnless(
    os.name == "nt" and ENGINE_EXE.exists() and os.environ.get("GITHUB_ACTIONS", "").lower() != "true",
    "requires Windows desktop session and CmEngine build",
)
class TestLivePersistentPipe(unittest.TestCase):
    def test_persistent_pipe_reuse_profile_and_wait_for_idle(self) -> None:
        cm._close_cached_pipe()
        old_persist = os.environ.get("CM_IPC_PERSISTENT")
        os.environ["CM_IPC_PERSISTENT"] = "1"
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            app_proc = daemon_proc = None
            try:
                app_proc, ready, daemon_proc, _info = _start_wpf_and_daemon(state_dir)
                hwnd = ready["hwnd"]

                r1 = cm._try_ipc(state_dir, "ping", {})
                self.assertTrue(r1 and r1.get("ok"), r1)
                conn = cm._PIPE_CACHE
                self.assertIsNotNone(conn)
                handle = conn["handle"]

                r2 = cm._try_ipc(state_dir, "ping", {})
                self.assertTrue(r2 and r2.get("ok"), r2)
                self.assertIs(cm._PIPE_CACHE, conn)
                self.assertEqual(cm._PIPE_CACHE["handle"], handle)

                # Request line larger than a 64 KiB pipe buffer.
                big = cm._try_ipc(state_dir, "ping", {"blob": "x" * 100_000})
                self.assertTrue(big and big.get("ok"), big)
                self.assertIs(cm._PIPE_CACHE, conn)

                snap_env = cm._try_ipc(state_dir, "snapshot", {"hwnd": hwnd, "profile": True})
                self.assertTrue(snap_env and snap_env.get("ok"), snap_env)
                snap = json.loads(snap_env["resultJson"])
                self.assertIn("profile", snap)
                for key in ("findAllMs", "extractMs", "totalMs"):
                    self.assertIn(key, snap["profile"])

                # app-filter resolution should still find the WPF test window
                app_env = cm._try_ipc(state_dir, "snapshot", {"app": "CmEngine"})
                self.assertTrue(app_env and app_env.get("ok"), app_env)
                app_snap = json.loads(app_env["resultJson"])
                self.assertEqual(app_snap["window"]["processName"], "CmEngine.exe")
                self.assertEqual(app_snap["window"]["title"], "CuTransferWorkflowApp")

                w_env = cm._try_ipc(
                    state_dir,
                    "wait_for",
                    {"hwnd": hwnd, "predicate": {"stableMs": 80, "timeoutMs": 1500}},
                )
                self.assertTrue(w_env and w_env.get("ok"), w_env)
                w = json.loads(w_env["resultJson"])
                self.assertEqual(w.get("status"), "WAIT_SATISFIED", w)
            finally:
                cm._close_cached_pipe()
                _stop_wpf_and_daemon(app_proc, daemon_proc)
                if old_persist is None:
                    os.environ.pop("CM_IPC_PERSISTENT", None)
                else:
                    os.environ["CM_IPC_PERSISTENT"] = old_persist

    def test_idle_persistent_connection_is_closed_and_cache_released(self) -> None:
        cm._close_cached_pipe()
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            app_proc = daemon_proc = None
            try:
                with mock.patch.dict(
                    os.environ,
                    {"CM_IPC_PERSISTENT": "1", "CM_PIPE_IDLE_TIMEOUT_MS": "300"},
                ):
                    app_proc, _ready, daemon_proc, _info = _start_wpf_and_daemon(state_dir)
                    r1 = cm._try_ipc(state_dir, "ping", {})
                    self.assertTrue(r1 and r1.get("ok"), r1)
                    self.assertIsNotNone(cm._PIPE_CACHE)

                    # A command that runs longer than the idle timeout must not be
                    # cancelled mid-processing; the timer is disarmed while busy.
                    w = cm._try_ipc(
                        state_dir,
                        "wait_for",
                        {
                            "hwnd": _ready["hwnd"],
                            "predicate": {
                                "nameContains": "__CM_IDLE_TEST_NO_MATCH__",
                                "timeoutMs": 700,
                            },
                        },
                    )
                    self.assertIsNotNone(w)
                    self.assertFalse(w.get("ok"))
                    self.assertEqual(json.loads(w["resultJson"]).get("status"), "WAIT_TIMEOUT")
                    self.assertIsNotNone(cm._PIPE_CACHE)

                    # Let the daemon's idle timer cancel the blocked read and
                    # close the server end of the persistent connection.
                    time.sleep(1.0)
                    r2 = cm._try_ipc(state_dir, "ping", {})
                    self.assertTrue(r2 and r2.get("ok"), r2)
                    self.assertIsNone(cm._PIPE_CACHE)
            finally:
                cm._close_cached_pipe()
                _stop_wpf_and_daemon(app_proc, daemon_proc)


if __name__ == "__main__":
    unittest.main()
