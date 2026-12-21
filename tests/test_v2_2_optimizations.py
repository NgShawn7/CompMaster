import argparse
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "cli"))
sys.path.insert(0, str(ROOT / "mcp"))
sys.path.insert(0, str(ROOT))

from cli import cm  # noqa: E402
from cm_mcp.backends.windows import WindowsDesktopBackend  # noqa: E402


class TestV22Optimizations(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name) / "cm_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / "snapshots").mkdir(parents=True, exist_ok=True)
        self.old_env = os.environ.get("CM_STATE_DIR")
        os.environ["CM_STATE_DIR"] = str(self.state_dir)

    def tearDown(self) -> None:
        if self.old_env is None:
            os.environ.pop("CM_STATE_DIR", None)
        else:
            os.environ["CM_STATE_DIR"] = self.old_env
        self._tmp.cleanup()

    def _make_backend(self) -> WindowsDesktopBackend:
        return WindowsDesktopBackend(
            root_dir=ROOT,
            ensure_ready_fn=lambda auto_start=True: (self.state_dir, None),
        )

    def test_cm_launch_resolves_pid_and_attaches_post_state(self) -> None:
        backend = self._make_backend()
        launch_res = {"ok": True, "status": "LAUNCHED", "pid": 4321}
        windows = [
            {
                "hwnd": "0x00112233",
                "pid": 4321,
                "processName": "mspaint.exe",
                "title": "Untitled - Paint",
            }
        ]
        ipc_res = {"ok": True, "resultJson": json.dumps(windows)}
        snap_text = '<untrusted_ui nonce="abc123">window: hwnd=0x00112233</untrusted_ui nonce="abc123">'

        with (
            mock.patch.object(cm, "_execute_launch_action", return_value=launch_res),
            mock.patch.object(cm, "_try_ipc", return_value=ipc_res),
            mock.patch.object(cm, "capture_post_action_state", return_value=snap_text) as mock_cap,
        ):
            payload, is_err = backend.launch(
                {"target": "mspaint.exe", "return_state": True, "wait_ms": 200}
            )

        self.assertIs(is_err, False)
        self.assertIsInstance(payload, str)
        self.assertIn('<untrusted_ui nonce="abc123">', payload)
        mock_cap.assert_called_once()
        _, kwargs = mock_cap.call_args
        self.assertEqual(kwargs.get("hwnd"), "0x00112233")

    def test_blocked_modal_auto_focuses_foreground_dialog(self) -> None:
        snap_text = '<untrusted_ui nonce="mod1">Save as</untrusted_ui nonce="mod1">'
        with (
            mock.patch.object(
                WindowsDesktopBackend,
                "_get_foreground_hwnd_hex",
                return_value="0x008D02EE",
            ),
            mock.patch.object(cm, "capture_post_action_state", return_value=snap_text) as mock_cap,
        ):
            WindowsDesktopBackend._attach_post_state(
                {"ok": True, "status": "BLOCKED_MODAL"},
                state_dir=self.state_dir,
                return_state=True,
                hwnd="0x00880F1A",
                app="mspaint.exe",
            )

        mock_cap.assert_called_once()
        _, kwargs = mock_cap.call_args
        self.assertEqual(kwargs.get("hwnd"), "0x008D02EE")
        self.assertIsNone(kwargs.get("app"))
        self.assertEqual(kwargs.get("scope"), "window")
        self.assertIs(kwargs.get("interactive_only"), True)
        self.assertIs(kwargs.get("use_latest_if_missing"), False)

    def test_capture_post_action_auto_interactive_threshold(self) -> None:
        def build_snap(interactive_count: int) -> dict:
            elements = []
            for i in range(1, 61):
                elements.append(
                    {
                        "refId": f"e{i}",
                        "controlType": "Text",
                        "name": f"Static {i}",
                        "automationId": f"txt_{i}",
                        "bounds": {"x": 10, "y": i * 20, "w": 120, "h": 24},
                        "isEnabled": True,
                        "patterns": [],
                        "valuePreview": "",
                    }
                )
            for j in range(interactive_count):
                idx = 61 + j
                elements.append(
                    {
                        "refId": f"e{idx}",
                        "controlType": "Button",
                        "name": f"Button {idx}",
                        "automationId": f"btn_{idx}",
                        "bounds": {"x": 10, "y": idx * 20, "w": 120, "h": 24},
                        "isEnabled": True,
                        "patterns": ["invoke"],
                        "valuePreview": "",
                    }
                )
            return {
                "window": {
                    "hwnd": "0x0011",
                    "pid": 1000,
                    "processName": "mspaint.exe",
                    "title": "Paint",
                    "dpi": 96,
                },
                "rawNodeCount": len(elements),
                "filteredNodeCount": len(elements),
                "scanMs": 12.0,
                "treeHash": "hash1",
                "elements": elements,
            }

        # Case 1: 60 static + 5 interactive -> interactive-only rendering
        snap_mixed = build_snap(5)
        ipc_mixed = {"ok": True, "resultJson": json.dumps(snap_mixed)}
        with (
            mock.patch.object(cm, "_try_ipc", return_value=ipc_mixed),
            mock.patch.object(cm, "validate_pip_window_py", return_value=(True, "", "")),
        ):
            rendered = cm.capture_post_action_state(
                self.state_dir, hwnd="0x0011", auto_interactive_threshold=50
            )

        self.assertIsInstance(rendered, str)
        for idx in range(61, 66):
            self.assertIn(f"e{idx}", rendered)
        self.assertNotIn("e1:", rendered)

        # Case 2: all 65 static -> fallback renders everything (not empty)
        snap_static = build_snap(0)
        # pad to 65 static elements
        for k in range(61, 66):
            snap_static["elements"].append(
                {
                    "refId": f"e{k}",
                    "controlType": "Text",
                    "name": f"Static {k}",
                    "automationId": f"txt_{k}",
                    "bounds": {"x": 10, "y": k * 20, "w": 120, "h": 24},
                    "isEnabled": True,
                    "patterns": [],
                    "valuePreview": "",
                }
            )
        snap_static["rawNodeCount"] = len(snap_static["elements"])
        snap_static["filteredNodeCount"] = len(snap_static["elements"])
        ipc_static = {"ok": True, "resultJson": json.dumps(snap_static)}
        with (
            mock.patch.object(cm, "_try_ipc", return_value=ipc_static),
            mock.patch.object(cm, "validate_pip_window_py", return_value=(True, "", "")),
        ):
            rendered_static = cm.capture_post_action_state(
                self.state_dir, hwnd="0x0011", auto_interactive_threshold=50
            )

        self.assertIsInstance(rendered_static, str)
        self.assertIn("e1:", rendered_static)

    def test_cmd_batch_supports_key_and_mouse_step_aliases(self) -> None:
        steps = [
            {"type": "mouse", "action": "click", "x": 100, "y": 200},
            {"type": "key", "keys_or_text": "Ctrl+S", "mode": "hotkey"},
        ]
        batch_file = Path(self._tmp.name) / "batch.json"
        batch_file.write_text(json.dumps(steps), encoding="utf-8")

        mouse_res = {"ok": True, "status": "OK"}
        key_res = {"ok": True, "status": "CHANGED"}

        buf = io.StringIO()
        with (
            mock.patch.object(cm, "_execute_mouse_action", return_value=mouse_res) as mock_mouse,
            mock.patch.object(cm, "_execute_key_action", return_value=key_res) as mock_key,
            redirect_stdout(buf),
        ):
            rc = cm.cmd_batch(argparse.Namespace(file=str(batch_file), approved=False))

        self.assertEqual(rc, 0)
        out = buf.getvalue().strip()
        parsed = json.loads(out)
        self.assertIs(parsed.get("ok"), True)
        self.assertEqual(parsed.get("completed_steps"), 2)

        mock_mouse.assert_called_once()
        _, m_kwargs = mock_mouse.call_args
        self.assertEqual(m_kwargs.get("x"), 100)
        self.assertEqual(m_kwargs.get("y"), 200)

        mock_key.assert_called_once()
        _, k_kwargs = mock_key.call_args
        self.assertEqual(k_kwargs.get("keys_or_text"), "Ctrl+S")

    def test_cm_act_value_alias_maps_to_set_value(self) -> None:
        backend = self._make_backend()
        act_res = {"ok": True, "status": "CHANGED"}
        with (
            mock.patch.object(cm, "_execute_single_action", return_value=act_res) as mock_act,
            mock.patch.object(cm, "capture_post_action_state", return_value=None),
        ):
            payload, is_err = backend.act({"ref": "e3", "action": "value", "val": "active"})

        self.assertIs(is_err, False)
        mock_act.assert_called_once()
        _, kwargs = mock_act.call_args
        self.assertEqual(kwargs.get("action"), "set_value")
        self.assertEqual(kwargs.get("val"), "active")


if __name__ == "__main__":
    unittest.main()
