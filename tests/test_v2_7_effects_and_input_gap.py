"""v2.7 effects & InputGap suite: verified effect contract (P0-2) + opt-in InputGapGuard (P0-3)."""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock


ROOT_DIR = Path(__file__).resolve().parent.parent
CLI_DIR = ROOT_DIR / "cm_mcp" / "_cli"
for _p in (str(ROOT_DIR),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cm_mcp._cli import cm  # noqa: E402
from cm_mcp._cli import policy_profile as pp  # noqa: E402
from cm_mcp._cli.audit_worm import WormAuditLog  # noqa: E402
from cm_mcp.backends import windows as win_backend  # noqa: E402

ENGINE_EXE = (
    ROOT_DIR / "engine" / "CmEngine" / "bin" / "Release" / "net9.0-windows" / "CmEngine.exe"
)
GITHUB_ACTIONS = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
SECRET_OLD = "SuperSecret#2027!"
SECRET_NEW = "UltraSecret#2027!"
USER_ACTIVE_REASON = "User input detected; yield and retry after user is idle."


def _clean_env(extra: dict | None = None) -> dict:
    env = {
        k: v
        for k, v in os.environ.items()
        if k
        not in {
            "CM_INPUT_GAP_ENABLED",
            "CM_INPUT_GAP_QUIET_MS",
            "CM_INPUT_GAP_MAX_WAIT_MS",
            "CM_POLICY_PROFILE",
        }
    }
    if extra:
        env.update(extra)
    return env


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
        "valuePreview": "",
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


# ---------------------------------------------------------------------------
# Live-test helpers (v2.7 WPF bench + isolated daemon)
# ---------------------------------------------------------------------------
def _stop_bench_v27_and_daemon(bench, daemon) -> None:
    cm._close_cached_pipe()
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


def _start_bench_v27_and_daemon(state_dir: Path, daemon_env: dict | None = None):
    state_dir.mkdir(parents=True, exist_ok=True)
    bench = subprocess.Popen(
        [str(ENGINE_EXE), "selftest-bench-v27"],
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
        raise RuntimeError(f"CuV27BenchApp failed to start: {ready_line}")

    daemon = subprocess.Popen(
        [str(ENGINE_EXE), "daemon", "--state-dir", str(state_dir)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        env=_clean_env(daemon_env),
    )
    daemon_line = daemon.stdout.readline() if daemon.stdout else ""
    daemon_info = json.loads(daemon_line)
    if daemon_info.get("status") != "DAEMON_READY":
        daemon.kill()
        daemon.wait(timeout=5)
        _stop_bench_v27_and_daemon(bench, None)
        raise RuntimeError(f"CmEngine daemon failed to start: {daemon_line}")
    return bench, ready, daemon


def _refresh_snapshot(state_dir: Path, hwnd: str) -> dict:
    env = cm._try_ipc(state_dir, "snapshot", {"hwnd": hwnd})
    if not env or not env.get("ok"):
        raise AssertionError(f"snapshot failed: {env}")
    snap = json.loads(env["resultJson"])
    cm.save_snapshot_and_render(state_dir, snap)
    return snap


def _find_element(
    snap: dict,
    *,
    automation_id: str | None = None,
    name: str | None = None,
    control_type: str | None = None,
) -> dict:
    for el in snap.get("elements", []):
        if automation_id is not None and el.get("automationId") != automation_id:
            continue
        if name is not None and el.get("name") != name:
            continue
        if control_type is not None and str(el.get("controlType") or "").lower() != control_type.lower():
            continue
        return el
    available = [
        (el.get("controlType"), el.get("automationId"), el.get("name"))
        for el in snap.get("elements", [])
    ]
    raise AssertionError(
        f"Element not found: automation_id={automation_id!r} name={name!r} "
        f"control_type={control_type!r}; available={available}"
    )


def _engine_act(
    state_dir: Path,
    hwnd: str,
    pid: int,
    el: dict,
    action: str,
    val: str | None = None,
    *,
    profile: bool = False,
    background_only: bool = False,
) -> tuple[dict, dict]:
    req = {
        "hwnd": hwnd,
        "expectedPid": int(pid),
        "expectedControlType": str(el.get("controlType") or ""),
        "expectedAutomationId": str(el.get("automationId") or ""),
        "expectedName": str(el.get("name") or ""),
        "expectedBounds": el.get("bounds") or {"x": 0, "y": 0, "w": 0, "h": 0},
        "action": action,
        "value": val,
        "approved": False,
        "backgroundOnly": bool(background_only),
        "profile": bool(profile),
    }
    env = cm._try_ipc(state_dir, "act", req)
    if env is None:
        raise AssertionError("engine act returned no IPC response")
    raw = env.get("resultJson") or "{}"
    return json.loads(raw), env


_USER32 = ctypes.windll.user32 if os.name == "nt" else None


def _inject_human_input() -> None:
    # Zero-delta relative move refreshes GetLastInputInfo without moving the cursor.
    _USER32.mouse_event(0x0001, 0, 0, 0, 0)


def _foreground_hwnd() -> int:
    return int(_USER32.GetForegroundWindow())


# ---------------------------------------------------------------------------
# Unit tests (CI-safe on GITHUB_ACTIONS=true, no GUI dependency)
# ---------------------------------------------------------------------------
class TestV27EffectsAndInputGapUnits(unittest.TestCase):
    def _assert_refused(self, res: dict, status: str, recommended: str = "none") -> None:
        self.assertFalse(res.get("ok"), res)
        self.assertEqual(res.get("status"), status, res)
        self.assertEqual(res.get("effect"), "refused", res)
        self.assertEqual(res.get("verifiedBy"), "none", res)
        esc = res.get("escalation") or {}
        self.assertEqual(esc.get("recommended"), recommended, res)
        self.assertTrue(str(esc.get("reason") or "").strip(), res)

    def test_selftest_input_gap_passes(self) -> None:
        self.assertTrue(ENGINE_EXE.exists(), "CmEngine.exe must be built before running tests.")
        proc = subprocess.run(
            [str(ENGINE_EXE), "selftest-input-gap"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data.get("ok"), data)
        checks = data.get("checks") or {}
        for key in (
            "wraparoundQuiet",
            "wraparoundNotQuiet",
            "negativeDeltaJitterNoWrap",
            "selfInputExactObservedDwTime",
            "selfInputBracketInside",
            "selfInputBracketOutsidePlus61",
        ):
            self.assertTrue(checks.get(key), f"missing/failed check {key}: {data}")
        self.assertGreaterEqual(int(data.get("caseCount") or 0), 6)

    def test_policy_profile_input_gap_defaults_and_clamping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sd = root / "state"
            sd.mkdir()
            missing_sys = root / "missing_sys_profile.json"

            with mock.patch.object(pp, "get_system_profile_path", return_value=missing_sys):
                with mock.patch.dict(os.environ, _clean_env(), clear=True):
                    prof = pp.load_policy_profile(sd)
                    self.assertEqual(prof.get("inputGap"), pp.DEFAULT_INPUT_GAP_CONFIG)

                    # Clamp state-profile values: quiet [50, 10000], max-wait [50, 15000]
                    (sd / "policy_profile.json").write_text(
                        json.dumps(
                            {
                                "mode": "strict",
                                "inputGap": {
                                    "enabled": True,
                                    "activateQuietMs": 1,
                                    "activateMaxWaitMs": 99999,
                                    "inputQuietMs": -100,
                                    "inputMaxWaitMs": 99999,
                                },
                            }
                        ),
                        encoding="utf-8",
                    )
                    prof = pp.load_policy_profile(sd)
                    self.assertEqual(
                        prof.get("inputGap"),
                        {
                            "enabled": True,
                            "activateQuietMs": 50,
                            "activateMaxWaitMs": 15000,
                            "inputQuietMs": 50,
                            "inputMaxWaitMs": 15000,
                        },
                    )

                # Env overrides work when ProgramData lock is absent.
                env_sd = root / "env_state"
                env_sd.mkdir()
                env_on = _clean_env(
                    {
                        "CM_INPUT_GAP_ENABLED": "1",
                        "CM_INPUT_GAP_QUIET_MS": "123",
                        "CM_INPUT_GAP_MAX_WAIT_MS": "456",
                    }
                )
                with mock.patch.dict(os.environ, env_on, clear=True):
                    prof = pp.load_policy_profile(env_sd)
                    self.assertEqual(
                        prof.get("inputGap"),
                        {
                            "enabled": True,
                            "activateQuietMs": 123,
                            "activateMaxWaitMs": 456,
                            "inputQuietMs": 123,
                            "inputMaxWaitMs": 456,
                        },
                    )

                env_clamped = _clean_env(
                    {
                        "CM_INPUT_GAP_ENABLED": "yes",
                        "CM_INPUT_GAP_QUIET_MS": "99999",
                        "CM_INPUT_GAP_MAX_WAIT_MS": "1",
                    }
                )
                with mock.patch.dict(os.environ, env_clamped, clear=True):
                    prof = pp.load_policy_profile(env_sd)
                    self.assertEqual(
                        prof.get("inputGap"),
                        {
                            "enabled": True,
                            "activateQuietMs": 10000,
                            "activateMaxWaitMs": 50,
                            "inputQuietMs": 10000,
                            "inputMaxWaitMs": 50,
                        },
                    )

                env_off = _clean_env({"CM_INPUT_GAP_ENABLED": "no"})
                with mock.patch.dict(os.environ, env_off, clear=True):
                    prof = pp.load_policy_profile(env_sd)
                    self.assertFalse(prof["inputGap"]["enabled"])

                # ProgramData admin profile lock present -> env overrides ignored, file values used.
                sys_prof = root / "programdata_policy_profile.json"
                sys_prof.write_text(
                    json.dumps(
                        {
                            "mode": "strict",
                            "inputGap": {
                                "enabled": True,
                                "activateQuietMs": 900,
                                "activateMaxWaitMs": 2500,
                                "inputQuietMs": 600,
                                "inputMaxWaitMs": 1800,
                            },
                        }
                    ),
                    encoding="utf-8",
                )

            with mock.patch.object(pp, "get_system_profile_path", return_value=sys_prof):
                env_locked = _clean_env(
                    {
                        "CM_INPUT_GAP_ENABLED": "0",
                        "CM_INPUT_GAP_QUIET_MS": "111",
                        "CM_INPUT_GAP_MAX_WAIT_MS": "222",
                    }
                )
                with mock.patch.dict(os.environ, env_locked, clear=True):
                    prof = pp.load_policy_profile(env_sd)
                    self.assertEqual(
                        prof.get("inputGap"),
                        {
                            "enabled": True,
                            "activateQuietMs": 900,
                            "activateMaxWaitMs": 2500,
                            "inputQuietMs": 600,
                            "inputMaxWaitMs": 1800,
                        },
                    )

    def test_policy_profile_auto_revert_preserves_input_gap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sd = root / "state"
            sd.mkdir()
            prof_path = sd / "policy_profile.json"
            expected_gap = {
                "enabled": True,
                "activateQuietMs": 900,
                "activateMaxWaitMs": 2000,
                "inputQuietMs": 500,
                "inputMaxWaitMs": 1000,
            }
            prof_path.write_text(
                json.dumps(
                    {
                        "mode": "unrestricted",
                        "expiresAtUtc": "2020-01-01T00:00:00Z",
                        "inputGap": expected_gap,
                    }
                ),
                encoding="utf-8",
            )
            missing_sys = root / "missing_sys_profile.json"
            with mock.patch.object(pp, "get_system_profile_path", return_value=missing_sys):
                with mock.patch.dict(os.environ, _clean_env(), clear=True):
                    loaded = pp.load_policy_profile(sd)
            self.assertEqual(loaded.get("mode"), "strict")
            self.assertEqual(loaded.get("autoRevertedReason"), "EXPIRED_TIMER")
            self.assertEqual(loaded.get("inputGap"), expected_gap)
            on_disk = json.loads(prof_path.read_text(encoding="utf-8-sig"))
            self.assertEqual(on_disk.get("mode"), "strict")
            self.assertEqual(on_disk.get("inputGap"), expected_gap)

    def test_python_early_returns_attach_refused_effect_and_escalation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            backend = _backend(sd)
            ipc_guard = mock.patch.object(
                cm, "_try_ipc", side_effect=AssertionError("early return must not send IPC")
            )
            with ipc_guard:
                # NO_SNAPSHOT
                out, err = backend.act({"ref": "e1", "action": "click"})
                self.assertTrue(err)
                self._assert_refused(_parse_payload(out), "NO_SNAPSHOT")

                # DENIED_L3
                _write_latest(
                    sd,
                    [_element("e1", "Button", "Btn", control_type="Button", patterns=["invoke"])],
                    window=_desktop_window("1Password Vault"),
                )
                out, err = backend.act({"ref": "e1", "action": "click"})
                self.assertTrue(err)
                self._assert_refused(_parse_payload(out), "DENIED_L3")

                # HALTED_L2_CONFIRM_REQUIRED
                _write_latest(
                    sd,
                    [_element("e1", "Delete Account", "DeleteBtn", control_type="Button", patterns=["invoke"])],
                )
                out, err = backend.act({"ref": "e1", "action": "invoke"})
                self.assertTrue(err)
                self._assert_refused(_parse_payload(out), "HALTED_L2_CONFIRM_REQUIRED")

                # NEEDS_FOREGROUND (vision background_only)
                _write_latest(
                    sd,
                    [_element("v1", "OK", control_type="VisionButton", patterns=["invoke"], source="vision")],
                )
                out, err = backend.act({"ref": "v1", "action": "click", "background_only": True})
                self.assertTrue(err)
                self._assert_refused(_parse_payload(out), "NEEDS_FOREGROUND", "foreground")

                # UNSUPPORTED_ACTION on vision scroll -> mouse
                out, err = backend.act({"ref": "v1", "action": "scroll", "val": "down"})
                self.assertTrue(err)
                self._assert_refused(_parse_payload(out), "UNSUPPORTED_ACTION", "mouse")

                # UNSUPPORTED_ACTION on browser scroll -> none
                browser_win = _desktop_window("Browser")
                browser_win.update({"source": "browser", "hwnd": "tab:1", "pid": 0, "processName": "chrome.exe"})
                _write_latest(
                    sd,
                    [_element("e1", "Link", "L1", patterns=["invoke"])],
                    window=browser_win,
                )
                out, err = backend.act({"ref": "e1", "action": "scroll", "val": "down"})
                self.assertTrue(err)
                self._assert_refused(_parse_payload(out), "UNSUPPORTED_ACTION", "none")

                # INVALID_SCROLL_DIRECTION
                _write_latest(
                    sd,
                    [_element("e1", "Name", "NameInput", control_type="Edit", patterns=["value"])],
                )
                out, err = backend.act({"ref": "e1", "action": "scroll", "val": "diagonal"})
                self.assertTrue(err)
                self._assert_refused(_parse_payload(out), "INVALID_SCROLL_DIRECTION")

                # PAUSED_FOR_HUMAN preserves reason_code
                with mock.patch.object(
                    cm,
                    "get_paused_for_human",
                    return_value={"reason_code": "LOGIN", "detail": "Human step required."},
                ):
                    out, err = backend.act({"ref": "e1", "action": "click"})
                paused = _parse_payload(out)
                self.assertTrue(err)
                self._assert_refused(paused, "PAUSED_FOR_HUMAN")
                self.assertEqual(paused.get("reason_code"), "LOGIN")

                # dry_run schema stays unchanged (no effect metadata noise)
                out, err = backend.act({"ref": "e1", "action": "set_value", "val": "Hello", "dry_run": True})
                dry = _parse_payload(out)
                self.assertFalse(err)
                self.assertTrue(dry.get("ok"))
                self.assertEqual(dry.get("status"), "DRY_RUN")
                self.assertNotIn("effect", dry)
                self.assertNotIn("verifiedBy", dry)

            # windows.py atomic reject background_only + submit must not execute the action
            with mock.patch.object(
                cm, "_execute_single_action", side_effect=AssertionError("must reject atomically")
            ):
                out, err = backend.act(
                    {"ref": "e1", "action": "set_value", "val": "Hello", "submit": True, "background_only": True}
                )
            atomic = _parse_payload(out)
            self.assertTrue(err)
            self._assert_refused(atomic, "NEEDS_FOREGROUND", "foreground")
            self.assertEqual(atomic.get("detail"), "submit=true requires sending Enter to foreground window.")

            # Python early-return KILLED_BY_USER (key path)
            sd_kill = Path(td) / "kill_state"
            sd_kill.mkdir()
            (sd_kill / "KILL_SWITCH").write_text("{}", encoding="utf-8")
            kill_res = cm._execute_key_action(
                sd_kill, WormAuditLog(sd_kill), "Ctrl+S", mode="hotkey", hwnd="0x1"
            )
            self._assert_refused(kill_res, "KILLED_BY_USER")

    def test_cm_status_exposes_input_gap_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            missing_sys = sd / "missing_sys_profile.json"
            with mock.patch.object(pp, "get_system_profile_path", return_value=missing_sys):
                with mock.patch.dict(os.environ, _clean_env(), clear=True):
                    backend = _backend(sd)
                    out, err = backend.status({})
                    data = _parse_payload(out)
                    self.assertFalse(err)
                    self.assertEqual(data.get("inputGap"), pp.DEFAULT_INPUT_GAP_CONFIG)
                    self.assertEqual(
                        (data.get("policyProfile") or {}).get("inputGap"), pp.DEFAULT_INPUT_GAP_CONFIG
                    )

                expected = {
                    "enabled": True,
                    "activateQuietMs": 900,
                    "activateMaxWaitMs": 2400,
                    "inputQuietMs": 450,
                    "inputMaxWaitMs": 1100,
                }
                (sd / "policy_profile.json").write_text(
                    json.dumps({"mode": "strict", "inputGap": expected}),
                    encoding="utf-8",
                )
                with mock.patch.dict(os.environ, _clean_env(), clear=True):
                    out2, err2 = backend.status({})
                    data2 = _parse_payload(out2)
                    self.assertFalse(err2)
                    self.assertEqual(data2.get("inputGap"), expected)
                    self.assertEqual((data2.get("policyProfile") or {}).get("inputGap"), expected)


# ---------------------------------------------------------------------------
# Live tests (skipped on GITHUB_ACTIONS=true; require Windows desktop + build)
# ---------------------------------------------------------------------------
@unittest.skipIf(GITHUB_ACTIONS, "live GUI tests are skipped on GitHub Actions")
@unittest.skipUnless(
    os.name == "nt" and ENGINE_EXE.exists(),
    "requires Windows desktop session and CmEngine build",
)
class TestV27EffectsAndInputGapLive(unittest.TestCase):
    def test_live_verified_effects_across_uia_patterns(self) -> None:
        cm._close_cached_pipe()
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            bench = daemon = None
            try:
                bench, ready, daemon = _start_bench_v27_and_daemon(sd)
                hwnd = ready["hwnd"]
                pid = int(ready["pid"])
                backend = _backend(sd)

                # 1. TextBox set_value -> confirmed read-back + fast path (no 1500ms settle wait)
                snap = _refresh_snapshot(sd, hwnd)
                edit_el = _find_element(snap, automation_id="BenchEditInput")
                out, err = backend.act(
                    {
                        "ref": edit_el["refId"],
                        "action": "set_value",
                        "val": "Hello v2.7!",
                        "return_state": False,
                    }
                )
                r = _parse_payload(out)
                self.assertFalse(err, r)
                self.assertTrue(r.get("ok"), r)
                self.assertEqual(r.get("status"), "CHANGED", r)
                self.assertEqual(r.get("effect"), "confirmed", r)
                self.assertEqual(r.get("verifiedBy"), "uia_readback", r)
                self.assertEqual((r.get("escalation") or {}).get("recommended"), "none", r)

                # Deterministic proof of early exit (no 1500ms settle wait): profile shows
                # 2 scans, 0 polls and SettleMs=0. Wall-clock elapsedMs is not asserted here
                # because live cross-process UIA round-trips dominate it on loaded desktops.
                edit_prof, _ = _engine_act(
                    sd, hwnd, pid, edit_el, "set_value", "Hello v2.7 profiled!", profile=True
                )
                self.assertTrue(edit_prof.get("ok"), edit_prof)
                self.assertEqual(edit_prof.get("status"), "CHANGED", edit_prof)
                self.assertEqual(edit_prof.get("effect"), "confirmed", edit_prof)
                self.assertEqual(edit_prof.get("verifiedBy"), "uia_readback", edit_prof)
                prof = edit_prof.get("profile") or {}
                self.assertEqual(prof.get("scanCount"), 2, edit_prof)
                self.assertEqual(prof.get("pollCount"), 0, edit_prof)
                self.assertEqual(prof.get("settleStatus"), "CHANGED", edit_prof)
                self.assertEqual(float(prof.get("settleMs") or 0.0), 0.0, edit_prof)

                # 2. Read-only TextBox -> refused + uia_readback + foreground escalation
                snap = _refresh_snapshot(sd, hwnd)
                ro_el = _find_element(snap, automation_id="BenchReadOnlyInput")
                out, err = backend.act(
                    {
                        "ref": ro_el["refId"],
                        "action": "set_value",
                        "val": "TryOverwrite",
                        "return_state": False,
                    }
                )
                r = _parse_payload(out)
                self.assertTrue(err, r)
                self.assertFalse(r.get("ok"), r)
                self.assertEqual(r.get("status"), "NO_EFFECT", r)
                self.assertEqual(r.get("effect"), "refused", r)
                self.assertEqual(r.get("verifiedBy"), "uia_readback", r)
                self.assertEqual((r.get("escalation") or {}).get("recommended"), "foreground", r)
                self.assertIn("read-only", str(r.get("detail") or "").lower(), r)

                # 3. PasswordBox set_value -> never echo old/new secret, never uia_readback
                snap = _refresh_snapshot(sd, hwnd)
                sec_el = _find_element(snap, automation_id="BenchSecretInput")
                self.assertTrue(sec_el.get("isPassword"), sec_el)
                self.assertEqual(sec_el.get("valuePreview", ""), "")
                pw_res, pw_env = _engine_act(sd, hwnd, pid, sec_el, "set_value", SECRET_NEW)
                raw_env = json.dumps(pw_env, ensure_ascii=False)
                self.assertNotIn(SECRET_OLD, raw_env)
                self.assertNotIn(SECRET_NEW, raw_env)
                self.assertTrue(pw_res.get("ok"), pw_res)
                self.assertEqual(pw_res.get("status"), "NO_EFFECT", pw_res)
                self.assertEqual(pw_res.get("effect"), "unverifiable", pw_res)
                self.assertEqual(pw_res.get("verifiedBy"), "none", pw_res)
                self.assertNotEqual(pw_res.get("verifiedBy"), "uia_readback", pw_res)
                self.assertEqual((pw_res.get("escalation") or {}).get("recommended"), "none", pw_res)
                detail_text = str(pw_res.get("detail") or "")
                self.assertNotIn(SECRET_OLD, detail_text)
                self.assertNotIn(SECRET_NEW, detail_text)
                post_snapshot_text = json.dumps(pw_res.get("postSnapshot"), ensure_ascii=False)
                self.assertNotIn(SECRET_OLD, post_snapshot_text)
                self.assertNotIn(SECRET_NEW, post_snapshot_text)

                # 4. CheckBox toggle -> confirmed read-back
                snap = _refresh_snapshot(sd, hwnd)
                chk_el = _find_element(snap, automation_id="BenchCheckBox")
                out, err = backend.act(
                    {"ref": chk_el["refId"], "action": "toggle", "return_state": False}
                )
                r = _parse_payload(out)
                self.assertFalse(err, r)
                self.assertTrue(r.get("ok"), r)
                self.assertEqual(r.get("status"), "CHANGED", r)
                self.assertEqual(r.get("effect"), "confirmed", r)
                self.assertEqual(r.get("verifiedBy"), "uia_readback", r)
                self.assertEqual((r.get("escalation") or {}).get("recommended"), "none", r)
                snap = _refresh_snapshot(sd, hwnd)
                chk_after = _find_element(snap, automation_id="BenchCheckBox")
                self.assertEqual(str(chk_after.get("toggleState") or "").lower(), "on", chk_after)

                # 5. ComboBox expand -> confirmed read-back
                snap = _refresh_snapshot(sd, hwnd)
                combo_el = _find_element(snap, automation_id="BenchComboBox")
                out, err = backend.act(
                    {"ref": combo_el["refId"], "action": "expand", "return_state": False}
                )
                r = _parse_payload(out)
                self.assertFalse(err, r)
                self.assertTrue(r.get("ok"), r)
                self.assertEqual(r.get("status"), "CHANGED", r)
                self.assertEqual(r.get("effect"), "confirmed", r)
                self.assertEqual(r.get("verifiedBy"), "uia_readback", r)
                self.assertEqual((r.get("escalation") or {}).get("recommended"), "none", r)
                # Best-effort collapse to leave the popup closed for subsequent actions.
                try:
                    backend.act({"ref": combo_el["refId"], "action": "expand", "return_state": False})
                except Exception:
                    pass

                # 6. ListBox select: false -> true confirmed, re-select already-selected -> NO_EFFECT
                snap = _refresh_snapshot(sd, hwnd)
                item_b = _find_element(snap, name="Item B", control_type="ListItem")
                out, err = backend.act(
                    {"ref": item_b["refId"], "action": "select", "return_state": False}
                )
                r = _parse_payload(out)
                self.assertFalse(err, r)
                self.assertTrue(r.get("ok"), r)
                self.assertEqual(r.get("status"), "CHANGED", r)
                self.assertEqual(r.get("effect"), "confirmed", r)
                self.assertEqual(r.get("verifiedBy"), "uia_readback", r)
                self.assertEqual((r.get("escalation") or {}).get("recommended"), "none", r)

                snap = _refresh_snapshot(sd, hwnd)
                item_b_again = _find_element(snap, name="Item B", control_type="ListItem")
                out, err = backend.act(
                    {"ref": item_b_again["refId"], "action": "select", "return_state": False}
                )
                r = _parse_payload(out)
                self.assertFalse(err, r)
                self.assertTrue(r.get("ok"), r)
                self.assertEqual(r.get("status"), "NO_EFFECT", r)
                self.assertEqual(r.get("effect"), "no_effect", r)
                self.assertEqual(r.get("verifiedBy"), "uia_readback", r)
                self.assertEqual((r.get("escalation") or {}).get("recommended"), "none", r)
                self.assertIn("already selected", str(r.get("detail") or "").lower(), r)

                # 7. Scroll: boundary up at 0% -> no_effect, then down -> confirmed
                snap = _refresh_snapshot(sd, hwnd)
                scroll_el = _find_element(snap, automation_id="BenchScrollList")
                out, err = backend.act(
                    {
                        "ref": scroll_el["refId"],
                        "action": "scroll",
                        "val": "up",
                        "return_state": False,
                    }
                )
                r = _parse_payload(out)
                self.assertFalse(err, r)
                self.assertTrue(r.get("ok"), r)
                self.assertEqual(r.get("status"), "NO_EFFECT", r)
                self.assertEqual(r.get("effect"), "no_effect", r)
                self.assertEqual(r.get("verifiedBy"), "scroll_percent", r)
                self.assertEqual((r.get("escalation") or {}).get("recommended"), "none", r)
                self.assertIn("boundary", str(r.get("detail") or "").lower(), r)

                out, err = backend.act(
                    {
                        "ref": scroll_el["refId"],
                        "action": "scroll",
                        "val": "down",
                        "return_state": False,
                    }
                )
                r = _parse_payload(out)
                self.assertFalse(err, r)
                self.assertTrue(r.get("ok"), r)
                self.assertEqual(r.get("status"), "CHANGED", r)
                self.assertEqual(r.get("effect"), "confirmed", r)
                self.assertEqual(r.get("verifiedBy"), "scroll_percent", r)
                self.assertEqual((r.get("escalation") or {}).get("recommended"), "none", r)

                # 8. background_only on non-invoke tile -> NEEDS_FOREGROUND/refused/foreground
                snap = _refresh_snapshot(sd, hwnd)
                tile_el = _find_element(snap, automation_id="NonInvokeTile")
                out, err = backend.act(
                    {
                        "ref": tile_el["refId"],
                        "action": "click",
                        "background_only": True,
                        "return_state": False,
                    }
                )
                r = _parse_payload(out)
                self.assertTrue(err, r)
                self.assertFalse(r.get("ok"), r)
                self.assertEqual(r.get("status"), "NEEDS_FOREGROUND", r)
                self.assertEqual(r.get("effect"), "refused", r)
                self.assertEqual(r.get("verifiedBy"), "none", r)
                self.assertEqual((r.get("escalation") or {}).get("recommended"), "foreground", r)
            finally:
                _stop_bench_v27_and_daemon(bench, daemon)

    def test_live_input_gap_blocks_foreground_but_allows_background_uia(self) -> None:
        if pp.get_system_profile_path().exists():
            self.skipTest("ProgramData policy_profile.json lock present; env InputGap override disabled by design")
        cm._close_cached_pipe()
        max_wait_ms = 200
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            bench = daemon = None
            try:
                bench, ready, daemon = _start_bench_v27_and_daemon(
                    sd,
                    daemon_env={
                        "CM_INPUT_GAP_ENABLED": "1",
                        "CM_INPUT_GAP_QUIET_MS": "1500",
                        "CM_INPUT_GAP_MAX_WAIT_MS": str(max_wait_ms),
                    },
                )
                hwnd = ready["hwnd"]
                pid = int(ready["pid"])
                backend = _backend(sd)
                snap = _refresh_snapshot(sd, hwnd)
                tile_el = _find_element(snap, automation_id="NonInvokeTile")
                safe_btn = _find_element(snap, automation_id="BenchSafeBtn")

                # 1. Foreground fallback click during fresh human input -> USER_ACTIVE, no foreground steal.
                _inject_human_input()
                fg_before = _foreground_hwnd()
                out, err = backend.act(
                    {
                        "ref": tile_el["refId"],
                        "action": "click",
                        "background_only": False,
                        "return_state": False,
                    }
                )
                r = _parse_payload(out)
                self.assertTrue(err, r)
                self.assertFalse(r.get("ok"), r)
                self.assertEqual(r.get("status"), "USER_ACTIVE", r)
                self.assertEqual(r.get("effect"), "refused", r)
                self.assertEqual(r.get("verifiedBy"), "none", r)
                esc = r.get("escalation") or {}
                self.assertEqual(esc.get("recommended"), "none", r)
                self.assertEqual(esc.get("reason"), USER_ACTIVE_REASON, r)
                self.assertIn("human input detected", str(r.get("detail") or "").lower(), r)
                self.assertEqual(
                    _foreground_hwnd(),
                    fg_before,
                    "InputGapGuard must yield on USER_ACTIVE without stealing GetForegroundWindow()",
                )

                # 2. Background UIA click (InvokePattern) while human input is still fresh must NOT be blocked.
                _inject_human_input()
                out, err = backend.act(
                    {
                        "ref": safe_btn["refId"],
                        "action": "click",
                        "background_only": True,
                        "return_state": False,
                    }
                )
                r = _parse_payload(out)
                self.assertFalse(err, r)
                self.assertTrue(r.get("ok"), r)
                self.assertEqual(r.get("status"), "CHANGED", r)
                self.assertEqual(r.get("effect"), "changed", r)
                self.assertEqual(r.get("verifiedBy"), "tree_hash", r)
                self.assertEqual((r.get("escalation") or {}).get("recommended"), "none", r)

                # 3. Kill Switch preemption mid-wait: must not wait for full maxWaitMs.
                _inject_human_input()

                def _drop_kill_switch() -> None:
                    (sd / "KILL_SWITCH").write_text('{"source":"v2_7_live_test"}', encoding="utf-8")

                timer = threading.Timer(0.06, _drop_kill_switch)
                timer.start()
                try:
                    key_req = {
                        "hwnd": hwnd,
                        "expectedPid": pid,
                        "mode": "hotkey",
                        "keysOrText": "Ctrl+S",
                        "repeat": 1,
                        "intervalMs": 15,
                        "requireForeground": False,
                        "allowActivate": True,
                        "stateDir": str(sd),
                        "settleTimeoutMs": 0,
                        "approved": False,
                    }
                    k_env = cm._try_ipc(sd, "key_act", key_req)
                finally:
                    timer.cancel()
                self.assertIsNotNone(k_env)
                key_res = json.loads(k_env.get("resultJson") or "{}")
                self.assertFalse(key_res.get("ok"), key_res)
                self.assertEqual(key_res.get("status"), "KILLED_BY_USER", key_res)
                self.assertEqual(key_res.get("effect"), "refused", key_res)
                self.assertEqual(key_res.get("verifiedBy"), "none", key_res)
                self.assertEqual((key_res.get("escalation") or {}).get("recommended"), "none", key_res)
                engine_elapsed = float(key_res.get("elapsedMs") or 0.0)
                self.assertLess(
                    engine_elapsed,
                    float(max_wait_ms),
                    f"Kill Switch must preempt WaitForQuiet instead of waiting full maxWaitMs: {key_res}",
                )
            finally:
                try:
                    (sd / "KILL_SWITCH").unlink()
                except OSError:
                    pass
                _stop_bench_v27_and_daemon(bench, daemon)


if __name__ == "__main__":
    unittest.main()
