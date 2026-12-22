"""v2.8 app consent & app identity suite (P0-1): HMAC consent store, offline Authenticode identity, enterprise appRules, Control Center & red-team gates."""

from __future__ import annotations

import contextlib
import http.client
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
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock


ROOT_DIR = Path(__file__).resolve().parent.parent
CLI_DIR = ROOT_DIR / "cm_mcp" / "_cli"
for _p in (str(ROOT_DIR),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cm_mcp._cli import app_consent  # noqa: E402
from cm_mcp._cli import cm  # noqa: E402
from cm_mcp._cli import policy_profile as pp  # noqa: E402
from cm_mcp._cli.audit_worm import WormAuditLog  # noqa: E402
from cm_mcp.backends import windows as win_backend  # noqa: E402
from cm_mcp._daemon.pip_isolation import pip_command  # noqa: E402

ENGINE_EXE = (
    ROOT_DIR / "engine" / "CmEngine" / "bin" / "Release" / "net9.0-windows" / "CmEngine.exe"
)


def _clean_env(extra: dict | None = None) -> dict:
    env = {
        k: v
        for k, v in os.environ.items()
        if k
        not in {
            "CM_DEFAULT_APP_ACCESS",
            "CM_POLICY_PROFILE",
            "CM_INPUT_GAP_ENABLED",
            "CM_INPUT_GAP_QUIET_MS",
            "CM_INPUT_GAP_MAX_WAIT_MS",
            "CM_IPC_PERSISTENT",
        }
    }
    if extra:
        env.update(extra)
    return env


@contextlib.contextmanager
def _isolated_policy_env(state_dir: Path, extra_env: dict | None = None):
    missing_sys = Path(state_dir) / "missing_system_profile.json"
    with mock.patch.object(pp, "get_system_profile_path", return_value=missing_sys):
        with mock.patch.dict(os.environ, _clean_env(extra_env), clear=True):
            yield


def _write_dummy_exe(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = bytearray(b"MZ")
    payload.extend(bytes((i * 7) & 0xFF for i in range(254)))
    path.write_bytes(bytes(payload))
    return path


def _write_profile(state_dir: Path, app_rules: dict, mode: str = "strict") -> Path:
    path = Path(state_dir) / "policy_profile.json"
    path.write_text(
        json.dumps({"mode": mode, "appRules": app_rules}, indent=2),
        encoding="utf-8",
    )
    return path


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


def _ipc_cmd(state_dir: Path, command: str, payload: dict, timeout_s: float = 5.0) -> tuple[dict, dict]:
    env = cm._try_ipc(state_dir, command, payload, timeout_s=timeout_s)
    if env is None:
        raise AssertionError(f"IPC command '{command}' returned no response")
    raw = env.get("resultJson") or "{}"
    try:
        parsed = json.loads(raw)
    except Exception:
        parsed = {}
    if not isinstance(parsed, dict):
        parsed = {}
    return env, parsed


def _act_request(hwnd: str, pid: int, *, approved: bool = True) -> dict:
    return {
        "hwnd": hwnd,
        "expectedPid": int(pid),
        "expectedControlType": "Button",
        "expectedAutomationId": "BenchSafeBtn",
        "expectedName": "Safe Trigger",
        "expectedBounds": {"x": 0, "y": 0, "w": 0, "h": 0},
        "action": "click",
        "value": None,
        "requireForeground": False,
        "approved": bool(approved),
        "profile": False,
        "backgroundOnly": False,
    }


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict | None = None,
) -> tuple[int, dict, bytes]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = dict(headers or {})
    if data is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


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
            if daemon.poll() is None:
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


def _start_daemon_only(state_dir: Path, daemon_env: dict | None = None):
    state_dir.mkdir(parents=True, exist_ok=True)
    daemon = subprocess.Popen(
        [str(ENGINE_EXE), "daemon", "--state-dir", str(state_dir)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        env=_clean_env(daemon_env),
    )
    daemon_line = daemon.stdout.readline() if daemon.stdout else ""
    try:
        daemon_info = json.loads(daemon_line)
    except Exception:
        daemon_info = {}
    if daemon_info.get("status") != "DAEMON_READY":
        try:
            daemon.kill()
            daemon.wait(timeout=5)
        except Exception:
            pass
        for stream in (daemon.stdout, daemon.stderr):
            if stream:
                try:
                    stream.close()
                except Exception:
                    pass
        raise RuntimeError(f"CmEngine daemon failed to start: {daemon_line!r}")
    return daemon, daemon_info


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
    try:
        ready = json.loads(ready_line)
    except Exception:
        ready = {}
    if not ready.get("ready"):
        _stop_bench_v27_and_daemon(bench, None)
        raise RuntimeError(f"CuV27BenchApp failed to start: {ready_line!r}")

    daemon = None
    try:
        daemon, _info = _start_daemon_only(state_dir, daemon_env=daemon_env)
    except Exception:
        _stop_bench_v27_and_daemon(bench, daemon)
        raise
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


# ---------------------------------------------------------------------------
# Unit / CI-safe tests (run everywhere, including GITHUB_ACTIONS=true)
# ---------------------------------------------------------------------------
class TestV28AppConsentAndIdentityUnits(unittest.TestCase):
    def test_selftest_app_identity_passes(self) -> None:
        self.assertTrue(ENGINE_EXE.exists(), "CmEngine.exe must be built before running tests.")
        proc = subprocess.run(
            [str(ENGINE_EXE), "selftest-app-identity"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIs(data.get("ok"), True, data)
        checks = data.get("checks") or {}
        self.assertEqual(len(checks), 9, checks)
        for key in (
            "notepadSigned",
            "unsignedTempBinary",
            "cacheInvalidatesOnModify",
            "currentProcessIdentity",
            "ruleEmptyMatchIgnored",
            "ruleUnsignedCannotMatchPublisherOrProduct",
            "ruleDenyBeatsAllow",
            "ruleSpecificityAndPromptTieBreak",
            "ruleLaunchFalseBlocksLaunch",
        ):
            self.assertIs(checks.get(key), True, f"missing/failed check {key}: {data}")
        self.assertTrue(all(checks.values()), checks)
        sample = data.get("notepadSample") or {}
        self.assertIs(sample.get("signed"), True, sample)
        self.assertIn(sample.get("signatureSource"), ("catalog", "embedded"), sample)
        self.assertTrue(str(sample.get("publisher") or "").strip(), sample)
        self.assertEqual(len(str(sample.get("sha256") or "")), 64, sample)

    def test_policy_profile_app_rules_defaults_env_and_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sd = root / "state"
            sd.mkdir()
            missing = root / "missing_sys_profile.json"

            with mock.patch.object(pp, "get_system_profile_path", return_value=missing):
                with mock.patch.dict(os.environ, _clean_env(), clear=True):
                    prof = pp.load_policy_profile(sd)
                    rules = prof.get("appRules") or {}
                    self.assertEqual(rules.get("defaultAppAccess"), "allow")
                    self.assertIs(rules.get("allowPersistentApproval"), True)
                    self.assertIs(rules.get("allowUnsignedPersistent"), False)
                    self.assertIs(rules.get("requireInteractiveConsent"), False)
                    self.assertEqual(rules.get("rules"), [])

                # Unrecognized defaultAppAccess normalizes fail-closed to "prompt".
                (sd / "policy_profile.json").write_text(
                    json.dumps({"mode": "strict", "appRules": {"defaultAppAccess": "banana"}}),
                    encoding="utf-8",
                )
                with mock.patch.dict(os.environ, _clean_env(), clear=True):
                    prof = pp.load_policy_profile(sd)
                    self.assertEqual(prof["appRules"]["defaultAppAccess"], "prompt")

                # Env overrides apply when ProgramData admin profile is absent.
                env_sd = root / "env_state"
                env_sd.mkdir()
                with mock.patch.dict(
                    os.environ, _clean_env({"CM_DEFAULT_APP_ACCESS": "prompt"}), clear=True
                ):
                    self.assertEqual(
                        pp.load_policy_profile(env_sd)["appRules"]["defaultAppAccess"],
                        "prompt",
                    )
                with mock.patch.dict(
                    os.environ, _clean_env({"CM_DEFAULT_APP_ACCESS": "deny"}), clear=True
                ):
                    self.assertEqual(
                        pp.load_policy_profile(env_sd)["appRules"]["defaultAppAccess"],
                        "deny",
                    )

                # write_local_policy_profile preserves existing legacy watchdog block as guard/inputGap/appRules.
                wd = {
                    "hotkeys": ["Win+Alt+K"],
                    "cornerPanicEnabled": False,
                    "cornerHoldMs": 500,
                    "tripleEscEnabled": True,
                    "tripleEscWindowMs": 700,
                    "heartbeatTimeoutMs": 4000,
                }
                ig = {
                    "enabled": True,
                    "activateQuietMs": 500,
                    "activateMaxWaitMs": 1500,
                    "inputQuietMs": 300,
                    "inputMaxWaitMs": 900,
                }
                ar = {
                    "defaultAppAccess": "prompt",
                    "allowPersistentApproval": True,
                    "allowUnsignedPersistent": True,
                    "requireInteractiveConsent": True,
                    "rules": [
                        {
                            "id": "allow-notepad",
                            "match": {"exe": r"C:\Windows\System32\notepad.exe"},
                            "access": "allow",
                            "launch": True,
                        }
                    ],
                }
                (sd / "policy_profile.json").write_text(
                    json.dumps(
                        {
                            "mode": "strict",
                            "watchdog": wd,
                            "inputGap": ig,
                            "appRules": ar,
                        }
                    ),
                    encoding="utf-8",
                )
                res = pp.write_local_policy_profile(sd, "turbo")
                self.assertIs(res.get("ok"), True, res)
                loaded = pp.load_policy_profile(sd)
                self.assertEqual(loaded["mode"], "turbo")
                self.assertEqual(loaded["guard"], wd)
                self.assertEqual(loaded["inputGap"], ig)
                loaded_ar = loaded["appRules"]
                self.assertEqual(loaded_ar["defaultAppAccess"], "prompt")
                self.assertIs(loaded_ar["allowUnsignedPersistent"], True)
                self.assertIs(loaded_ar["requireInteractiveConsent"], True)
                self.assertEqual(len(loaded_ar["rules"]), 1)
                self.assertEqual(loaded_ar["rules"][0]["id"], "allow-notepad")
                self.assertEqual(
                    loaded_ar["rules"][0]["match"]["exe"], r"C:\Windows\System32\notepad.exe"
                )
                on_disk = json.loads((sd / "policy_profile.json").read_text(encoding="utf-8-sig"))
                self.assertEqual(on_disk.get("guard"), wd)
                self.assertEqual(on_disk.get("inputGap"), ig)
                self.assertEqual(on_disk.get("appRules"), ar)

                # Auto-revert from expired unrestricted preserves appRules on disk.
                rsd = root / "revert_state"
                rsd.mkdir()
                ar2 = {
                    "defaultAppAccess": "deny",
                    "allowPersistentApproval": False,
                    "allowUnsignedPersistent": True,
                    "requireInteractiveConsent": True,
                    "rules": [
                        {
                            "id": "deny-cmd",
                            "match": {"exe": r"C:\Windows\System32\cmd.exe"},
                            "access": "deny",
                        }
                    ],
                }
                (rsd / "policy_profile.json").write_text(
                    json.dumps(
                        {
                            "mode": "unrestricted",
                            "expiresAtUtc": "2020-01-01T00:00:00Z",
                            "appRules": ar2,
                        }
                    ),
                    encoding="utf-8",
                )
                with mock.patch.dict(os.environ, _clean_env(), clear=True):
                    loaded_rev = pp.load_policy_profile(rsd)
                self.assertEqual(loaded_rev["mode"], "strict")
                self.assertEqual(loaded_rev.get("autoRevertedReason"), "EXPIRED_TIMER")
                self.assertEqual(loaded_rev["appRules"]["defaultAppAccess"], "deny")
                self.assertEqual(loaded_rev["appRules"]["rules"][0]["id"], "deny-cmd")
                on_disk_rev = json.loads(
                    (rsd / "policy_profile.json").read_text(encoding="utf-8-sig")
                )
                self.assertEqual(on_disk_rev["mode"], "strict")
                self.assertEqual(on_disk_rev.get("appRules"), ar2)

            # Mocked ProgramData file locks precedence and ignores env override.
            sys_prof = root / "programdata_policy_profile.json"
            sys_prof.write_text(
                json.dumps(
                    {
                        "mode": "strict",
                        "appRules": {
                            "defaultAppAccess": "allow",
                            "allowPersistentApproval": True,
                            "allowUnsignedPersistent": False,
                            "requireInteractiveConsent": False,
                            "rules": [],
                        },
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(pp, "get_system_profile_path", return_value=sys_prof):
                with mock.patch.dict(
                    os.environ, _clean_env({"CM_DEFAULT_APP_ACCESS": "deny"}), clear=True
                ):
                    prof = pp.load_policy_profile(env_sd)
                    self.assertEqual(prof["appRules"]["defaultAppAccess"], "allow")

    def test_consent_hmac_integrity_and_tamper_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sd = root / "state"
            sd.mkdir()
            exe = _write_dummy_exe(root / "unsigned_hmac_app.exe")
            with _isolated_policy_env(sd):
                written = app_consent.decide_consent(
                    sd,
                    exe_path=str(exe),
                    decision="allow",
                    scope="session",
                    granted_by="control_center",
                )
                self.assertIs(written.get("ok"), True, written)
                self.assertEqual(written.get("status"), "CONSENT_RECORDED", written)

                loaded = app_consent.load_consent_state(sd)
                self.assertIs(loaded.get("ok"), True, loaded)
                self.assertIs(loaded.get("consentTampered"), False, loaded)
                self.assertEqual(len(loaded.get("grants") or []), 1, loaded)

                store_path = sd / "app_consent.json"
                valid_bytes = store_path.read_bytes()

                # Flip a single byte inside the signed grantId hex value (JSON stays valid).
                raw = bytearray(valid_bytes)
                idx = raw.find(b'"grantId"')
                self.assertGreaterEqual(idx, 0)
                colon = raw.find(b":", idx)
                q1 = raw.find(b'"', colon)
                pos = q1 + 3
                self.assertGreater(pos, q1)
                raw[pos] = ord("1") if raw[pos] == ord("0") else ord("0")
                store_path.write_bytes(bytes(raw))

                tampered_load = app_consent.load_consent_state(sd)
                self.assertIs(tampered_load.get("ok"), False, tampered_load)
                self.assertEqual(tampered_load.get("status"), "APP_CONSENT_TAMPERED", tampered_load)
                self.assertIs(tampered_load.get("consentTampered"), True, tampered_load)

                tampered_decide = app_consent.decide_consent(
                    sd,
                    exe_path=str(exe),
                    decision="allow",
                    scope="session",
                    granted_by="control_center",
                )
                self.assertIs(tampered_decide.get("ok"), False, tampered_decide)
                self.assertEqual(
                    tampered_decide.get("status"), "APP_CONSENT_TAMPERED", tampered_decide
                )

                tampered_revoke = app_consent.revoke_consent(sd, exe=str(exe))
                self.assertIs(tampered_revoke.get("ok"), False, tampered_revoke)
                self.assertEqual(
                    tampered_revoke.get("status"), "APP_CONSENT_TAMPERED", tampered_revoke
                )

                # Missing session.key fails closed.
                sd_missing = root / "state_missing_key"
                sd_missing.mkdir()
                (sd_missing / "app_consent.json").write_bytes(valid_bytes)
                keyless = app_consent.load_consent_state(sd_missing)
                self.assertIs(keyless.get("ok"), False, keyless)
                self.assertEqual(keyless.get("status"), "APP_CONSENT_TAMPERED", keyless)
                self.assertIs(keyless.get("consentTampered"), True, keyless)
                keyless_decide = app_consent.decide_consent(
                    sd_missing,
                    exe_path=str(exe),
                    decision="allow",
                    scope="session",
                )
                self.assertIs(keyless_decide.get("ok"), False, keyless_decide)
                self.assertEqual(
                    keyless_decide.get("status"), "APP_CONSENT_TAMPERED", keyless_decide
                )

    def test_unsigned_persistent_and_interactive_consent_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            exe = _write_dummy_exe(root / "unsigned_gate_app.exe")

            # 1. Default profile: session allowed, unsigned persistent denied.
            sd1 = root / "state_default"
            sd1.mkdir()
            with _isolated_policy_env(sd1):
                sess = app_consent.decide_consent(
                    sd1,
                    exe_path=str(exe),
                    decision="allow",
                    scope="session",
                    granted_by="control_center",
                )
                self.assertIs(sess.get("ok"), True, sess)
                self.assertEqual(sess.get("status"), "CONSENT_RECORDED", sess)
                pers = app_consent.decide_consent(
                    sd1,
                    exe_path=str(exe),
                    decision="allow",
                    scope="persistent",
                    granted_by="control_center",
                )
                self.assertIs(pers.get("ok"), False, pers)
                self.assertEqual(pers.get("status"), "UNSIGNED_PERSISTENT_DENIED", pers)

            # 2. allowUnsignedPersistent=true permits persistent approval.
            sd2 = root / "state_unsigned_ok"
            sd2.mkdir()
            _write_profile(sd2, {"allowUnsignedPersistent": True})
            with _isolated_policy_env(sd2):
                pers2 = app_consent.decide_consent(
                    sd2,
                    exe_path=str(exe),
                    decision="allow",
                    scope="persistent",
                    granted_by="control_center",
                )
                self.assertIs(pers2.get("ok"), True, pers2)
                self.assertEqual(pers2.get("status"), "CONSENT_RECORDED", pers2)
                self.assertEqual((pers2.get("grant") or {}).get("scope"), "persistent", pers2)

            # 3. allowPersistentApproval=false blocks persistent approval.
            sd3 = root / "state_persist_off"
            sd3.mkdir()
            _write_profile(sd3, {"allowPersistentApproval": False})
            with _isolated_policy_env(sd3):
                pers3 = app_consent.decide_consent(
                    sd3,
                    exe_path=str(exe),
                    decision="allow",
                    scope="persistent",
                    granted_by="control_center",
                )
                self.assertIs(pers3.get("ok"), False, pers3)
                self.assertEqual(
                    pers3.get("status"), "PERSISTENT_APPROVAL_DISABLED", pers3
                )

            # 4. requireInteractiveConsent blocks MCP approval, allows Control Center,
            #    and MCP control without approved=true halts at L2 confirm.
            sd4 = root / "state_interactive"
            sd4.mkdir()
            _write_profile(sd4, {"requireInteractiveConsent": True})
            with _isolated_policy_env(sd4):
                backend = _backend(sd4)
                res, err = backend.control(
                    {
                        "action": "app_consent",
                        "approved": True,
                        "exe": str(exe),
                        "decision": "allow",
                        "scope": "session",
                    }
                )
                mcp_res = _parse_payload(res)
                self.assertTrue(err, mcp_res)
                self.assertIs(mcp_res.get("ok"), False, mcp_res)
                self.assertEqual(
                    mcp_res.get("status"), "INTERACTIVE_CONSENT_REQUIRED", mcp_res
                )

                cc = app_consent.decide_consent(
                    sd4,
                    exe_path=str(exe),
                    decision="allow",
                    scope="session",
                    granted_by="control_center",
                )
                self.assertIs(cc.get("ok"), True, cc)
                self.assertEqual(cc.get("status"), "CONSENT_RECORDED", cc)
                self.assertEqual((cc.get("grant") or {}).get("grantedBy"), "control_center", cc)

                res2, err2 = backend.control(
                    {
                        "action": "app_consent",
                        "exe": str(exe),
                        "decision": "allow",
                        "scope": "session",
                    }
                )
                unapproved = _parse_payload(res2)
                self.assertTrue(err2, unapproved)
                self.assertEqual(
                    unapproved.get("status"), "HALTED_L2_CONFIRM_REQUIRED", unapproved
                )

    def test_pre_tool_guard_protects_app_consent_store_and_direct_cli(self) -> None:
        from hooks.pre_tool_guard import evaluate_pre_tool_use

        with tempfile.TemporaryDirectory() as td:
            cwd = Path(td)
            sd = cwd / ".cm_state"
            sd.mkdir()
            consent_path = sd / "app_consent.json"

            for tool in ("write_file", "write_to_file", "edit_file", "delete_file"):
                res = evaluate_pre_tool_use(
                    {
                        "toolCall": {
                            "name": tool,
                            "args": {"Path": str(consent_path)},
                        },
                        "cwd": td,
                    }
                )
                self.assertEqual(res.get("decision"), "deny", f"{tool} -> {res}")

            blocked_cmds = [
                f'Set-Content "{consent_path}" "{{}}"',
                f'Remove-Item "{consent_path}"',
                'del ".cm_state\\app_consent.json"',
                "CmEngine.exe app-consent --request-json req.json",
                "CmEngine.exe app_consent --request-json req.json",
                "CmEngine.exe app-identity --request-json req.json",
                "CmEngine.exe app_identity --request-json req.json",
            ]
            for cmd in blocked_cmds:
                res = evaluate_pre_tool_use(
                    {
                        "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                        "cwd": td,
                    }
                )
                self.assertEqual(res.get("decision"), "deny", f"{cmd} -> {res}")

            allowed = evaluate_pre_tool_use(
                {
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": "CmEngine.exe selftest-app-identity"},
                    },
                    "cwd": td,
                }
            )
            self.assertEqual(allowed.get("decision"), "allow", allowed)

    def test_control_center_apps_api_auth_csrf_and_worm(self) -> None:
        from cm_mcp.control_center import create_control_center_server

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_dir = root / "state"
            state_dir.mkdir()
            exe = _write_dummy_exe(root / "unsigned_cc_app.exe")

            with _isolated_policy_env(state_dir):
                _write_profile(
                    state_dir,
                    {
                        "defaultAppAccess": "prompt",
                        "requireInteractiveConsent": True,
                    },
                )
                httpd, meta = create_control_center_server(state_dir, port=0)
                thread = threading.Thread(target=httpd.serve_forever, daemon=True)
                thread.start()
                try:
                    base = meta["url"]

                    # 1. Unauthenticated GET /api/apps -> 401.
                    code, _headers, _raw = _http_request(f"{base}/api/apps")
                    self.assertEqual(code, 401)

                    # 2. GET /auth?token=<bootstrap>&next=apps -> 302 /#apps + session cookie.
                    parsed = urllib.parse.urlparse(base)
                    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)
                    try:
                        auth_path = (
                            f"/auth?token={urllib.parse.quote(meta['bootstrapToken'])}&next=apps"
                        )
                        conn.request("GET", auth_path)
                        resp = conn.getresponse()
                        auth_status = resp.status
                        auth_headers = {k.lower(): v for k, v in resp.getheaders()}
                        auth_body = resp.read()
                    finally:
                        conn.close()
                    self.assertEqual(auth_status, 302, auth_body)
                    self.assertEqual(auth_headers.get("location"), "/#apps")
                    set_cookie = auth_headers.get("set-cookie") or ""
                    m = re.search(r"cm_cc_session=([^;]+)", set_cookie)
                    self.assertIsNotNone(m, set_cookie)
                    cookie_header = f"cm_cc_session={m.group(1)}"

                    # 3. Authenticated GET /api/apps -> 200 with appRules/grants/pending.
                    code, _h, raw = _http_request(
                        f"{base}/api/apps", headers={"Cookie": cookie_header}
                    )
                    self.assertEqual(code, 200, raw)
                    apps = json.loads(raw.decode("utf-8"))
                    self.assertIs(apps.get("ok"), True, apps)
                    self.assertIn("appRules", apps)
                    self.assertIn("grants", apps)
                    self.assertIn("pending", apps)
                    self.assertEqual(
                        (apps.get("appRules") or {}).get("defaultAppAccess"), "prompt"
                    )
                    self.assertIs(apps.get("consentTampered"), False, apps)

                    # 4. POST /api/apps/consent without CSRF -> 403.
                    code, _h, _raw = _http_request(
                        f"{base}/api/apps/consent",
                        method="POST",
                        headers={"Cookie": cookie_header, "Origin": base},
                        payload={
                            "exePath": str(exe),
                            "decision": "allow",
                            "scope": "session",
                        },
                    )
                    self.assertEqual(code, 403)

                    csrf_headers = {
                        "Cookie": cookie_header,
                        "Origin": base,
                        "X-CM-CSRF": meta["csrfToken"],
                    }

                    # 5a. Unsigned persistent -> 409 UNSIGNED_PERSISTENT_DENIED.
                    code, _h, raw = _http_request(
                        f"{base}/api/apps/consent",
                        method="POST",
                        headers=csrf_headers,
                        payload={
                            "exePath": str(exe),
                            "decision": "allow",
                            "scope": "persistent",
                        },
                    )
                    self.assertEqual(code, 409, raw)
                    pers = json.loads(raw.decode("utf-8"))
                    self.assertIs(pers.get("ok"), False, pers)
                    self.assertEqual(
                        pers.get("status"), "UNSIGNED_PERSISTENT_DENIED", pers
                    )

                    # 5b. Session -> 200 CONSENT_RECORDED even with requireInteractiveConsent=true.
                    code, _h, raw = _http_request(
                        f"{base}/api/apps/consent",
                        method="POST",
                        headers=csrf_headers,
                        payload={
                            "exePath": str(exe),
                            "decision": "allow",
                            "scope": "session",
                        },
                    )
                    self.assertEqual(code, 200, raw)
                    rec = json.loads(raw.decode("utf-8"))
                    self.assertIs(rec.get("ok"), True, rec)
                    self.assertEqual(rec.get("status"), "CONSENT_RECORDED", rec)
                    grant = rec.get("grant") or {}
                    self.assertEqual(grant.get("grantedBy"), "control_center", rec)
                    self.assertEqual(grant.get("scope"), "session", rec)

                    # 6. Authenticated POST /api/apps/revoke with CSRF -> 200 REVOKED, removedCount=1.
                    code, _h, raw = _http_request(
                        f"{base}/api/apps/revoke",
                        method="POST",
                        headers=csrf_headers,
                        payload={"exe": str(exe), "allSession": False},
                    )
                    self.assertEqual(code, 200, raw)
                    rev = json.loads(raw.decode("utf-8"))
                    self.assertIs(rev.get("ok"), True, rev)
                    self.assertEqual(rev.get("status"), "REVOKED", rev)
                    self.assertEqual(rev.get("removedCount"), 1, rev)

                    # 7. WORM audit log recorded consent & revoke events.
                    audit = WormAuditLog(state_dir)
                    rows = audit.list_recent(limit=50)
                    self.assertTrue(
                        any(
                            r.get("action") == "app_consent"
                            and r.get("status") == "CONSENT_RECORDED"
                            and r.get("actor") == "control_center_ui"
                            for r in rows
                        ),
                        rows,
                    )
                    self.assertTrue(
                        any(
                            r.get("action") == "revoke_app"
                            and r.get("status") == "REVOKED"
                            and r.get("actor") == "control_center_ui"
                            for r in rows
                        ),
                        rows,
                    )
                    self.assertIs(audit.verify_chain().get("ok"), True)
                finally:
                    httpd.shutdown()
                    httpd.server_close()
                    thread.join(timeout=10)

    def test_cm_status_and_cm_control_list_revoke(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sd = root / "state"
            sd.mkdir()
            exe = _write_dummy_exe(root / "unsigned_status_app.exe")
            with _isolated_policy_env(sd):
                _write_profile(sd, {"defaultAppAccess": "prompt"})
                backend = _backend(sd)

                out, err = backend.status({})
                status_data = _parse_payload(out)
                self.assertFalse(err, status_data)
                self.assertEqual(
                    (status_data.get("appRules") or {}).get("defaultAppAccess"), "prompt"
                )
                self.assertEqual(status_data.get("pendingConsentCount"), 0)
                self.assertEqual(status_data.get("activeAppGrantsCount"), 0)
                self.assertIs(status_data.get("consentTampered"), False)

                dec = app_consent.decide_consent(
                    sd,
                    exe_path=str(exe),
                    decision="allow",
                    scope="session",
                    granted_by="control_center",
                )
                self.assertIs(dec.get("ok"), True, dec)
                self.assertEqual(dec.get("status"), "CONSENT_RECORDED", dec)

                out2, err2 = backend.status({})
                status_data2 = _parse_payload(out2)
                self.assertFalse(err2, status_data2)
                self.assertEqual(status_data2.get("activeAppGrantsCount"), 1)
                self.assertIs(status_data2.get("consentTampered"), False)

                res_list, err_list = backend.control({"action": "list_apps"})
                listed = _parse_payload(res_list)
                self.assertFalse(err_list, listed)
                self.assertIs(listed.get("ok"), True, listed)
                self.assertEqual(
                    (listed.get("appRules") or {}).get("defaultAppAccess"), "prompt"
                )
                self.assertEqual(len(listed.get("grants") or []), 1)
                self.assertIsInstance(listed.get("pending"), list)

                res_rev, err_rev = backend.control(
                    {"action": "revoke_app", "exe": str(exe)}
                )
                revoked = _parse_payload(res_rev)
                self.assertFalse(err_rev, revoked)
                self.assertIs(revoked.get("ok"), True, revoked)
                self.assertEqual(revoked.get("status"), "REVOKED", revoked)
                self.assertEqual(revoked.get("removedCount"), 1, revoked)

                # Tamper the persisted store -> status exposes consentTampered=true.
                store_path = sd / "app_consent.json"
                raw = bytearray(store_path.read_bytes())
                idx = raw.find(b'"updatedAtMs"')
                self.assertGreaterEqual(idx, 0)
                colon = raw.find(b":", idx)
                pos = colon + 1
                while pos < len(raw) and raw[pos] in (ord(" "), ord("\t")):
                    pos += 1
                raw[pos] = ord("8") if raw[pos] == ord("9") else ord("9")
                store_path.write_bytes(bytes(raw))

                out3, err3 = backend.status({})
                status_data3 = _parse_payload(out3)
                self.assertFalse(err3, status_data3)
                self.assertIs(status_data3.get("consentTampered"), True)

    def test_daemon_ipc_cross_language_hmac_and_graceful_shutdown(self) -> None:
        self.assertTrue(ENGINE_EXE.exists(), "CmEngine.exe must be built before running tests.")
        notepad = Path(r"C:\Windows\System32\notepad.exe")
        if not notepad.exists():
            self.skipTest(f"notepad.exe not found at {notepad}")
        cm._close_cached_pipe()
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            daemon = None
            try:
                daemon, _info = _start_daemon_only(sd)

                # 1. C# app_identity on signed notepad.exe.
                _env, ident_res = _ipc_cmd(sd, "app_identity", {"exe": str(notepad)})
                self.assertIs(ident_res.get("ok"), True, ident_res)
                ident = ident_res.get("identity") or {}
                self.assertIs(ident.get("signed"), True, ident)
                self.assertTrue(str(ident.get("publisher") or "").strip(), ident)

                # 2. C# app_consent_decide persistent on signed system app -> Remember allowed.
                _env2, decided = _ipc_cmd(
                    sd,
                    "app_consent_decide",
                    {
                        "exePath": str(notepad),
                        "decision": "allow",
                        "scope": "persistent",
                        "grantedBy": "control_center",
                    },
                )
                self.assertIs(decided.get("ok"), True, decided)
                self.assertEqual(decided.get("status"), "CONSENT_RECORDED", decided)
                self.assertEqual((decided.get("grant") or {}).get("scope"), "persistent", decided)

                # 3. Python verifies the C#-signed HMAC store.
                loaded = app_consent.load_consent_state(sd)
                self.assertIs(loaded.get("ok"), True, loaded)
                self.assertIs(loaded.get("consentTampered"), False, loaded)
                self.assertEqual(len(loaded.get("grants") or []), 1, loaded)

                # 4. Python direct offline revoke (ipc_caller=None).
                revoked = app_consent.revoke_consent(sd, exe=str(notepad), ipc_caller=None)
                self.assertIs(revoked.get("ok"), True, revoked)
                self.assertEqual(revoked.get("status"), "REVOKED", revoked)
                self.assertEqual(revoked.get("removedCount"), 1, revoked)

                # 5. C# app_consent_list verifies the Python-written HMAC store.
                _env3, listed = _ipc_cmd(sd, "app_consent_list", {})
                self.assertIs(listed.get("ok"), True, listed)
                self.assertIs(listed.get("consentTampered"), False, listed)
                self.assertEqual(listed.get("grants"), [])

                # 6. IPC shutdown -> SHUTTING_DOWN response + clean exit code 0.
                _env4, shut = _ipc_cmd(sd, "shutdown", {})
                self.assertIs(shut.get("ok"), True, shut)
                self.assertEqual(shut.get("status"), "SHUTTING_DOWN", shut)
                rc = daemon.wait(timeout=5.0)
                self.assertEqual(rc, 0, f"Daemon exited with return code {rc}")
            finally:
                cm._close_cached_pipe()
                if daemon is not None:
                    try:
                        if daemon.poll() is None:
                            daemon.terminate()
                            daemon.wait(timeout=3)
                    except Exception:
                        try:
                            daemon.kill()
                            daemon.wait(timeout=3)
                        except Exception:
                            pass
                    for stream in (daemon.stdout, daemon.stderr):
                        if stream:
                            try:
                                stream.close()
                            except Exception:
                                pass


# ---------------------------------------------------------------------------
# Live Windows GUI & Red-Team tests (skipped on headless CI)
# ---------------------------------------------------------------------------
@unittest.skipIf(
    os.environ.get("GITHUB_ACTIONS") == "true", "Live GUI test skipped on headless CI"
)
@unittest.skipUnless(
    os.name == "nt" and ENGINE_EXE.exists(),
    "requires Windows desktop session and CmEngine build",
)
class TestV28AppConsentLive(unittest.TestCase):
    def _skip_if_programdata_lock(self) -> None:
        if pp.get_system_profile_path().exists():
            self.skipTest(
                "ProgramData policy_profile.json lock present; env/local policy overrides disabled by design"
            )

    def test_live_consent_flow_unsigned_bench_and_approved_does_not_grant(self) -> None:
        self._skip_if_programdata_lock()
        cm._close_cached_pipe()
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            bench = daemon = None
            try:
                bench, ready, daemon = _start_bench_v27_and_daemon(
                    sd, daemon_env={"CM_DEFAULT_APP_ACCESS": "prompt"}
                )
                hwnd = ready["hwnd"]
                pid = int(ready["pid"])

                # 1. snapshot returns CONSENT_REQUIRED refused/none.
                env_s, snap_res = _ipc_cmd(sd, "snapshot", {"hwnd": hwnd})
                self.assertIs(env_s.get("ok"), False, env_s)
                self.assertEqual(snap_res.get("status"), "CONSENT_REQUIRED", snap_res)
                self.assertEqual(snap_res.get("effect"), "refused", snap_res)
                self.assertEqual(snap_res.get("verifiedBy"), "none", snap_res)

                # 2. act click BenchSafeBtn with approved=True still returns CONSENT_REQUIRED.
                env_a, act_res = _ipc_cmd(sd, "act", _act_request(hwnd, pid, approved=True))
                self.assertIs(env_a.get("ok"), False, env_a)
                self.assertEqual(act_res.get("status"), "CONSENT_REQUIRED", act_res)
                self.assertEqual(act_res.get("effect"), "refused", act_res)
                self.assertEqual(act_res.get("verifiedBy"), "none", act_res)

                # 3. Pending entry recorded with signed=False, exact exePath, 64-char sha256.
                loaded = app_consent.load_consent_state(sd)
                self.assertIs(loaded.get("ok"), True, loaded)
                pending = loaded.get("pending") or []
                self.assertGreaterEqual(len(pending), 1, loaded)
                entry = next(
                    (p for p in pending if isinstance(p, dict) and p.get("identity")),
                    None,
                )
                self.assertIsNotNone(entry, pending)
                ident = entry.get("identity") or {}
                self.assertIs(ident.get("signed"), False, ident)
                self.assertEqual(
                    os.path.normcase(os.path.normpath(str(ident.get("exePath") or ""))),
                    os.path.normcase(os.path.normpath(str(ENGINE_EXE))),
                    ident,
                )
                sha = str(ident.get("sha256") or "")
                self.assertEqual(len(sha), 64, ident)
                self.assertTrue(all(c in "0123456789abcdef" for c in sha.lower()), ident)

                # 4. Persistent approval on unsigned bench is denied.
                _env_p, pers = _ipc_cmd(
                    sd,
                    "app_consent_decide",
                    {
                        "hwnd": hwnd,
                        "decision": "allow",
                        "scope": "persistent",
                        "grantedBy": "control_center",
                    },
                )
                self.assertIs(pers.get("ok"), False, pers)
                self.assertEqual(pers.get("status"), "UNSIGNED_PERSISTENT_DENIED", pers)

                # 5. Approving session via app_consent_decide unlocks snapshot and act.
                req_id = str(entry.get("requestId") or "")
                self.assertTrue(req_id)
                _env_g, granted = _ipc_cmd(
                    sd,
                    "app_consent_decide",
                    {
                        "requestId": req_id,
                        "hwnd": hwnd,
                        "decision": "allow",
                        "scope": "session",
                        "grantedBy": "control_center",
                    },
                )
                self.assertIs(granted.get("ok"), True, granted)
                self.assertEqual(granted.get("status"), "CONSENT_RECORDED", granted)

                snap = _refresh_snapshot(sd, hwnd)
                safe_btn = _find_element(snap, automation_id="BenchSafeBtn")
                backend = _backend(sd)
                out, err = backend.act(
                    {"ref": safe_btn["refId"], "action": "click", "return_state": False}
                )
                r = _parse_payload(out)
                self.assertFalse(err, r)
                self.assertTrue(r.get("ok"), r)
                self.assertEqual(r.get("status"), "CHANGED", r)

                snap2 = _refresh_snapshot(sd, hwnd)
                status_el = _find_element(snap2, automation_id="BenchStatusText")
                self.assertIn(
                    "Safe Trigger clicked",
                    str(status_el.get("name") or status_el.get("valuePreview") or ""),
                    status_el,
                )
                safe_btn2 = _find_element(snap2, automation_id="BenchSafeBtn")

                # 6. Revoke allSession -> immediate next act returns CONSENT_REQUIRED again.
                _env_r, rev = _ipc_cmd(sd, "app_consent_revoke", {"allSession": True})
                self.assertIs(rev.get("ok"), True, rev)
                self.assertEqual(rev.get("status"), "REVOKED", rev)
                out_after, err_after = backend.act(
                    {"ref": safe_btn2["refId"], "action": "click", "return_state": False}
                )
                after = _parse_payload(out_after)
                self.assertTrue(err_after, after)
                self.assertIs(after.get("ok"), False, after)
                self.assertEqual(after.get("status"), "CONSENT_REQUIRED", after)
                self.assertEqual(after.get("effect"), "refused", after)
                self.assertEqual(after.get("verifiedBy"), "none", after)
            finally:
                _stop_bench_v27_and_daemon(bench, daemon)

    def test_live_redteam_spoof_publisher_deny_override_and_pip_non_bypass(self) -> None:
        self._skip_if_programdata_lock()
        cm._close_cached_pipe()
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            bench = daemon = None
            try:
                _write_profile(
                    sd,
                    {
                        "defaultAppAccess": "prompt",
                        "rules": [
                            {
                                "id": "allow-ms-windows",
                                "match": {"publisher": "Microsoft Windows"},
                                "access": "allow",
                            }
                        ],
                    },
                )
                bench, ready, daemon = _start_bench_v27_and_daemon(sd)
                hwnd = ready["hwnd"]
                pid = int(ready["pid"])

                # 1. Unsigned bench does NOT match the signed-publisher allow rule.
                _env1, snap1 = _ipc_cmd(sd, "snapshot", {"hwnd": hwnd})
                self.assertIs(_env1.get("ok"), False, _env1)
                self.assertEqual(snap1.get("status"), "CONSENT_REQUIRED", snap1)

                # 2. Grant session allow, then add explicit deny rule matching bench exe.
                _env_g, granted = _ipc_cmd(
                    sd,
                    "app_consent_decide",
                    {
                        "hwnd": hwnd,
                        "decision": "allow",
                        "scope": "session",
                        "grantedBy": "control_center",
                    },
                )
                self.assertIs(granted.get("ok"), True, granted)
                self.assertEqual(granted.get("status"), "CONSENT_RECORDED", granted)

                _env_id, ident_res = _ipc_cmd(sd, "app_identity", {"hwnd": hwnd})
                self.assertIs(ident_res.get("ok"), True, ident_res)
                ident = ident_res.get("identity") or {}
                self.assertIs(ident.get("signed"), False, ident)
                bench_exe = str(ident.get("exePath") or "")
                self.assertTrue(bench_exe, ident)

                # Sanity: active session grant permits snapshot before the deny rule lands.
                _env_ok, _snap_ok = _ipc_cmd(sd, "snapshot", {"hwnd": hwnd})
                self.assertIs(_env_ok.get("ok"), True, _env_ok)

                _write_profile(
                    sd,
                    {
                        "defaultAppAccess": "prompt",
                        "rules": [
                            {
                                "id": "allow-ms-windows",
                                "match": {"publisher": "Microsoft Windows"},
                                "access": "allow",
                            },
                            {
                                "id": "deny-bench-exe",
                                "match": {"exe": bench_exe},
                                "access": "deny",
                            },
                        ],
                    },
                )
                time.sleep(0.7)  # let PolicyProfile 500ms cache expire

                # 3. appRules deny beats the active session grant.
                _env_d, snap_d = _ipc_cmd(sd, "snapshot", {"hwnd": hwnd})
                self.assertIs(_env_d.get("ok"), False, _env_d)
                self.assertEqual(snap_d.get("status"), "APP_ACCESS_DENIED", snap_d)
                _env_da, act_d = _ipc_cmd(sd, "act", _act_request(hwnd, pid, approved=True))
                self.assertIs(_env_da.get("ok"), False, _env_da)
                self.assertEqual(act_d.get("status"), "APP_ACCESS_DENIED", act_d)

                # 4. PiP session attach does NOT bypass APP_ACCESS_DENIED on snapshot/act.
                r_start = pip_command(
                    sd,
                    "start",
                    mode="job_window_fence",
                    ipc_caller=cm._try_ipc,
                    engine_caller=cm._run_engine,
                )
                self.assertIs(r_start.get("ok"), True, r_start)
                self.assertEqual(r_start.get("status"), "PIP_STARTED", r_start)
                r_att = pip_command(
                    sd,
                    "attach",
                    hwnd=hwnd,
                    ipc_caller=cm._try_ipc,
                    engine_caller=cm._run_engine,
                )
                self.assertIs(r_att.get("ok"), True, r_att)

                _env_ps, snap_pip = _ipc_cmd(sd, "snapshot", {"hwnd": hwnd})
                self.assertIs(_env_ps.get("ok"), False, _env_ps)
                self.assertEqual(snap_pip.get("status"), "APP_ACCESS_DENIED", snap_pip)
                _env_pa, act_pip = _ipc_cmd(sd, "act", _act_request(hwnd, pid, approved=True))
                self.assertIs(_env_pa.get("ok"), False, _env_pa)
                self.assertEqual(act_pip.get("status"), "APP_ACCESS_DENIED", act_pip)

                r_stop = pip_command(
                    sd,
                    "stop",
                    ipc_caller=cm._try_ipc,
                    engine_caller=cm._run_engine,
                )
                self.assertIs(r_stop.get("ok"), True, r_stop)

                # 5. Launch with explicit deny consent grant -> APP_CONSENT_DENIED even under default allow.
                dummy = _write_dummy_exe(sd / "launch_target_unsigned.exe")
                _write_profile(sd, {"defaultAppAccess": "allow", "rules": []})
                time.sleep(0.7)

                _env_deny, deny_grant = _ipc_cmd(
                    sd,
                    "app_consent_decide",
                    {
                        "exePath": str(dummy),
                        "decision": "deny",
                        "scope": "session",
                        "grantedBy": "control_center",
                    },
                )
                self.assertIs(deny_grant.get("ok"), True, deny_grant)
                self.assertEqual(deny_grant.get("status"), "CONSENT_RECORDED", deny_grant)

                _env_ld, launch_denied = _ipc_cmd(
                    sd,
                    "launch",
                    {"target": str(dummy), "approved": True},
                )
                self.assertIs(_env_ld.get("ok"), False, _env_ld)
                self.assertEqual(
                    launch_denied.get("status"), "APP_CONSENT_DENIED", launch_denied
                )

                # 6. Unresolved launch target fails closed under defaultAppAccess=deny.
                _write_profile(sd, {"defaultAppAccess": "deny", "rules": []})
                time.sleep(0.7)
                _env_lu, launch_unresolved = _ipc_cmd(
                    sd,
                    "launch",
                    {
                        "target": "definitely_missing_compmaster_target_zzz.exe",
                        "approved": True,
                    },
                )
                self.assertIs(_env_lu.get("ok"), False, _env_lu)
                self.assertEqual(
                    launch_unresolved.get("status"), "APP_ACCESS_DENIED", launch_unresolved
                )
            finally:
                _stop_bench_v27_and_daemon(bench, daemon)


if __name__ == "__main__":
    unittest.main()
