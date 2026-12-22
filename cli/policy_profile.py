"""Unified 3-tier Policy Profile loader (`strict` | `turbo` | `unrestricted`) with auto-revert."""

from __future__ import annotations

import contextlib
import ctypes
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
import sys
import time
from typing import Any, Dict, Optional

_ROOT_DIR = Path(__file__).resolve().parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from cm_mcp.logging_utils import get_logger, log_exception

logger = get_logger(__name__)

DEFAULT_GUARD_CONFIG: Dict[str, Any] = {
    "hotkeys": ["Win+Alt+K", "Ctrl+Alt+Pause"],
    "cornerPanicEnabled": True,
    "cornerHoldMs": 350,
    "tripleEscEnabled": True,
    "tripleEscWindowMs": 600,
    "heartbeatTimeoutMs": 5000,
}


def get_env(cm_name: str, legacy_cu_name: Optional[str] = None, default: Optional[str] = None) -> Optional[str]:
    """Prefer the v3 CM_* env var, falling back to legacy CU_* only when unset/empty."""
    cm_value = os.environ.get(cm_name)
    if cm_value is not None and str(cm_value).strip() != "":
        return cm_value
    if legacy_cu_name:
        legacy_value = os.environ.get(legacy_cu_name)
        if legacy_value is not None and str(legacy_value).strip() != "":
            return legacy_value
    return default


def _read_guard_config(data: Any) -> Dict[str, Any]:
    """Read v3 `guard` block, falling back read-only to legacy `watchdog` key."""
    if not isinstance(data, dict):
        return dict(DEFAULT_GUARD_CONFIG)
    raw = data.get("guard")
    if not isinstance(raw, dict):
        raw = data.get("watchdog")
    return dict(raw) if isinstance(raw, dict) else dict(DEFAULT_GUARD_CONFIG)

DEFAULT_INPUT_GAP_CONFIG: Dict[str, Any] = {
    "enabled": False,
    "activateQuietMs": 800,
    "activateMaxWaitMs": 3000,
    "inputQuietMs": 400,
    "inputMaxWaitMs": 1200,
}

DEFAULT_APP_RULES_CONFIG: Dict[str, Any] = {
    "defaultAppAccess": "allow",
    "allowPersistentApproval": True,
    "allowUnsignedPersistent": False,
    "requireInteractiveConsent": False,
    "rules": [],
}

_BOOT_DRIFT_TOLERANCE_MS = 120_000


def _clamp_input_gap_int(value: Any, default: int, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError, OverflowError):
        return default


def _normalize_input_gap_payload(raw: Any) -> Dict[str, Any]:
    """Normalize opt-in InputGap config (clamped) WITHOUT applying env overrides."""
    data = raw if isinstance(raw, dict) else {}
    enabled_raw = data.get("enabled", False)
    enabled = enabled_raw if isinstance(enabled_raw, bool) else False
    activate_quiet_ms = _clamp_input_gap_int(data.get("activateQuietMs", 800), 800, 50, 10000)
    activate_max_wait_ms = _clamp_input_gap_int(data.get("activateMaxWaitMs", 3000), 3000, 50, 15000)
    input_quiet_ms = _clamp_input_gap_int(data.get("inputQuietMs", 400), 400, 50, 10000)
    input_max_wait_ms = _clamp_input_gap_int(data.get("inputMaxWaitMs", 1200), 1200, 50, 15000)
    return {
        "enabled": enabled,
        "activateQuietMs": activate_quiet_ms,
        "activateMaxWaitMs": activate_max_wait_ms,
        "inputQuietMs": input_quiet_ms,
        "inputMaxWaitMs": input_max_wait_ms,
    }


def _normalize_input_gap(raw: Any) -> Dict[str, Any]:
    """Normalize opt-in InputGap config (clamped) with 1-to-1 parity to PolicyProfile.cs."""
    out = _normalize_input_gap_payload(raw)

    # Env overrides apply ONLY when the ProgramData admin profile is absent.
    if not get_system_profile_path().exists():
        env_enabled = (get_env("CM_INPUT_GAP_ENABLED", "CU_INPUT_GAP_ENABLED") or "").strip().lower()
        if env_enabled in {"1", "true", "yes"}:
            out["enabled"] = True
        elif env_enabled in {"0", "false", "no"}:
            out["enabled"] = False

        env_quiet = (get_env("CM_INPUT_GAP_QUIET_MS", "CU_INPUT_GAP_QUIET_MS") or "").strip()
        if env_quiet:
            try:
                q = max(50, min(10000, int(env_quiet)))
                out["activateQuietMs"] = q
                out["inputQuietMs"] = q
            except ValueError as exc:
                log_exception(logger, f"Ignoring invalid CM_INPUT_GAP_QUIET_MS value {env_quiet!r}", exc)

        env_max_wait = (get_env("CM_INPUT_GAP_MAX_WAIT_MS", "CU_INPUT_GAP_MAX_WAIT_MS") or "").strip()
        if env_max_wait:
            try:
                mw = max(50, min(15000, int(env_max_wait)))
                out["activateMaxWaitMs"] = mw
                out["inputMaxWaitMs"] = mw
            except ValueError as exc:
                log_exception(logger, f"Ignoring invalid CM_INPUT_GAP_MAX_WAIT_MS value {env_max_wait!r}", exc)

    return out


def _normalize_app_rules_payload(raw: Any) -> Dict[str, Any]:
    """Normalize per-app consent/enterprise appRules WITHOUT applying env overrides."""
    data = raw if isinstance(raw, dict) else {}

    default_raw = data.get("defaultAppAccess")
    if default_raw is None:
        default_access = "allow"
    else:
        d = str(default_raw).strip().lower()
        if not d:
            default_access = "allow"
        elif d in {"allow", "prompt", "deny"}:
            default_access = d
        else:
            default_access = "prompt"

    def _bool_opt(key: str, default: bool) -> bool:
        val = data.get(key)
        return val if isinstance(val, bool) else default

    def _clean_str(val: Any) -> Optional[str]:
        if val is None:
            return None
        s = str(val).strip()
        return s or None

    rules_out: list[Dict[str, Any]] = []
    raw_rules = data.get("rules")
    if isinstance(raw_rules, list):
        for entry in raw_rules:
            if not isinstance(entry, dict):
                continue
            match = entry.get("match")
            if not isinstance(match, dict):
                continue
            aumid = _clean_str(match.get("aumid"))
            exe = _clean_str(match.get("exe"))
            publisher = _clean_str(match.get("publisher"))
            product = _clean_str(match.get("product"))
            sha256 = _clean_str(match.get("sha256"))
            if sha256 is not None:
                sha256 = sha256.lower()
            if aumid is None and exe is None and publisher is None and product is None and sha256 is None:
                continue
            access_raw = entry.get("access")
            access = str(access_raw).strip().lower() if access_raw is not None else ""
            if access not in {"allow", "deny", "prompt"}:
                access = "prompt"
            launch = entry.get("launch")
            if not isinstance(launch, bool):
                launch = None
            rules_out.append(
                {
                    "id": _clean_str(entry.get("id")),
                    "match": {
                        "aumid": aumid,
                        "exe": exe,
                        "publisher": publisher,
                        "product": product,
                        "sha256": sha256,
                    },
                    "access": access,
                    "launch": launch,
                }
            )

    return {
        "defaultAppAccess": default_access,
        "allowPersistentApproval": _bool_opt("allowPersistentApproval", True),
        "allowUnsignedPersistent": _bool_opt("allowUnsignedPersistent", False),
        "requireInteractiveConsent": _bool_opt("requireInteractiveConsent", False),
        "rules": rules_out,
    }


def _normalize_app_rules(raw: Any) -> Dict[str, Any]:
    """Normalize per-app consent/enterprise appRules with 1-to-1 parity to PolicyProfile.cs."""
    out = _normalize_app_rules_payload(raw)

    # Env override applies ONLY when the ProgramData admin profile is absent.
    if not get_system_profile_path().exists():
        env_access = (get_env("CM_DEFAULT_APP_ACCESS", "CU_DEFAULT_APP_ACCESS") or "").strip().lower()
        if env_access in {"allow", "prompt", "deny"}:
            out["defaultAppAccess"] = env_access

    return out


def get_primary_system_profile_path() -> Path:
    prog_data = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    return Path(prog_data) / "CompMaster" / "policy_profile.json"


def get_legacy_system_profile_path() -> Path:
    prog_data = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    return Path(prog_data) / "LocalComputerUse" / "policy_profile.json"


def get_system_profile_path() -> Path:
    primary = get_primary_system_profile_path()
    if primary.exists():
        return primary
    legacy = get_legacy_system_profile_path()
    if legacy.exists():
        return legacy
    return primary


def _get_boot_session_ms() -> Optional[int]:
    if os.name != "nt":
        return None
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetTickCount64.restype = ctypes.c_uint64
        uptime_ms = int(k32.GetTickCount64())
        now_ms = int(time.time() * 1000)
        return now_ms - uptime_ms
    except Exception:
        return None


def _parse_utc(iso_str: Optional[str]) -> Optional[datetime]:
    if not iso_str:
        return None
    try:
        s = str(iso_str).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _normalize_mode(raw: Any) -> str:
    m = str(raw or "strict").strip().lower()
    if m == "unrestricted":
        return "unrestricted"
    if m == "turbo":
        return "turbo"
    return "strict"


def _check_auto_revert(data: Dict[str, Any]) -> tuple[bool, Optional[str], Optional[int]]:
    """Return (expired, reason, remaining_seconds) for unrestricted profiles."""
    now = datetime.now(timezone.utc)
    remaining_s: Optional[int] = None

    exp_dt = _parse_utc(data.get("expiresAtUtc"))
    if exp_dt is not None:
        delta = int((exp_dt - now).total_seconds())
        if delta <= 0:
            return True, "EXPIRED_TIMER", 0
        remaining_s = delta

    revert_on_reboot = bool(data.get("revertOnReboot", True))
    saved_boot = data.get("bootSessionMs")
    if revert_on_reboot and isinstance(saved_boot, (int, float)):
        cur_boot = _get_boot_session_ms()
        if cur_boot is not None and abs(cur_boot - int(saved_boot)) > _BOOT_DRIFT_TOLERANCE_MS:
            return True, "SYSTEM_REBOOTED", 0

    return False, None, remaining_s


def _normalize_profile(
    raw: Optional[Dict[str, Any]],
    source: str,
    auto_reverted: Optional[str] = None,
) -> Dict[str, Any]:
    data = raw if isinstance(raw, dict) else {}
    mode = _normalize_mode(data.get("mode"))
    is_turbo = mode == "turbo"
    is_unrestricted = mode == "unrestricted"

    remaining_s: Optional[int] = None
    expires_at: Optional[str] = None
    revert_on_reboot = bool(data.get("revertOnReboot", True))
    if is_unrestricted:
        expired, reason, remaining_s = _check_auto_revert(data)
        if expired:
            mode = "strict"
            is_turbo = False
            is_unrestricted = False
            remaining_s = None
            auto_reverted = reason
        else:
            expires_at = data.get("expiresAtUtc")

    def _bool_opt(key: str, default: bool) -> bool:
        if key in data and isinstance(data[key], bool):
            return data[key]
        return default

    guard = {**DEFAULT_GUARD_CONFIG, **_read_guard_config(data)}
    input_gap = _normalize_input_gap(data.get("inputGap"))
    app_rules = _normalize_app_rules(data.get("appRules"))

    # If auto-reverted back to strict, ignore stale unrestricted booleans
    if auto_reverted:
        allow_l2 = False
        allow_l3 = False
        allow_t0 = False
    else:
        allow_l2 = _bool_opt("allowL2WithoutApproval", is_turbo or is_unrestricted)
        allow_l3 = _bool_opt("allowL3Targets", is_unrestricted)
        allow_t0 = _bool_opt("allowUnrestrictedTier0", is_unrestricted)

    return {
        "mode": mode,
        "isTurbo": is_turbo,
        "isUnrestricted": is_unrestricted,
        "allowL2WithoutApproval": allow_l2,
        "allowL3Targets": allow_l3,
        "allowUnrestrictedTier0": allow_t0,
        "allowAllBrowserTabs": _bool_opt("allowAllBrowserTabs", False) if not auto_reverted else False,
        "expiresAtUtc": expires_at,
        "remainingSeconds": remaining_s,
        "revertOnReboot": revert_on_reboot,
        "autoRevertedReason": auto_reverted,
        "guard": guard,
        "inputGap": input_gap,
        "appRules": app_rules,
        "source": source,
    }


def load_policy_profile(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Load policy profile matching PolicyProfile.cs precedence 1-to-1."""
    # 1. System-wide Admin-protected profile takes highest precedence
    sys_path = get_system_profile_path()
    if sys_path.exists():
        try:
            parsed = json.loads(sys_path.read_text(encoding="utf-8-sig"))
            return _normalize_profile(parsed, str(sys_path))
        except Exception:
            return _normalize_profile(None, "default_strict_fallback")

    # 2. Explicit dev/test env override when not locked by ProgramData
    env_mode = (get_env("CM_POLICY_PROFILE", "CU_POLICY_PROFILE") or "").strip().lower()
    if env_mode in {"strict", "turbo", "unrestricted"}:
        return _normalize_profile({"mode": env_mode}, "env:CM_POLICY_PROFILE")

    # 3. StateDir-scoped policy_profile.json
    if state_dir is not None:
        local_path = Path(state_dir) / "policy_profile.json"
        if local_path.exists():
            try:
                parsed = json.loads(local_path.read_text(encoding="utf-8-sig"))
                prof = _normalize_profile(parsed, str(local_path))
                if prof.get("autoRevertedReason"):
                    # Persist the safe revert cleanly on disk so all components see strict immediately
                    try:
                        _write_strict_file(
                            local_path,
                            prof.get("guard"),
                            prof.get("inputGap"),
                            prof.get("appRules"),
                        )
                    except OSError as exc:
                        log_exception(
                            logger,
                            "Failed to persist auto-reverted strict policy profile",
                            exc,
                            level=logging.WARNING,
                        )
                return prof
            except Exception:
                return _normalize_profile(None, "default_strict_fallback")

    return _normalize_profile(None, "default_strict")


def _read_valid_profile_file(target: Path) -> Dict[str, Any]:
    try:
        if target.exists():
            parsed = json.loads(target.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                return parsed
    except (OSError, ValueError) as exc:
        log_exception(
            logger,
            f"Ignoring unreadable or invalid policy profile file {target}",
            exc,
            level=logging.WARNING,
        )
    return {}


def _pick_preserved(existing_val: Any, fallback: Any, default: Dict[str, Any]) -> Dict[str, Any]:
    if isinstance(existing_val, dict):
        return existing_val
    if isinstance(fallback, dict):
        return fallback
    return dict(default)


def _write_strict_file(
    target: Path,
    guard: Optional[Dict[str, Any]] = None,
    input_gap: Optional[Dict[str, Any]] = None,
    app_rules: Optional[Dict[str, Any]] = None,
) -> None:
    existing = _read_valid_profile_file(target)
    payload = {
        "mode": "strict",
        "allowL2WithoutApproval": False,
        "allowL3Targets": False,
        "allowUnrestrictedTier0": False,
        "allowAllBrowserTabs": False,
        "guard": _pick_preserved(guard, _read_guard_config(existing), DEFAULT_GUARD_CONFIG),
        "inputGap": _pick_preserved(existing.get("inputGap"), input_gap, DEFAULT_INPUT_GAP_CONFIG),
        "appRules": _pick_preserved(existing.get("appRules"), app_rules, DEFAULT_APP_RULES_CONFIG),
    }
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_local_policy_profile(
    state_dir: Path,
    mode: str,
    auto_revert_minutes: Optional[int] = None,
    revert_on_reboot: bool = True,
) -> Dict[str, Any]:
    """Update state-dir policy_profile.json (`strict` | `turbo` | `unrestricted`) if not locked by ProgramData."""
    norm = _normalize_mode(mode)
    sys_path = get_system_profile_path()
    if sys_path.exists():
        return {
            "ok": False,
            "status": "SYSTEM_PROFILE_LOCKED",
            "detail": f"System-wide profile at {sys_path} overrides stateDir profile. Re-run elevated install to change.",
            "policyProfile": load_policy_profile(state_dir),
        }

    target = Path(state_dir) / "policy_profile.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    existing = _read_valid_profile_file(target)

    is_turbo = norm == "turbo"
    is_unrestricted = norm == "unrestricted"
    payload: Dict[str, Any] = {
        "mode": norm,
        "allowL2WithoutApproval": is_turbo or is_unrestricted,
        "allowL3Targets": is_unrestricted,
        "allowUnrestrictedTier0": is_unrestricted,
        "allowAllBrowserTabs": False,
        "guard": _read_guard_config(existing),
        "inputGap": (
            existing.get("inputGap")
            if isinstance(existing.get("inputGap"), dict)
            else dict(DEFAULT_INPUT_GAP_CONFIG)
        ),
        "appRules": (
            existing.get("appRules")
            if isinstance(existing.get("appRules"), dict)
            else dict(DEFAULT_APP_RULES_CONFIG)
        ),
    }

    if is_unrestricted:
        payload["revertOnReboot"] = bool(revert_on_reboot)
        if revert_on_reboot:
            boot_ms = _get_boot_session_ms()
            if boot_ms is not None:
                payload["bootSessionMs"] = boot_ms
        if auto_revert_minutes is not None and int(auto_revert_minutes) > 0:
            exp = datetime.now(timezone.utc) + timedelta(minutes=int(auto_revert_minutes))
            payload["expiresAtUtc"] = exp.isoformat().replace("+00:00", "Z")

    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return {
        "ok": True,
        "status": "PROFILE_UPDATED",
        "policyProfile": load_policy_profile(state_dir),
    }


def _build_preserved_local_payload(
    existing: Dict[str, Any],
    *,
    input_gap: Optional[Dict[str, Any]] = None,
    app_rules: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    mode = _normalize_mode(existing.get("mode"))
    is_turbo = mode == "turbo"
    is_unrestricted = mode == "unrestricted"

    def _bool_field(key: str, default: bool) -> bool:
        val = existing.get(key)
        return val if isinstance(val, bool) else default

    existing_ig = existing.get("inputGap")
    existing_ar = existing.get("appRules")
    payload: Dict[str, Any] = {
        "mode": mode,
        "allowL2WithoutApproval": _bool_field("allowL2WithoutApproval", is_turbo or is_unrestricted),
        "allowL3Targets": _bool_field("allowL3Targets", is_unrestricted),
        "allowUnrestrictedTier0": _bool_field("allowUnrestrictedTier0", is_unrestricted),
        "allowAllBrowserTabs": _bool_field("allowAllBrowserTabs", False),
        "guard": _read_guard_config(existing),
        "inputGap": (
            input_gap
            if input_gap is not None
            else (existing_ig if isinstance(existing_ig, dict) else _normalize_input_gap_payload({}))
        ),
        "appRules": (
            app_rules
            if app_rules is not None
            else (existing_ar if isinstance(existing_ar, dict) else _normalize_app_rules_payload({}))
        ),
    }
    for key in ("expiresAtUtc", "bootSessionMs", "revertOnReboot"):
        if key in existing:
            payload[key] = existing[key]
    return payload


def _atomic_write_json(target: Path, payload: Dict[str, Any]) -> None:
    tmp_path = target.with_name(f"{target.name}.{os.getpid()}.tmp")
    try:
        tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp_path, target)
    finally:
        with contextlib.suppress(OSError):
            if tmp_path.exists():
                tmp_path.unlink()


def update_local_input_gap(state_dir: Path, input_gap: Dict[str, Any]) -> Dict[str, Any]:
    """Update state-dir policy_profile.json inputGap (clamped) if not locked by ProgramData."""
    sys_path = get_system_profile_path()
    if sys_path.exists():
        return {
            "ok": False,
            "status": "SYSTEM_PROFILE_LOCKED",
            "detail": f"System-wide profile at {sys_path} overrides stateDir profile. Re-run elevated install to change.",
            "policyProfile": load_policy_profile(state_dir),
        }

    target = Path(state_dir) / "policy_profile.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    existing = _read_valid_profile_file(target)
    existing_ig = existing.get("inputGap")
    merged_raw: Dict[str, Any] = {}
    if isinstance(existing_ig, dict):
        merged_raw.update(existing_ig)
    if isinstance(input_gap, dict):
        for key in ("enabled", "activateQuietMs", "activateMaxWaitMs", "inputQuietMs", "inputMaxWaitMs"):
            if key in input_gap:
                merged_raw[key] = input_gap[key]
    normalized_ig = _normalize_input_gap_payload(merged_raw)
    payload = _build_preserved_local_payload(existing, input_gap=normalized_ig)
    _atomic_write_json(target, payload)
    return {
        "ok": True,
        "status": "INPUT_GAP_UPDATED",
        "policyProfile": load_policy_profile(state_dir),
    }


def update_local_app_rules(state_dir: Path, app_rules: Dict[str, Any]) -> Dict[str, Any]:
    """Update state-dir policy_profile.json appRules if not locked by ProgramData."""
    sys_path = get_system_profile_path()
    if sys_path.exists():
        return {
            "ok": False,
            "status": "SYSTEM_PROFILE_LOCKED",
            "detail": f"System-wide profile at {sys_path} overrides stateDir profile. Re-run elevated install to change.",
            "policyProfile": load_policy_profile(state_dir),
        }

    target = Path(state_dir) / "policy_profile.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    existing = _read_valid_profile_file(target)
    existing_ar = existing.get("appRules")
    merged_raw: Dict[str, Any] = {}
    if isinstance(existing_ar, dict):
        merged_raw.update(existing_ar)
    if isinstance(app_rules, dict):
        for key in (
            "defaultAppAccess",
            "allowPersistentApproval",
            "allowUnsignedPersistent",
            "requireInteractiveConsent",
            "rules",
        ):
            if key in app_rules:
                merged_raw[key] = app_rules[key]
    normalized_ar = _normalize_app_rules_payload(merged_raw)
    payload = _build_preserved_local_payload(existing, app_rules=normalized_ar)
    _atomic_write_json(target, payload)
    return {
        "ok": True,
        "status": "APP_RULES_UPDATED",
        "policyProfile": load_policy_profile(state_dir),
    }
