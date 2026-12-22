"""HMAC-signed per-app consent store with 1-to-1 canonical parity to AppConsentService.cs."""

from __future__ import annotations

import contextlib
import ctypes
from ctypes import wintypes
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from cm_mcp._cli.policy_profile import load_policy_profile
from cm_mcp.logging_utils import get_logger, log_exception

logger = get_logger(__name__)

try:
    import msvcrt  # type: ignore
except Exception:  # pragma: no cover - non-Windows
    msvcrt = None

try:
    import fcntl  # type: ignore
except Exception:  # pragma: no cover - Windows
    fcntl = None

CONSENT_FILENAME = "app_consent.json"
KEY_FILENAME = "session.key"
MAX_PENDING = 32
_THREAD_LOCK = threading.RLock()


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


def _san(value: Any) -> str:
    if value is None:
        s = ""
    else:
        s = str(value)
    return s.replace("|", "/").replace("\r", "").replace("\n", "").strip()


def _to_int(value: Any) -> int:
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    try:
        return int(value)  # type: ignore[arg-type]
    except Exception:
        return 0


def _now_iso_utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _store_path(state_dir: Path) -> Path:
    return Path(state_dir) / CONSENT_FILENAME


def _key_path(state_dir: Path) -> Path:
    return Path(state_dir) / KEY_FILENAME


def _get_or_create_key(state_dir: Path) -> bytes:
    Path(state_dir).mkdir(parents=True, exist_ok=True)
    kp = _key_path(state_dir)
    if kp.exists():
        try:
            hx = kp.read_text(encoding="utf-8-sig").strip()
            if len(hx) >= 32:
                return bytes.fromhex(hx)
        except (OSError, ValueError) as exc:
            log_exception(
                logger,
                "Failed to read app consent key; rotating key (existing consent invalidated)",
                exc,
                level=logging.WARNING,
            )
    key = secrets.token_bytes(32)
    kp.write_text(key.hex(), encoding="utf-8")
    return key


def _identity_dict(identity: Any) -> Dict[str, Any]:
    return identity if isinstance(identity, dict) else {}


def _canonical_string(store: Dict[str, Any]) -> str:
    grants_raw = store.get("grants")
    grants = grants_raw if isinstance(grants_raw, list) else []
    pending_raw = store.get("pending")
    pending = pending_raw if isinstance(pending_raw, list) else []

    updated_ms = _to_int(store.get("updatedAtMs"))

    grant_lines: List[str] = []
    for grant in grants:
        g = grant if isinstance(grant, dict) else {}
        ident = _identity_dict(g.get("identity"))
        grant_lines.append(
            "|".join(
                [
                    _san(g.get("grantId")),
                    _san(g.get("scope")),
                    _san(g.get("decision")),
                    _san(ident.get("normalizedExePath")),
                    _san(ident.get("sha256")),
                    "1" if ident.get("signed") is True else "0",
                    _san(ident.get("publisher")),
                    _san(ident.get("productName")),
                    _san(ident.get("aumid")),
                    str(_to_int(g.get("boundPid"))),
                    str(_to_int(g.get("boundCreateTimeTicks"))),
                    _san(g.get("grantedBy")),
                    _san(g.get("createdAtUtc")),
                ]
            )
        )

    pending_lines: List[str] = []
    for item in pending:
        p = item if isinstance(item, dict) else {}
        ident = _identity_dict(p.get("identity"))
        pending_lines.append(
            "|".join(
                [
                    _san(p.get("requestId")),
                    _san(ident.get("normalizedExePath")),
                    _san(ident.get("sha256")),
                    "1" if ident.get("signed") is True else "0",
                    _san(ident.get("publisher")),
                    _san(ident.get("productName")),
                    _san(ident.get("aumid")),
                    _san(p.get("hwnd")),
                    str(_to_int(p.get("pid"))),
                    _san(p.get("action")),
                    _san(p.get("requestedAtUtc")),
                ]
            )
        )

    out = f"v1|{updated_ms}|G:{len(grants)}"
    if grant_lines:
        out += "|" + "|".join(grant_lines)
    out += f"|P:{len(pending)}"
    if pending_lines:
        out += "|" + "|".join(pending_lines)
    return out


def _compute_hmac_hex(key: bytes, store: Dict[str, Any]) -> str:
    return hmac.new(key, _canonical_string(store).encode("utf-8"), hashlib.sha256).hexdigest()


def _load_verified_store(
    state_dir: Optional[Any],
) -> Tuple[bool, str, str, Optional[Dict[str, Any]], bool]:
    """Return (ok, status, detail, store, file_exists)."""
    if not state_dir:
        return True, "OK", "", None, False
    sd = Path(state_dir)
    path = _store_path(sd)
    if not path.exists():
        return True, "OK", "", None, False

    kp = _key_path(sd)
    if not kp.exists():
        return False, "APP_CONSENT_TAMPERED", "app_consent.json exists without session.key.", None, True

    try:
        raw = path.read_text(encoding="utf-8-sig")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return False, "APP_CONSENT_TAMPERED", "app_consent.json root is not an object.", None, True
        sig = parsed.get("hmac")
        if not isinstance(sig, str) or not sig.strip():
            return False, "APP_CONSENT_TAMPERED", "app_consent.json missing HMAC signature.", None, True
        if not isinstance(parsed.get("grants"), list):
            parsed["grants"] = []
        if not isinstance(parsed.get("pending"), list):
            parsed["pending"] = []

        key_hex = kp.read_text(encoding="utf-8-sig").strip()
        if len(key_hex) < 32:
            return False, "APP_CONSENT_TAMPERED", "session.key is invalid for app_consent.json verification.", None, True
        key = bytes.fromhex(key_hex)
        expected = _compute_hmac_hex(key, parsed)
        if not hmac.compare_digest(expected, sig.strip().lower()):
            return False, "APP_CONSENT_TAMPERED", "app_consent.json HMAC verification failed.", None, True
        return True, "OK", "", parsed, True
    except Exception as exc:
        return False, "APP_CONSENT_TAMPERED", f"Corrupted app_consent.json: {exc}", None, True


def _save_signed_store(state_dir: Path, store: Dict[str, Any]) -> None:
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    key = _get_or_create_key(sd)
    payload: Dict[str, Any] = {
        "version": 1,
        "updatedAtMs": int(time.time() * 1000),
        "grants": list(store.get("grants") or []),
        "pending": list(store.get("pending") or []),
        "hmac": None,
    }
    payload["hmac"] = _compute_hmac_hex(key, payload)
    path = _store_path(sd)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


@contextlib.contextmanager
def _state_lock(state_dir: Optional[Any]):
    """Process + cross-process lock used only for offline direct reads/writes."""
    with _THREAD_LOCK:
        if not state_dir:
            yield
            return
        sd = Path(state_dir)
        sd.mkdir(parents=True, exist_ok=True)
        lock_path = sd / "app_consent.lock"
        fd: Optional[int] = None
        locked = False
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            if msvcrt is not None:
                deadline = time.time() + 10.0
                while True:
                    try:
                        if os.fstat(fd).st_size == 0:
                            os.write(fd, b"\0")
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.time() >= deadline:
                            break
                        time.sleep(0.02)
            elif fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
            yield
        finally:
            if fd is not None:
                try:
                    if locked:
                        if msvcrt is not None:
                            os.lseek(fd, 0, os.SEEK_SET)
                            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                        elif fcntl is not None:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError as exc:
                    log_exception(logger, "Failed to release app consent lock", exc)
                try:
                    os.close(fd)
                except OSError as exc:
                    log_exception(logger, "Failed to close app consent lock file descriptor", exc)


# ---------------------------------------------------------------------------
# Identity helpers (offline fallback)
# ---------------------------------------------------------------------------
def normalize_exe_path(raw: Any) -> str:
    if raw is None:
        return ""
    s = str(raw).strip()
    s = s.strip('"').strip()
    if not s:
        return ""
    if s.lower().startswith("\\\\?\\unc\\"):
        s = "\\\\" + s[8:]
    elif s.startswith("\\\\?\\"):
        s = s[4:]
    s = s.replace("/", "\\")
    trailing_sep = s.endswith("\\")
    try:
        if os.path.isabs(s) or (len(s) > 1 and s[1] == ":"):
            s = os.path.abspath(s)
    except (OSError, ValueError) as exc:
        log_exception(logger, "normalize_exe_path abspath failed; using normalized raw path", exc)
    s = s.replace("/", "\\")
    # Match .NET Path.GetFullPath, which preserves a trailing directory separator.
    if trailing_sep and not s.endswith("\\"):
        s += "\\"
    return s.lower()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(81920), b""):
            h.update(chunk)
    return h.hexdigest()


def _identity_from_exe_path(exe_path: str) -> Dict[str, Any]:
    raw = (exe_path or "").strip().strip('"').strip()
    normalized = normalize_exe_path(raw)
    process_name = ""
    display = ""
    try:
        process_name = Path(raw).name or "unknown.exe"
    except Exception:
        process_name = "unknown.exe"
    try:
        display = Path(raw).stem or process_name
    except Exception:
        display = process_name
    sha = ""
    signature_source = "unsigned"
    try:
        if raw and Path(raw).is_file():
            sha = _sha256_file(Path(raw))
        else:
            signature_source = "unavailable"
    except Exception:
        signature_source = "unavailable"
    return {
        "exePath": raw,
        "normalizedExePath": normalized,
        "processName": process_name,
        "displayName": display,
        "sha256": sha,
        "signed": False,
        "signatureSource": signature_source,
        "publisher": None,
        "productName": None,
        "signerThumbprint": None,
        "aumid": None,
    }


def _normalize_identity_dto(src: Any) -> Dict[str, Any]:
    d = src if isinstance(src, dict) else {}

    def _s(key: str) -> str:
        val = d.get(key)
        return val if isinstance(val, str) else ("" if val is None else str(val))

    def _opt(key: str) -> Optional[str]:
        val = d.get(key)
        return val if isinstance(val, str) else None

    return {
        "exePath": _s("exePath"),
        "normalizedExePath": _s("normalizedExePath"),
        "processName": _s("processName"),
        "displayName": _s("displayName"),
        "sha256": _s("sha256"),
        "signed": d.get("signed") is True,
        "signatureSource": _s("signatureSource") or "unavailable",
        "publisher": _opt("publisher"),
        "productName": _opt("productName"),
        "signerThumbprint": _opt("signerThumbprint"),
        "aumid": _opt("aumid"),
    }


def _normalize_rule_access(raw: Any) -> str:
    value = str(raw or "").strip().lower()
    return value if value in {"allow", "deny", "prompt"} else "prompt"


def _rule_matches(rule: Any, identity: Any) -> Optional[int]:
    if not isinstance(rule, dict):
        return None
    match = rule.get("match")
    identity_obj = identity if isinstance(identity, dict) else {}
    if not isinstance(match, dict):
        return None

    def _match_str(key: str) -> str:
        val = match.get(key)
        return val.strip() if isinstance(val, str) else ""

    aumid = _match_str("aumid")
    exe = _match_str("exe")
    publisher = _match_str("publisher")
    product = _match_str("product")
    sha256 = _match_str("sha256")
    if not any((aumid, exe, publisher, product, sha256)):
        return None

    def _ident_str(key: str) -> str:
        val = identity_obj.get(key)
        return val if isinstance(val, str) else ""

    specificity = 0
    if aumid:
        if _ident_str("aumid").strip().lower() != aumid.lower():
            return None
        specificity += 3
    if exe:
        rule_exe = normalize_exe_path(exe)
        if not rule_exe or rule_exe.lower() != _ident_str("normalizedExePath").lower():
            return None
        specificity += 2
    if sha256:
        if _ident_str("sha256").strip().lower() != sha256.lower():
            return None
        specificity += 4
    signed = identity_obj.get("signed") is True
    if publisher:
        if not signed or _ident_str("publisher").strip().lower() != publisher.lower():
            return None
        specificity += 2
    if product:
        if not signed or _ident_str("productName").strip().lower() != product.lower():
            return None
        specificity += 1
    return specificity


def evaluate_app_rules(settings: Any, identity: Any, is_launch: bool = False) -> Tuple[str, Optional[str], Optional[str]]:
    """Mirror C# AppIdentityService.EvaluateAppRules precedence (deny > specificity > prompt > allow)."""
    if not isinstance(settings, dict):
        return ("none", None, None)
    rules = settings.get("rules")
    if not isinstance(rules, list) or not isinstance(identity, dict):
        return ("none", None, None)

    best_specificity = -1
    best: Optional[Tuple[str, Optional[str], Optional[str]]] = None
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        specificity = _rule_matches(rule, identity)
        if specificity is None:
            continue

        access = _normalize_rule_access(rule.get("access"))
        launch_blocked = bool(is_launch and rule.get("launch") is False)
        effective = "deny" if launch_blocked else access
        rule_id_raw = rule.get("id")
        rule_id = rule_id_raw.strip() if isinstance(rule_id_raw, str) and rule_id_raw.strip() else None
        if launch_blocked:
            reason = "launch_denied_by_rule"
        elif effective == "deny":
            reason = "matched_deny_rule"
        elif effective == "prompt":
            reason = "matched_prompt_rule"
        else:
            reason = "matched_allow_rule"

        if effective == "deny":
            return ("deny", rule_id, reason)

        better = (
            best is None
            or specificity > best_specificity
            or (specificity == best_specificity and effective == "prompt" and best[0] == "allow")
        )
        if better:
            best_specificity = specificity
            best = (effective, rule_id, reason)

    if best is None:
        return ("none", None, None)
    return best


def _identity_matches(target: Any, granted: Any) -> bool:
    t = target if isinstance(target, dict) else {}
    g = granted if isinstance(granted, dict) else {}

    def _f(d: Dict[str, Any], key: str) -> str:
        val = d.get(key)
        return val if isinstance(val, str) else ""

    grant_aumid = _f(g, "aumid").strip()
    if grant_aumid:
        if _f(t, "aumid").strip().lower() != grant_aumid.lower():
            return False
        if g.get("signed") is True:
            if t.get("signed") is not True:
                return False
            if _f(t, "publisher").strip().lower() != _f(g, "publisher").strip().lower():
                return False
        return True

    if g.get("signed") is True:
        if t.get("signed") is not True:
            return False
        if _f(t, "publisher").strip().lower() != _f(g, "publisher").strip().lower():
            return False
        if _f(g, "productName").strip():
            return _f(t, "productName").strip().lower() == _f(g, "productName").strip().lower()
        return _f(t, "normalizedExePath").lower() == _f(g, "normalizedExePath").lower()

    target_sha = _f(t, "sha256")
    if not target_sha:
        return False
    return (
        _f(t, "normalizedExePath").lower() == _f(g, "normalizedExePath").lower()
        and target_sha.lower() == _f(g, "sha256").lower()
    )


def _pending_live_matches(live: Any, stored: Any) -> bool:
    """Offline re-verification: pin live exe path + sha256 to the pending identity."""
    live_obj = live if isinstance(live, dict) else {}
    stored_obj = stored if isinstance(stored, dict) else {}
    live_norm = str(live_obj.get("normalizedExePath") or "").strip().lower()
    stored_norm = str(stored_obj.get("normalizedExePath") or "").strip().lower()
    if not live_norm or not stored_norm or live_norm != stored_norm:
        return False
    live_sha = str(live_obj.get("sha256") or "").strip().lower()
    stored_sha = str(stored_obj.get("sha256") or "").strip().lower()
    if live_sha and stored_sha and live_sha != stored_sha:
        return False
    return True


def _query_process_basics(pid: int) -> Optional[Dict[str, Any]]:
    if os.name != "nt" or int(pid or 0) <= 0:
        return None
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        k32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
        ]
        k32.GetProcessTimes.restype = wintypes.BOOL

        h = k32.OpenProcess(0x1000, False, int(pid))
        if not h:
            return None
        try:
            buf = ctypes.create_unicode_buffer(32768)
            size = wintypes.DWORD(len(buf))
            if not k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return None
            exe_path = buf.value
            if not exe_path:
                return None
            creation = _FILETIME()
            exit_t = _FILETIME()
            kernel_t = _FILETIME()
            user_t = _FILETIME()
            ticks = 0
            if k32.GetProcessTimes(
                h,
                ctypes.byref(creation),
                ctypes.byref(exit_t),
                ctypes.byref(kernel_t),
                ctypes.byref(user_t),
            ):
                ticks = (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)
            return {"exePath": exe_path, "createTimeTicks": ticks}
        finally:
            try:
                k32.CloseHandle(h)
            except OSError as exc:
                log_exception(logger, "Failed to close process handle while querying app consent metadata", exc)
    except Exception:
        return None


def _pid_from_hwnd(hwnd: Any) -> int:
    if os.name != "nt" or not hwnd:
        return 0
    try:
        txt = str(hwnd).strip()
        h = int(txt, 16) if txt.lower().startswith("0x") else int(txt, 0)
        if h <= 0:
            return 0
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(wintypes.HWND(h), ctypes.byref(pid))
        return int(pid.value)
    except Exception:
        return 0


def _resolve_exe_path_on_disk(target: Any) -> Optional[str]:
    t = str(target or "").strip().strip('"').strip("'")
    if not t:
        return None
    try:
        if os.path.isabs(t) or (len(t) > 1 and t[1] == ":"):
            if os.path.isfile(t):
                return os.path.abspath(t)
            if not t.lower().endswith(".exe") and os.path.isfile(t + ".exe"):
                return os.path.abspath(t + ".exe")
            return None
        dirs: List[str] = []
        path_env = os.environ.get("PATH") or ""
        for d in path_env.split(os.pathsep):
            d2 = d.strip().strip('"')
            if d2:
                dirs.append(d2)
        win_dir = os.environ.get("WINDIR") or r"C:\Windows"
        sys_dir = os.environ.get("SystemRoot") or win_dir
        dirs.append(os.path.join(sys_dir, "System32"))
        dirs.append(win_dir)
        for d in dirs:
            for suffix in ("", ".exe"):
                cand = os.path.join(d, t + suffix)
                if os.path.isfile(cand):
                    return os.path.abspath(cand)
    except Exception:
        return None
    return None


# ---------------------------------------------------------------------------
# IPC delegation helper
# ---------------------------------------------------------------------------
def _call_ipc_command(
    ipc_caller: Any,
    state_dir: Path,
    command: str,
    payload: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    if ipc_caller is None:
        return None
    try:
        ipc = ipc_caller(state_dir, command, payload)
    except TypeError:
        try:
            ipc = ipc_caller(state_dir, command, payload, timeout_s=2.0)
        except Exception:
            return None
    except Exception:
        return None
    if not isinstance(ipc, dict):
        return None
    raw = ipc.get("resultJson")
    if isinstance(raw, str) and raw.strip() and raw.strip() != "{}":
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except (json.JSONDecodeError, ValueError) as exc:
            log_exception(logger, "Failed to decode IPC resultJson from app consent command", exc)
    err = str(ipc.get("error") or "")
    if "unknown command" in err.lower():
        return None
    if raw in (None, "", "{}"):
        return {
            "ok": bool(ipc.get("ok")),
            "status": "IPC_ERROR" if not ipc.get("ok") else "OK",
            "detail": err,
        }
    return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def load_consent_state(state_dir: Optional[Any]) -> Dict[str, Any]:
    with _THREAD_LOCK:
        ok, status, detail, store, exists = _load_verified_store(state_dir)
    if ok:
        if store is None:
            return {
                "ok": True,
                "status": "OK",
                "detail": "",
                "consentTampered": False,
                "version": 1,
                "updatedAtMs": 0,
                "grants": [],
                "pending": [],
                "hmac": None,
                "exists": False,
            }
        return {
            "ok": True,
            "status": "OK",
            "detail": "",
            "consentTampered": False,
            "version": _to_int(store.get("version") or 1),
            "updatedAtMs": _to_int(store.get("updatedAtMs")),
            "grants": list(store.get("grants") or []),
            "pending": list(store.get("pending") or []),
            "hmac": store.get("hmac"),
            "exists": True,
        }
    return {
        "ok": False,
        "status": status,
        "detail": detail,
        "consentTampered": True,
        "version": 0,
        "updatedAtMs": 0,
        "grants": [],
        "pending": [],
        "hmac": None,
        "exists": exists,
    }


def _list_apps_state_direct(state_dir: Optional[Any]) -> Dict[str, Any]:
    app_rules = (load_policy_profile(state_dir) or {}).get("appRules")
    loaded = load_consent_state(state_dir)
    if not loaded.get("ok"):
        return {
            "ok": False,
            "status": "APP_CONSENT_TAMPERED",
            "detail": loaded.get("detail", ""),
            "consentTampered": True,
            "appRules": app_rules,
            "grants": [],
            "pending": [],
        }
    return {
        "ok": True,
        "status": "OK",
        "detail": "",
        "consentTampered": False,
        "appRules": app_rules,
        "grants": loaded.get("grants", []),
        "pending": loaded.get("pending", []),
    }


def list_apps_state(state_dir: Any, ipc_caller: Any = None) -> Dict[str, Any]:
    sd = Path(state_dir) if state_dir else None
    if ipc_caller is not None and sd is not None:
        ipc_res = _call_ipc_command(ipc_caller, sd, "app_consent_list", {})
        if ipc_res is not None:
            if "consentTampered" not in ipc_res:
                ipc_res.setdefault("consentTampered", str(ipc_res.get("status") or "") == "APP_CONSENT_TAMPERED")
            if "grants" not in ipc_res or not isinstance(ipc_res.get("grants"), list):
                ipc_res["grants"] = []
            if "pending" not in ipc_res or not isinstance(ipc_res.get("pending"), list):
                ipc_res["pending"] = []
            if "appRules" not in ipc_res or not isinstance(ipc_res.get("appRules"), dict):
                ipc_res["appRules"] = (load_policy_profile(sd) or {}).get("appRules")
            return ipc_res
    return _list_apps_state_direct(sd)


def decide_consent(
    state_dir: Any,
    request_id: Optional[str] = None,
    hwnd: Optional[str] = None,
    pid: int = 0,
    exe_path: Optional[str] = None,
    decision: str = "allow",
    scope: str = "session",
    granted_by: str = "interactive",
    *,
    exe: Optional[str] = None,
    ipc_caller: Any = None,
) -> Dict[str, Any]:
    sd = Path(state_dir) if state_dir else Path(os.getcwd()) / ".cm_state"
    if ipc_caller is not None:
        payload = {
            "requestId": request_id,
            "hwnd": str(hwnd) if hwnd is not None else "",
            "pid": int(pid or 0),
            "exePath": exe_path if exe_path else exe,
            "decision": decision,
            "scope": scope,
            "grantedBy": granted_by,
        }
        ipc_res = _call_ipc_command(ipc_caller, sd, "app_consent_decide", payload)
        if ipc_res is not None:
            return ipc_res

    decision_norm = str(decision or "").strip().lower()
    if decision_norm not in {"allow", "deny"}:
        return {
            "ok": False,
            "status": "INVALID_CONSENT_DECISION",
            "detail": f"decision must be 'allow' or 'deny' (got '{decision}').",
        }
    scope_norm = str(scope or "").strip().lower()
    if scope_norm not in {"session", "persistent"}:
        return {
            "ok": False,
            "status": "INVALID_CONSENT_SCOPE",
            "detail": f"scope must be 'session' or 'persistent' (got '{scope}').",
        }

    with _state_lock(sd):
        ok, _st, detail, store, exists = _load_verified_store(sd)
        if exists and not ok:
            return {"ok": False, "status": "APP_CONSENT_TAMPERED", "detail": detail}
        if store is None:
            store = {"version": 1, "updatedAtMs": 0, "grants": [], "pending": [], "hmac": None}

        profile = load_policy_profile(sd) or {}
        app_rules = profile.get("appRules") if isinstance(profile.get("appRules"), dict) else {}
        allow_persistent = app_rules.get("allowPersistentApproval", True) is not False
        allow_unsigned_persistent = app_rules.get("allowUnsignedPersistent", False) is True
        require_interactive = app_rules.get("requireInteractiveConsent", False) is True

        granted_by_norm = str(granted_by or "").strip().lower() or "interactive"
        if granted_by_norm == "mcp_approved" and require_interactive:
            return {
                "ok": False,
                "status": "INTERACTIVE_CONSENT_REQUIRED",
                "detail": "MCP approval is disabled by requireInteractiveConsent=true; approve this app in the Control Center or System Tray.",
            }

        grants: List[Dict[str, Any]] = list(store.get("grants") or [])
        pending: List[Dict[str, Any]] = list(store.get("pending") or [])

        pending_match: Optional[Dict[str, Any]] = None
        req_id_clean = str(request_id).strip() if request_id is not None else ""
        if req_id_clean:
            for p in pending:
                if isinstance(p, dict) and str(p.get("requestId") or "").strip().lower() == req_id_clean.lower():
                    pending_match = p
                    break

        identity_pid = 0
        identity_create = 0
        stored_identity: Dict[str, Any]

        if pending_match is not None:
            stored_identity = _normalize_identity_dto(pending_match.get("identity"))
            pending_pid = _to_int(pending_match.get("pid"))
            if pending_pid > 0:
                basics = _query_process_basics(pending_pid)
                if basics is not None:
                    live_identity = _identity_from_exe_path(basics.get("exePath") or "")
                    if not _pending_live_matches(live_identity, stored_identity):
                        return {
                            "ok": False,
                            "status": "APP_IDENTITY_CHANGED",
                            "detail": f"Pending request '{pending_match.get('requestId')}' PID {pending_pid} no longer matches the original app identity.",
                        }
                    identity_pid = pending_pid
                    identity_create = _to_int(basics.get("createTimeTicks"))
        elif req_id_clean and not hwnd and int(pid or 0) <= 0 and not exe_path and not exe:
            return {
                "ok": False,
                "status": "PENDING_CONSENT_NOT_FOUND",
                "detail": f"Pending consent request '{request_id}' was not found.",
            }
        else:
            resolved: Optional[Dict[str, Any]] = None
            target_pid = int(pid or 0)
            if hwnd:
                hpid = _pid_from_hwnd(hwnd)
                if hpid > 0:
                    target_pid = hpid
            if target_pid > 0:
                basics = _query_process_basics(target_pid)
                if basics is not None:
                    resolved = _identity_from_exe_path(basics.get("exePath") or "")
                    identity_pid = target_pid
                    identity_create = _to_int(basics.get("createTimeTicks"))
            raw_exe = exe_path if exe_path else exe
            if resolved is None and raw_exe:
                disk = _resolve_exe_path_on_disk(raw_exe) or str(raw_exe)
                resolved = _identity_from_exe_path(disk)
                identity_pid = 0
                identity_create = 0
            if resolved is None:
                return {
                    "ok": False,
                    "status": "APP_IDENTITY_UNAVAILABLE",
                    "detail": "Unable to resolve app identity from pending request, hwnd, pid, or exePath.",
                }
            stored_identity = _normalize_identity_dto(resolved)

        if scope_norm == "persistent" and decision_norm == "allow":
            if not allow_persistent:
                return {
                    "ok": False,
                    "status": "PERSISTENT_APPROVAL_DISABLED",
                    "detail": "Persistent app approval is disabled by allowPersistentApproval=false.",
                }
            signed = stored_identity.get("signed") is True
            has_aumid = bool(str(stored_identity.get("aumid") or "").strip())
            if not signed and not has_aumid and not allow_unsigned_persistent:
                return {
                    "ok": False,
                    "status": "UNSIGNED_PERSISTENT_DENIED",
                    "detail": "Persistent approval for unsigned apps without AUMID is disabled by allowUnsignedPersistent=false.",
                }

        grants = [
            g
            for g in grants
            if not (
                isinstance(g, dict)
                and str(g.get("scope") or "").strip().lower() == scope_norm
                and _identity_matches(stored_identity, g.get("identity"))
            )
        ]
        grant = {
            "grantId": "g_" + secrets.token_hex(8),
            "scope": scope_norm,
            "decision": decision_norm,
            "identity": stored_identity,
            "boundPid": identity_pid if identity_pid > 0 else 0,
            "boundCreateTimeTicks": identity_create if identity_pid > 0 else 0,
            "grantedBy": granted_by_norm,
            "createdAtUtc": _now_iso_utc(),
        }
        grants.append(grant)

        kept_pending: List[Dict[str, Any]] = []
        for p in pending:
            if not isinstance(p, dict):
                continue
            if req_id_clean and str(p.get("requestId") or "").strip().lower() == req_id_clean.lower():
                continue
            if _identity_matches(stored_identity, p.get("identity")):
                continue
            kept_pending.append(p)

        store["grants"] = grants
        store["pending"] = kept_pending
        _save_signed_store(sd, store)

        display = stored_identity.get("displayName") or stored_identity.get("processName") or "app"
        return {
            "ok": True,
            "status": "CONSENT_RECORDED",
            "detail": f"{decision_norm} ({scope_norm}) recorded for '{display}' by {granted_by_norm}.",
            "grant": grant,
        }


def _grant_matches_revoke_filter(
    grant: Any,
    grant_id: str,
    normalized_exe: str,
    aumid: str,
    publisher: str,
    all_session: bool,
) -> bool:
    if not isinstance(grant, dict):
        return False
    if all_session and str(grant.get("scope") or "").strip().lower() != "session":
        return False
    if grant_id and str(grant.get("grantId") or "").strip().lower() != grant_id.lower():
        return False
    ident = _identity_dict(grant.get("identity"))
    if normalized_exe:
        g_norm = str(ident.get("normalizedExePath") or "")
        g_exe_norm = normalize_exe_path(ident.get("exePath"))
        if g_norm.lower() != normalized_exe.lower() and g_exe_norm.lower() != normalized_exe.lower():
            return False
    if aumid and str(ident.get("aumid") or "").strip().lower() != aumid.lower():
        return False
    if publisher and str(ident.get("publisher") or "").strip().lower() != publisher.lower():
        return False
    return True


def _pending_matches_revoke_filter(
    pending_item: Any,
    normalized_exe: str,
    aumid: str,
    publisher: str,
) -> bool:
    if not isinstance(pending_item, dict):
        return False
    ident = _identity_dict(pending_item.get("identity"))
    if normalized_exe:
        p_norm = str(ident.get("normalizedExePath") or "")
        p_exe_norm = normalize_exe_path(ident.get("exePath"))
        if p_norm.lower() != normalized_exe.lower() and p_exe_norm.lower() != normalized_exe.lower():
            return False
    if aumid and str(ident.get("aumid") or "").strip().lower() != aumid.lower():
        return False
    if publisher and str(ident.get("publisher") or "").strip().lower() != publisher.lower():
        return False
    return True


def revoke_consent(
    state_dir: Any,
    grant_id: Optional[str] = None,
    exe: Optional[str] = None,
    aumid: Optional[str] = None,
    publisher: Optional[str] = None,
    all_session: bool = False,
    clear_pending: bool = False,
    ipc_caller: Any = None,
) -> Dict[str, Any]:
    sd = Path(state_dir) if state_dir else Path(os.getcwd()) / ".cm_state"
    if ipc_caller is not None:
        payload = {
            "grantId": grant_id,
            "exe": exe,
            "aumid": aumid,
            "publisher": publisher,
            "allSession": bool(all_session),
            "clearPending": bool(clear_pending),
        }
        ipc_res = _call_ipc_command(ipc_caller, sd, "app_consent_revoke", payload)
        if ipc_res is not None:
            return ipc_res

    grant_id_norm = str(grant_id or "").strip()
    normalized_exe = normalize_exe_path(exe)
    aumid_norm = str(aumid or "").strip()
    publisher_norm = str(publisher or "").strip()

    with _state_lock(sd):
        if not _store_path(sd).exists():
            return {
                "ok": True,
                "status": "REVOKED",
                "detail": "No app_consent.json store present.",
                "removedCount": 0,
                "remainingCount": 0,
            }
        ok, status, detail, store, _exists = _load_verified_store(sd)
        if not ok:
            return {
                "ok": False,
                "status": status,
                "detail": detail,
                "removedCount": 0,
                "remainingCount": 0,
            }
        current = store if isinstance(store, dict) else {
            "version": 1,
            "updatedAtMs": 0,
            "grants": [],
            "pending": [],
            "hmac": None,
        }
        grants = [g for g in (current.get("grants") or []) if isinstance(g, dict)]
        pending_items = [p for p in (current.get("pending") or []) if isinstance(p, dict)]

        has_grant_filter = bool(
            grant_id_norm or normalized_exe or aumid_norm or publisher_norm or all_session
        )
        removed = 0
        if has_grant_filter:
            kept: List[Dict[str, Any]] = []
            for g in grants:
                if _grant_matches_revoke_filter(
                    g, grant_id_norm, normalized_exe, aumid_norm, publisher_norm, bool(all_session)
                ):
                    removed += 1
                else:
                    kept.append(g)
            grants = kept

        if clear_pending:
            has_pending_identity_filter = bool(normalized_exe or aumid_norm or publisher_norm)
            if has_pending_identity_filter:
                pending_items = [
                    p
                    for p in pending_items
                    if not _pending_matches_revoke_filter(p, normalized_exe, aumid_norm, publisher_norm)
                ]
            else:
                pending_items = []

        current["grants"] = grants
        current["pending"] = pending_items
        _save_signed_store(sd, current)

        return {
            "ok": True,
            "status": "REVOKED",
            "detail": f"Removed {removed} app consent grant(s); {len(grants)} remaining.",
            "removedCount": removed,
            "remainingCount": len(grants),
        }
