"""Production Windows DesktopBackend delegating to CmEngine, CmGuard, Chrome MV3, SkillCompiler & PiP."""

from __future__ import annotations

import argparse
from contextlib import redirect_stdout, suppress
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import webbrowser
from functools import wraps
from typing import Any, Callable, Dict, Optional, Tuple

from cm_mcp import lifecycle
from cm_mcp.logging_utils import get_logger, log_exception
from cm_mcp.paths import ROOT_DIR, ensure_sys_paths, get_env

logger = get_logger(__name__)

ensure_sys_paths()

from cm_mcp._cli import cm  # noqa: E402
from cm_mcp._cli.audit_worm import WormAuditLog  # noqa: E402
from cm_mcp._daemon.pip_isolation import pip_command  # noqa: E402
from cm_mcp._daemon.skill_compiler import (  # noqa: E402
    SkillCompilationError,
    SkillStore,
    SkillTamperedError,
    TraceRecorder,
    compile_skill_from_traces,
    export_skill_pack,
    mine_compilable_skills,
    run_compiled_skill,
    validate_skill_id,
)
from cm_mcp._daemon.tier1_browser.human_takeover import clear_paused_for_human, get_paused_for_human  # noqa: E402
from cm_mcp._daemon.tier2_vision import get_grounding_status_public, resolve_word_span_drag  # noqa: E402
from cm_mcp._cli import app_consent  # noqa: E402
from cm_mcp._cli.policy_profile import load_policy_profile, write_local_policy_profile  # noqa: E402
from cm_mcp._cli.token_telemetry import (  # noqa: E402
    compact_summary,
    render_dashboard_html,
    reset_metrics,
    summarize_metrics,
)


_BACKEND_IO_LOCK = threading.RLock()


def _serialized_io(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def _wrapper(*args: Any, **kwargs: Any) -> Any:
        with _BACKEND_IO_LOCK:
            return fn(*args, **kwargs)
    return _wrapper


def _run_captured(fn: Callable[..., int], ns: argparse.Namespace) -> Dict[str, Any]:
    buf = io.StringIO()
    with _BACKEND_IO_LOCK:
        with redirect_stdout(buf):
            rc = fn(ns)
    out = buf.getvalue().strip()
    if out.startswith("<untrusted_ui"):
        return {"ok": rc == 0, "text": out}
    try:
        parsed = json.loads(out)
        if isinstance(parsed, dict):
            if "ok" not in parsed:
                parsed["ok"] = (rc == 0)
            return parsed
        return {"ok": rc == 0, "data": parsed}
    except Exception:
        return {"ok": rc == 0, "text": out}


_ACTION_HINTS: Dict[str, str] = {
    "REF_NOT_FOUND": "Ref not found in latest snapshot. Call cm_state to refresh element refs before retrying.",
    "NO_SNAPSHOT": "No cached UI snapshot yet. Call cm_state(app=...) or cm_launch(...) first to obtain element refs.",
    "TOCTOU_WINDOW_SWAPPED": "Target window or focus changed before execution. Call cm_state to inspect the current foreground window.",
    "TOCTOU_FOCUS_CHANGED": "Target window or focus changed before execution. Call cm_state to inspect the current foreground window.",
    "NEEDS_FOREGROUND": "Action requires foreground input; retry with background_only=false or use a UIA pattern (invoke/set_value/select/toggle).",
    "NO_EFFECT": "Action completed with no observable UI change. Verify the element ref/state via cm_state or escalate to cm_crop / cm_key.",
    "INVALID_BATCH": "cm_batch accepts 1..5 valid action step objects (ref/action, key/mode, type:'mouse', wait_for, or wait_for_idle).",
    "UIPI_DENIED": "Target window runs at higher integrity (Admin). Ask the user before calling cm_control(action='elevate', approved=true).",
    "LAYOUT_STALE": "Target window moved, resized, or closed since the last visual snapshot/crop. Call cm_state or cm_crop before using cm_mouse.",
    "INVALID_SCROLL_DIRECTION": "Valid scroll directions: down, up, left, right, page_down, page_up, page_left, page_right.",
    "PHRASE_NOT_FOUND": "OCR could not locate the start/end phrase. Refresh with cm_state(vision=true, som=true) or cm_crop and verify exact visible text before retrying.",
}

_IMPLICIT_MOUSE_ACTIONS = frozenset({
    "move", "hover", "click", "left_click", "right_click",
    "double_click", "middle_click", "drag", "scroll",
})

_LOOP_BREAKER_HINT = (
    "Repeated identical action with no UI state change. Switch tier (try cm_crop/OCR, "
    "cm_key hotkey, or cm_state(diff=False)) or verify whether the task precondition is infeasible."
)

_LOOP_NON_RECOVERABLE_STATUSES = {"HALTED_L2_CONFIRM_REQUIRED", "CONSENT_REQUIRED", "DRY_RUN"}


def attach_action_hint(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Return payload with an additive self-correction 'hint' for recoverable statuses."""
    if not isinstance(payload, dict):
        return payload
    if "hint" in payload:
        return payload
    hint = _ACTION_HINTS.get(str(payload.get("status") or ""))
    if not hint:
        return payload
    out = dict(payload)
    out["hint"] = hint
    return out


def _parse_hwnd_value(hwnd_hex: Any) -> int:
    raw = str(hwnd_hex or "").strip()
    if not raw or raw.lower().startswith("tab:"):
        return 0
    try:
        if raw.lower().startswith("0x"):
            return int(raw, 16)
        return int(raw, 16) if any(c in "abcdefABCDEF" for c in raw) else int(raw)
    except Exception:
        return 0


def _get_window_rect(hwnd_hex: str) -> Optional[Tuple[int, int, int, int]]:
    """Return (left, top, right, bottom) for a live window HWND, or None if gone/unreadable."""
    try:
        import ctypes
        from ctypes import wintypes

        hwnd_val = _parse_hwnd_value(hwnd_hex)
        if hwnd_val <= 0:
            return None
        user32 = ctypes.windll.user32
        if not user32.IsWindow(ctypes.c_void_p(hwnd_val)):
            return None
        rect = wintypes.RECT()
        if not user32.GetWindowRect(ctypes.c_void_p(hwnd_val), ctypes.byref(rect)):
            return None
        return (int(rect.left), int(rect.top), int(rect.right), int(rect.bottom))
    except Exception:
        return None


def _rect_from_snapshot_bounds(bounds: Any) -> Optional[Tuple[int, int, int, int]]:
    if not isinstance(bounds, dict):
        return None
    try:
        x = int(bounds.get("x", 0))
        y = int(bounds.get("y", 0))
        w = int(bounds.get("w", 0))
        h = int(bounds.get("h", 0))
        if w <= 0 or h <= 0:
            return None
        return (x, y, x + w, y + h)
    except Exception:
        return None


def _apply_payload_updates(
    payload: Any,
    updater: Callable[[Dict[str, Any]], Dict[str, Any]],
) -> Any:
    """Apply an additive dict updater to either a dict payload or JSON+snapshot string."""
    if isinstance(payload, dict):
        return updater(payload)
    if isinstance(payload, str):
        head, sep, tail = payload.partition("\n")
        if not head.lstrip().startswith("{"):
            return payload
        try:
            parsed = json.loads(head)
        except Exception:
            return payload
        if not isinstance(parsed, dict):
            return payload
        updated = updater(parsed)
        if updated is parsed:
            return payload
        return json.dumps(updated, ensure_ascii=False) + (sep + tail if sep else "")
    return payload


class WindowsDesktopBackend:
    """Default Windows Local-First Hybrid Computer Use backend."""

    def __init__(
        self,
        root_dir: Path = ROOT_DIR,
        ensure_ready_fn: Optional[Callable[[bool], Tuple[Path, Optional[Dict[str, Any]]]]] = None,
    ) -> None:
        self.root_dir = root_dir
        self._custom_ensure_ready = ensure_ready_fn
        self._last_visual_layout: Optional[Dict[str, Any]] = None
        self._loop_tracker: Dict[str, Any] = {"sig": None, "count": 0}

    def ensure_ready(self, auto_start: bool = True) -> Tuple[Path, Optional[Dict[str, Any]]]:
        if self._custom_ensure_ready is not None:
            return self._custom_ensure_ready(auto_start)
        base_state = cm.get_state_dir()
        eff_state = lifecycle.resolve_active_state_dir(base_state, self.root_dir)
        os.environ["CM_STATE_DIR"] = str(eff_state)
        if not auto_start:
            return eff_state, None
        boot = lifecycle.ensure_desktop_daemon(eff_state, self.root_dir)
        if not boot.get("ok"):
            return eff_state, boot
        resolved = Path(boot.get("stateDir") or str(eff_state))
        os.environ["CM_STATE_DIR"] = str(resolved)
        return resolved, None

    @staticmethod
    def _touch_status_overlay(state_dir: Optional[Path], tool_name: str, ttl_ms: int = 2400) -> None:
        if state_dir is None or get_env("CM_DISABLE_STATUS_OVERLAY", "CU_DISABLE_AURA") == "1":
            return
        try:
            sd = Path(state_dir)
            sd.mkdir(parents=True, exist_ok=True)
            payload = {
                "active": True,
                "state": "active",
                "tool": tool_name,
                "expiresAtMs": int(time.time() * 1000) + max(400, int(ttl_ms)),
                "pid": os.getpid(),
            }
            target = sd / "status_overlay.json"
            tmp = sd / f".status_overlay.{os.getpid()}.tmp"
            tmp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
            os.replace(tmp, target)
        except (OSError, ValueError, TypeError) as exc:
            log_exception(logger, "Failed to write status overlay heartbeat", exc)

    @staticmethod
    def _get_foreground_hwnd_hex() -> Optional[str]:
        try:
            import ctypes
            hwnd_val = int(ctypes.windll.user32.GetForegroundWindow())
            return f"0x{hwnd_val:08X}" if hwnd_val else None
        except Exception:
            return None

    @staticmethod
    def _list_window_hwnds(state_dir: Path) -> set[str]:
        try:
            ipc = cm._try_ipc(state_dir, "list-windows", {})
            if ipc and ipc.get("ok") and ipc.get("resultJson"):
                wins = json.loads(ipc["resultJson"])
                if isinstance(wins, list):
                    return {
                        str(w.get("hwnd") or "").strip().lower()
                        for w in wins
                        if w.get("hwnd")
                    }
        except (OSError, ValueError, TypeError, KeyError) as exc:
            log_exception(logger, "Failed to enumerate window handles via engine IPC", exc)
        return set()

    @staticmethod
    def _load_latest_snapshot(state_dir: Path) -> Optional[Dict[str, Any]]:
        try:
            latest = state_dir / "snapshots" / "latest.json"
            if not latest.exists():
                return None
            data = json.loads(latest.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict) and cm._verify_snapshot_integrity(state_dir, data):
                return data
        except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            log_exception(logger, "Failed to load latest snapshot; treating as unavailable", exc)
        return None

    def _resolve_ocr_word_span(
        self,
        state_dir: Path,
        start_phrase: str,
        end_phrase: str,
        hwnd: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Resolve OCR word-span drag coordinates for the target window (mockable)."""
        snap = self._load_latest_snapshot(state_dir)
        target_hwnd = str(hwnd or ((snap or {}).get("window") or {}).get("hwnd") or "").strip()
        ocr_boxes: Any = []
        if target_hwnd and not target_hwnd.lower().startswith("tab:"):
            try:
                payload = {
                    "hwnd": target_hwnd,
                    "outPath": None,
                    "detectBoxes": False,
                    "includeOcr": True,
                    "includeOcrWords": True,
                    "redactL3Pixels": True,
                    "stateDir": str(state_dir),
                }
                ipc = cm._try_ipc(state_dir, "vision_scan", payload, timeout_s=10.0)
                cap_res: Optional[Dict[str, Any]] = None
                if ipc and ipc.get("resultJson") and ipc["resultJson"] != "{}":
                    parsed = json.loads(ipc["resultJson"])
                    if isinstance(parsed, dict):
                        cap_res = parsed
                if not (isinstance(cap_res, dict) and cap_res.get("ok")):
                    cap_res = cm._run_engine(
                        ["capture", "--hwnd", target_hwnd, "--include-ocr", "--include-ocr-words", "--no-boxes", "--state-dir", str(state_dir)]
                    )
                if isinstance(cap_res, dict) and cap_res.get("ok"):
                    raw_words = cap_res.get("ocrWords")
                    raw_phrases = cap_res.get("ocrPhrases")
                    if isinstance(raw_words, list) and raw_words:
                        ocr_boxes = raw_words
                    elif isinstance(raw_phrases, list) and raw_phrases:
                        ocr_boxes = raw_phrases
            except Exception:
                ocr_boxes = []
        if not ocr_boxes and isinstance(snap, dict):
            # Fallback: cached vision snapshot elements already carry screen-space bounds.
            ocr_boxes = [
                {"text": str(el.get("name") or ""), "bounds": el.get("bounds")}
                for el in (snap.get("elements") or [])
                if isinstance(el, dict)
                and str(el.get("source") or "") == "vision"
                and el.get("bounds")
                and str(el.get("name") or "").strip()
            ]
        try:
            return resolve_word_span_drag(ocr_boxes, start_phrase, end_phrase)
        except Exception as exc:
            return {"ok": False, "status": "PHRASE_NOT_FOUND", "detail": f"OCR word-span resolution failed: {exc}"}

    def _record_visual_layout(
        self,
        state_dir: Optional[Path],
        hwnd_hint: Optional[str] = None,
        result: Optional[Dict[str, Any]] = None,
    ) -> None:
        hwnd = str(hwnd_hint or (result or {}).get("hwnd") or "").strip()
        win_bounds: Any = None
        snap = self._load_latest_snapshot(state_dir) if state_dir is not None else None
        if isinstance(snap, dict):
            win = snap.get("window") if isinstance(snap.get("window"), dict) else {}
            if not hwnd:
                hwnd = str(win.get("hwnd") or "").strip()
            win_bounds = win.get("bounds")
        if not hwnd or hwnd.lower().startswith("tab:"):
            return
        rect = _get_window_rect(hwnd)
        if rect is None:
            rect = _rect_from_snapshot_bounds(win_bounds)
        if rect is None:
            return
        self._last_visual_layout = {"hwnd": hwnd, "rect": tuple(rect), "dirty": False}

    def _refresh_layout_after_state(self, state_dir: Optional[Path]) -> None:
        layout = self._last_visual_layout
        if not isinstance(layout, dict):
            return
        snap = self._load_latest_snapshot(state_dir) if state_dir is not None else None
        win = (snap.get("window") if isinstance(snap, dict) else None) or {}
        snap_hwnd = str(win.get("hwnd") or "").strip()
        layout_hwnd = str(layout.get("hwnd") or "").strip()
        if snap_hwnd and snap_hwnd.lower() == layout_hwnd.lower():
            rect = _get_window_rect(layout_hwnd)
            if rect is None:
                rect = _rect_from_snapshot_bounds(win.get("bounds"))
            if rect is not None:
                layout["rect"] = tuple(rect)
        layout["dirty"] = False

    def _mark_visual_layout_dirty(self) -> None:
        if isinstance(self._last_visual_layout, dict):
            self._last_visual_layout["dirty"] = True

    def _update_loop_breaker(
        self,
        tool: str,
        target_key: str,
        action: str,
        payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            return payload
        post_hash = str(payload.get("postHash") or "")
        status = str(payload.get("status") or "")
        effect = str(payload.get("effect") or "")
        if effect in ("confirmed", "changed") or status == "CHANGED":
            self._loop_tracker = {"sig": None, "count": 0}
            return payload
        if status == "NO_EFFECT" or (
            not payload.get("ok") and status not in _LOOP_NON_RECOVERABLE_STATUSES
        ):
            sig = (tool, str(target_key), str(action), post_hash)
            if sig == self._loop_tracker.get("sig"):
                self._loop_tracker["count"] = int(self._loop_tracker.get("count") or 0) + 1
            else:
                self._loop_tracker = {"sig": sig, "count": 1}
            count = int(self._loop_tracker.get("count") or 0)
            if count >= 2:
                out = dict(payload)
                out["loopWarning"] = True
                out["loopRepeatCount"] = count
                out["hint"] = _LOOP_BREAKER_HINT
                return out
        return payload

    @staticmethod
    def _resolve_launched_window(
        state_dir: Path,
        pid: int,
        target: str,
        wait_ms: int,
        before_hwnds: Optional[set[str]] = None,
    ) -> Tuple[Optional[str], Optional[str]]:
        """Poll briefly for a newly launched window.

        Priority:
          1. Exact PID match
          2. Newly appeared HWND (not in before_hwnds) matching app/alias
          3. (After poll deadline) Current foreground HWND if matching app/alias
          4. (After poll deadline) Fallback to existing window matching app/alias
        """
        t_clean = target.strip().strip('"\'')
        is_uri = t_clean.lower().startswith(("http://", "https://", "ms-settings:"))
        stem = "" if is_uri else Path(t_clean).stem.lower()
        match_terms = cm.app_match_terms(t_clean)
        before_set = {h.strip().lower() for h in (before_hwnds or set()) if h}

        total_s = max(0.0, min(float(wait_ms or 600), 3000.0)) / 1000.0
        deadline = time.time() + total_s
        last_fg_match: Optional[str] = None
        last_existing_match: Optional[str] = None

        while True:
            try:
                ipc = cm._try_ipc(state_dir, "list-windows", {})
                if ipc and ipc.get("ok") and ipc.get("resultJson"):
                    wins = json.loads(ipc["resultJson"])
                    if isinstance(wins, list):
                        if pid > 0:
                            for w in wins:
                                if int(w.get("pid") or 0) == pid and w.get("hwnd"):
                                    return str(w["hwnd"]), None
                        if match_terms:
                            fg_hex = (WindowsDesktopBackend._get_foreground_hwnd_hex() or "").strip().lower()
                            last_fg_match = None
                            last_existing_match = None
                            for w in wins:
                                raw_hwnd = str(w.get("hwnd") or "").strip()
                                if not raw_hwnd:
                                    continue
                                if not cm.window_matches_app(w, t_clean):
                                    continue
                                norm_hwnd = raw_hwnd.lower()
                                if norm_hwnd not in before_set:
                                    return raw_hwnd, None
                                if fg_hex and norm_hwnd == fg_hex:
                                    last_fg_match = raw_hwnd
                                if last_existing_match is None:
                                    last_existing_match = raw_hwnd
            except (OSError, ValueError, TypeError, KeyError) as exc:
                log_exception(logger, "Window discovery poll failed while resolving launched window", exc)
            if time.time() >= deadline:
                break
            time.sleep(0.15)

        if last_fg_match:
            return last_fg_match, None
        if last_existing_match:
            return last_existing_match, None
        if stem:
            return None, stem
        return WindowsDesktopBackend._get_foreground_hwnd_hex(), None

    @staticmethod
    def _attach_post_state(
        res: Any,
        state_dir: Path,
        return_state: bool = True,
        state_diff: bool = False,
        hwnd: Optional[str] = None,
        app: Optional[str] = None,
        wait_ms: int = 0,
        browser_tab_id: Optional[int] = None,
        use_latest_if_missing: bool = True,
        scope: str = "content",
        interactive_only: bool = False,
        max_inline: int = 50,
        post_snapshot: Optional[Dict[str, Any]] = None,
        prev_snapshot: Optional[Dict[str, Any]] = None,
    ) -> Any:
        if (
            isinstance(res, dict)
            and not res.get("ok")
            and isinstance(post_snapshot, dict)
            and post_snapshot.get("window")
        ):
            # The engine produced a post snapshot but the action failed; persist
            # it once (the caller deferred saving while awaiting this attach).
            try:
                win = post_snapshot.get("window") or {}
                is_browser_snap = str(win.get("source") or "") == "browser"
                cm.finalize_post_action_snapshot(
                    state_dir,
                    post_snapshot,
                    prev_snapshot=prev_snapshot,
                    diff_only=state_diff,
                    max_inline=max_inline,
                    interactive_only=interactive_only,
                    auto_interactive_threshold=0 if is_browser_snap else 50,
                    apply_pip_validation=not is_browser_snap,
                    apply_blindspot=not is_browser_snap,
                )
            except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
                log_exception(logger, "Failed to attach/persist post-action snapshot", exc)
        if not return_state or not isinstance(res, dict) or not res.get("ok"):
            return res
        delay_ms = max(0, min(int(wait_ms or 0), 3000))
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)

        # Auto-focus foreground modal dialog (e.g. Save As) when BLOCKED_MODAL occurs.
        is_modal = str(res.get("status") or "").upper() == "BLOCKED_MODAL"
        if is_modal:
            fg_hwnd = WindowsDesktopBackend._get_foreground_hwnd_hex()
            if fg_hwnd:
                hwnd = fg_hwnd
                app = None
                scope = "window"
                interactive_only = True
                use_latest_if_missing = False

        # Reuse the engine-produced postSnapshot only when it is provably the
        # same target and no explicit wait/scope override was requested.
        use_reused = bool(
            isinstance(post_snapshot, dict)
            and isinstance(post_snapshot.get("window"), dict)
            and not is_modal
            and delay_ms == 0
            and scope == "content"
        )
        if use_reused:
            win = post_snapshot.get("window") or {}
            post_hwnd = str(win.get("hwnd") or "").strip().lower()
            if browser_tab_id is not None and post_hwnd != f"tab:{int(browser_tab_id)}".lower():
                use_reused = False
            if use_reused and hwnd:
                if post_hwnd != str(hwnd).strip().lower():
                    use_reused = False
            if use_reused and app:
                try:
                    if not cm.window_matches_app(win, app):
                        use_reused = False
                except Exception:
                    use_reused = False

        if use_reused:
            is_browser_snap = str((post_snapshot.get("window") or {}).get("source") or "") == "browser"
            snap_text = cm.finalize_post_action_snapshot(
                state_dir,
                post_snapshot,
                prev_snapshot=prev_snapshot,
                diff_only=state_diff,
                max_inline=max_inline,
                interactive_only=interactive_only,
                include_bounds=bool(res.get("visionTriggered", False)),
                auto_interactive_threshold=0 if is_browser_snap else 50,
                apply_pip_validation=not is_browser_snap,
                apply_blindspot=not is_browser_snap,
            )
            if not snap_text:
                # Preserve the previous "latest.json is always refreshed after a
                # successful action" behavior even if post-processing failed,
                # but never bypass a PiP window-fence rejection.
                allow_fallback = True
                if not is_browser_snap:
                    try:
                        win = post_snapshot.get("window") or {}
                        pip_ok, _, _ = cm.validate_pip_window_py(state_dir, win.get("hwnd"), win.get("pid"))
                        allow_fallback = bool(pip_ok)
                    except Exception:
                        allow_fallback = False
                if allow_fallback:
                    try:
                        snap_text = cm.save_snapshot_and_render(
                            state_dir,
                            post_snapshot,
                            diff_only=state_diff,
                            max_inline=max_inline,
                            interactive_only=interactive_only,
                            include_bounds=bool(res.get("visionTriggered", False)),
                            prev_snapshot=prev_snapshot,
                        )
                    except Exception:
                        snap_text = None
        else:
            snap_text = cm.capture_post_action_state(
                state_dir=state_dir,
                hwnd=hwnd,
                app=app,
                diff_only=state_diff,
                scope=scope,
                max_inline=max_inline,
                interactive_only=interactive_only,
                browser_tab_id=browser_tab_id,
                use_latest_if_missing=use_latest_if_missing,
                auto_interactive_threshold=50,
                include_bounds=bool(res.get("visionTriggered", False)),
                prev_snapshot=prev_snapshot,
            )
        if not snap_text:
            return res
        compact_res = dict(res)
        compact_res.pop("postSnapshot", None)
        return json.dumps(compact_res, ensure_ascii=False) + "\n" + snap_text

    @_serialized_io
    def status(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        auto_start = bool(args.get("auto_start", False))
        state_dir, boot_err = self.ensure_ready(auto_start)
        ping_res = lifecycle._ping_daemon(state_dir, timeout_s=0.45)
        profile = load_policy_profile(state_dir)
        kf = state_dir / "KILL_SWITCH"
        kill_info: Any = None
        if kf.exists():
            raw_k = kf.read_text(encoding="utf-8-sig").strip()
            try:
                kill_info = json.loads(raw_k)
            except Exception:
                kill_info = {"source": "legacy", "raw": raw_k}

        guard_pid_f = state_dir / "guard.pid"
        legacy_guard_pid_f = state_dir / "watchdog.pid"
        guard_pid_file = guard_pid_f if guard_pid_f.exists() else (legacy_guard_pid_f if legacy_guard_pid_f.exists() else None)
        dm_pid_f = state_dir / "daemon.pid"
        live_leases = lifecycle.list_live_client_leases(state_dir, prune_dead=True)
        apps_state = app_consent.list_apps_state(state_dir, ipc_caller=cm._try_ipc)
        app_grants = apps_state.get("grants") if isinstance(apps_state.get("grants"), list) else []
        app_pending = apps_state.get("pending") if isinstance(apps_state.get("pending"), list) else []
        out = {
            "ok": boot_err is None,
            "stateDir": str(state_dir),
            "daemonRunning": ping_res is not None,
            "daemonInfo": ping_res,
            "policyProfile": profile,
            "inputGap": profile.get("inputGap"),
            "appRules": profile.get("appRules"),
            "pendingConsentCount": len(app_pending),
            "activeAppGrantsCount": len(app_grants),
            "consentTampered": bool(apps_state.get("consentTampered", False)),
            "guardPid": int(guard_pid_file.read_text(encoding="utf-8-sig").strip()) if guard_pid_file is not None else None,
            "daemonPid": int(dm_pid_f.read_text(encoding="utf-8-sig").strip()) if dm_pid_f.exists() else None,
            "activeClients": len(live_leases),
            "clients": live_leases,
            "killSwitchActive": kf.exists(),
            "killSwitch": kill_info,
            "pausedForHuman": get_paused_for_human(state_dir),
            "groundingVlm": get_grounding_status_public(),
            "tokenSummary": compact_summary(state_dir),
        }
        if boot_err:
            out["bootstrapError"] = boot_err
        return out, not out["ok"]

    @_serialized_io
    def state(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        is_browser = bool(args.get("browser", False))
        if not is_browser:
            state_dir, boot_err = self.ensure_ready(True)
            if boot_err is not None:
                return boot_err, True
        else:
            state_dir, _ = self.ensure_ready(False)
            os.environ["CM_STATE_DIR"] = str(state_dir)

        self._touch_status_overlay(state_dir, "cm_state")
        req_max_inline = args.get("max_inline")
        ns = argparse.Namespace(
            app=args.get("app"),
            hwnd=args.get("hwnd"),
            browser=is_browser,
            tab_id=args.get("tab_id"),
            diff=bool(args.get("diff", False)),
            vision=bool(args.get("vision", False)),
            som=bool(args.get("som", False)),
            include_shell=bool(args.get("include_shell", False)),
            scope=str(args.get("scope") or "content"),
            query=args.get("query"),
            interactive_only=bool(args.get("interactive_only", False)),
            include_bounds=bool(args.get("include_bounds", False)),
            max_inline=int(req_max_inline) if req_max_inline is not None else None,
            ground=args.get("ground"),
        )
        res = _run_captured(cm.cmd_state, ns)
        if isinstance(res, dict) and res.get("ok", False):
            if bool(args.get("vision") or args.get("som")):
                self._record_visual_layout(state_dir, hwnd_hint=args.get("hwnd"))
            else:
                self._refresh_layout_after_state(state_dir)
        self._touch_status_overlay(state_dir, "cm_state")
        if "text" in res:
            return res["text"], not res.get("ok", True)
        return res, not res.get("ok", True)

    @_serialized_io
    def act(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, boot_err = self.ensure_ready(True)
        if boot_err is not None:
            return _apply_payload_updates(boot_err, attach_action_hint), True
        audit = WormAuditLog(state_dir)
        self._touch_status_overlay(state_dir, "cm_act")
        act_name = str(args.get("action") or "")
        if act_name.lower() == "value":
            act_name = "set_value"
        submit = bool(args.get("submit", False))
        background_only = bool(args.get("background_only", False))
        dry_run = bool(args.get("dry_run", False))
        if not dry_run and background_only and submit and act_name == "set_value":
            detail = "submit=true requires sending Enter to foreground window."
            return attach_action_hint({
                "ok": False,
                "status": "NEEDS_FOREGROUND",
                "detail": detail,
                "effect": "refused",
                "verifiedBy": "none",
                "escalation": {
                    "recommended": "foreground",
                    "reason": detail,
                },
            }), True
        return_state = bool(args.get("return_state", True))
        prev_snapshot = self._load_latest_snapshot(state_dir) if (return_state and not dry_run) else None
        post_holder: Dict[str, Any] = {}
        buf = io.StringIO()
        with redirect_stdout(buf):
            res = cm._execute_single_action(
                state_dir=state_dir,
                audit=audit,
                ref=str(args.get("ref") or ""),
                action=act_name,
                val=args.get("val"),
                approved=bool(args.get("approved", False)),
                require_fg=bool(args.get("require_foreground", False)),
                post_snapshot_holder=post_holder if (return_state and not dry_run) else None,
                defer_post_save=bool(return_state and not dry_run),
                background_only=background_only,
                dry_run=dry_run,
                submit=submit,
            )
        if dry_run:
            return _apply_payload_updates(res, attach_action_hint), not bool(res.get("ok", False))
        ok = bool(res.get("ok", False))
        submit_performed = False
        if ok and submit and act_name == "set_value":
            submit_performed = True
            submit_hwnd = str(args.get("hwnd") or "").strip() or self._get_foreground_hwnd_hex()
            time.sleep(0.10)
            with redirect_stdout(io.StringIO()):
                submit_res = cm._execute_key_action(
                    state_dir=state_dir,
                    audit=audit,
                    keys_or_text="Enter",
                    mode="press_key",
                    hwnd=submit_hwnd,
                    allow_activate=True,
                    approved=bool(args.get("approved", False)),
                    post_snapshot_holder=post_holder if return_state else None,
                    defer_post_save=return_state,
                )
            res = dict(res)
            res["submitEnter"] = {
                "ok": bool(submit_res.get("ok", False)),
                "status": submit_res.get("status"),
                "hwnd": submit_hwnd,
            }
            if not res.get("status") and submit_res.get("status"):
                res["status"] = submit_res.get("status")
            ok = ok and bool(submit_res.get("ok", False))
        payload = self._attach_post_state(
            res,
            state_dir=state_dir,
            return_state=return_state,
            state_diff=bool(args.get("state_diff", False)),
            # A submit Enter may open a modal dialog; the holder may then hold
            # the parent-window snapshot while the dialog is foreground.
            post_snapshot=post_holder.get("post_snapshot") if (return_state and not submit_performed) else None,
            prev_snapshot=prev_snapshot,
        )
        self._mark_visual_layout_dirty()
        payload = _apply_payload_updates(payload, attach_action_hint)
        payload = _apply_payload_updates(
            payload,
            lambda p: self._update_loop_breaker("cm_act", str(args.get("ref") or ""), act_name, p),
        )
        self._touch_status_overlay(state_dir, "cm_act")
        return payload, not ok

    @_serialized_io
    def mouse(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, boot_err = self.ensure_ready(True)
        if boot_err is not None:
            return _apply_payload_updates(boot_err, attach_action_hint), True
        audit = WormAuditLog(state_dir)
        self._touch_status_overlay(state_dir, "cm_mouse")

        layout = self._last_visual_layout
        if isinstance(layout, dict) and layout.get("dirty"):
            layout_hwnd = str(layout.get("hwnd") or "").strip()
            requested_hwnd = str(args.get("hwnd") or "").strip()
            if not requested_hwnd or requested_hwnd.lower() == layout_hwnd.lower():
                stored_rect = layout.get("rect")
                current_rect = _get_window_rect(layout_hwnd)
                stale = current_rect is None
                if (
                    not stale
                    and isinstance(stored_rect, (tuple, list))
                    and len(stored_rect) == 4
                    and len(current_rect) == 4
                ):
                    try:
                        stale = max(
                            abs(int(a) - int(b)) for a, b in zip(current_rect, stored_rect, strict=True)
                        ) > 12
                    except (TypeError, ValueError) as exc:
                        log_exception(logger, "Failed to compare cached and current window rects", exc)
                        stale = False
                if stale:
                    payload = {
                        "ok": False,
                        "status": "LAYOUT_STALE",
                        "effect": "refused",
                        "verifiedBy": "none",
                        "escalation": {
                            "recommended": "vision",
                            "reason": "Target window geometry changed after intervening UIA action; re-capture before clicking.",
                        },
                        "detail": "Target window closed or moved/resized > 12px since last visual snapshot/crop.",
                        "hint": "Target window moved, resized, or closed since the last visual snapshot/crop. Call cm_state or cm_crop before using cm_mouse.",
                    }
                    self._touch_status_overlay(state_dir, "cm_mouse")
                    return payload, True
                layout["dirty"] = False

        mouse_action = str(args.get("action") or "click")
        start_phrase = str(args.get("start_phrase") or "")
        end_phrase = str(args.get("end_phrase") or "")
        is_phrase_drag = (
            mouse_action.strip().lower() == "drag"
            and bool(start_phrase.strip())
            and bool(end_phrase.strip())
        )
        if is_phrase_drag:
            mouse_x = mouse_y = mouse_end_x = mouse_end_y = 0
        else:
            raw_x = args.get("x")
            raw_y = args.get("y")
            raw_end_x = args.get("end_x", 0)
            raw_end_y = args.get("end_y", 0)
            try:
                if (
                    raw_x is None
                    or raw_y is None
                    or isinstance(raw_x, bool)
                    or isinstance(raw_y, bool)
                    or isinstance(raw_end_x, bool)
                    or isinstance(raw_end_y, bool)
                ):
                    raise ValueError("coordinates must be integers, not booleans or null")
                mouse_x = int(raw_x)
                mouse_y = int(raw_y)
                mouse_end_x = 0 if raw_end_x is None else int(raw_end_x)
                mouse_end_y = 0 if raw_end_y is None else int(raw_end_y)
            except (TypeError, ValueError) as exc:
                payload = attach_action_hint(
                    {
                        "ok": False,
                        "status": "INVALID_ARGS",
                        "effect": "refused",
                        "verifiedBy": "none",
                        "detail": f"cm_mouse requires integer x and y coordinates: {exc}",
                    }
                )
                self._touch_status_overlay(state_dir, "cm_mouse")
                return payload, True
        if is_phrase_drag:
            span = self._resolve_ocr_word_span(
                state_dir,
                start_phrase,
                end_phrase,
                hwnd=args.get("hwnd"),
            )
            if not isinstance(span, dict) or not span.get("ok"):
                detail = (
                    str(span.get("detail") or "Phrase not found in OCR.")
                    if isinstance(span, dict)
                    else "Phrase not found in OCR."
                )
                payload = attach_action_hint(
                    {
                        "ok": False,
                        "status": "PHRASE_NOT_FOUND",
                        "effect": "refused",
                        "verifiedBy": "none",
                        "escalation": {"recommended": "vision", "reason": detail},
                        "detail": detail,
                    }
                )
                self._touch_status_overlay(state_dir, "cm_mouse")
                return payload, True
            try:
                mouse_x = int(span["start"]["x"])
                mouse_y = int(span["start"]["y"])
                mouse_end_x = int(span["end"]["x"])
                mouse_end_y = int(span["end"]["y"])
            except (KeyError, TypeError, ValueError) as exc:
                detail = f"Invalid OCR word-span result: {exc}"
                payload = attach_action_hint(
                    {
                        "ok": False,
                        "status": "PHRASE_NOT_FOUND",
                        "effect": "refused",
                        "verifiedBy": "none",
                        "escalation": {"recommended": "vision", "reason": detail},
                        "detail": detail,
                    }
                )
                self._touch_status_overlay(state_dir, "cm_mouse")
                return payload, True

        return_state = bool(args.get("return_state", True))
        prev_snapshot = self._load_latest_snapshot(state_dir) if return_state else None
        buf = io.StringIO()
        with redirect_stdout(buf):
            res = cm._execute_mouse_action(
                state_dir=state_dir,
                audit=audit,
                action=mouse_action,
                x=mouse_x,
                y=mouse_y,
                end_x=mouse_end_x,
                end_y=mouse_end_y,
                delta=int(args.get("delta", -3)),
                horizontal=bool(args.get("horizontal", False)),
                steps=int(args.get("steps", 10)),
                hwnd=args.get("hwnd"),
                require_fg=bool(args.get("require_foreground", False)),
                approved=bool(args.get("approved", False)),
            )
        ok = bool(res.get("ok", False))
        payload = self._attach_post_state(
            res,
            state_dir=state_dir,
            return_state=return_state,
            state_diff=bool(args.get("state_diff", False)),
            hwnd=args.get("hwnd"),
            prev_snapshot=prev_snapshot,
        )
        if not bool(args.get("dry_run", False)):
            payload = _apply_payload_updates(payload, attach_action_hint)
            mouse_action = str(args.get("action") or "click")
            target_key = str(args.get("hwnd") or f"{args.get('x', 0)},{args.get('y', 0)}")
            payload = _apply_payload_updates(
                payload,
                lambda p: self._update_loop_breaker("cm_mouse", target_key, mouse_action, p),
            )
        self._touch_status_overlay(state_dir, "cm_mouse")
        return payload, not ok

    @_serialized_io
    def key(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        is_browser = bool(args.get("browser", False))
        if bool(args.get("background_only", False)) and not is_browser:
            return attach_action_hint(
                {
                    "ok": False,
                    "status": "NEEDS_FOREGROUND",
                    "effect": "refused",
                    "verifiedBy": "none",
                    "escalation": {
                        "recommended": "foreground",
                        "reason": "Desktop keyboard input requires foreground focus.",
                    },
                    "detail": "cm_key with background_only=true refused for desktop window (only Chrome CDP background tabs support background key input).",
                }
            ), True
        if not is_browser:
            state_dir, boot_err = self.ensure_ready(True)
            if boot_err is not None:
                return _apply_payload_updates(boot_err, attach_action_hint), True
        else:
            state_dir, _ = self.ensure_ready(False)
            os.environ["CM_STATE_DIR"] = str(state_dir)

        audit = WormAuditLog(state_dir)
        self._touch_status_overlay(state_dir, "cm_key")
        return_state = bool(args.get("return_state", True))
        prev_snapshot = self._load_latest_snapshot(state_dir) if return_state else None
        post_holder: Dict[str, Any] = {}
        buf = io.StringIO()
        with redirect_stdout(buf):
            res = cm._execute_key_action(
                state_dir=state_dir,
                audit=audit,
                keys_or_text=str(args.get("keys_or_text") or ""),
                mode=str(args.get("mode") or "hotkey"),
                hwnd=args.get("hwnd"),
                app=args.get("app"),
                browser=is_browser,
                tab_id=args.get("tab_id"),
                repeat=int(args.get("repeat", 1)),
                interval_ms=int(args.get("interval_ms", 15)),
                require_fg=bool(args.get("require_foreground", False)),
                allow_activate=not bool(args.get("no_activate", False)),
                approved=bool(args.get("approved", False)),
                allow_global=bool(args.get("global_hotkey", False)),
                post_snapshot_holder=post_holder if return_state else None,
                defer_post_save=return_state,
            )
        ok = bool(res.get("ok", False))
        payload = self._attach_post_state(
            res,
            state_dir=state_dir,
            return_state=return_state,
            state_diff=bool(args.get("state_diff", False)),
            hwnd=args.get("hwnd"),
            app=args.get("app"),
            browser_tab_id=args.get("tab_id") if is_browser else None,
            post_snapshot=post_holder.get("post_snapshot") if return_state else None,
            prev_snapshot=prev_snapshot,
        )
        if not bool(args.get("dry_run", False)):
            payload = _apply_payload_updates(payload, attach_action_hint)
            key_action = f"{args.get('mode') or 'hotkey'}:{args.get('keys_or_text') or ''}"
            target_key = str(args.get("hwnd") or args.get("app") or "global")
            payload = _apply_payload_updates(
                payload,
                lambda p: self._update_loop_breaker("cm_key", target_key, key_action, p),
            )
        self._touch_status_overlay(state_dir, "cm_key")
        return payload, not ok

    @_serialized_io
    def launch(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, boot_err = self.ensure_ready(True)
        if boot_err is not None:
            return _apply_payload_updates(boot_err, attach_action_hint), True
        audit = WormAuditLog(state_dir)
        self._touch_status_overlay(state_dir, "cm_launch")
        target = str(args.get("target") or "")
        return_state = bool(args.get("return_state", True))
        prev_snapshot = self._load_latest_snapshot(state_dir) if return_state else None
        before_hwnds = self._list_window_hwnds(state_dir) if return_state else set()
        buf = io.StringIO()
        with redirect_stdout(buf):
            res = cm._execute_launch_action(
                state_dir=state_dir,
                audit=audit,
                target=target,
                args_str=args.get("args"),
                working_dir=args.get("working_dir"),
                approved=bool(args.get("approved", False)),
            )
        ok = bool(res.get("ok", False))
        wait_ms = int(args.get("wait_ms", 600) if "wait_ms" in args else 600)
        resolved_hwnd: Optional[str] = None
        resolved_app: Optional[str] = None
        if ok and return_state:
            resolved_hwnd, resolved_app = self._resolve_launched_window(
                state_dir=state_dir,
                pid=int(res.get("pid") or 0),
                target=target,
                wait_ms=wait_ms,
                before_hwnds=before_hwnds,
            )
        payload = self._attach_post_state(
            res,
            state_dir=state_dir,
            return_state=return_state,
            state_diff=bool(args.get("state_diff", False)),
            hwnd=resolved_hwnd,
            app=resolved_app,
            wait_ms=0,
            use_latest_if_missing=False,
            prev_snapshot=prev_snapshot,
        )
        if not bool(args.get("dry_run", False)):
            self._mark_visual_layout_dirty()
        payload = _apply_payload_updates(payload, attach_action_hint)
        self._touch_status_overlay(state_dir, "cm_launch")
        return payload, not ok

    @_serialized_io
    def batch(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, boot_err = self.ensure_ready(True)
        if boot_err is not None:
            return _apply_payload_updates(boot_err, attach_action_hint), True
        self._touch_status_overlay(state_dir, "cm_batch")
        actions = args.get("actions")
        if not isinstance(actions, list) or not actions:
            return attach_action_hint(
                {"ok": False, "status": "INVALID_BATCH", "detail": "'actions' must be a non-empty list."}
            ), True
        batch_background_only = bool(args.get("background_only", False))
        if batch_background_only:
            blocked_reason = ""
            for step in actions:
                if not isinstance(step, dict):
                    continue
                step_type = str(step.get("type") or "").strip().lower()
                step_action = str(step.get("action") or "").strip().lower()
                is_key_step = (
                    "key" in step
                    or step_type == "key"
                    or "keys_or_text" in step
                )
                is_mouse_step = step_type == "mouse" or (
                    "ref" not in step
                    and "x" in step
                    and "y" in step
                    and step_action in _IMPLICIT_MOUSE_ACTIONS
                )
                if is_mouse_step:
                    blocked_reason = "cm_batch with background_only=true refused: mouse steps require foreground physical input."
                    break
                if is_key_step and not bool(step.get("browser", False)):
                    blocked_reason = "cm_batch with background_only=true refused: desktop keyboard steps require foreground focus."
                    break
            if blocked_reason:
                payload = attach_action_hint(
                    {
                        "ok": False,
                        "status": "NEEDS_FOREGROUND",
                        "effect": "refused",
                        "verifiedBy": "none",
                        "escalation": {
                            "recommended": "foreground",
                            "reason": "Batch contains mouse or desktop keyboard input requiring foreground focus.",
                        },
                        "detail": blocked_reason,
                    }
                )
                self._touch_status_overlay(state_dir, "cm_batch")
                return payload, True
            actions = [
                ({**step, "background_only": True} if isinstance(step, dict) else step)
                for step in actions
            ]
        with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tf:
            tf.write(json.dumps(actions, ensure_ascii=False))
            tmp_path = Path(tf.name)
        try:
            return_state = bool(args.get("return_state", True))
            prev_snapshot = self._load_latest_snapshot(state_dir) if return_state else None
            ns = argparse.Namespace(file=str(tmp_path), approved=bool(args.get("approved", False)))
            res = _run_captured(cm.cmd_batch, ns)
            ok = bool(res.get("ok", False))
            payload = self._attach_post_state(
                res,
                state_dir=state_dir,
                return_state=return_state,
                state_diff=bool(args.get("state_diff", False)),
                prev_snapshot=prev_snapshot,
            )
            if not bool(args.get("dry_run", False)):
                self._mark_visual_layout_dirty()
                payload = _apply_payload_updates(payload, attach_action_hint)
                try:
                    batch_key = json.dumps(actions, sort_keys=True, ensure_ascii=False, default=str)
                except Exception:
                    batch_key = str(actions)
                payload = _apply_payload_updates(
                    payload,
                    lambda p: self._update_loop_breaker("cm_batch", batch_key, "batch", p),
                )
            else:
                payload = _apply_payload_updates(payload, attach_action_hint)
            self._touch_status_overlay(state_dir, "cm_batch")
            return payload, not ok
        finally:
            with suppress(OSError):
                tmp_path.unlink(missing_ok=True)

    @_serialized_io
    def crop(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, boot_err = self.ensure_ready(True)
        if boot_err is not None:
            return boot_err, True
        self._touch_status_overlay(state_dir, "cm_crop")
        ns = argparse.Namespace(
            ref=args.get("ref"),
            rect=args.get("rect"),
            pad=int(args.get("pad", 24)),
            max_dim=int(args.get("max_dim", 1024)),
            out=args.get("out"),
            hwnd=args.get("hwnd"),
            app=args.get("app"),
        )
        res = _run_captured(cm.cmd_crop, ns)
        if isinstance(res, dict) and res.get("ok"):
            self._record_visual_layout(state_dir, hwnd_hint=args.get("hwnd"), result=res)
        return res, not res.get("ok", False)

    @_serialized_io
    def skill(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        sub = str(args.get("action") or "list").strip().lower()
        if sub == "run":
            state_dir, boot_err = self.ensure_ready(True)
            if boot_err is not None:
                return boot_err, True
        else:
            state_dir, _ = self.ensure_ready(False)

        audit = WormAuditLog(state_dir)
        store = SkillStore(state_dir)

        if sub == "list":
            return {"ok": True, "skills": store.list_skills()}, False

        if sub == "show":
            sid = str(args.get("skill_id") or "")
            try:
                sk = store.load(sid, verify_hmac=True)
                return {"ok": True, "skill": sk}, False
            except (ValueError, SkillTamperedError, FileNotFoundError) as exc:
                return {"ok": False, "status": "SKILL_ERROR", "detail": str(exc)}, True

        if sub == "export":
            sid = str(args.get("skill_id") or "")
            try:
                pack = export_skill_pack(state_dir, sid)
                audit.append("L0", "cm_mcp", f"skill:{sid}", "export", "EXPORTED", {"steps": len(pack.get("steps") or [])})
                return {"ok": True, "status": "EXPORTED", "pack": pack}, False
            except (ValueError, SkillTamperedError, FileNotFoundError) as exc:
                return {"ok": False, "status": "SKILL_ERROR", "detail": str(exc)}, True

        if sub == "mine":
            return mine_compilable_skills(state_dir, min_runs=int(args.get("min_runs", 2))), False

        if sub == "compile":
            trace_ids = args.get("trace_ids")
            if isinstance(trace_ids, str):
                trace_ids = [t.strip() for t in trace_ids.split(",") if t.strip()]
            try:
                rec = TraceRecorder(state_dir)
                if trace_ids:
                    traces = rec.get_traces_by_ids(list(trace_ids), include_active=True)
                else:
                    all_tr = rec.list_traces(include_active=True)
                    traces = all_tr[-2:] if len(all_tr) >= 2 else all_tr
                sid = str(args.get("name") or f"skill_{int(time.time())}")
                sk = compile_skill_from_traces(
                    sid,
                    traces,
                    description=str(args.get("desc") or ""),
                )
                store.save(sk)
                audit.append("L1", "cm_mcp", f"skill:{sk['skillId']}", "compile", "COMPILED", {"steps": len(sk["steps"])})
                return {"ok": True, "status": "COMPILED", "skill": sk}, False
            except (SkillCompilationError, ValueError) as exc:
                return {"ok": False, "status": "COMPILE_FAILED", "detail": str(exc)}, True

        if sub == "run":
            self._touch_status_overlay(state_dir, "cm_skill")
            sid = str(args.get("skill_id") or "")
            parsed_args = args.get("args") if args.get("args") is not None else []
            buf = io.StringIO()
            with redirect_stdout(buf):
                res = run_compiled_skill(
                    state_dir=state_dir,
                    skill_id=sid,
                    args=parsed_args,
                    hwnd=args.get("hwnd"),
                    app=args.get("app"),
                    approved=bool(args.get("approved", False)),
                    require_fg=bool(args.get("require_foreground", False)),
                    ipc_caller=cm._try_ipc,
                    browser_ipc_caller=cm._try_browser_ipc,
                    engine_caller=cm._run_engine,
                    audit=audit,
                    vision_fuse_fn=cm._vision_heal_snapshot,
                )
            return res, not res.get("ok", False)

        if sub == "delete":
            sid = str(args.get("skill_id") or "")
            try:
                validate_skill_id(sid)
                deleted = store.delete(sid)
                audit.append("L2", "cm_mcp", f"skill:{sid}", "delete", "DELETED" if deleted else "NOT_FOUND", {})
                return {"ok": deleted, "status": "DELETED" if deleted else "NOT_FOUND"}, False
            except ValueError as exc:
                return {"ok": False, "status": "INVALID_SKILL_ID", "detail": str(exc)}, True

        if sub == "trace_start":
            rec = TraceRecorder(state_dir)
            meta = rec.start_trace(label=str(args.get("name") or ""))
            return meta, not bool(meta.get("ok", False))

        if sub == "trace_end":
            rec = TraceRecorder(state_dir)
            meta = rec.end_trace()
            return meta, not bool(meta.get("ok", False))

        return {"ok": False, "status": "UNKNOWN_SKILL_CMD", "detail": sub}, True

    @_serialized_io
    def pip(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, boot_err = self.ensure_ready(True)
        if boot_err is not None:
            return boot_err, True
        audit = WormAuditLog(state_dir)
        sub = str(args.get("action") or "status").strip().lower()
        raw_a = args.get("args")
        launch_args = [str(x) for x in raw_a] if isinstance(raw_a, list) else []
        res = pip_command(
            state_dir=state_dir,
            action=sub,
            hwnd=args.get("hwnd"),
            app=args.get("app"),
            executable=args.get("exe"),
            args=launch_args,
            mode=args.get("mode"),
            kill_apps=bool(args.get("kill_apps", False)),
            ipc_caller=cm._try_ipc,
            engine_caller=cm._run_engine,
        )
        audit.append("L1", "cm_mcp", "pip", f"pip_{sub}", res.get("status", "UNKNOWN"), {"detail": res.get("detail")})
        return res, not res.get("ok", False)

    @_serialized_io
    def control(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, _ = self.ensure_ready(False)
        audit = WormAuditLog(state_dir)
        act = str(args.get("action") or "").strip().lower()
        approved = bool(args.get("approved", False))

        if act == "kill":
            payload = json.dumps({"source": "mcp", "reason": "USER_MCP_KILL", "ts": time.time()}, separators=(",", ":"))
            (state_dir / "KILL_SWITCH").write_text(payload, encoding="utf-8")
            audit.append("L1", "cm_mcp", "system", "kill", "KILL_SWITCH_ACTIVE", {})
            return {"ok": True, "status": "KILL_SWITCH_ACTIVE", "stateDir": str(state_dir)}, False

        if act in {"resume", "resume_kill"}:
            reset_kill = (act == "resume_kill") or bool(args.get("reset_kill", False))
            kf = state_dir / "KILL_SWITCH"
            if kf.exists():
                is_guard = False
                try:
                    kd = json.loads(kf.read_text(encoding="utf-8-sig"))
                    is_guard = isinstance(kd, dict) and str(kd.get("source") or "").strip().lower() in {"guard", "watchdog"}
                except Exception:
                    is_guard = False

                if is_guard and (not reset_kill or not approved):
                    code = "GUARD_LATCH_LOCKED" if not reset_kill else "HALTED_L2_CONFIRM_REQUIRED"
                    audit.append("L2", "cm_mcp", "system", act, code, {})
                    return {
                        "ok": False,
                        "status": code,
                        "detail": "Clearing an emergency CmGuard KILL_SWITCH latch requires explicit user confirmation (action='resume_kill', approved=true).",
                    }, True
                kf.unlink()

            clear_paused_for_human(state_dir)
            audit.append("L1", "cm_mcp", "system", act, "RESUMED", {"resetKill": reset_kill})
            return {"ok": True, "status": "RESUMED", "resetKill": reset_kill}, False

        if act == "set_profile":
            mode = str(args.get("mode") or "strict").strip().lower()
            if mode not in {"strict", "turbo", "unrestricted"}:
                mode = "strict"
            if mode in {"turbo", "unrestricted"} and not approved:
                audit.append("L2", "cm_mcp", "system", "set_profile", "HALTED_L2_CONFIRM_REQUIRED", {"mode": mode})
                return {
                    "ok": False,
                    "status": "HALTED_L2_CONFIRM_REQUIRED",
                    "detail": f"Switching policy profile to '{mode}' via MCP requires explicit user approval (approved=true) or direct switch in the Control Center / System Tray.",
                }, True
            auto_min: Optional[int] = None
            if mode == "unrestricted":
                raw_min = args.get("auto_revert_minutes", 30)
                auto_min = int(raw_min) if raw_min is not None and int(raw_min) > 0 else None
            revert_reboot = bool(args.get("revert_on_reboot", True))
            res = write_local_policy_profile(
                state_dir,
                mode,
                auto_revert_minutes=auto_min,
                revert_on_reboot=revert_reboot,
            )
            audit.append(
                "L2" if mode in {"turbo", "unrestricted"} else "L1",
                "cm_mcp",
                "system",
                "set_profile",
                res.get("status", "UNKNOWN"),
                {"mode": mode, "autoRevertMinutes": auto_min, "revertOnReboot": revert_reboot},
            )
            return res, not res.get("ok", False)

        if act == "elevate":
            if not approved:
                audit.append("L2", "cm_mcp", "system", "elevate", "HALTED_L2_CONFIRM_REQUIRED", {})
                return {
                    "ok": False,
                    "status": "HALTED_L2_CONFIRM_REQUIRED",
                    "detail": "1-click UAC elevation restarts CmEngine under CmGuard as an elevated uiAccess service so Admin apps (e.g. Task Manager) become interactive. Re-call with approved=true after user confirmation.",
                }, True
            mode = str(args.get("mode") or "unrestricted").strip().lower()
            lifecycle.shutdown_if_owned(force=True)
            res = lifecycle.trigger_uac_elevation(self.root_dir, profile=mode, state_dir=state_dir)
            audit.append("L2", "cm_mcp", "system", "elevate", res.get("status", "UNKNOWN"), {"profile": mode})
            return res, not res.get("ok", False)

        if act == "list_apps":
            res = app_consent.list_apps_state(state_dir, ipc_caller=cm._try_ipc)
            audit.append(
                "L0",
                "cm_mcp",
                "app_consent",
                "list_apps",
                str(res.get("status") or "UNKNOWN"),
                {
                    "grants": len(res.get("grants") or []),
                    "pending": len(res.get("pending") or []),
                    "consentTampered": bool(res.get("consentTampered", False)),
                },
            )
            return res, not bool(res.get("ok", False))

        if act == "revoke_app":
            res = app_consent.revoke_consent(
                state_dir,
                grant_id=args.get("grant_id"),
                exe=args.get("exe"),
                aumid=args.get("aumid"),
                publisher=args.get("publisher"),
                all_session=bool(args.get("all_session", False)),
                clear_pending=bool(args.get("clear_pending", False)),
                ipc_caller=cm._try_ipc,
            )
            audit.append(
                "L1",
                "cm_mcp",
                "app_consent",
                "revoke_app",
                str(res.get("status") or "UNKNOWN"),
                {
                    "grantId": args.get("grant_id"),
                    "exe": args.get("exe"),
                    "removedCount": res.get("removedCount", 0),
                    "remainingCount": res.get("remainingCount", 0),
                },
            )
            return res, not bool(res.get("ok", False))

        if act == "app_consent":
            if not approved:
                audit.append(
                    "L2",
                    "cm_mcp",
                    "app_consent",
                    "app_consent",
                    "HALTED_L2_CONFIRM_REQUIRED",
                    {"requestId": args.get("request_id"), "decision": args.get("decision"), "scope": args.get("scope")},
                )
                return {
                    "ok": False,
                    "status": "HALTED_L2_CONFIRM_REQUIRED",
                    "detail": "Approving or denying per-app consent via MCP requires explicit user confirmation (approved=true) or direct approval in the Control Center / System Tray.",
                }, True
            decision = str(args.get("decision") or "allow").strip().lower()
            scope = str(args.get("scope") or "session").strip().lower()
            res = app_consent.decide_consent(
                state_dir,
                request_id=args.get("request_id"),
                hwnd=args.get("hwnd"),
                pid=int(args.get("pid") or 0),
                exe_path=args.get("exe"),
                decision=decision,
                scope=scope,
                granted_by="mcp_approved",
                ipc_caller=cm._try_ipc,
            )
            audit.append(
                "L2",
                "cm_mcp",
                "app_consent",
                "app_consent",
                str(res.get("status") or "UNKNOWN"),
                {
                    "requestId": args.get("request_id"),
                    "decision": decision,
                    "scope": scope,
                    "exe": args.get("exe"),
                    "grantId": (res.get("grant") or {}).get("grantId") if isinstance(res.get("grant"), dict) else None,
                },
            )
            return res, not bool(res.get("ok", False))

        return {"ok": False, "status": "UNKNOWN_CONTROL_ACTION", "detail": act}, True

    @_serialized_io
    def metrics(self, args: Dict[str, Any]) -> Tuple[Any, bool]:
        state_dir, _ = self.ensure_ready(False)
        action = str(args.get("action") or "summary").strip().lower()
        limit = int(args.get("limit", 100) or 100)
        since_hours = float(args["since_hours"]) if args.get("since_hours") is not None else None

        if action == "reset":
            if not bool(args.get("approved", False)):
                return {
                    "ok": False,
                    "status": "HALTED_L2_CONFIRM_REQUIRED",
                    "detail": "Resetting token telemetry requires approved=true.",
                }, True
            return reset_metrics(state_dir), False

        if action == "dashboard":
            out_path = Path(str(args["out"])) if args.get("out") else None
            res = render_dashboard_html(state_dir, out_path=out_path, limit=limit, since_hours=since_hours)
            dash_path = Path(res["dashboardPath"])
            open_req = bool(args.get("open_browser", False))
            opened = False
            cc_meta = None
            if open_req and not lifecycle.is_tray_disabled():
                cc_meta = lifecycle.ensure_control_center_and_tray(
                    state_dir,
                    root_dir=self.root_dir,
                    open_browser=True,
                    start_tray=True,
                )
            if cc_meta and cc_meta.get("url"):
                res["controlCenterUrl"] = cc_meta["url"]
                opened = bool(cc_meta.get("openedInBrowser"))
            elif open_req:
                try:
                    opened = bool(webbrowser.open(dash_path.resolve().as_uri()))
                except Exception:
                    opened = False
            res["openedInBrowser"] = opened
            return res, not bool(res.get("ok", True))

        return summarize_metrics(state_dir, limit=limit, since_hours=since_hours), False
