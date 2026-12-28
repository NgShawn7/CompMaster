import base64
import json
import logging
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from cm_mcp._cli.policy import classify_action, classify_launch_action, classify_mouse_action, is_guard_target, is_l3_sensitive_text
from cm_mcp._cli.policy_profile import get_env, load_policy_profile
from cm_mcp.logging_utils import get_logger, log_exception

logger = get_logger(__name__)

_VALUE_FLAGS = {"--val", "--app", "--hwnd", "--limit", "--state-dir", "--rect", "--pad", "--max-dim", "--out", "--args", "--name", "--trace-ids", "--min-runs", "--desc", "--mode", "--exe", "--repeat", "--interval-ms", "--tab-id", "--x", "--y", "--end-x", "--end-y", "--delta", "--steps", "--working-dir", "--since-hours", "--ground"}
_BOOL_FLAGS = {"--approved", "--overwrite", "--require-foreground", "--diff", "--verify", "--vision", "--som", "--kill-apps", "--browser", "--no-activate", "--reset-kill", "--horizontal", "--global", "--include-shell", "--dashboard", "--open", "-h", "--help"}
_PROTECTED_STATE_RE = re.compile(
    r"audit_worm\.sqlite(?:-wal|-shm|-journal)?|worm_anchor\.sha256|daemon_audit\.jsonl|KILL_SWITCH|PAUSED_FOR_HUMAN|latest\.json|pip_session\.json|app_consent\.json|policy_profile\.json|guard\.pid|watchdog\.pid|status_overlay\.json|aura_state\.json|control_center\.json|mcp_http\.token|snapshots[\\/]|skills[\\/]|traces[\\/]|(?:^|[\\/\s\"'])\.(?:cm_state|cu_state)(?=[\\/\s\"']|$)",
    re.IGNORECASE,
)
_GUARD_TAMPER_RE = re.compile(
    r"\b(taskkill|stop-process|kill|pkill|tskill|suspend|schtasks\s+/delete|schtasks\s+/end|unregister-scheduledtask|disable-scheduledtask|rm|del|remove-item|rename-item|move-item)\b.*\b(?:CmGuard|CuWatchdog)\b|"
    r"\b(?:CmGuard|CuWatchdog)\b.*\b(taskkill|stop-process|kill|pkill|tskill|suspend|delete|remove|terminate)\b",
    re.IGNORECASE,
)
_DIRECT_BYPASS_RE = re.compile(
    r"(session\.key|control_center\.json|mcp_http\.token|"
    r"(?:127\.0\.0\.1|localhost|\[::1\]):(?:38451|38452)\b|"
    r"(?:^|[\\/\s\"'])((?:browser_)?ipc[\\/](?:requests|responses))|"
    r"(?:^|[\\/\s\"'])(?:CmEngine|CuEngine)(?:\.exe)?[\"']?\s+(?:act|key-act|vision-act|capture|replay-step|verify-postcondition|pip|app-consent|app_consent|app-identity|app_identity)\b|"
    r"\b(?:_execute_single_action|clear_paused_for_human|set_paused_for_human)\b|"
    r"\b(?:import\s+(?:cm|cu)|from\s+(?:cm|cu)\s+import)\b|"
    r"\b(?:from\s+(?:daemon|cm_mcp\._daemon)\.(?:tier2_vision|tier3_roi|skill_compiler|pip_isolation)|import\s+(?:daemon\.)?(?:tier2_vision|tier3_roi|skill_compiler|pip_isolation)|from\s+(?:skill_compiler|pip_isolation)\s+import|from\s+cm_mcp\._cli\s+import\s+(?:cm|policy|policy_profile|app_consent|audit_worm|tier0|token_telemetry)|import\s+cm_mcp\._cli\.(?:cm|policy|policy_profile|app_consent|audit_worm|tier0|token_telemetry)\b|from\s+cm_mcp\._cli\.(?:cm|policy|policy_profile|app_consent|audit_worm|tier0|token_telemetry)\s+import\b|import\s+cm_mcp\._daemon\.(?:tier2_vision|tier3_roi|skill_compiler|pip_isolation)\b|from\s+cm_mcp\s+import\s+(?:_cli|_daemon)\b|import\s+cm_mcp\.(?:_cli|_daemon)\b)\b)",
    re.IGNORECASE,
)
_BINARY_COPY_RENAME_RE = re.compile(r"\b(?:(?:cm|cu)\.(?:py|cmd)|(?:CmEngine|CuEngine)\.exe)\b", re.IGNORECASE)
_DOTNET_SAFE_RE = re.compile(r"^\s*dotnet\s+(?:build|publish|test|clean)\b", re.IGNORECASE)
_WORM_MUTATE_RE = re.compile(
    r"(\b(rm|remove-item|ri|del|erase|rd|rmdir|mv|move|move-item|mi|ren|rename-item|rni|cp|copy|copy-item|xcopy|robocopy|"
    r"clear-content|clc|set-content|sc|add-content|ac|out-file|tee-object|tee|new-item|clear-item|set-item|"
    r"remove|unlink|replace|rename|rmtree|copyfile|copy2|copyfileobj|write_text|write_bytes|sqlite3|"
    r"streamwriter|filewriter|update|delete|drop|alter|insert|truncate)\b"
    r"|::\s*(?:WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|AppendAllLines|OpenWrite|Create|CreateText|AppendText|Delete|Move|Copy|Replace)(?:Async)?\b"
    r"|\bFileMode\b\s*::\s*(?:Create|CreateNew|OpenOrCreate|Truncate|Append)\b"
    r"|\bFileAccess\b\s*::\s*(?:Write|ReadWrite)\b"
    r"|\bshutil\s*\.\s*(?:copy|copyfile|copy2|copyfileobj|move|rmtree)\b"
    r"|\bos\s*\.\s*(?:truncate|replace|rename|remove|unlink|write)\b"
    r"|\.\s*(?:write(?:lines)?|truncate|WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|AppendAllLines|OpenWrite|Create|CreateText|AppendText|Delete|MoveTo|CopyTo|Replace)(?:Async)?\s*\("
    r"|\bopen\s*\([^)]*?(?:,\s*|mode\s*=\s*)['\"][rtb]*[wax+][rtbwax+]*['\"]"
    r"|>>?)",
    re.IGNORECASE,
)
_PS_NO_VAL_FLAGS = {
    "-noprofile", "-nop", "-nologo", "-nol", "-noninteractive", "-noni",
    "-sta", "-mta", "-noexit", "-noe", "-login", "-l", "-interactive", "-i",
    "-help", "-h", "-?",
}
_PS_VAL_FLAGS = {
    "-executionpolicy", "-ep", "-windowstyle", "-w", "-inputformat", "-if",
    "-outputformat", "-of", "-configurationname", "-config", "-settingsfile",
    "-psconsolefile", "-psc", "-workingdirectory", "-wd", "-custompipename",
    "-version", "-ver", "-v",
}
_MAX_SUBSHELL_DEPTH = 5


def _get_state_dir(cwd: Optional[str] = None) -> Path:
    env = get_env("CM_STATE_DIR", "CU_STATE_DIR")
    if env:
        return Path(env)
    if cwd:
        cand = Path(cwd) / ".cm_state"
        if cand.exists():
            return cand
        legacy_cand = Path(cwd) / ".cu_state"
        if legacy_cand.exists():
            return legacy_cand
    primary = ROOT_DIR / ".cm_state"
    if primary.exists():
        return primary
    legacy = ROOT_DIR / ".cu_state"
    if legacy.exists():
        return legacy
    return primary


def _tokenize_win_cmd(cmd_line: str) -> List[Tuple[str, bool]]:
    """Windows quote-aware tokenizer returning (token, is_separator) pairs."""
    tokens: List[Tuple[str, bool]] = []
    buf: List[str] = []
    in_token = False
    quote: Optional[str] = None
    i = 0
    n = len(cmd_line)

    def flush() -> None:
        nonlocal in_token
        if in_token or buf:
            tokens.append(("".join(buf), False))
            buf.clear()
            in_token = False

    while i < n:
        ch = cmd_line[i]
        if quote is not None:
            if quote == '"' and ch in ("\\", "`") and i + 1 < n and cmd_line[i + 1] == '"':
                buf.append('"')
                i += 2
                continue
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
            i += 1
            continue

        if ch in ('"', "'"):
            quote = ch
            in_token = True
            i += 1
        elif ch.isspace():
            flush()
            i += 1
        elif ch in (";", "(", ")", "{", "}"):
            flush()
            tokens.append((ch, True))
            i += 1
        elif ch in ("&", "|"):
            flush()
            if i + 1 < n and cmd_line[i + 1] == ch:
                tokens.append((ch + ch, True))
                i += 2
            else:
                tokens.append((ch, True))
                i += 1
        else:
            buf.append(ch)
            in_token = True
            i += 1

    flush()
    return tokens


def _split_segments(tokens: List[Tuple[str, bool]]) -> List[List[str]]:
    segments: List[List[str]] = []
    cur: List[str] = []
    for tok, is_sep in tokens:
        if is_sep:
            if cur:
                segments.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        segments.append(cur)
    return segments


def _extract_cm_args_from_segment(seg: List[str]) -> Optional[List[str]]:
    for i, tok in enumerate(seg):
        clean = tok.strip("\"'").lower()
        if (
            clean in {"cm", "cm.cmd", "cm.py", "cu", "cu.cmd", "cu.py"}
            or clean.endswith("\\cm.py")
            or clean.endswith("/cm.py")
            or clean.endswith("\\cm.cmd")
            or clean.endswith("/cm.cmd")
            or clean.endswith("\\cu.py")
            or clean.endswith("/cu.py")
            or clean.endswith("\\cu.cmd")
            or clean.endswith("/cu.cmd")
        ):
            return seg[i + 1 :]
    return None


def _extract_cm_tokens(cmd_line: str) -> Optional[List[str]]:
    if not cmd_line:
        return None
    for seg in _split_segments(_tokenize_win_cmd(cmd_line)):
        cm_args = _extract_cm_args_from_segment(seg)
        if cm_args is not None:
            return cm_args
    return None


def _parse_cm_args(cm_args: List[str]) -> Tuple[Optional[str], List[str], Dict[str, Any]]:
    positionals: List[str] = []
    flags: Dict[str, Any] = {}
    i = 0
    n = len(cm_args)
    while i < n:
        tok = cm_args[i]
        if tok == "--":
            positionals.extend(cm_args[i + 1 :])
            break
        if tok.startswith("--") and "=" in tok:
            k, v = tok.split("=", 1)
            flags[k.lower()] = v
            i += 1
            continue
        tok_low = tok.lower()
        if tok_low in _VALUE_FLAGS:
            if i + 1 < n:
                flags[tok_low] = cm_args[i + 1]
                i += 2
            else:
                flags[tok_low] = ""
                i += 1
            continue
        if tok_low in _BOOL_FLAGS:
            flags[tok_low] = True
            i += 1
            continue
        if tok_low.startswith("-"):
            flags[tok_low] = True
            i += 1
            continue
        positionals.append(tok)
        i += 1

    sub = positionals[0].lower() if positionals else None
    return sub, positionals[1:], flags


def _evaluate_cm_segment(seg: List[str], cm_args: List[str], payload: Dict[str, Any]) -> Dict[str, Any]:
    if not cm_args:
        return {"decision": "allow"}

    sub, rest_pos, flags = _parse_cm_args(cm_args)
    if not sub:
        return {"decision": "allow"}

    cwd = payload.get("cwd")
    if flags.get("--state-dir"):
        state_dir = Path(str(flags["--state-dir"]))
        if not state_dir.is_absolute() and cwd:
            state_dir = Path(cwd) / state_dir
    else:
        state_dir = _get_state_dir(cwd)

    latest_path = state_dir / "snapshots" / "latest.json"
    snap = json.loads(latest_path.read_text(encoding="utf-8-sig")) if latest_path.exists() else {}
    win = snap.get("window")
    profile = load_policy_profile(state_dir)
    is_unrestricted = bool(profile.get("isUnrestricted"))
    allow_l3 = bool(profile.get("allowL3Targets"))

    if sub == "resume":
        if flags.get("--reset-kill"):
            return {
                "decision": "force_ask",
                "reason": "HUMAN_CONFIRMATION_REQUIRED: Resetting an emergency CmGuard KILL_SWITCH latch requires explicit user confirmation.",
            }
        kill_file = state_dir / "KILL_SWITCH"
        if is_unrestricted and kill_file.exists():
            try:
                kdata = json.loads(kill_file.read_text(encoding="utf-8-sig"))
                if isinstance(kdata, dict) and str(kdata.get("source") or "").strip().lower() in {"guard", "watchdog"}:
                    return {
                        "decision": "force_ask",
                        "reason": "HUMAN_CONFIRMATION_REQUIRED: Resuming from CmGuard KILL_SWITCH requires explicit user confirmation.",
                    }
            except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
                log_exception(
                    logger,
                    "Unable to verify KILL_SWITCH source; requiring explicit confirmation",
                    exc,
                    level=logging.WARNING,
                )
                return {
                    "decision": "force_ask",
                    "reason": "HUMAN_CONFIRMATION_REQUIRED: Unable to verify KILL_SWITCH source; resuming requires explicit user confirmation.",
                }
        if is_unrestricted:
            return {"decision": "allow"}
        return {
            "decision": "force_ask",
            "reason": "HUMAN_CONFIRMATION_REQUIRED: Resuming from PAUSED_FOR_HUMAN or KILL_SWITCH requires explicit user confirmation.",
        }

    if sub == "status":
        return {"decision": "allow"}

    if sub in {"state", "kill", "audit", "crop"}:
        if sub == "crop":
            from cm_mcp._cli.policy import is_l3_window
            if is_l3_window(win, state_dir=state_dir) and not flags.get("--hwnd") and not flags.get("--app"):
                return {"decision": "deny", "reason": "L3_SENSITIVE_WINDOW: ROI crop on sensitive window blocked."}
            ref = rest_pos[0] if rest_pos else None
            if ref:
                el = next((e for e in snap.get("elements", []) if e.get("refId") == ref), None)
                level, reason = classify_action(win, el, "crop", f"crop {ref}", state_dir=state_dir)
                if level == "L3":
                    return {"decision": "deny", "reason": reason}
            out_flag = str(flags.get("--out") or "")
            if out_flag:
                if ".." in Path(out_flag).parts or not out_flag.lower().endswith(".png"):
                    return {"decision": "deny", "reason": "C3_OUT_PATH_RESTRICTED: cm crop --out must be a .png inside <state_dir>/snapshots/ without traversal."}
                out_p = Path(out_flag)
                if not out_p.is_absolute() and cwd:
                    out_p = Path(cwd) / out_p
                resolved_out = out_p.resolve()
                snap_roots = [(state_dir / "snapshots").resolve()]
                if cwd:
                    base_cwd = Path(cwd)
                    snap_roots.extend([
                        (base_cwd / ".cm_state" / "snapshots").resolve(),
                        (base_cwd / ".cu_state" / "snapshots").resolve(),
                    ])
                rel_out = None
                for snap_root in snap_roots:
                    try:
                        rel_out = resolved_out.relative_to(snap_root)
                        break
                    except ValueError:
                        continue
                if rel_out is None:
                    return {"decision": "deny", "reason": "C3_OUT_PATH_RESTRICTED: cm crop --out must reside inside <state_dir>/snapshots/."}
                if not allow_l3 and is_l3_sensitive_text(str(rel_out)):
                    return {"decision": "deny", "reason": "L3_SENSITIVE_TARGET: Sensitive --out filename blocked for crop."}
        # Exclude --state-dir value (when .cm_state) and already-validated crop --out inside snapshots/
        filtered_toks = _filter_safe_cli_tokens(seg, exclude_crop_out=(sub == "crop"))
        if not allow_l3 and is_l3_sensitive_text(" ".join(filtered_toks)):
            return {"decision": "deny", "reason": "L3_SENSITIVE_TARGET: Sensitive target blocked."}
        return {"decision": "allow"}

    if sub == "skill":
        from cm_mcp._daemon.skill_compiler.compiler import SkillStore, SkillTamperedError
        from cm_mcp._daemon.skill_compiler.models import validate_skill_id
        from cm_mcp._daemon.skill_compiler.postconditions import normalize_slot_args, substitute_slots
        from cm_mcp._cli.policy import is_l3_window

        skill_sub = rest_pos[0].lower() if rest_pos else ""
        if skill_sub == "delete":
            return {
                "decision": "force_ask",
                "reason": "HUMAN_CONFIRMATION_REQUIRED: Deleting a compiled skill requires user confirmation.",
            }
        if skill_sub == "import":
            return {
                "decision": "force_ask",
                "reason": "HUMAN_CONFIRMATION_REQUIRED: Importing and signing an external skill pack requires user confirmation.",
            }

        if skill_sub == "run":
            skill_id_arg = rest_pos[1] if len(rest_pos) >= 2 else ""
            try:
                safe_id = validate_skill_id(skill_id_arg)
            except ValueError as exc:
                return {"decision": "deny", "reason": f"HOOK_INVALID_SKILL: {exc}"}

            try:
                sk = SkillStore(state_dir).load(safe_id, verify_hmac=True)
            except SkillTamperedError as exc:
                return {"decision": "deny", "reason": f"SKILL_TAMPERED: {exc.detail}"}
            except FileNotFoundError:
                return {"decision": "deny", "reason": f"HOOK_SKILL_NOT_FOUND: Skill '{safe_id}' does not exist."}

            args_raw = flags.get("--args")
            parsed_args: Any = []
            if args_raw not in (None, ""):
                try:
                    parsed_args = json.loads(str(args_raw))
                except json.JSONDecodeError as exc:
                    return {"decision": "deny", "reason": f"HOOK_INVALID_ARGS: {exc}"}

            arg_map, arg_err = normalize_slot_args(parsed_args)
            if arg_err is not None or arg_map is None:
                return {"decision": "deny", "reason": f"L3_SENSITIVE_TARGET: {(arg_err or {}).get('detail', 'Invalid args.')}"}

            sk_win = sk.get("targetWindow") or {}
            if is_l3_window(sk_win, state_dir=state_dir):
                return {"decision": "deny", "reason": "L3_SENSITIVE_WINDOW: Compiled skill targets an L3 window."}

            first_l2: Optional[str] = (
                "Skill marked requiresApproval=true."
                if (sk.get("requiresApproval") and not profile.get("allowL2WithoutApproval"))
                else None
            )
            for st in sk.get("steps") or []:
                val_res, val_err = substitute_slots(st.get("valTemplate"), arg_map)
                if val_err is not None:
                    if val_err.get("status") == "DENIED_L3" and not allow_l3:
                        return {"decision": "deny", "reason": str(val_err.get("detail"))}
                    # Missing arg at hook check can fall back to literal template check
                    val_res = str(st.get("valTemplate") or "")
                loc = st.get("locator") or {}
                st_act = str(st.get("action") or "")
                st_cmd = str(val_res or "") if st_act.lower() in {"press_key", "hotkey", "type_text", "key"} else f"{st_act} {val_res or ''}"
                lvl, reason = classify_action(sk_win, loc, st_act, st_cmd, state_dir=state_dir)
                if (st.get("policyLevel") == "L3" and not allow_l3) or lvl == "L3":
                    return {"decision": "deny", "reason": reason}
                if ((st.get("policyLevel") == "L2" and not profile.get("allowL2WithoutApproval")) or lvl == "L2") and first_l2 is None:
                    first_l2 = reason

            if first_l2 is not None:
                return {"decision": "force_ask", "reason": f"Compiled skill '{safe_id}' contains L2 step: {first_l2}"}
            return {"decision": "allow"}

        filtered_toks = _filter_safe_cli_tokens(seg, exclude_crop_out=False)
        if not allow_l3 and is_l3_sensitive_text(" ".join(filtered_toks)):
            return {"decision": "deny", "reason": "L3_SENSITIVE_TARGET: Sensitive target blocked."}
        return {"decision": "allow"}

    if sub == "pip":
        from cm_mcp._daemon.pip_isolation.manager import is_blocked_pip_executable

        pip_sub = rest_pos[0].lower() if rest_pos else ""
        if pip_sub == "launch":
            exe_flag = str(flags.get("--exe") or "")
            if is_guard_target(exe_flag):
                return {"decision": "deny", "reason": "DENIED_L3: CmGuard cannot be launched or controlled via PiP."}
            if not is_unrestricted:
                blocked, blk_status, blk_reason = is_blocked_pip_executable(exe_flag)
                if blocked:
                    return {"decision": "deny", "reason": f"{blk_status}: {blk_reason}"}
            args_raw = flags.get("--args")
            if args_raw and not allow_l3 and is_l3_sensitive_text(str(args_raw)):
                return {"decision": "deny", "reason": "L3_SENSITIVE_TARGET: Sensitive secret in pip launch --args blocked."}

        filtered_toks = _filter_safe_cli_tokens(seg, exclude_crop_out=False)
        if not allow_l3 and is_l3_sensitive_text(" ".join(filtered_toks)):
            return {"decision": "deny", "reason": "L3_SENSITIVE_TARGET: Sensitive target blocked."}
        return {"decision": "allow"}

    if sub == "tier0":
        t0_sub = rest_pos[0] if rest_pos else ""
        t0_rest = rest_pos[1:]
        semantic_cmd = f"{t0_sub} {' '.join(t0_rest)}".strip()
        level, reason = classify_action(None, None, t0_sub, semantic_cmd, state_dir=state_dir)
        if level == "L3":
            return {"decision": "deny", "reason": reason}
        if level == "L2":
            return {"decision": "force_ask", "reason": reason}
        return {"decision": "allow"}

    if sub == "mouse":
        filtered_toks = _filter_safe_cli_tokens(seg, exclude_crop_out=False)
        if not allow_l3 and is_l3_sensitive_text(" ".join(filtered_toks)):
            return {"decision": "deny", "reason": "L3_SENSITIVE_TARGET: Sensitive target blocked."}
        m_act = rest_pos[0] if rest_pos else "click"
        level, reason = classify_mouse_action(m_act, window_info=win, state_dir=state_dir)
        if level == "L3":
            return {"decision": "deny", "reason": reason}
        if level == "L2":
            return {"decision": "force_ask", "reason": reason}
        return {"decision": "allow"}

    if sub == "launch":
        filtered_toks = _filter_safe_cli_tokens(seg, exclude_crop_out=False)
        if not allow_l3 and is_l3_sensitive_text(" ".join(filtered_toks)):
            return {"decision": "deny", "reason": "L3_SENSITIVE_TARGET: Sensitive target blocked."}
        target = rest_pos[0] if rest_pos else ""
        l_args = str(flags.get("--args") or "")
        level, reason = classify_launch_action(target, l_args, state_dir=state_dir)
        if level == "L3":
            return {"decision": "deny", "reason": reason}
        if level == "L2":
            return {"decision": "force_ask", "reason": reason}
        return {"decision": "allow"}

    if sub == "key":
        filtered_toks = _filter_safe_cli_tokens(seg, exclude_crop_out=False)
        if not allow_l3 and is_l3_sensitive_text(" ".join(filtered_toks)):
            return {"decision": "deny", "reason": "L3_SENSITIVE_TARGET: Sensitive target blocked."}

        keys_arg = rest_pos[0] if rest_pos else ""
        mode = str(flags.get("--mode") or "hotkey").strip().lower()
        if mode not in {"hotkey", "press_key", "type_text", "key"}:
            return {"decision": "deny", "reason": f"INVALID_KEY_MODE: Unsupported --mode '{mode}'."}

        app_flag = str(flags.get("--app") or "")
        hwnd_flag = str(flags.get("--hwnd") or "")
        target_win = win
        if app_flag:
            target_win = {"processName": app_flag, "title": app_flag}
        elif hwnd_flag and (not win or str(win.get("hwnd") or "").lower() != hwnd_flag.lower()):
            target_win = {"hwnd": hwnd_flag}

        level, reason = classify_action(target_win, None, mode, keys_arg, state_dir=state_dir)
        if level == "L3":
            return {"decision": "deny", "reason": reason}
        if level == "L2":
            return {"decision": "force_ask", "reason": reason}
        return {"decision": "allow"}

    if sub == "act" and len(rest_pos) >= 2:
        ref = rest_pos[0]
        action = rest_pos[1]
        val = str(flags.get("--val") or "")
        semantic_cmd = val if action.lower() in {"press_key", "hotkey", "type_text", "key"} else f"{action} {val}".strip()
        el = next((e for e in snap.get("elements", []) if e.get("refId") == ref), None)
        level, reason = classify_action(win, el, action, semantic_cmd, state_dir=state_dir)
        if level == "L3":
            return {"decision": "deny", "reason": reason}
        if level == "L2":
            return {"decision": "force_ask", "reason": reason}
        return {"decision": "allow"}

    if sub == "batch":
        if not rest_pos:
            return {"decision": "deny", "reason": "HOOK_INVALID_BATCH: Batch file missing."}
        batch_path = Path(rest_pos[0])
        if not batch_path.is_absolute() and cwd:
            batch_path = Path(cwd) / batch_path
        if not batch_path.exists():
            return {"decision": "deny", "reason": "HOOK_INVALID_BATCH: Batch file missing."}
        steps = json.loads(batch_path.read_text(encoding="utf-8-sig"))
        if not isinstance(steps, list) or not (1 <= len(steps) <= 5) or any(not isinstance(s, dict) for s in steps):
            return {"decision": "deny", "reason": "HOOK_INVALID_BATCH: Batch must be a JSON list of 1..5 step objects."}
        first_force_ask: Optional[Dict[str, Any]] = None
        for step in steps:
            if "wait_for" in step or "wait_for_idle" in step:
                continue
            if "key" in step:
                k_mode = str(step.get("mode") or "hotkey")
                k_val = str(step.get("key") or "")
                level, reason = classify_action(win, None, k_mode, k_val, state_dir=state_dir)
                step_label = f"key:{k_val}"
            else:
                el = next((e for e in snap.get("elements", []) if e.get("refId") == step.get("ref")), None)
                s_act = str(step.get("action") or "")
                s_cmd = str(step.get("val") or "") if s_act.lower() in {"press_key", "hotkey", "type_text", "key"} else json.dumps(step)
                level, reason = classify_action(win, el, s_act, s_cmd, state_dir=state_dir)
                step_label = str(step.get("ref") or s_act)
            if level == "L3":
                return {"decision": "deny", "reason": reason}
            if level == "L2" and first_force_ask is None:
                first_force_ask = {"decision": "force_ask", "reason": f"Batch contains L2 step ({step_label}): {reason}"}
        if first_force_ask is not None:
            return first_force_ask
        return {"decision": "allow"}

    return {"decision": "allow"}


def _filter_safe_cli_tokens(seg: List[str], exclude_crop_out: bool = False) -> List[str]:
    """Strip safe .cm_state --state-dir and validated --out args before L3 text scan."""
    filtered_toks: List[str] = []
    skip_next_mode: Optional[str] = None
    for tok in seg:
        if skip_next_mode == "state_dir":
            skip_next_mode = None
            clean_v = tok.strip("\"'").replace("/", "\\").lower()
            if any(clean_v == s or clean_v.endswith("\\" + s) for s in (".cm_state", ".cu_state")):
                continue
        elif skip_next_mode == "crop_out":
            skip_next_mode = None
            continue
        if tok.lower() == "--state-dir":
            skip_next_mode = "state_dir"
            continue
        if tok.lower().startswith("--state-dir="):
            val_part = tok.split("=", 1)[1].strip("\"'").replace("/", "\\").lower()
            if any(val_part == s or val_part.endswith("\\" + s) for s in (".cm_state", ".cu_state")):
                continue
        if exclude_crop_out and tok.lower() == "--out":
            skip_next_mode = "crop_out"
            continue
        if exclude_crop_out and tok.lower().startswith("--out="):
            continue
        filtered_toks.append(tok)
    return filtered_toks


def _cmd_basename(tok: str) -> str:
    clean = tok.strip("\"'").replace("\\", "/")
    return clean.rsplit("/", 1)[-1].lower()


def _decode_ps_encoded(b64_text: str) -> Optional[str]:
    cleaned = b64_text.strip()
    if not cleaned:
        return None
    pad = len(cleaned) % 4
    if pad:
        cleaned += "=" * (4 - pad)
    try:
        raw = base64.b64decode(cleaned, validate=False)
    except Exception:
        return None
    if not raw:
        return None
    if len(raw) >= 2 and len(raw) % 2 == 0 and b"\x00" in raw:
        try:
            return raw.decode("utf-16-le", errors="ignore").replace("\x00", "")
        except UnicodeError as exc:
            log_exception(logger, "PowerShell encoded command UTF-16 decode failed; trying UTF-8", exc)
    try:
        return raw.decode("utf-8", errors="ignore")
    except Exception:
        return None


def _extract_subshell_commands(seg: List[str], has_direct_cm: bool) -> List[str]:
    cmds: List[str] = []
    for idx, tok in enumerate(seg):
        name = _cmd_basename(tok)
        rest = seg[idx + 1 :]
        if not rest:
            break

        if name in {"cmd", "cmd.exe"}:
            i = 0
            while i < len(rest):
                r = rest[i]
                rl = r.lower()
                if rl in {"/c", "/k", "-c", "-k"}:
                    sub_toks = rest[i + 1 :]
                    if sub_toks and (len(sub_toks) == 1 or not has_direct_cm):
                        cmds.append(" ".join(sub_toks))
                    break
                if len(r) > 2 and rl[:2] in {"/c", "/k", "-c", "-k"}:
                    tail = [r[2:], *rest[i + 1 :]]
                    if len(tail) == 1 or not has_direct_cm:
                        cmds.append(" ".join(tail))
                    break
                i += 1
            break

        if name in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}:
            i = 0
            has_file_flag = False
            while i < len(rest):
                r = rest[i]
                rl = r.lower()
                if rl.startswith("/") and "/" not in rl.split(":", 1)[0][1:]:
                    rl_norm = "-" + rl[1:]
                else:
                    rl_norm = rl
                flag_name = rl_norm.split(":", 1)[0] if ":" in rl_norm else rl_norm

                if rl_norm in {"-command", "-c", "--command"}:
                    sub_toks = rest[i + 1 :]
                    if sub_toks and (len(sub_toks) == 1 or not has_direct_cm):
                        cmds.append(" ".join(sub_toks))
                    break
                if ":" in rl_norm and flag_name in {"-command", "-c", "--command"}:
                    val = r.split(":", 1)[1]
                    sub_toks = [val, *rest[i + 1 :]] if val else rest[i + 1 :]
                    if sub_toks and (len(sub_toks) == 1 or not has_direct_cm):
                        cmds.append(" ".join(sub_toks))
                    break
                if rl_norm in {"-encodedcommand", "-enc", "-ec"}:
                    if i + 1 < len(rest):
                        decoded = _decode_ps_encoded(rest[i + 1])
                        if decoded:
                            cmds.append(decoded)
                    break
                if ":" in rl_norm and flag_name in {"-encodedcommand", "-enc", "-ec"}:
                    val = r.split(":", 1)[1]
                    decoded = _decode_ps_encoded(val)
                    if decoded:
                        cmds.append(decoded)
                    break
                if rl_norm in {"-file", "-f"}:
                    has_file_flag = True
                    i += 2
                    continue
                if ":" in rl_norm and flag_name in {"-file", "-f"}:
                    has_file_flag = True
                    i += 1
                    continue
                if rl_norm in _PS_VAL_FLAGS:
                    i += 2
                    continue
                if ":" in rl_norm and flag_name in _PS_VAL_FLAGS:
                    i += 1
                    continue
                if rl_norm in _PS_NO_VAL_FLAGS or rl_norm.startswith("-"):
                    i += 1
                    continue
                if not has_file_flag:
                    sub_toks = rest[i:]
                    if sub_toks and (len(sub_toks) == 1 or not has_direct_cm):
                        cmds.append(" ".join(sub_toks))
                break
            break

        if name in {"sh", "bash", "zsh", "sh.exe", "bash.exe"}:
            i = 0
            while i < len(rest):
                rl = rest[i].lower()
                if rl in {"-c", "-lc"}:
                    if i + 1 < len(rest):
                        sub_toks = rest[i + 1 :]
                        if len(sub_toks) == 1 or not has_direct_cm:
                            cmds.append(" ".join(sub_toks))
                    break
                i += 1
            break

        if name in {"invoke-expression", "iex"}:
            i = 0
            if rest[0].lower() in {"-command", "-c"}:
                i = 1
            sub_toks = rest[i:]
            if sub_toks and (len(sub_toks) == 1 or not has_direct_cm):
                cmds.append(" ".join(sub_toks))
            break

    return cmds


_FILE_ACCESS_TOOLS = {
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "write_file",
    "write_to_file",
    "edit_file",
    "replace_file_content",
    "multi_replace_file_content",
    "delete_file",
    "list_dir",
    "grep_search",
    "find_by_name",
    "read",
    "write",
    "edit",
    "multiedit",
    "glob",
    "grep",
}
_FILE_PATH_KEYS = {
    "Path",
    "path",
    "file_path",
    "AbsolutePath",
    "TargetFile",
    "DirectoryPath",
    "SearchPath",
    "TargetDir",
}
_STRICT_PROTECTED_FILE_RE = re.compile(
    r"(?:^|[\\/])(?:control_center\.json|mcp_http\.token|session\.key|policy_profile\.json|"
    r"audit_worm\.sqlite(?:-wal|-shm|-journal)?|worm_anchor\.sha256|daemon_audit\.jsonl|"
    r"KILL_SWITCH|PAUSED_FOR_HUMAN|pip_session\.json|app_consent\.json|guard\.pid|watchdog\.pid|"
    r"status_overlay\.json|aura_state\.json|"
    r"\.env(?:\.[^\\/\s]+)?|id_rsa|id_ed25519)$|"
    r"(?:^|[\\/])\.(?:cm_state|cu_state)(?:[\\/]|$)|"
    r"(?:^|[\\/])\.(?:ssh|gnupg|aws|azure|kube)(?:[\\/]|$)|"
    r"\.(?:pem|kdbx|p12|pfx)$",
    re.IGNORECASE,
)


def _get_protected_loopback_ports(state_dir: Path, cwd: Optional[str] = None) -> set[int]:
    ports: set[int] = {38451, 38452}
    for cm_key, cu_key in (
        ("CM_MCP_PORT", "CU_MCP_PORT"),
        ("CM_CONTROL_CENTER_PORT", "CU_CONTROL_CENTER_PORT"),
    ):
        raw = (get_env(cm_key, cu_key) or "").strip()
        if raw.isdigit():
            val = int(raw)
            if 1 <= val <= 65535:
                ports.add(val)
    cc_paths = [state_dir / "control_center.json"]
    if cwd and Path(cwd).resolve() != state_dir.resolve():
        cwd_path = Path(cwd)
        for sub in (".cm_state", ".cu_state"):
            cand = cwd_path / sub / "control_center.json"
            if cand.resolve() not in {p.resolve() for p in cc_paths}:
                cc_paths.append(cand)
    for cc_path in cc_paths:
        if cc_path.exists():
            try:
                meta = json.loads(cc_path.read_text(encoding="utf-8-sig"))
                p_val = int(meta.get("port") or 0)
                if 1 <= p_val <= 65535:
                    ports.add(p_val)
            except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
                log_exception(logger, "Failed to read control_center.json for protected loopback ports; keeping defaults", exc)
    return ports


def _iter_path_candidates(args: Any) -> List[str]:
    found: List[str] = []
    if isinstance(args, dict):
        for k, v in args.items():
            if k in _FILE_PATH_KEYS:
                if isinstance(v, str) and v.strip():
                    found.append(v.strip())
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, str) and item.strip():
                            found.append(item.strip())
    return found


def _evaluate_cmd_line(cmd_line: str, payload: Dict[str, Any], depth: int = 0) -> Dict[str, Any]:
    if not cmd_line or depth > _MAX_SUBSHELL_DEPTH:
        return {"decision": "allow"}

    # Block direct attempts to kill, suspend, or tamper with CmGuard/CuWatchdog emergency stop process
    if _GUARD_TAMPER_RE.search(cmd_line):
        return {"decision": "deny", "reason": "GUARD_PROTECTED: Stopping, killing, or modifying CmGuard/CuWatchdog is prohibited."}

    # Block direct attempts to modify or delete WORM audit DB, anchor, or control-plane state files.
    # Sanitize legitimate cm/cu CLI segments first so safe --state-dir "...\.cm_state" values (and
    # key names like "Delete") cannot combine into a false-positive deny; all non-cm/cu segments and
    # the full sanitized command line remain checked so state/WORM tampering is still hard-denied.
    state_segments = _split_segments(_tokenize_win_cmd(cmd_line))
    has_cm_segment = any(_extract_cm_args_from_segment(seg) is not None for seg in state_segments if seg)
    if not has_cm_segment:
        if _PROTECTED_STATE_RE.search(cmd_line) and _WORM_MUTATE_RE.search(cmd_line):
            return {"decision": "deny", "reason": "Direct modification/deletion of protected WORM audit or control-plane state is prohibited."}
    else:
        state_views: List[str] = []
        for seg in state_segments:
            if not seg:
                continue
            if _extract_cm_args_from_segment(seg) is not None:
                state_views.append(" ".join(_filter_safe_cli_tokens(seg, exclude_crop_out=False)))
            else:
                state_views.append(" ".join(seg))
        full_state_view = " ".join(state_views)
        if (
            (_PROTECTED_STATE_RE.search(full_state_view) and _WORM_MUTATE_RE.search(full_state_view))
            or any(_PROTECTED_STATE_RE.search(view) and _WORM_MUTATE_RE.search(view) for view in state_views)
        ):
            return {"decision": "deny", "reason": "Direct modification/deletion of protected WORM audit or control-plane state is prohibited."}

    # Block direct bypass vectors (reading/using session.key, direct ipc/requests, CmEngine act, internal cu imports, copying/renaming binaries)
    if _DIRECT_BYPASS_RE.search(cmd_line):
        return {"decision": "deny", "reason": "HOOK_BYPASS_BLOCKED: Direct engine/IPC/key/internal access is prohibited."}
    state_dir = _get_state_dir(payload.get("cwd"))
    ports = _get_protected_loopback_ports(state_dir, cwd=payload.get("cwd"))
    if ports:
        port_pat = "|".join(str(p) for p in sorted(ports))
        if re.search(rf"(?:127\.0\.0\.1|localhost|\[::1\]):(?:{port_pat})\b", cmd_line, re.IGNORECASE):
            return {"decision": "deny", "reason": "HOOK_BYPASS_BLOCKED: Direct HTTP access to local CompMaster ports is prohibited."}
    if (
        not _DOTNET_SAFE_RE.search(cmd_line)
        and _BINARY_COPY_RENAME_RE.search(cmd_line)
        and _WORM_MUTATE_RE.search(cmd_line)
    ):
        return {"decision": "deny", "reason": "HOOK_BYPASS_BLOCKED: Modifying, copying, or renaming cm.py/cu.py/CmEngine.exe/CuEngine.exe is prohibited."}

    segments = _split_segments(_tokenize_win_cmd(cmd_line))
    first_force_ask: Optional[Dict[str, Any]] = None
    for seg in segments:
        if seg and _cmd_basename(seg[0]) in {"cmengine", "cmengine.exe", "cuengine", "cuengine.exe"} and len(seg) > 1 and seg[1].lower() in {"act", "key-act", "mouse-act", "launch", "vision-act", "capture", "replay-step", "verify-postcondition", "pip"}:
            return {"decision": "deny", "reason": "HOOK_BYPASS_BLOCKED: Direct CmEngine/CuEngine invocation is prohibited."}
        cm_args = _extract_cm_args_from_segment(seg)
        if cm_args is not None:
            res = _evaluate_cm_segment(seg, cm_args, payload)
            if res.get("decision") == "deny":
                return res
            if res.get("decision") == "force_ask" and first_force_ask is None:
                first_force_ask = res

        for sub_cmd in _extract_subshell_commands(seg, has_direct_cm=(cm_args is not None)):
            sub_res = _evaluate_cmd_line(sub_cmd, payload, depth + 1)
            if sub_res.get("decision") == "deny":
                return sub_res
            if sub_res.get("decision") == "force_ask" and first_force_ask is None:
                first_force_ask = sub_res

    return first_force_ask if first_force_ask is not None else {"decision": "allow"}


def evaluate_pre_tool_use(payload: Dict[str, Any]) -> Dict[str, Any]:
    try:
        tool_call = payload.get("toolCall", {})
        tool_name = str(tool_call.get("name") or "")
        args = tool_call.get("args", {})
        if tool_name.lower() in _FILE_ACCESS_TOOLS:
            for cand in _iter_path_candidates(args):
                if _STRICT_PROTECTED_FILE_RE.search(cand):
                    return {
                        "decision": "deny",
                        "reason": f"L3_PROTECTED_FILE_ACCESS: Accessing protected file '{cand}' via {tool_name} is prohibited.",
                    }
            return {"decision": "allow"}
        if tool_name != "run_command":
            return {"decision": "allow"}

        cmd_line = str(args.get("CommandLine") or "")
        return _evaluate_cmd_line(cmd_line, payload, depth=0)
    except Exception as exc:
        return {"decision": "deny", "reason": f"HOOK_FAIL_CLOSED: {exc}"}


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        decision = evaluate_pre_tool_use(payload)
    except Exception as exc:
        decision = {"decision": "deny", "reason": f"HOOK_FAIL_CLOSED: {exc}"}
    print(json.dumps(decision))
    return 0


if __name__ == "__main__":
    sys.exit(main())
