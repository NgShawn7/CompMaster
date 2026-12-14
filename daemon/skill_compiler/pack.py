"""Portable Workflow Pack (.cuskill.json) Export, Static L3/L2 Policy Review & Local Re-Sign."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
CLI_DIR = ROOT_DIR / "cli"
if str(CLI_DIR) not in sys.path:
    sys.path.insert(0, str(CLI_DIR))

from audit_worm import WormAuditLog
from policy import (
    classify_action,
    is_l3_sensitive_text,
    is_l3_window,
    is_watchdog_target,
    normalize_key_combo,
)
import tier0

from .compiler import SkillStore, extract_structural_signature
from .models import DurableLocator, Postcondition, validate_skill_id

SKILL_PACK_SCHEMA_VERSION = "cuskill/1.0"
MAX_PACK_STEPS = 64
MAX_PACK_SLOTS = 32

_ALLOWED_SOURCES = {"uia", "browser", "vision"}
_ALLOWED_ACTIONS = {
    "invoke",
    "click",
    "set_value",
    "type_text",
    "toggle",
    "select",
    "hotkey",
    "press_key",
    "scroll",
    "focus",
}
_ALLOWED_POSTCONDITIONS = {
    "value_equals",
    "text_contains",
    "toggle_state",
    "element_exists",
    "element_gone",
    "window_title_contains",
    "tree_hash_changed",
    "file_exists",
}
_POLICY_RANK = {"L0": 0, "L1": 1, "L2": 2, "L3": 3}
_SLOT_NAME_RE = re.compile(r"^arg_\d+$")
_SLOT_TOKEN_RE = re.compile(r"\$(arg_\d+)\b")


class SkillPackError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def _canonical_sha256(obj: Dict[str, Any]) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sanitize_window(win: Any) -> Dict[str, str]:
    w = win if isinstance(win, dict) else {}
    return {
        "source": str(w.get("source") or "desktop").strip() or "desktop",
        "processName": str(w.get("processName") or "").strip(),
        "title": str(w.get("title") or "").strip(),
        "origin": str(w.get("origin") or "").strip(),
    }


def _sanitize_postcondition(pc: Any) -> Optional[Dict[str, Any]]:
    if pc is None:
        return None
    if not isinstance(pc, dict):
        raise SkillPackError("INVALID_PACK", "Postcondition must be an object or null.")
    kind = str(pc.get("kind") or "").strip().lower()
    if kind not in _ALLOWED_POSTCONDITIONS:
        raise SkillPackError("INVALID_PACK", f"Unsupported postcondition kind '{kind}'.")
    timeout_raw = pc.get("timeoutMs", 1500)
    try:
        timeout_ms = max(100, min(15000, int(timeout_raw)))
    except (TypeError, ValueError) as exc:
        raise SkillPackError("INVALID_PACK", f"Invalid postcondition timeoutMs: {timeout_raw}") from exc
    return Postcondition(
        kind=kind,
        automationId=(str(pc["automationId"]).strip() if pc.get("automationId") not in (None, "") else None),
        controlType=(str(pc["controlType"]).strip() if pc.get("controlType") not in (None, "") else None),
        expected=(str(pc["expected"]) if pc.get("expected") is not None else None),
        timeoutMs=timeout_ms,
    ).to_dict()


def _portable_pack_body(skill: Dict[str, Any]) -> Dict[str, Any]:
    """Build portable body with local HMAC, trace IDs, and runtime stats stripped."""
    win = _sanitize_window(skill.get("targetWindow"))
    steps_out: List[Dict[str, Any]] = []
    for idx, st in enumerate(skill.get("steps") or []):
        loc = DurableLocator.from_dict(st.get("locator") or {}).to_dict()
        pc = _sanitize_postcondition(st.get("postcondition"))
        steps_out.append(
            {
                "stepIndex": idx,
                "source": str(st.get("source") or "uia").strip().lower(),
                "action": str(st.get("action") or "invoke").strip().lower(),
                "valTemplate": None if st.get("valTemplate") is None else str(st.get("valTemplate")),
                "policyLevel": str(st.get("policyLevel") or "L1").strip().upper(),
                "locator": loc,
                "postcondition": pc,
            }
        )

    raw_schema = skill.get("inputSchema") if isinstance(skill.get("inputSchema"), dict) else {}
    raw_props = raw_schema.get("properties") if isinstance(raw_schema.get("properties"), dict) else {}
    clean_props: Dict[str, Any] = {}
    for k, v in raw_props.items():
        slot_key = str(k).strip()
        if not _SLOT_NAME_RE.match(slot_key):
            continue
        meta = v if isinstance(v, dict) else {}
        stype = str(meta.get("type") or "string").strip().lower()
        if stype not in {"string", "number"}:
            stype = "string"
        examples = [str(x) for x in (meta.get("examples") or [])[:5] if not is_l3_sensitive_text(str(x))]
        clean_props[slot_key] = {
            "type": stype,
            "description": str(meta.get("description") or slot_key),
            "examples": examples,
        }
    req_slots = [str(r).strip() for r in (raw_schema.get("required") or []) if str(r).strip() in clean_props]

    final_pc = _sanitize_postcondition(skill.get("finalPostcondition"))
    return {
        "schemaVersion": SKILL_PACK_SCHEMA_VERSION,
        "skillId": validate_skill_id(str(skill.get("skillId") or "")),
        "version": max(1, int(skill.get("version") or 1)),
        "description": str(skill.get("description") or "").strip(),
        "targetWindow": win,
        "inputSchema": {
            "type": "object",
            "properties": clean_props,
            "required": req_slots,
        },
        "steps": steps_out,
        "requiresApproval": bool(skill.get("requiresApproval", False)),
        "finalPostcondition": final_pc,
    }


def export_skill_pack(state_dir: Path, skill_id: str) -> Dict[str, Any]:
    """
    Export a verified local HMAC-signed skill into a portable .cuskill.json pack.
    Strips local skillHmac, compiledFromTraces, and machine stats.
    """
    store = SkillStore(state_dir)
    sk = store.load(skill_id, verify_hmac=True)
    body = _portable_pack_body(sk)
    digest = _canonical_sha256(body)
    return {
        **body,
        "exportedAtUtc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "contentSha256": digest,
    }


def _check_text_l3(label: str, text: Optional[str]) -> Optional[str]:
    if not text:
        return None
    s = str(text)
    if is_watchdog_target(s):
        return f"Watchdog target blocked in {label}."
    if is_l3_sensitive_text(s):
        return f"L3 sensitive secret/pattern detected in {label}."
    return None


def _check_postcondition_l3(label: str, pc: Optional[Dict[str, Any]]) -> Optional[str]:
    if not pc:
        return None
    for field in ("automationId", "controlType", "expected"):
        err = _check_text_l3(f"{label}.{field}", pc.get(field))
        if err:
            return err
    if pc.get("kind") == "file_exists":
        exp = str(pc.get("expected") or "").strip()
        if not exp or ".." in exp:
            return f"Unsafe file_exists path in {label}."
        # Validate static path safety against L3 patterns (allow $arg_N placeholders only when safe)
        if not _SLOT_TOKEN_RE.search(exp):
            _, path_err = tier0._validate_tier0_path(exp)
            if path_err is not None:
                return f"L3/restricted file_exists target in {label}: {path_err.get('error', 'denied')}"
    return None


def _describe_step(step: Dict[str, Any]) -> str:
    loc = step.get("locator") or {}
    target = (
        str(loc.get("name") or "").strip()
        or str(loc.get("automationId") or "").strip()
        or str(loc.get("controlType") or "").strip()
        or "target"
    )
    act = str(step.get("action") or "invoke")
    val = step.get("valTemplate")
    if val is not None and val != "":
        return f"{act} -> {target} ({val})"
    return f"{act} -> {target}"


def inspect_skill_pack(
    raw_pack: Any,
    state_dir: Optional[Path] = None,
    override_skill_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Validate an untrusted .cuskill.json pack, run strict L3 hard-deny scan,
    recompute L2 step classifications locally, and generate a human-readable
    review preview + previewHash (anti-TOCTOU lock).
    """
    if isinstance(raw_pack, str):
        try:
            raw_pack = json.loads(raw_pack)
        except json.JSONDecodeError as exc:
            return {"ok": False, "status": "INVALID_PACK", "detail": f"Invalid JSON: {exc}"}

    if not isinstance(raw_pack, dict):
        return {"ok": False, "status": "INVALID_PACK", "detail": "Skill pack root must be a JSON object."}

    if raw_pack.get("skillHmac") is not None:
        # Never trust a foreign HMAC; warn and ignore it during normalization.
        foreign_hmac_present = True
    else:
        foreign_hmac_present = False

    schema_ver = str(raw_pack.get("schemaVersion") or "").strip()
    if schema_ver != SKILL_PACK_SCHEMA_VERSION:
        return {
            "ok": False,
            "status": "UNSUPPORTED_SCHEMA",
            "detail": f"Expected schemaVersion '{SKILL_PACK_SCHEMA_VERSION}', got '{schema_ver or 'missing'}'.",
        }

    raw_skill_id = override_skill_id if override_skill_id not in (None, "") else raw_pack.get("skillId")
    try:
        safe_id = validate_skill_id(str(raw_skill_id or ""))
    except ValueError as exc:
        code = "DENIED_L3" if "DENIED_L3" in str(exc) else "INVALID_SKILL_ID"
        return {"ok": False, "status": code, "detail": str(exc)}

    raw_steps = raw_pack.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        return {"ok": False, "status": "INVALID_PACK", "detail": "Skill pack must contain at least 1 step."}
    if len(raw_steps) > MAX_PACK_STEPS:
        return {"ok": False, "status": "INVALID_PACK", "detail": f"Skill pack exceeds max {MAX_PACK_STEPS} steps."}

    # Optional checksum check against original pack payload before any skillId override
    declared_sha = str(raw_pack.get("contentSha256") or "").strip().lower()
    if declared_sha:
        try:
            orig_body = _portable_pack_body(raw_pack)
        except (SkillPackError, ValueError) as exc:
            return {"ok": False, "status": "INVALID_PACK", "detail": str(exc)}
        actual_sha = _canonical_sha256(orig_body).lower()
        if not hmac.compare_digest(declared_sha, actual_sha):
            return {
                "ok": False,
                "status": "CHECKSUM_MISMATCH",
                "detail": "Pack contentSha256 does not match payload (file corrupted or modified).",
            }

    win = _sanitize_window(raw_pack.get("targetWindow"))
    if is_l3_window(win, state_dir=None, force_strict=True):
        return {
            "ok": False,
            "status": "DENIED_L3",
            "detail": f"Target window '{win.get('processName') or win.get('title')}' is blocked by strict L3 policy.",
        }

    desc = str(raw_pack.get("description") or "").strip()
    desc_err = _check_text_l3("description", desc)
    if desc_err:
        return {"ok": False, "status": "DENIED_L3", "detail": desc_err}

    # Validate inputSchema
    raw_schema = raw_pack.get("inputSchema") if isinstance(raw_pack.get("inputSchema"), dict) else {}
    raw_props = raw_schema.get("properties") if isinstance(raw_schema.get("properties"), dict) else {}
    if len(raw_props) > MAX_PACK_SLOTS:
        return {"ok": False, "status": "INVALID_PACK", "detail": f"Too many input slots (max {MAX_PACK_SLOTS})."}

    clean_props: Dict[str, Any] = {}
    for k, v in raw_props.items():
        sk = str(k).strip()
        if not _SLOT_NAME_RE.match(sk):
            return {"ok": False, "status": "INVALID_PACK", "detail": f"Invalid slot name '{sk}'; expected arg_0..arg_N."}
        meta = v if isinstance(v, dict) else {}
        slot_desc = str(meta.get("description") or sk)
        err = _check_text_l3(f"inputSchema.{sk}.description", slot_desc)
        if err:
            return {"ok": False, "status": "DENIED_L3", "detail": err}
        examples_clean: List[str] = []
        for ex in (meta.get("examples") or [])[:5]:
            ex_s = str(ex)
            ex_err = _check_text_l3(f"inputSchema.{sk}.examples", ex_s)
            if ex_err:
                return {"ok": False, "status": "DENIED_L3", "detail": ex_err}
            examples_clean.append(ex_s)
        stype = str(meta.get("type") or "string").strip().lower()
        clean_props[sk] = {
            "type": stype if stype in {"string", "number"} else "string",
            "description": slot_desc,
            "examples": examples_clean,
        }

    normalized_steps: List[Dict[str, Any]] = []
    steps_preview: List[Dict[str, Any]] = []
    warnings: List[str] = []
    if foreign_hmac_present:
        warnings.append("Foreign skillHmac was ignored and stripped; skill will be re-signed with local session.key.")

    referenced_slots: set[str] = set()
    l2_step_count = 0
    requires_approval = bool(raw_pack.get("requiresApproval", False))

    for idx, raw_st in enumerate(raw_steps):
        if not isinstance(raw_st, dict):
            return {"ok": False, "status": "INVALID_PACK", "detail": f"Step {idx} must be a JSON object."}

        src = str(raw_st.get("source") or "uia").strip().lower()
        if src not in _ALLOWED_SOURCES:
            return {"ok": False, "status": "INVALID_PACK", "detail": f"Step {idx}: invalid source '{src}'."}

        act = str(raw_st.get("action") or "").strip().lower()
        if act == "click":
            act = "invoke"
        elif act == "key":
            act = "hotkey"
        if act not in _ALLOWED_ACTIONS:
            return {"ok": False, "status": "INVALID_PACK", "detail": f"Step {idx}: unsupported action '{act}'."}

        raw_loc = raw_st.get("locator")
        if not isinstance(raw_loc, dict):
            return {"ok": False, "status": "INVALID_PACK", "detail": f"Step {idx}: locator must be an object."}
        try:
            loc = DurableLocator.from_dict(raw_loc).to_dict()
        except (TypeError, ValueError) as exc:
            return {"ok": False, "status": "INVALID_PACK", "detail": f"Step {idx}: invalid locator: {exc}"}

        for lf in ("automationId", "controlType", "name", "className", "expectedOrigin"):
            lerr = _check_text_l3(f"step[{idx}].locator.{lf}", loc.get(lf))
            if lerr:
                return {"ok": False, "status": "DENIED_L3", "detail": lerr}

        val_tmpl = None if raw_st.get("valTemplate") is None else str(raw_st.get("valTemplate"))
        if val_tmpl is not None:
            verr = _check_text_l3(f"step[{idx}].valTemplate", val_tmpl)
            if verr:
                return {"ok": False, "status": "DENIED_L3", "detail": verr}
            if act in {"hotkey", "press_key"} and val_tmpl and not _SLOT_TOKEN_RE.search(val_tmpl):
                try:
                    val_tmpl, _, _ = normalize_key_combo(val_tmpl)
                except ValueError as exc:
                    return {"ok": False, "status": "INVALID_PACK", "detail": f"Step {idx}: invalid hotkey '{val_tmpl}': {exc}"}
            referenced_slots.update(_SLOT_TOKEN_RE.findall(val_tmpl))

        try:
            pc = _sanitize_postcondition(raw_st.get("postcondition"))
        except SkillPackError as exc:
            return {"ok": False, "status": exc.code, "detail": f"Step {idx}: {exc.detail}"}

        pc_err = _check_postcondition_l3(f"step[{idx}].postcondition", pc)
        if pc_err:
            return {"ok": False, "status": "DENIED_L3", "detail": pc_err}
        if pc and pc.get("expected"):
            referenced_slots.update(_SLOT_TOKEN_RE.findall(str(pc["expected"])))

        # Strict local policy classification (ignores Turbo/Unrestricted & never trusts foreign downgrade)
        raw_cmd = (val_tmpl or "") if act in {"press_key", "hotkey", "type_text"} else f"{act} {val_tmpl or ''}"
        local_lvl, local_reason = classify_action(win, loc, act, raw_cmd, state_dir=None, force_strict=True)
        declared_lvl = str(raw_st.get("policyLevel") or "L1").strip().upper()
        if declared_lvl not in _POLICY_RANK:
            declared_lvl = "L1"
        if local_lvl == "L3" or declared_lvl == "L3":
            return {
                "ok": False,
                "status": "DENIED_L3",
                "detail": f"Step {idx} blocked by strict L3 policy: {local_reason}",
            }

        eff_lvl = local_lvl if _POLICY_RANK[local_lvl] >= _POLICY_RANK[declared_lvl] else declared_lvl
        if _POLICY_RANK[local_lvl] > _POLICY_RANK[declared_lvl]:
            warnings.append(
                f"Step {idx} upgraded from declared {declared_lvl} to {local_lvl} by local strict policy ({local_reason})."
            )
        if eff_lvl == "L2":
            l2_step_count += 1
            requires_approval = True

        step_obj = {
            "stepIndex": idx,
            "source": src,
            "action": act,
            "valTemplate": val_tmpl,
            "policyLevel": eff_lvl,
            "locator": loc,
            "postcondition": pc,
        }
        normalized_steps.append(step_obj)
        steps_preview.append(
            {
                "stepIndex": idx,
                "source": src,
                "action": act,
                "target": str(loc.get("name") or loc.get("automationId") or loc.get("controlType") or ""),
                "valTemplate": val_tmpl,
                "policyLevel": eff_lvl,
                "policyReason": local_reason,
                "postcondition": (pc or {}).get("kind") if pc else None,
                "summary": _describe_step(step_obj),
            }
        )

    # Ensure every referenced $arg_N exists in inputSchema
    for slot_name in sorted(referenced_slots):
        if slot_name not in clean_props:
            clean_props[slot_name] = {"type": "string", "description": slot_name, "examples": []}
    req_slots = sorted(
        set(
            [str(r).strip() for r in (raw_schema.get("required") or []) if str(r).strip() in clean_props]
            + list(referenced_slots)
        )
    )

    try:
        final_pc = _sanitize_postcondition(raw_pack.get("finalPostcondition"))
    except SkillPackError as exc:
        return {"ok": False, "status": exc.code, "detail": f"finalPostcondition: {exc.detail}"}
    fpc_err = _check_postcondition_l3("finalPostcondition", final_pc)
    if fpc_err:
        return {"ok": False, "status": "DENIED_L3", "detail": fpc_err}

    # Compute deterministic structural signature matching SkillCompiler format
    sig_trace = {"targetWindow": win, "steps": normalized_steps}
    struct_sig = extract_structural_signature(sig_trace)

    candidate_skill: Dict[str, Any] = {
        "skillId": safe_id,
        "version": max(1, int(raw_pack.get("version") or 1)),
        "description": desc or f"Imported skill '{safe_id}' for {win.get('processName') or 'app'}",
        "structuralSignature": struct_sig,
        "targetWindow": win,
        "inputSchema": {
            "type": "object",
            "properties": clean_props,
            "required": req_slots,
        },
        "steps": normalized_steps,
        "requiresApproval": requires_approval,
        "finalPostcondition": final_pc,
        "compiledFromTraces": [],
        "stats": {"runs": 0, "heals": 0, "avgStepMs": 0.0},
    }

    preview_hash = _canonical_sha256(candidate_skill)
    overwrite_conflict = False
    if state_dir is not None:
        try:
            overwrite_conflict = SkillStore(state_dir).skill_path(safe_id).exists()
        except ValueError:
            overwrite_conflict = False

    return {
        "ok": True,
        "status": "PREVIEW_READY",
        "previewHash": preview_hash,
        "overwriteConflict": overwrite_conflict,
        "preview": {
            "schemaVersion": SKILL_PACK_SCHEMA_VERSION,
            "skillId": safe_id,
            "version": candidate_skill["version"],
            "description": candidate_skill["description"],
            "targetWindow": win,
            "slots": list(clean_props.keys()),
            "inputSchema": candidate_skill["inputSchema"],
            "stepCount": len(normalized_steps),
            "l2StepCount": l2_step_count,
            "requiresApproval": requires_approval,
            "steps": steps_preview,
            "warnings": warnings,
        },
        "_candidateSkill": candidate_skill,
    }


def import_skill_pack(
    state_dir: Path,
    raw_pack: Any,
    *,
    confirmed: bool = False,
    expected_preview_hash: Optional[str] = None,
    override_skill_id: Optional[str] = None,
    overwrite: bool = False,
    actor: str = "control_center_ui",
) -> Dict[str, Any]:
    """
    Two-phase safe import of a portable .cuskill.json pack:
      1. Strict L3/L2 static scan + preview generation.
      2. Requires explicit confirmed=True (+ previewHash match when supplied) before
         re-signing with local session.key via SkillStore.save() and WORM auditing.
    """
    sd = Path(state_dir)
    audit = WormAuditLog(sd)
    inspected = inspect_skill_pack(raw_pack, state_dir=sd, override_skill_id=override_skill_id)
    if not inspected.get("ok"):
        status = str(inspected.get("status") or "INVALID_PACK")
        lvl = "L3" if status == "DENIED_L3" else "L2"
        audit.append(lvl, actor, str(override_skill_id or "pack"), "skill_import", status, {"detail": inspected.get("detail")})
        return inspected

    candidate = inspected.pop("_candidateSkill")
    preview_hash = str(inspected["previewHash"])
    skill_id = str(candidate["skillId"])

    if not confirmed:
        return {
            "ok": False,
            "status": "IMPORT_CONFIRM_REQUIRED",
            "detail": "Explicit L2 human confirmation is required before signing an external skill pack.",
            "previewHash": preview_hash,
            "overwriteConflict": inspected["overwriteConflict"],
            "preview": inspected["preview"],
        }

    if expected_preview_hash is not None:
        exp_h = str(expected_preview_hash).strip().lower()
        if not exp_h or not hmac.compare_digest(exp_h, preview_hash.lower()):
            audit.append(
                "L2",
                actor,
                skill_id,
                "skill_import",
                "PREVIEW_HASH_MISMATCH",
                {"detail": "Pack changed between preview and L2 confirmation."},
            )
            return {
                "ok": False,
                "status": "PREVIEW_HASH_MISMATCH",
                "detail": "Skill pack contents changed after preview. Re-run preview before confirming.",
            }

    store = SkillStore(sd)
    if store.skill_path(skill_id).exists() and not overwrite:
        return {
            "ok": False,
            "status": "SKILL_EXISTS",
            "detail": f"Skill '{skill_id}' already exists. Pass overwrite=true or choose another skillId.",
            "previewHash": preview_hash,
            "overwriteConflict": True,
            "preview": inspected["preview"],
        }

    saved_path = store.save(candidate)
    audit.append(
        "L2",
        actor,
        skill_id,
        "skill_import",
        "IMPORTED_SIGNED",
        {
            "previewHash": preview_hash[:16],
            "steps": len(candidate["steps"]),
            "requiresApproval": bool(candidate["requiresApproval"]),
            "overwrite": bool(overwrite),
        },
    )
    return {
        "ok": True,
        "status": "IMPORTED_SIGNED",
        "skillId": skill_id,
        "path": str(saved_path),
        "previewHash": preview_hash,
        "requiresApproval": bool(candidate["requiresApproval"]),
        "preview": inspected["preview"],
    }
