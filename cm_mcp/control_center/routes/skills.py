"""GET routes for the skills domain of the Control Center HTTP API."""
from __future__ import annotations
from typing import Any, Dict
import cm_mcp.control_center as cc


def handle_get(self, path: str, parsed_url: Any) -> bool:
    sd = self.ctx.sd
    # Late-bound aliases through cm_mcp.control_center keep monkeypatch hooks working.
    SkillTamperedError = cc.SkillTamperedError
    collect_skill_studio_state = cc.collect_skill_studio_state
    export_skill_pack = cc.export_skill_pack
    json = cc.json
    parse_qs = cc.parse_qs

    if path == "/api/skills":
        if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
            self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
            return True
        self._send_json(200, collect_skill_studio_state(sd))
        return True

    if path == "/api/skills/export":
        if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
            self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
            return True
        qs = parse_qs(parsed_url.query)
        sid = (qs.get("id") or [""])[0].strip()
        try:
            pack = export_skill_pack(sd, sid)
        except SkillTamperedError as exc:
            self._send_json(409, {"ok": False, "status": "SKILL_TAMPERED", "detail": exc.detail})
            return True
        except (FileNotFoundError, ValueError) as exc:
            self._send_json(404, {"ok": False, "status": "SKILL_NOT_FOUND", "detail": str(exc)})
            return True
        raw = (json.dumps(pack, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{pack["skillId"]}.cuskill.json"')
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)
        return True

    return False

def handle_post(self, path: str, body: Dict[str, Any], audit: Any) -> bool:
    sd = self.ctx.sd
    # Late-bound aliases through cm_mcp.control_center keep monkeypatch hooks working.
    SkillCompilationError = cc.SkillCompilationError
    SkillStore = cc.SkillStore
    TraceRecorder = cc.TraceRecorder
    compile_skill_from_traces = cc.compile_skill_from_traces
    import_skill_pack = cc.import_skill_pack
    inspect_skill_pack = cc.inspect_skill_pack
    mine_compilable_skills = cc.mine_compilable_skills
    time = cc.time
    validate_skill_id = cc.validate_skill_id

    if path == "/api/skills/trace/start":
        label = str(body.get("label") or "").strip()[:80]
        res = TraceRecorder(sd).start_trace(label=label)
        audit.append("L1", "control_center_ui", "skill_trace", "trace_start", "TRACE_STARTED", {"label": label})
        self._send_json(200, res)
        return True

    if path == "/api/skills/trace/stop":
        res = TraceRecorder(sd).end_trace()
        audit.append("L1", "control_center_ui", "skill_trace", "trace_stop", str(res.get("status") or "STOPPED"), {"steps": res.get("stepCount", 0)})
        self._send_json(200 if res.get("ok") else 409, res)
        return True

    if path == "/api/skills/mine":
        try:
            min_runs = max(2, int(body.get("minRuns") or 2))
        except (TypeError, ValueError):
            min_runs = 2
        res = mine_compilable_skills(sd, min_runs=min_runs)
        audit.append("L1", "control_center_ui", "skills", "skill_mine", "MINED", {"compiled": len(res.get("compiled") or [])})
        self._send_json(200, res)
        return True

    if path == "/api/skills/compile":
        rec = TraceRecorder(sd)
        raw_ids = body.get("traceIds")
        if isinstance(raw_ids, list) and raw_ids:
            traces = rec.get_traces_by_ids([str(x) for x in raw_ids], include_active=True)
        else:
            all_tr = rec.list_traces(include_active=True)
            traces = all_tr[-2:] if len(all_tr) >= 2 else all_tr
        sid = str(body.get("skillId") or f"skill_{int(time.time())}").strip()
        desc = str(body.get("description") or "").strip()
        try:
            sk = compile_skill_from_traces(sid, traces, description=desc)
            saved = SkillStore(sd).save(sk)
            audit.append("L1", "control_center_ui", sk["skillId"], "skill_compile", "COMPILED", {"traces": sk["compiledFromTraces"]})
            self._send_json(200, {"ok": True, "status": "COMPILED", "path": str(saved), "skill": sk})
        except (SkillCompilationError, ValueError) as exc:
            code = getattr(exc, "code", "COMPILE_FAILED")
            detail = getattr(exc, "detail", str(exc))
            audit.append("L1", "control_center_ui", sid, "skill_compile", code, {"detail": detail})
            self._send_json(400, {"ok": False, "status": code, "detail": detail})
        return True

    if path == "/api/skills/import/preview":
        raw_pack = body.get("pack")
        override_id = body.get("skillId")
        res = inspect_skill_pack(raw_pack, state_dir=sd, override_skill_id=override_id)
        res.pop("_candidateSkill", None)
        code = 200 if res.get("ok") else (403 if res.get("status") == "DENIED_L3" else 400)
        self._send_json(code, res)
        return True

    if path == "/api/skills/import/confirm":
        raw_pack = body.get("pack")
        override_id = body.get("skillId")
        preview_hash = body.get("previewHash")
        confirmed = bool(body.get("confirmed", False))
        overwrite = bool(body.get("overwrite", False))
        res = import_skill_pack(
            sd,
            raw_pack,
            confirmed=confirmed,
            expected_preview_hash=str(preview_hash) if preview_hash is not None else "",
            override_skill_id=override_id,
            overwrite=overwrite,
            actor="control_center_ui",
        )
        st = str(res.get("status") or "")
        if res.get("ok"):
            code = 200
        elif st == "DENIED_L3":
            code = 403
        elif st in {"IMPORT_CONFIRM_REQUIRED", "PREVIEW_HASH_MISMATCH", "SKILL_EXISTS"}:
            code = 409
        else:
            code = 400
        self._send_json(code, res)
        return True

    if path == "/api/skills/delete":
        sid = str(body.get("skillId") or "").strip()
        try:
            validate_skill_id(sid)
            deleted = SkillStore(sd).delete(sid)
            audit.append("L2", "control_center_ui", sid, "skill_delete", "DELETED" if deleted else "NOT_FOUND", {})
            self._send_json(200 if deleted else 404, {"ok": deleted, "status": "DELETED" if deleted else "NOT_FOUND", "skillId": sid})
        except ValueError as exc:
            self._send_json(400, {"ok": False, "status": "INVALID_SKILL_ID", "detail": str(exc)})
        return True

    return False
