"""Opt-in Local Grounding VLM fallback client (OpenAI-compatible Ollama / llama.cpp, pure stdlib)."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse
import urllib.error
import urllib.request

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
CLI_DIR = ROOT_DIR / "cli"
for _p in (str(ROOT_DIR), str(CLI_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from policy import is_guard_target, is_l3_sensitive_text, is_l3_window
from policy_profile import get_env
from daemon.pip_isolation import validate_pip_window_py
from .detector import compute_patch_dhash_from_rgba, read_png_rgba

DEFAULT_GROUNDING_MODEL = "ui-tars-2b"
DEFAULT_GROUNDING_TIMEOUT_S = 15.0
MAX_GROUNDING_RESPONSE_BYTES = 1024 * 1024
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

_POINT_TAG_RE = re.compile(r"<point>\s*(-?\d+(?:\.\d+)?)\s*[,\s]\s*(-?\d+(?:\.\d+)?)\s*</point>", re.IGNORECASE)
_START_BOX_4_RE = re.compile(
    r"start_box\s*=\s*['\"]?\s*[\(\[]\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*[\)\]]",
    re.IGNORECASE,
)
_START_BOX_2_RE = re.compile(
    r"start_box\s*=\s*['\"]?\s*[\(\[]\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*[\)\]]",
    re.IGNORECASE,
)
_BBOX_JSON_RE = re.compile(r"\{[^{}]*\}", re.DOTALL)


def get_grounding_config() -> Dict[str, Any]:
    url = str(get_env("CM_GROUNDING_URL", "CU_GROUNDING_URL") or "").strip()
    model = str(get_env("CM_GROUNDING_MODEL", "CU_GROUNDING_MODEL") or DEFAULT_GROUNDING_MODEL).strip() or DEFAULT_GROUNDING_MODEL
    api_key = str(get_env("CM_GROUNDING_API_KEY", "CU_GROUNDING_API_KEY") or "").strip()
    coord_mode = str(get_env("CM_GROUNDING_COORD_MODE", "CU_GROUNDING_COORD_MODE") or "auto").strip().lower()
    if coord_mode not in {"auto", "norm1000", "norm1", "pixel"}:
        coord_mode = "auto"
    allow_remote = str(get_env("CM_GROUNDING_ALLOW_REMOTE", "CU_GROUNDING_ALLOW_REMOTE") or "").strip().lower() in {"1", "true", "yes"}
    try:
        timeout_s = max(1.0, min(60.0, float(get_env("CM_GROUNDING_TIMEOUT_S", "CU_GROUNDING_TIMEOUT_S") or DEFAULT_GROUNDING_TIMEOUT_S)))
    except (TypeError, ValueError):
        timeout_s = DEFAULT_GROUNDING_TIMEOUT_S
    return {
        "configured": bool(url),
        "url": url,
        "model": model,
        "apiKey": api_key,
        "coordMode": coord_mode,
        "allowRemote": allow_remote,
        "timeoutS": timeout_s,
    }


def get_grounding_status_public() -> Dict[str, Any]:
    """Safe public status summary (never exposes CM_GROUNDING_API_KEY)."""
    cfg = get_grounding_config()
    host = ""
    if cfg["url"]:
        try:
            host = (urlparse(cfg["url"]).hostname or "").strip().lower()
        except Exception:
            host = ""
    return {
        "configured": bool(cfg["configured"]),
        "model": cfg["model"] if cfg["configured"] else None,
        "endpointHost": host or None,
        "loopbackOnly": not bool(cfg["allowRemote"]),
        "allowRemote": bool(cfg["allowRemote"]),
    }


def validate_grounding_url(url: str, *, allow_remote: bool = False) -> Tuple[bool, str, str]:
    """Validate endpoint scheme and loopback-only policy to prevent accidental screenshot exfiltration."""
    cleaned = (url or "").strip()
    if not cleaned:
        return (False, "NOT_CONFIGURED", "CM_GROUNDING_URL is not configured.")
    try:
        parsed = urlparse(cleaned)
    except Exception as exc:
        return (False, "INVALID_ENDPOINT", f"Invalid CM_GROUNDING_URL: {exc}")
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return (False, "INVALID_ENDPOINT", "CM_GROUNDING_URL must be a valid http:// or https:// URL.")
    host = parsed.hostname.strip().lower()
    if not allow_remote and host not in _LOOPBACK_HOSTS:
        return (
            False,
            "REMOTE_ENDPOINT_BLOCKED",
            f"Refusing to send desktop screenshots to non-loopback host '{host}'. Set CM_GROUNDING_ALLOW_REMOTE=1 to opt in.",
        )
    return (True, "OK", cleaned)


class _SafeGroundingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validate redirect targets against loopback-only policy so screenshots cannot leak via 30x."""

    def __init__(self, *, allow_remote: bool) -> None:
        super().__init__()
        self._allow_remote = allow_remote

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        ok, err_code, detail = validate_grounding_url(str(newurl or ""), allow_remote=self._allow_remote)
        if not ok:
            raise urllib.error.URLError(f"{err_code}: Redirect blocked — {detail}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _scale_pair(
    raw_x: float,
    raw_y: float,
    *,
    img_w: int,
    img_h: int,
    coord_mode: str,
    prefer_norm1000: bool,
) -> Tuple[float, float]:
    """Convert raw coordinates to normalized (0..1, 0..1) ratios within the captured image."""
    mode = coord_mode
    if mode == "auto":
        if 0.0 <= raw_x <= 1.0 and 0.0 <= raw_y <= 1.0:
            mode = "norm1"
        elif prefer_norm1000 and 0.0 <= raw_x <= 1000.0 and 0.0 <= raw_y <= 1000.0:
            mode = "norm1000"
        else:
            mode = "pixel"

    if mode == "norm1":
        return (max(0.0, min(1.0, raw_x)), max(0.0, min(1.0, raw_y)))
    if mode == "norm1000":
        return (max(0.0, min(1.0, raw_x / 1000.0)), max(0.0, min(1.0, raw_y / 1000.0)))
    return (
        max(0.0, min(1.0, raw_x / max(1.0, float(img_w)))),
        max(0.0, min(1.0, raw_y / max(1.0, float(img_h)))),
    )


def parse_grounding_response(
    text: str,
    *,
    img_w: int,
    img_h: int,
    target_bounds: Dict[str, Any],
    coord_mode: str = "auto",
) -> Optional[Dict[str, Any]]:
    """
    Parse UI-TARS, Qwen2.5-VL, OS-Atlas, or generic JSON coordinates from a grounding VLM reply
    and map them into clamped desktop screen bounds {x, y, w, h}.
    """
    if not text:
        return None
    raw = str(text).strip()
    tb_x = float(target_bounds.get("x", 0))
    tb_y = float(target_bounds.get("y", 0))
    tb_w = max(1.0, float(target_bounds.get("w", img_w or 1)))
    tb_h = max(1.0, float(target_bounds.get("h", img_h or 1)))

    def _finalize_box(nx1: float, ny1: float, nx2: float, ny2: float, fmt: str) -> Dict[str, Any]:
        x1 = tb_x + min(nx1, nx2) * tb_w
        y1 = tb_y + min(ny1, ny2) * tb_h
        x2 = tb_x + max(nx1, nx2) * tb_w
        y2 = tb_y + max(ny1, ny2) * tb_h
        bw = max(16.0, min(tb_w, x2 - x1))
        bh = max(16.0, min(tb_h, y2 - y1))
        x1 = max(tb_x, min(tb_x + tb_w - bw, x1))
        y1 = max(tb_y, min(tb_y + tb_h - bh, y1))
        return {
            "bounds": {"x": int(round(x1)), "y": int(round(y1)), "w": int(round(bw)), "h": int(round(bh))},
            "relX": round((nx1 + nx2) * 0.5, 4),
            "relY": round((ny1 + ny2) * 0.5, 4),
            "format": fmt,
        }

    def _finalize_point(nx: float, ny: float, fmt: str, box_w: float = 28.0, box_h: float = 28.0) -> Dict[str, Any]:
        cx = tb_x + nx * tb_w
        cy = tb_y + ny * tb_h
        bw = min(tb_w, max(16.0, box_w))
        bh = min(tb_h, max(16.0, box_h))
        x1 = max(tb_x, min(tb_x + tb_w - bw, cx - bw * 0.5))
        y1 = max(tb_y, min(tb_y + tb_h - bh, cy - bh * 0.5))
        return {
            "bounds": {"x": int(round(x1)), "y": int(round(y1)), "w": int(round(bw)), "h": int(round(bh))},
            "relX": round(nx, 4),
            "relY": round(ny, 4),
            "format": fmt,
        }

    # 1. UI-TARS <point>x y</point>
    m_pt = _POINT_TAG_RE.search(raw)
    if m_pt:
        nx, ny = _scale_pair(
            float(m_pt.group(1)),
            float(m_pt.group(2)),
            img_w=img_w,
            img_h=img_h,
            coord_mode=coord_mode,
            prefer_norm1000=True,
        )
        return _finalize_point(nx, ny, "ui_tars_point")

    # 2. UI-TARS start_box='(x1,y1,x2,y2)' or '(x,y)'
    m_b4 = _START_BOX_4_RE.search(raw)
    if m_b4:
        nx1, ny1 = _scale_pair(float(m_b4.group(1)), float(m_b4.group(2)), img_w=img_w, img_h=img_h, coord_mode=coord_mode, prefer_norm1000=True)
        nx2, ny2 = _scale_pair(float(m_b4.group(3)), float(m_b4.group(4)), img_w=img_w, img_h=img_h, coord_mode=coord_mode, prefer_norm1000=True)
        return _finalize_box(nx1, ny1, nx2, ny2, "ui_tars_start_box_4")

    m_b2 = _START_BOX_2_RE.search(raw)
    if m_b2:
        nx, ny = _scale_pair(float(m_b2.group(1)), float(m_b2.group(2)), img_w=img_w, img_h=img_h, coord_mode=coord_mode, prefer_norm1000=True)
        return _finalize_point(nx, ny, "ui_tars_start_box_2")

    # 3. JSON objects (Qwen2.5-VL bbox_2d / point, or generic {x, y, w?, h?})
    for m_js in _BBOX_JSON_RE.finditer(raw):
        try:
            obj = json.loads(m_js.group(0))
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        if isinstance(obj.get("bbox_2d"), list) and len(obj["bbox_2d"]) == 4:
            vals = [float(v) for v in obj["bbox_2d"]]
            nx1, ny1 = _scale_pair(vals[0], vals[1], img_w=img_w, img_h=img_h, coord_mode=coord_mode, prefer_norm1000=True)
            nx2, ny2 = _scale_pair(vals[2], vals[3], img_w=img_w, img_h=img_h, coord_mode=coord_mode, prefer_norm1000=True)
            return _finalize_box(nx1, ny1, nx2, ny2, "json_bbox_2d")
        if isinstance(obj.get("point"), list) and len(obj["point"]) == 2:
            nx, ny = _scale_pair(float(obj["point"][0]), float(obj["point"][1]), img_w=img_w, img_h=img_h, coord_mode=coord_mode, prefer_norm1000=True)
            return _finalize_point(nx, ny, "json_point")
        if "x" in obj and "y" in obj:
            rx, ry = float(obj["x"]), float(obj["y"])
            nx, ny = _scale_pair(rx, ry, img_w=img_w, img_h=img_h, coord_mode=coord_mode, prefer_norm1000=False)
            if "w" in obj and "h" in obj and float(obj["w"]) > 0 and float(obj["h"]) > 0:
                rw, rh = float(obj["w"]), float(obj["h"])
                nx2, ny2 = _scale_pair(rx + rw, ry + rh, img_w=img_w, img_h=img_h, coord_mode=coord_mode, prefer_norm1000=False)
                return _finalize_box(nx, ny, nx2, ny2, "json_xywh")
            return _finalize_point(nx, ny, "json_xy")

    return None


def _next_vision_ref_id(elements: List[Dict[str, Any]]) -> str:
    max_idx = 0
    for el in elements or []:
        rid = str(el.get("refId") or "")
        if rid.startswith("v") and rid[1:].isdigit():
            max_idx = max(max_idx, int(rid[1:]))
    return f"v{max_idx + 1}"


def ground_target_with_local_vlm(
    state_dir: Path,
    snapshot: Dict[str, Any],
    query: str,
    *,
    focus_rect: Optional[Dict[str, Any]] = None,
    ipc_caller: Optional[Callable[[Path, str, Dict[str, Any]], Optional[Dict[str, Any]]]] = None,
    engine_caller: Optional[Callable[[List[str]], Dict[str, Any]]] = None,
    max_dim: int = 1024,
) -> Dict[str, Any]:
    """
    Locate a visual UI target via an opt-in local OpenAI-compatible grounding VLM.
    Enforces KILL_SWITCH, PAUSED_FOR_HUMAN, strict L3 denial, PiP fence, loopback-only URL guard,
    and H4 temporary PNG cleanup.
    """
    sd = Path(state_dir)
    if (sd / "KILL_SWITCH").exists():
        return {"ok": False, "status": "KILLED_BY_USER", "detail": "Kill switch active."}
    if (sd / "PAUSED_FOR_HUMAN").exists():
        return {"ok": False, "status": "PAUSED_FOR_HUMAN", "detail": "Paused for human verification."}

    q_clean = str(query or "").strip()
    if not q_clean:
        return {"ok": False, "status": "INVALID_QUERY", "detail": "Grounding query must be non-empty."}

    win = snapshot.get("window") or {}
    if is_guard_target(q_clean) or is_l3_sensitive_text(q_clean):
        return {"ok": False, "status": "DENIED_L3", "detail": "L3 sensitive grounding query is blocked."}
    if is_l3_window(win, state_dir=sd, force_strict=True):
        return {"ok": False, "status": "DENIED_L3", "detail": "L3 sensitive window grounding is blocked."}

    pip_ok, pip_status, pip_detail = validate_pip_window_py(sd, win.get("hwnd"), win.get("pid"))
    if not pip_ok:
        return {"ok": False, "status": pip_status, "detail": pip_detail}

    cfg = get_grounding_config()
    url_ok, url_code, url_detail = validate_grounding_url(cfg["url"], allow_remote=cfg["allowRemote"])
    if not url_ok:
        return {"ok": False, "status": url_code, "detail": url_detail}

    snap_dir = sd / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    tmp_png = snap_dir / f"gnd_{int(time.time() * 1000)}_{secrets.token_hex(3)}.png"
    hwnd = str(win.get("hwnd") or "")
    target_bounds = dict(focus_rect) if isinstance(focus_rect, dict) else dict(win.get("bounds") or {})

    t0 = time.perf_counter()
    try:
        cap_payload: Dict[str, Any] = {
            "hwnd": hwnd,
            "outPath": str(tmp_png),
            "cropRect": focus_rect if isinstance(focus_rect, dict) else None,
            "pad": 0,
            "maxDim": max(128, min(2048, int(max_dim))),
            "detectBoxes": False,
            "includeOcr": False,
            "redactL3Pixels": True,
            "stateDir": str(sd),
        }
        cap_res: Optional[Dict[str, Any]] = None
        if ipc_caller is not None:
            try:
                ipc = ipc_caller(sd, "capture", cap_payload)
                if ipc is not None:
                    cap_res = json.loads(ipc["resultJson"]) if (ipc.get("resultJson") and ipc["resultJson"] != "{}") else ipc
            except Exception:
                cap_res = None
        if cap_res is None and engine_caller is not None:
            cli_args = ["capture", "--hwnd", hwnd, "--out", str(tmp_png), "--max-dim", str(cap_payload["maxDim"]), "--no-boxes", "--state-dir", str(sd)]
            if isinstance(focus_rect, dict):
                cli_args += ["--crop", f"{int(focus_rect['x'])},{int(focus_rect['y'])},{int(focus_rect['w'])},{int(focus_rect['h'])}"]
            cap_res = engine_caller(cli_args)

        if not cap_res or not cap_res.get("ok") or not tmp_png.is_file():
            return {
                "ok": False,
                "status": (cap_res or {}).get("status", "CAPTURE_FAILED"),
                "detail": (cap_res or {}).get("detail") or (cap_res or {}).get("error") or "Failed to capture frame for grounding VLM.",
            }

        png_bytes = tmp_png.read_bytes()
        img_w, img_h = int(cap_res.get("width") or 0), int(cap_res.get("height") or 0)
        rgba_data: Optional[Tuple[int, int, bytes]] = None
        try:
            rgba_data = read_png_rgba(tmp_png)
            if img_w <= 0 or img_h <= 0:
                img_w, img_h = rgba_data[0], rgba_data[1]
        except Exception:
            rgba_data = None
        if not target_bounds.get("w") or not target_bounds.get("h"):
            target_bounds = {"x": 0, "y": 0, "w": max(1, img_w), "h": max(1, img_h)}

        b64_img = base64.b64encode(png_bytes).decode("ascii")
        req_body = {
            "model": cfg["model"],
            "temperature": 0.0,
            "max_tokens": 96,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a precise GUI visual grounding model. Locate the requested UI element in the screenshot "
                        "and respond ONLY with JSON {\"bbox_2d\":[x1,y1,x2,y2]} or {\"point\":[x,y]} in 0-1000 normalized coordinates."
                    ),
                },
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": f"Locate this UI element: {q_clean}"},
                        {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b64_img}"}},
                    ],
                },
            ],
        }
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if cfg["apiKey"]:
            headers["Authorization"] = f"Bearer {cfg['apiKey']}"

        req = urllib.request.Request(
            url_detail,
            data=json.dumps(req_body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        opener = urllib.request.build_opener(_SafeGroundingRedirectHandler(allow_remote=cfg["allowRemote"]))
        try:
            with opener.open(req, timeout=cfg["timeoutS"]) as resp:
                raw_resp = resp.read(MAX_GROUNDING_RESPONSE_BYTES + 1)
                if len(raw_resp) > MAX_GROUNDING_RESPONSE_BYTES:
                    return {
                        "ok": False,
                        "status": "GROUNDING_RESPONSE_TOO_LARGE",
                        "detail": f"Grounding VLM response exceeded {MAX_GROUNDING_RESPONSE_BYTES} bytes limit.",
                    }
                resp_obj = json.loads(raw_resp.decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            return {"ok": False, "status": "GROUNDING_HTTP_ERROR", "detail": f"Grounding VLM HTTP {exc.code}: {exc.reason}"}
        except urllib.error.URLError as exc:
            reason_s = str(exc.reason or exc)
            if "REMOTE_ENDPOINT_BLOCKED" in reason_s:
                return {"ok": False, "status": "REMOTE_ENDPOINT_BLOCKED", "detail": reason_s}
            return {"ok": False, "status": "GROUNDING_UNREACHABLE", "detail": f"Grounding VLM error: {reason_s}"}
        except Exception as exc:
            return {"ok": False, "status": "GROUNDING_UNREACHABLE", "detail": f"Grounding VLM error: {exc}"}

        choices = resp_obj.get("choices") or []
        content = ""
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message") or {}
            content = str(msg.get("content") or choices[0].get("text") or "")

        parsed = parse_grounding_response(
            content,
            img_w=max(1, img_w),
            img_h=max(1, img_h),
            target_bounds=target_bounds,
            coord_mode=cfg["coordMode"],
        )
        if not parsed:
            return {
                "ok": False,
                "status": "GROUNDING_NO_MATCH",
                "detail": f"Grounding VLM did not return valid coordinates for '{q_clean}'.",
                "rawResponse": content[:160],
            }

        patch_hash = "0000000000000000"
        if rgba_data is not None and target_bounds.get("w") and target_bounds.get("h"):
            try:
                rw, rh, rbytes = rgba_data
                eb = parsed["bounds"]
                scale_x = rw / max(1.0, float(target_bounds["w"]))
                scale_y = rh / max(1.0, float(target_bounds["h"]))
                img_box = {
                    "x": max(0, int((eb["x"] - float(target_bounds.get("x", 0))) * scale_x)),
                    "y": max(0, int((eb["y"] - float(target_bounds.get("y", 0))) * scale_y)),
                    "w": max(4, int(eb["w"] * scale_x)),
                    "h": max(4, int(eb["h"] * scale_y)),
                }
                patch_hash = compute_patch_dhash_from_rgba(rbytes, rw, rh, img_box)
            except Exception:
                pass

        ref_id = _next_vision_ref_id(snapshot.get("elements") or [])
        el = {
            "refId": ref_id,
            "controlType": "VisionGrounded",
            "name": q_clean,
            "automationId": "",
            "className": "VisionGrounded",
            "bounds": parsed["bounds"],
            "isEnabled": True,
            "patterns": ["invoke"],
            "source": "vision",
            "groundedBy": cfg["model"],
            "patchHash": patch_hash,
            "confidence": 0.85,
        }
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "ok": True,
            "status": "GROUNDED",
            "element": el,
            "elapsedMs": elapsed_ms,
            "model": cfg["model"],
            "format": parsed["format"],
        }
    finally:
        # H4 Hardening: always unlink temporary raw capture PNG.
        if tmp_png.exists():
            try:
                tmp_png.unlink()
            except OSError:
                pass
