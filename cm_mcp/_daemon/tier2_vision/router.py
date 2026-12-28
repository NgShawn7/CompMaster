"""
Router for Tier 2 Vision trigger conditions.
"""

from typing import Dict, Any, Optional, Tuple
from pathlib import Path

try:
    from cm_mcp._cli.policy import is_l3_window
except ImportError:
    def is_l3_window(win: Optional[Dict[str, Any]], state_dir: Optional[Path] = None, force_strict: bool = False) -> bool:
        return False

_TEXT_TERMINAL_EXCLUSIONS = frozenset({
    "notepad.exe",
    "notepad",
    "windowsterminal.exe",
    "windowsterminal",
    "powershell.exe",
    "powershell",
    "pwsh.exe",
    "pwsh",
    "cmd.exe",
    "cmd",
    "conhost.exe",
    "conhost",
})

# UIA "grid"/"table"/"text" patterns are informational only; they must not be
# treated as interactive patterns when classifying empty containers or trees.
_INFORMATIONAL_PATTERNS = frozenset({"grid", "table", "text"})


def _process_basename(process_name: Any) -> str:
    raw = str(process_name or "").strip().replace("\\", "/")
    return raw.rsplit("/", 1)[-1].lower() if raw else ""


def _has_operational_patterns(element: Dict[str, Any]) -> bool:
    patterns = element.get("patterns") or []
    return any(str(p).strip().lower() not in _INFORMATIONAL_PATTERNS for p in patterns)


def _find_largest_empty_container(
    elements: list[Dict[str, Any]],
    win_w: float,
    win_h: float,
) -> Tuple[float, Optional[Dict[str, int]]]:
    """Return (max_area_ratio, focus_rect) for the largest Pane/Custom/Document/Group with no interactive children."""
    if win_w <= 0 or win_h <= 0:
        return (0.0, None)
    win_area = win_w * win_h
    best_ratio = 0.0
    best_rect: Optional[Dict[str, int]] = None

    for el in elements:
        ctype = str(el.get("controlType") or "")
        if ctype not in ("Pane", "Custom", "Document", "Group"):
            continue
        eb = el.get("bounds") or {}
        if not isinstance(eb, dict):
            continue
        ex, ey = float(eb.get("x", 0)), float(eb.get("y", 0))
        ew, eh = float(eb.get("w", 0)), float(eb.get("h", 0))
        ratio = (ew * eh) / win_area if win_area > 0 else 0.0
        if ratio <= 0.40 or ratio <= best_ratio:
            continue

        has_interactive = False
        for child in elements:
            if child is el:
                continue
            cb = child.get("bounds") or {}
            if not isinstance(cb, dict):
                continue
            cx, cy = float(cb.get("x", 0)), float(cb.get("y", 0))
            cw, ch = float(cb.get("w", 0)), float(cb.get("h", 0))
            if cx >= ex and cy >= ey and (cx + cw) <= (ex + ew) and (cy + ch) <= (ey + eh):
                if _has_operational_patterns(child):
                    has_interactive = True
                    break
        if not has_interactive:
            best_ratio = ratio
            best_rect = {"x": int(round(ex)), "y": int(round(ey)), "w": int(round(ew)), "h": int(round(eh))}

    return (best_ratio, best_rect)


def analyze_uia_blindspot(
    snapshot: Dict[str, Any],
    *,
    grounding_configured: bool = False,
) -> Dict[str, Any]:
    """
    Detect UIA blindspots (sparse tree, large empty canvas/Pane, or empty Tier 2 vision result)
    and return a compact escalation recommendation with focusRect.
    """
    window = snapshot.get("window") or {}
    if is_l3_window(window):
        return {
            "needed": False,
            "code": "L3_SENSITIVE_WINDOW_SKIP",
            "reason": "",
            "focusRect": None,
            "suggestedAction": "",
        }

    win_bounds = window.get("bounds") if isinstance(window.get("bounds"), dict) else {}
    win_x = float(win_bounds.get("x", 0))
    win_y = float(win_bounds.get("y", 0))
    win_w = float(win_bounds.get("w", 0))
    win_h = float(win_bounds.get("h", 0))
    title_cutoff = float(window.get("clientTopOffset") if window.get("clientTopOffset") is not None else 28.0)

    elements = snapshot.get("elements") or []
    kept = len(elements)
    interactive_count = 0
    for el in elements:
        bounds = el.get("bounds") or {}
        ey = float(bounds.get("y", 0)) if isinstance(bounds, dict) else 0.0
        if _has_operational_patterns(el) and (win_h <= 0 or ey >= win_y + title_cutoff):
            interactive_count += 1

    client_rect: Optional[Dict[str, int]] = None
    if win_w > 64 and win_h > 64:
        cy = int(round(win_y + min(title_cutoff, win_h * 0.25)))
        ch = max(32, int(round(win_h - min(title_cutoff, win_h * 0.25))))
        client_rect = {"x": int(round(win_x)), "y": cy, "w": int(round(win_w)), "h": ch}

    computed_ratio, empty_rect = _find_largest_empty_container(elements, win_w, win_h)
    max_empty_ratio = max(float(snapshot.get("maxEmptyContainerRatio") or 0.0), computed_ratio)

    hwnd = str(window.get("hwnd") or "").strip()
    proc = str(window.get("processName") or "").strip()
    is_text_terminal = _process_basename(proc) in _TEXT_TERMINAL_EXCLUSIONS
    target_arg = f'hwnd="{hwnd}"' if hwnd else (f'app="{proc}"' if proc else "")

    code = "SUFFICIENT_UIA_COVERAGE"
    reason = ""
    focus_rect: Optional[Dict[str, int]] = None

    if snapshot.get("visionTriggered") and (int(snapshot.get("visionCount") or 0) == 0 or snapshot.get("visionError")):
        code = "VISION_LOW_COVERAGE"
        reason = f"Tier 2 OCR/Sobel found 0 vision elements on {proc or 'window'}"
        focus_rect = empty_rect or client_rect
    elif (not is_text_terminal) and max_empty_ratio > 0.40:
        code = "EMPTY_CANVAS_CONTAINER"
        pct = int(round(max_empty_ratio * 100))
        reason = f"Empty canvas/Pane covers {pct}% of {int(win_w)}x{int(win_h)} window"
        focus_rect = empty_rect or client_rect
    elif (win_w > 300 and win_h > 300 and (kept <= 3 or interactive_count < 3)) or (win_w <= 0 and win_h <= 0 and kept <= 3):
        code = "SPARSE_UIA_TREE"
        dim = f"{int(win_w)}x{int(win_h)}" if (win_w > 0 and win_h > 0) else "unknown-size"
        reason = f"Sparse UIA tree (kept={kept}, interactive={interactive_count} on {dim})"
        focus_rect = client_rect

    if code == "SUFFICIENT_UIA_COVERAGE":
        return {
            "needed": False,
            "code": code,
            "reason": "",
            "focusRect": None,
            "suggestedAction": "",
        }

    suggestions: list[str] = []
    if not snapshot.get("somImagePath"):
        if target_arg:
            suggestions.append(f"cm_state({target_arg}, vision=true, som=true)")
        else:
            suggestions.append("cm_state(vision=true, som=true)")
    if focus_rect is not None:
        rect_s = f"{focus_rect['x']},{focus_rect['y']},{focus_rect['w']},{focus_rect['h']}"
        if target_arg:
            suggestions.append(f'cm_crop({target_arg}, rect="{rect_s}")')
        else:
            suggestions.append(f'cm_crop(rect="{rect_s}")')
    if grounding_configured:
        if target_arg:
            suggestions.append(f'cm_state({target_arg}, ground="<visual target>")')
        else:
            suggestions.append('cm_state(ground="<visual target>")')

    return {
        "needed": True,
        "code": code,
        "reason": reason,
        "focusRect": focus_rect,
        "suggestedAction": " or ".join(suggestions),
    }


def should_trigger_tier2(snapshot: Dict[str, Any], force_vision: bool = False) -> Tuple[bool, str]:
    """
    Determine whether Tier 2 Vision processing should be triggered for a given UIA snapshot.
    """
    window = snapshot.get("window", {})
    if is_l3_window(window):
        return (False, "L3_SENSITIVE_WINDOW_SKIP")

    if force_vision:
        return (True, "FORCED_VISION_FLAG")

    win_bounds = window.get("bounds", {})
    win_w = float(win_bounds.get("w", 0))
    win_h = float(win_bounds.get("h", 0))
    win_y = float(win_bounds.get("y", 0))

    elements = snapshot.get("elements", [])
    title_cutoff = float(window.get("clientTopOffset") if window.get("clientTopOffset") is not None else 28.0)
    interactive_count = 0
    for el in elements:
        bounds = el.get("bounds", {})
        ey = float(bounds.get("y", 0))
        if _has_operational_patterns(el) and ey >= win_y + title_cutoff:
            interactive_count += 1

    if win_w > 300 and win_h > 300 and interactive_count < 3:
        return (True, f"SPARSE_UIA_TREE ({interactive_count} interactive nodes on {int(win_w)}x{int(win_h)})")

    max_empty_ratio = float(snapshot.get("maxEmptyContainerRatio") or 0.0)
    if max_empty_ratio == 0.0 and win_w > 0 and win_h > 0:
        computed_ratio, _ = _find_largest_empty_container(elements, win_w, win_h)
        if computed_ratio > 0.40:
            max_empty_ratio = max(computed_ratio, 0.45)

    is_text_terminal = _process_basename(window.get("processName")) in _TEXT_TERMINAL_EXCLUSIONS
    if (not is_text_terminal) and max_empty_ratio > 0.40:
        return (True, f"EMPTY_CANVAS_CONTAINER ({max_empty_ratio:.2f} > 0.40)")

    return (False, "SUFFICIENT_UIA_COVERAGE")
