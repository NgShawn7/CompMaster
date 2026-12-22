"""
OCR word-span textual grounding utilities (pure stdlib).

Provides phrase-to-box lookup and drag start/end resolution over WinRT OCR
boxes, supporting both line-level boxes (split proportionally into word spans)
and exact word-level boxes.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


def _clean_num(value: float) -> float | int:
    rounded = round(float(value), 2)
    if rounded == int(rounded):
        return int(rounded)
    return rounded


def _extract_bounds(item: Dict[str, Any]) -> Optional[Dict[str, float]]:
    bounds = item.get("bounds")
    if isinstance(bounds, dict):
        try:
            x = float(bounds.get("x", 0))
            y = float(bounds.get("y", 0))
            w = float(bounds.get("w", 0))
            h = float(bounds.get("h", 0))
        except (TypeError, ValueError):
            return None
    elif all(k in item for k in ("x", "y", "w", "h")):
        try:
            x = float(item.get("x", 0))
            y = float(item.get("y", 0))
            w = float(item.get("w", 0))
            h = float(item.get("h", 0))
        except (TypeError, ValueError):
            return None
    else:
        return None
    if w <= 0 or h <= 0:
        return None
    return {"x": x, "y": y, "w": w, "h": h}


def _iter_raw_boxes(ocr_boxes: Any) -> Iterable[Dict[str, Any]]:
    if isinstance(ocr_boxes, dict):
        if isinstance(ocr_boxes.get("lines"), list):
            for line in ocr_boxes["lines"]:
                if isinstance(line, dict):
                    yield line
            return
        if isinstance(ocr_boxes.get("words"), list):
            for word in ocr_boxes["words"]:
                if isinstance(word, dict):
                    yield word
            return
        yield ocr_boxes
        return
    if isinstance(ocr_boxes, (list, tuple)):
        for item in ocr_boxes:
            if isinstance(item, dict):
                yield item


def _split_box_to_tokens(text: str, bounds: Dict[str, float]) -> List[Dict[str, Any]]:
    words = text.split()
    if not words:
        return []
    x, y, w, h = bounds["x"], bounds["y"], bounds["w"], bounds["h"]
    if len(words) == 1:
        return [
            {
                "text": words[0],
                "bounds": {
                    "x": _clean_num(x),
                    "y": _clean_num(y),
                    "w": _clean_num(w),
                    "h": _clean_num(h),
                },
            }
        ]

    weights = [max(1, len(word)) for word in words]
    total_weight = float(sum(weights))
    tokens: List[Dict[str, Any]] = []
    cursor = x
    for index, (word, weight) in enumerate(zip(words, weights)):
        if index == len(words) - 1:
            word_w = (x + w) - cursor
        else:
            word_w = w * (weight / total_weight)
        tokens.append(
            {
                "text": word,
                "bounds": {
                    "x": _clean_num(cursor),
                    "y": _clean_num(y),
                    "w": _clean_num(max(0.0, word_w)),
                    "h": _clean_num(h),
                },
            }
        )
        cursor += word_w
    return tokens


def _sort_reading_order(tokens: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not tokens:
        return []
    indexed = list(enumerate(tokens))
    indexed.sort(key=lambda pair: (float(pair[1]["bounds"]["y"]), pair[0]))
    rows: List[Dict[str, Any]] = []
    for original_idx, tok in indexed:
        b = tok["bounds"]
        y = float(b["y"])
        h = max(1.0, float(b["h"]))
        center_y = y + h / 2.0
        placed = False
        for row in rows:
            tolerance = max(4.0, 0.5 * min(h, row["h"]))
            if abs(center_y - row["center_y"]) <= tolerance:
                row["items"].append((original_idx, tok))
                placed = True
                break
        if not placed:
            rows.append({"center_y": center_y, "h": h, "items": [(original_idx, tok)]})
    ordered: List[Dict[str, Any]] = []
    for row in rows:
        row["items"].sort(key=lambda pair: (float(pair[1]["bounds"]["x"]), pair[0]))
        ordered.extend(tok for _, tok in row["items"])
    return ordered


def normalize_ocr_tokens(ocr_boxes: Any) -> List[Dict[str, Any]]:
    """Flatten OCR boxes into ordered word tokens.

    Multi-word line boxes are split proportionally across their horizontal span
    [x, x + w]; single-word boxes keep their exact bounds.
    """
    raw_tokens: List[Dict[str, Any]] = []
    for item in _iter_raw_boxes(ocr_boxes):
        # Support nested line payloads such as {"words": [...]} without bounds.
        if "bounds" not in item and not all(k in item for k in ("x", "y", "w", "h")):
            nested_words = item.get("words")
            if isinstance(nested_words, list):
                for word in nested_words:
                    if isinstance(word, dict):
                        text = str(word.get("text") or "").strip()
                        bounds = _extract_bounds(word)
                        if text and bounds is not None:
                            raw_tokens.extend(_split_box_to_tokens(text, bounds))
                continue
        text = str(item.get("text") or "").strip()
        if not text:
            continue
        bounds = _extract_bounds(item)
        if bounds is None:
            continue
        raw_tokens.extend(_split_box_to_tokens(text, bounds))
    return _sort_reading_order(raw_tokens)


def _normalize_phrase_tokens(phrase: Any) -> List[str]:
    return [part.lower() for part in str(phrase or "").strip().split()]


def _merge_bounds(tokens: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    min_x = min(float(tok["bounds"]["x"]) for tok in tokens)
    min_y = min(float(tok["bounds"]["y"]) for tok in tokens)
    max_x = max(float(tok["bounds"]["x"]) + float(tok["bounds"]["w"]) for tok in tokens)
    max_y = max(float(tok["bounds"]["y"]) + float(tok["bounds"]["h"]) for tok in tokens)
    return {
        "x": _clean_num(min_x),
        "y": _clean_num(min_y),
        "w": _clean_num(max_x - min_x),
        "h": _clean_num(max_y - min_y),
    }


def _make_occurrence(
    tokens: Sequence[Dict[str, Any]],
    token_indices: Sequence[int],
    text: str,
    match_type: str,
) -> Dict[str, Any]:
    selected = [tokens[i] for i in token_indices]
    box = _merge_bounds(selected)
    box["text"] = text
    box["match_type"] = match_type
    return {
        "start_idx": min(token_indices),
        "end_idx": max(token_indices),
        "box": box,
    }


def _find_exact_occurrences(tokens: List[Dict[str, Any]], phrase: str) -> List[Dict[str, Any]]:
    q_tokens = _normalize_phrase_tokens(phrase)
    if not q_tokens or not tokens:
        return []
    labels = [str(tok.get("text") or "").strip().lower() for tok in tokens]
    m = len(q_tokens)
    occurrences: List[Dict[str, Any]] = []
    for i in range(0, len(tokens) - m + 1):
        if labels[i : i + m] == q_tokens:
            indices = list(range(i, i + m))
            text = " ".join(str(tokens[j].get("text") or "") for j in indices)
            occurrences.append(_make_occurrence(tokens, indices, text, "exact"))
    return occurrences


def _find_substring_occurrences(tokens: List[Dict[str, Any]], phrase: str) -> List[Dict[str, Any]]:
    q_norm = " ".join(_normalize_phrase_tokens(phrase))
    if not q_norm or not tokens:
        return []
    labels = [str(tok.get("text") or "").strip().lower() for tok in tokens]
    spans: List[Tuple[int, int, int]] = []
    cursor = 0
    for idx, label in enumerate(labels):
        if idx > 0:
            cursor += 1
        start = cursor
        end = start + len(label)
        spans.append((idx, start, end))
        cursor = end
    joined = " ".join(labels)
    occurrences: List[Dict[str, Any]] = []
    search_from = 0
    while True:
        found = joined.find(q_norm, search_from)
        if found < 0:
            break
        found_end = found + len(q_norm)
        hit_indices = [idx for idx, start, end in spans if end > found and start < found_end]
        if hit_indices:
            matched_text = joined[found:found_end]
            occurrences.append(_make_occurrence(tokens, hit_indices, matched_text, "substring"))
        search_from = found + max(1, len(q_norm))
    return occurrences


def _find_phrase_occurrences(tokens: List[Dict[str, Any]], phrase: str) -> List[Dict[str, Any]]:
    exact = _find_exact_occurrences(tokens, phrase)
    if exact:
        return exact
    return _find_substring_occurrences(tokens, phrase)


def find_phrase_box(ocr_boxes: Any, phrase: str) -> Optional[Dict[str, Any]]:
    """Return the merged bounding box of the first exact/substring phrase match."""
    tokens = normalize_ocr_tokens(ocr_boxes)
    occurrences = _find_phrase_occurrences(tokens, phrase)
    if not occurrences:
        return None
    return dict(occurrences[0]["box"])


def resolve_word_span_drag(ocr_boxes: Any, start_phrase: str, end_phrase: str) -> Dict[str, Any]:
    """Resolve start/end drag coordinates for selecting text between two phrases."""
    tokens = normalize_ocr_tokens(ocr_boxes)
    start_occurrences = _find_phrase_occurrences(tokens, start_phrase)
    end_occurrences = _find_phrase_occurrences(tokens, end_phrase)
    if not start_occurrences:
        return {
            "ok": False,
            "status": "PHRASE_NOT_FOUND",
            "detail": f"Start phrase not found: {start_phrase!r}",
        }
    if not end_occurrences:
        return {
            "ok": False,
            "status": "PHRASE_NOT_FOUND",
            "detail": f"End phrase not found: {end_phrase!r}",
        }

    chosen_start: Optional[Dict[str, Any]] = None
    chosen_end: Optional[Dict[str, Any]] = None
    for start_occ in start_occurrences:
        for end_occ in end_occurrences:
            if end_occ["start_idx"] >= start_occ["start_idx"]:
                chosen_start = start_occ
                chosen_end = end_occ
                break
        if chosen_start is not None:
            break
    if chosen_start is None or chosen_end is None:
        return {
            "ok": False,
            "status": "PHRASE_NOT_FOUND",
            "detail": "End phrase occurs before start phrase in reading order.",
        }

    start_box = dict(chosen_start["box"])
    end_box = dict(chosen_end["box"])
    start_x = float(start_box["x"])
    start_y = float(start_box["y"]) + float(start_box["h"]) / 2.0
    end_x = float(end_box["x"]) + float(end_box["w"])
    end_y = float(end_box["y"]) + float(end_box["h"]) / 2.0

    return {
        "ok": True,
        "start": {"x": int(round(start_x)), "y": int(round(start_y))},
        "end": {"x": int(round(end_x)), "y": int(round(end_y))},
        "startBox": start_box,
        "endBox": end_box,
    }
