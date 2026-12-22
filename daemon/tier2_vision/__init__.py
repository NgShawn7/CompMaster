# daemon/tier2_vision package
from .router import should_trigger_tier2, analyze_uia_blindspot
from .ocr_engine import set_ocr_provider, run_ocr, group_ocr_words_to_phrases, close_ocr_worker
from .detector import read_png_rgba, compute_patch_dhash_from_rgba, hash_similarity, normalize_detected_boxes, register_onnx_detector, detect_ui_elements
from .fusion import compute_iou, containment_ratio, overlap_ratio, fuse_uia_and_vision
from .word_span import find_phrase_box, resolve_word_span_drag
from .som_renderer import render_som_overlay
from .grounding_vlm import (
    get_grounding_config,
    get_grounding_status_public,
    validate_grounding_url,
    parse_grounding_response,
    ground_target_with_local_vlm,
)
