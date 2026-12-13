"""Structured, analyst-facing verdict explanations.

The explanation is an audit record of how the existing detector reached a
verdict. It does not change detection, and it deliberately avoids causal
language: feature-occlusion deltas and rule points describe this model's
scoring, not proof of who or what controlled the browser.
"""

import copy
from typing import Any, Dict, Iterable, List, Optional


EXPLANATION_VERSION = 1

# Nominal Layer-1 points are the values in RuleEngine's default config /
# hard-coded branches, before the 0-100 rule-score clamp. A stored legacy
# flag therefore shows nominal points; only a complete explanation records
# the points actually applied for that session.
FLAG_CATALOGUE: Dict[str, Dict[str, Any]] = {
    "DOM_CLICKS_WITHOUT_MOUSE_TRAJECTORY": {
        "title": "Clicks without a mouse trajectory",
        "description": "Clicks were recorded with fewer than three mouse events, outside recognised touch or keyboard-accessibility patterns.",
        "direction": "automation", "layer": "rules", "nominal_points": 40.0,
        "evidence_features": ["click_count", "mouse_event_count", "pointer_type"],
    },
    "ABNORMAL_LINEAR_MOUSE_PATH": {
        "title": "Abnormally linear mouse path",
        "description": "The pointer path was very straight over a substantial distance, which is uncommon in organic pointer movement.",
        "direction": "automation", "layer": "rules", "nominal_points": 30.0,
        "evidence_features": ["straightness_ratio", "path_length", "micro_corrections"],
    },
    "SYNTHETIC_UNIFORM_KEYSTROKE_CADENCE": {
        "title": "Uniform keystroke cadence",
        "description": "Key timing was unusually uniform or key holds were robotically short.",
        "direction": "automation", "layer": "rules", "nominal_points": 35.0,
        "evidence_features": ["key_event_count", "key_latency_cv", "key_mean_hold_time"],
    },
    "UNTRUSTED_SYNTHETIC_EVENTS": {
        "title": "Untrusted synthetic events",
        "description": "More than 30% of measured events were marked untrusted by the browser (isTrusted=false).",
        "direction": "automation", "layer": "rules", "nominal_points": 35.0,
        "evidence_features": ["untrusted_event_ratio"],
    },
    "PROGRAMMATIC_INPUT_INJECTION": {
        "title": "Programmatic input injection",
        "description": "More than 50% of measured input was classified as programmatic rather than directly entered.",
        "direction": "automation", "layer": "rules", "nominal_points": 25.0,
        "evidence_features": ["programmatic_input_ratio"],
    },
    "IMPOSSIBLE_SUB_SECOND_TASK_COMPLETION": {
        "title": "Sub-second task completion",
        "description": "At least five events completed in under 300 ms.",
        "direction": "automation", "layer": "rules", "nominal_points": 35.0,
        "evidence_features": ["duration_ms", "total_event_count"],
    },
    "SUPERHUMAN_FIRST_ACTION_LATENCY": {
        "title": "Superhuman first-action latency",
        "description": "The first action occurred less than 40 ms after page load.",
        "direction": "automation", "layer": "rules", "nominal_points": 25.0,
        "evidence_features": ["first_action_delay_ms"],
    },
    "PLANNING_PAUSE_DELIBERATION_PATTERN": {
        "title": "Planning-pause pattern",
        "description": "Long deliberation pauses were combined with segmented navigation; this supports an agentic profile but adds no rule points by itself.",
        "direction": "agentic", "layer": "rules", "nominal_points": 0.0,
        "evidence_features": ["planning_pause_ratio", "nav_segment_count"],
    },
    "SEGMENTED_GOAL_DIRECTED_TRAJECTORY": {
        "title": "Segmented goal-directed trajectory",
        "description": "Navigation split into several comparatively straight segments; this supports an agentic profile but adds no rule points by itself.",
        "direction": "agentic", "layer": "rules", "nominal_points": 0.0,
        "evidence_features": ["nav_segment_count", "straightness_ratio"],
    },
    "ARTIFICIAL_GAUSSIAN_JITTER_DETECTED": {
        "title": "Artificial jitter pattern",
        "description": "Noisy pointer movement lacked expected target deceleration and was paired with synthetic typing characteristics.",
        "direction": "automation", "layer": "rules", "nominal_points": 35.0,
        "evidence_features": ["straightness_ratio", "micro_corrections", "target_approach_deceleration_ratio", "key_latency_cv"],
    },
    "LLM_TOKEN_INFERENCE_DELIBERATION_CADENCE": {
        "title": "Inference-gap cadence",
        "description": "Action gaps matched the detector's model-inference deliberation pattern; this supports an agentic profile but adds no rule points by itself.",
        "direction": "agentic", "layer": "rules", "nominal_points": 0.0,
        "evidence_features": ["llm_inference_gap_ratio"],
    },
    "AUTOMATION_BROWSER_ENV_DETECTED": {
        "title": "Automation browser environment",
        "description": "The browser exposed a webdriver/automation environment signal. This is supporting evidence only.",
        "direction": "environment", "layer": "rules", "nominal_points": 20.0,
        "evidence_features": ["webdriver_flag"],
    },
    "NOTE_ENV_SIGNAL_SUPPORTING_ONLY": {
        "title": "Environment signal is supporting only",
        "description": "Clarifies that the automation-environment flag must not determine the verdict alone.",
        "direction": "environment", "layer": "rules", "nominal_points": 0.0,
        "evidence_features": ["webdriver_flag"],
    },
    "MOBILE_TOUCH_INTERACTION": {
        "title": "Mobile touch interaction",
        "description": "Touch input explains the absence of a mouse trajectory, so the zero-mouse penalty was suppressed.",
        "direction": "human", "layer": "rules", "nominal_points": 0.0,
        "evidence_features": ["pointer_type", "click_count", "mouse_event_count"],
    },
    "ACCESSIBILITY_KEYBOARD_NAVIGATION": {
        "title": "Keyboard accessibility navigation",
        "description": "Organic keyboard timing explains the absence of a mouse trajectory, so the zero-mouse penalty was suppressed.",
        "direction": "human", "layer": "rules", "nominal_points": 0.0,
        "evidence_features": ["key_event_count", "key_latency_cv", "mouse_event_count"],
    },
    "NATURAL_MOUSE_MICRO_JITTER_DETECTED": {
        "title": "Natural mouse micro-corrections",
        "description": "Curved movement with micro-corrections mitigated the rule score.",
        "direction": "human", "layer": "rules", "nominal_points": -30.0,
        "evidence_features": ["micro_corrections", "straightness_ratio"],
    },
    "FITTS_LAW_HOMING_DECELERATION_DETECTED": {
        "title": "Target-approach deceleration",
        "description": "Pointer deceleration near targets was consistent with human motor control and mitigated the rule score.",
        "direction": "human", "layer": "rules", "nominal_points": -20.0,
        "evidence_features": ["target_approach_deceleration_ratio", "straightness_ratio", "velocity_autocorrelation"],
    },
    "ORGANIC_KEYSTROKE_TIMING_VARIATION": {
        "title": "Organic keystroke variation",
        "description": "Keystroke timing varied organically and mitigated the rule score.",
        "direction": "human", "layer": "rules", "nominal_points": -20.0,
        "evidence_features": ["key_event_count", "key_latency_cv", "key_mean_hold_time"],
    },
    "NATURAL_COGNITIVE_DWELL_TIME": {
        "title": "Natural dwell time",
        "description": "Long dwell with pauses mitigated the rule score.",
        "direction": "human", "layer": "rules", "nominal_points": -15.0,
        "evidence_features": ["duration_ms", "pause_count"],
    },
}


def describe_flags(codes: Iterable[str], *, applied_points: Optional[Dict[str, float]] = None) -> List[Dict[str, Any]]:
    """Expand flag/mitigation codes through the catalogue, preserving unknowns."""
    applied = applied_points or {}
    described = []
    for code in codes or []:
        entry = FLAG_CATALOGUE.get(code)
        if entry is None:
            described.append({
                "code": code,
                "known": False,
                "title": "Unknown flag",
                "description": "This flag is not in the current catalogue; it may come from a newer or legacy detector version.",
                "direction": "unknown",
                "layer": "unknown",
                "nominal_points": None,
                "applied_points": applied.get(code),
                "evidence_features": [],
            })
        else:
            described.append({
                "code": code,
                "known": True,
                **entry,
                "applied_points": applied.get(code),
            })
    return described


def _caveats(*, is_synthetic: bool = False, data_source: Optional[str] = None) -> List[str]:
    caveats = [
        "Evidence-based behavioural estimate only; it does not directly identify the software or model controlling the browser.",
        "No verified real-human trace set exists yet, so human false-positive rates are unmeasured; do not treat confidence as a real-world accuracy guarantee.",
    ]
    if is_synthetic or (data_source or "").lower().startswith("synthetic"):
        caveats.append("This session is synthetic/demo data; its verdict is not evidence about a real visitor.")
    return caveats


def build_explanation(
    *,
    final_verdict: str,
    confidence: float,
    risk_score: float,
    summary: str,
    layer_evidence: Dict[str, Any],
    conflict_analysis: Dict[str, Any],
    contributing_signals: List[str],
    counter_signals: List[str],
    risk_components: List[Dict[str, Any]],
    risk_adjustment_points: float,
    risk_adjustments: List[Dict[str, Any]],
    confidence_decomposition: Dict[str, Any],
    ml_explanation: Dict[str, Any],
    model_provenance: Dict[str, Any],
    uncertainty_reason: Optional[str] = None,
    is_synthetic: bool = False,
    data_source: Optional[str] = None,
) -> Dict[str, Any]:
    """Assemble the complete explanation persisted with a fresh verdict."""
    rule = layer_evidence.get("rule_evidence", {}) if isinstance(layer_evidence, dict) else {}
    applied = {
        item["code"]: item["points"]
        for item in rule.get("contributions", [])
        if isinstance(item, dict) and item.get("code")
    }
    return {
        "explanation_version": EXPLANATION_VERSION,
        "completeness": "complete",
        "missing_fields": [],
        "final_verdict": final_verdict,
        "confidence": round(float(confidence), 2),
        "risk_score": round(float(risk_score), 2),
        "summary": summary,
        "uncertainty_reason": uncertainty_reason,
        "contributing_signals": list(contributing_signals or []),
        "counter_signals": list(counter_signals or []),
        "flags": describe_flags(rule.get("flags", []), applied_points=applied),
        "mitigations": describe_flags(rule.get("mitigations", []), applied_points=applied),
        "layer_evidence": layer_evidence,
        "conflict_analysis": conflict_analysis,
        "risk_decomposition": {
            "components": risk_components,
            "adjustments": risk_adjustments,
            "adjustment_points": round(float(risk_adjustment_points), 2),
            "final_risk_score": round(float(risk_score), 2),
            "note": "Components plus adjustment_points reconcile to the final risk score; adjustments are explicit clamps/floors.",
        },
        "confidence_decomposition": confidence_decomposition,
        "ml_explanation": ml_explanation,
        "model_provenance": model_provenance,
        "caveats": _caveats(is_synthetic=is_synthetic, data_source=data_source),
    }


def legacy_layer_evidence_and_conflict(
    layer_evidence: Optional[Dict[str, Any]],
    conflict_analysis: Optional[Dict[str, Any]],
) -> tuple:
    """Null every nested field a legacy verdict did not persist.

    The top-level legacy explanation already reports mitigations etc. as
    missing; the embedded layer/conflict dicts must agree. Rebuilding them
    with ``[]``/``None`` defaults would reconstruct unknowns as "none
    occurred", so unknown nested fields are ``None`` here (with the field
    named in ``missing_fields``), while values actually stored on the
    legacy row (scores, flags, probabilities) are preserved.
    """
    layer = copy.deepcopy(layer_evidence) if isinstance(layer_evidence, dict) else {}
    conflict = copy.deepcopy(conflict_analysis) if isinstance(conflict_analysis, dict) else {}

    ml = layer.get("ml_probability")
    if isinstance(ml, dict):
        # Whether the stored probabilities came from a model or the
        # heuristic fallback was not recorded for legacy verdicts.
        ml["prediction_source"] = None
        ml["heuristic_fallback"] = None
        ml["degraded"] = None
        ml["degraded_reason"] = None
    rule = layer.get("rule_evidence")
    if isinstance(rule, dict):
        rule["mitigations"] = None
        rule["contributions"] = None
        rule["raw_score"] = None
        rule["clamp_adjustment"] = None
    anomaly = layer.get("anomaly_evidence")
    if isinstance(anomaly, dict):
        anomaly["reasons"] = None
    if conflict:
        # None here means "not recorded", not "no override happened";
        # missing_fields carries that distinction explicitly.
        conflict["override_reason"] = None
        conflict["override_reason_known"] = False
    return layer, conflict


def build_legacy_explanation(
    *,
    final_verdict: str,
    confidence: float,
    risk_score: float,
    summary: str,
    flags: List[str],
    contributing_signals: List[str],
    counter_signals: List[str],
    layer_evidence: Dict[str, Any],
    conflict_analysis: Dict[str, Any],
    model_version: Optional[str] = None,
    is_synthetic: bool = False,
    data_source: Optional[str] = None,
) -> Dict[str, Any]:
    """Honest partial explanation for verdicts stored before Phase 7.

    Mitigations, anomaly reasons, applied risk components, confidence
    blending, override reason, uncertainty reason and per-session ML
    contributions were not persisted for these rows, so they are reported
    as missing (``None`` nested as well as top-level) rather than
    reconstructed as empty/none. Stored model version is reported as-is;
    the current model/feature-schema versions are never substituted for a
    legacy row that did not record them.
    """
    layer, conflict = legacy_layer_evidence_and_conflict(layer_evidence, conflict_analysis)
    return {
        "explanation_version": EXPLANATION_VERSION,
        "completeness": "legacy_partial",
        "missing_fields": [
            "rule_mitigations",
            "rule_contributions",
            "anomaly_reasons",
            "risk_components",
            "confidence_components",
            "ml_top_features",
            "ml_prediction_source",
            "override_reason",
            "uncertainty_reason",
        ],
        "final_verdict": final_verdict,
        "confidence": round(float(confidence or 0.0), 2),
        "risk_score": round(float(risk_score or 0.0), 2),
        "summary": summary or "No stored explanation for this legacy verdict.",
        "uncertainty_reason": None,
        "contributing_signals": list(contributing_signals or []),
        "counter_signals": list(counter_signals or []),
        "flags": describe_flags(flags or []),
        "mitigations": None,
        "layer_evidence": layer,
        "conflict_analysis": conflict,
        "risk_decomposition": None,
        "confidence_decomposition": None,
        "ml_explanation": {
            "available": False,
            "degraded": True,
            "method": "not_recorded_for_legacy_verdict",
            "prediction_source": None,
            "base_probability": None,
            "top_features": [],
            "unavailable_reason": "not_recorded_for_legacy_verdict",
            "caveat": "Per-session ML contributions were not recorded for this verdict and are not causal evidence.",
        },
        "model_provenance": {
            "model_version": model_version or None,
            "feature_schema_version": None,
            "provenance_completeness": "legacy_partial",
        },
        "caveats": _caveats(is_synthetic=is_synthetic, data_source=data_source),
    }
