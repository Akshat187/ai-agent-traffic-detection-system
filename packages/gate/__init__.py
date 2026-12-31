"""Shadow-only prevention gate package (Option A: observe and log only)."""

from packages.gate.shadow import (
    SHADOW_DECISION_ALLOW,
    SHADOW_DECISION_BLOCK,
    SHADOW_DECISION_CHALLENGE,
    SHADOW_DECISION_UNAVAILABLE,
    SHADOW_GATE_MODE,
    UNTRUSTED_CLIENT_FIELDS,
    compute_shadow_decision,
    detect_ignored_client_fields,
    evaluate_and_record_shadow_gate,
    hash_opaque_ref,
    list_shadow_decisions,
    normalize_endpoint,
    redeem_shadow_token,
    validate_probabilities,
    run_shadow_gate_nonblocking,
    summarize_shadow_decisions,
)

__all__ = [
    "SHADOW_DECISION_ALLOW",
    "SHADOW_DECISION_BLOCK",
    "SHADOW_DECISION_CHALLENGE",
    "SHADOW_DECISION_UNAVAILABLE",
    "SHADOW_GATE_MODE",
    "UNTRUSTED_CLIENT_FIELDS",
    "compute_shadow_decision",
    "detect_ignored_client_fields",
    "evaluate_and_record_shadow_gate",
    "hash_opaque_ref",
    "list_shadow_decisions",
    "normalize_endpoint",
    "redeem_shadow_token",
    "validate_probabilities",
    "run_shadow_gate_nonblocking",
    "summarize_shadow_decisions",
]
