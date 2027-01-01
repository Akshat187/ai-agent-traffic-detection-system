"""
Shadow-only prevention gate evaluation and persistence.

Option A scope (approved after PR #64 / SDK 1.4.4 verification):
  - Evaluates ONLY server-authoritative verdicts (never client-supplied labels,
    decisions, risk scores, synthetic flags, or allow/block hints).
  - Records shadow decision, model version, policy version, latency, fallback/
    failure reason, and ignored untrusted client field names to
    ``shadow_gate_decisions``.
  - NEVER blocks, approves, challenges, or modifies any reservation, checkout,
    payment, or session outcome. ``mode`` is locked to ``"shadow"``,
    ``enforced`` is always ``False``, and ``outcome_unchanged`` is always ``True``.
  - No fake accuracy metrics are computed or exposed while dataset status is NO-GO.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from sqlalchemy import case, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from apps.api.config import _is_placeholder, settings
from apps.api.security import resolve_bool_setting
from packages.database.models import DetectionVerdict, SessionRecord, ShadowGateDecision, SiteRecord
from packages.version import MODEL_VERSION

logger = logging.getLogger("websense.shadow_gate")

SHADOW_GATE_MODE = "shadow"
SHADOW_DECISION_ALLOW = "would_allow"
SHADOW_DECISION_CHALLENGE = "would_challenge"
SHADOW_DECISION_BLOCK = "would_block"
SHADOW_DECISION_UNAVAILABLE = "unavailable"

VALID_SHADOW_DECISIONS = frozenset(
    {
        SHADOW_DECISION_ALLOW,
        SHADOW_DECISION_CHALLENGE,
        SHADOW_DECISION_BLOCK,
        SHADOW_DECISION_UNAVAILABLE,
    }
)

VALID_SERVER_VERDICTS = frozenset(
    {
        "HUMAN",
        "TRADITIONAL_AUTOMATION",
        "AGENTIC_AI",
        "UNCERTAIN",
    }
)

# Any client-supplied key in this set MUST be ignored and never fed into
# policy evaluation, persistence of verdicts, or outcome decisions.
UNTRUSTED_CLIENT_FIELDS = frozenset(
    {
        "ground_truth_label",
        "predicted_label",
        "label",
        "verdict",
        "server_verdict",
        "decision",
        "shadow_decision",
        "action",
        "allow",
        "allowed",
        "approved",
        "approve",
        "bypass",
        "block",
        "blocked",
        "challenge",
        "confidence",
        "risk_score",
        "score",
        "is_synthetic",
        "label_trust",
        "label_provenance",
        "data_source",
        "probabilities",
        "l2_ml_probabilities",
        "model_version",
        "policy_version",
        "enforced",
        "outcome_unchanged",
        "role",
        "is_admin",
        "trust_score",
    }
)

_SAFE_FIELD_RE = re.compile(r"^[A-Za-z0-9_]{1,48}$")
_SAFE_METHOD_RE = re.compile(r"^[A-Z]{3,10}$")
_SAFE_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _new_decision_id() -> str:
    return f"shdw_{uuid.uuid4().hex[:24]}"


def normalize_endpoint(endpoint: str) -> str:
    """Strips query strings/fragments so tokens or PII in URLs are never persisted."""
    raw = (endpoint or "").strip()
    raw = raw.split("?", 1)[0].split("#", 1)[0].strip()
    if not raw.startswith("/"):
        raw = "/" + raw.lstrip("/")
    return raw[:256] or "/"


def normalize_http_method(http_method: str) -> str:
    method = (http_method or "POST").strip().upper()
    if not _SAFE_METHOD_RE.match(method):
        return "POST"
    return method


def normalize_protected_action(protected_action: Optional[str], *, default: Optional[str] = None) -> Optional[str]:
    """Strips whitespace and rejects control characters; returns None if empty/invalid."""
    if protected_action is None:
        return default
    if not isinstance(protected_action, str):
        return None
    cleaned = protected_action.strip()
    if not cleaned:
        return default
    if len(cleaned) > 128 or _CONTROL_CHAR_RE.search(cleaned):
        return None
    return cleaned


def hash_opaque_ref(value: Any) -> Optional[str]:
    """Deterministic SHA-256 digest of canonical JSON; never stores raw context/PII."""
    if value is None:
        return None
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        encoded = cleaned.encode("utf-8")
    else:
        try:
            encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        except Exception:
            encoded = str(value).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def detect_ignored_client_fields(extra_fields: Optional[Mapping[str, Any]]) -> Tuple[bool, List[str]]:
    """
    Identifies untrusted client-supplied label/decision/bypass fields.
    Returns (client_label_ignored, sanitized_field_names). Values are never kept.
    """
    if not extra_fields:
        return False, []
    flagged: List[str] = []
    other_extra_count = 0
    for raw_key in extra_fields.keys():
        key = str(raw_key or "").strip()
        low = key.lower()
        if low in UNTRUSTED_CLIENT_FIELDS:
            flagged.append(low if _SAFE_FIELD_RE.match(low) else "untrusted_field")
        else:
            other_extra_count += 1
    unique_flagged = sorted(set(flagged))[:32]
    if other_extra_count and not unique_flagged:
        return False, []
    return bool(unique_flagged), unique_flagged


def _sanitize_probabilities(raw_probs: Any) -> Dict[str, float]:
    """Keeps only finite float probabilities from server-persisted records."""
    if not isinstance(raw_probs, Mapping):
        return {}
    clean: Dict[str, float] = {}
    for k, v in raw_probs.items():
        if len(clean) >= 8:
            break
        key = str(k or "").strip().upper()
        if not key or not _SAFE_FIELD_RE.match(key):
            continue
        try:
            fv = float(v)
        except (TypeError, ValueError):
            continue
        if math.isfinite(fv) and 0.0 <= fv <= 1.0:
            clean[key] = round(fv, 6)
    return clean


EXACT_PROBABILITY_CLASSES = frozenset({"HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"})
PROBABILITY_LABELS = EXACT_PROBABILITY_CLASSES
PROBABILITY_SUM_TOLERANCE = 1e-3


def validate_probabilities(raw_probs: Any) -> Tuple[Dict[str, float], Optional[str]]:
    """Strict validation of SERVER ML probabilities.

    Rules:
      - ``None`` or ``{}`` => ``({}, "missing_probabilities")`` (no token minted).
      - Must be a mapping with the EXACT 3 ML classes from
        ``packages.detection.ml_classifier.CLASS_LABELS``:
        ``{"HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"}`` — no missing
        classes, no extra classes (including ``"UNCERTAIN"``), no non-string or
        whitespace/case-altered keys.
      - Every value must be a real ``int``/``float`` (never ``bool`` or ``str``),
        finite, and in ``[0.0, 1.0]``.
      - Raw unrounded sum must satisfy ``abs(sum - 1.0) <= 1e-3`` (accommodates
        4-decimal rounding in ``DetectionEngine`` while rejecting drifted vectors).
    """
    if raw_probs is None or raw_probs == {}:
        return {}, "missing_probabilities"
    if not isinstance(raw_probs, Mapping):
        return {}, "invalid_probabilities"
    if len(raw_probs) != len(EXACT_PROBABILITY_CLASSES):
        return {}, "invalid_probabilities"
    clean: Dict[str, float] = {}
    raw_sum = 0.0
    for k, v in raw_probs.items():
        if not isinstance(k, str) or k not in EXACT_PROBABILITY_CLASSES or k in clean:
            return {}, "invalid_probabilities"
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return {}, "invalid_probabilities"
        fv = float(v)
        if not math.isfinite(fv) or not 0.0 <= fv <= 1.0:
            return {}, "invalid_probabilities"
        raw_sum += fv
        clean[k] = round(fv, 6)
    if set(clean.keys()) != EXACT_PROBABILITY_CLASSES or abs(raw_sum - 1.0) > PROBABILITY_SUM_TOLERANCE:
        return {}, "invalid_probabilities"
    return clean, None


def _token_secret() -> Optional[bytes]:
    """Reads dedicated ``SHADOW_GATE_TOKEN_SECRET`` with ZERO fallback.

    If ``SHADOW_GATE_TOKEN_SECRET`` is explicitly present in ``os.environ``
    (even empty/short/placeholder), that value is authoritative and never falls
    back to import-time settings, ``ADMIN_SESSION_SECRET``, or ``ADMIN_API_KEY``.
    """
    if "SHADOW_GATE_TOKEN_SECRET" in os.environ:
        secret = (os.environ.get("SHADOW_GATE_TOKEN_SECRET") or "").strip()
    else:
        secret = (settings.SHADOW_GATE_TOKEN_SECRET or "").strip()
    if len(secret.encode("utf-8")) < 32:
        return None
    if _is_placeholder(secret) or len(set(secret)) < 4:
        return None
    return secret.encode("utf-8")


def _sign_payload(secret: bytes, payload: Mapping[str, Any]) -> str:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(secret, body, hashlib.sha256).hexdigest()


def _issue_token(row: ShadowGateDecision) -> Optional[Dict[str, Any]]:
    """Mint signed single-use token bound to tenant/session/endpoint/action.
    Returns None (decision still recorded, unenforced) without dedicated secret."""
    secret = _token_secret()
    if secret is None or not row.decision_id:
        return None
    nonce = secrets.token_hex(16)
    try:
        raw_ttl = int(os.environ.get("SHADOW_GATE_TOKEN_TTL_SEC", settings.SHADOW_GATE_TOKEN_TTL_SEC))
    except (TypeError, ValueError):
        raw_ttl = 300
    ttl = max(30, min(3600, raw_ttl))
    expires = _utcnow() + timedelta(seconds=ttl)
    payload = {
        "mode": SHADOW_GATE_MODE,
        "decision_id": row.decision_id,
        "site_id": row.site_id,
        "session_id": row.session_id,
        "endpoint": row.endpoint,
        "protected_action": row.protected_action,
        "shadow_decision": row.shadow_decision,
        "model_version": row.model_version,
        "policy_version": row.policy_version,
        "nonce": nonce,
        "expires_at": expires.replace(tzinfo=timezone.utc).isoformat(),
    }
    row.token_nonce_hash = hashlib.sha256(nonce.encode()).hexdigest()
    row.token_status = "issued"
    row.token_expires_at = expires
    return {"payload": payload, "signature": _sign_payload(secret, payload)}


def redeem_shadow_token(
    db: Session,
    *,
    site_id: str,
    token: Any,
    session_id: Optional[str],
    endpoint: str,
    protected_action: str,
) -> Dict[str, Any]:
    """Verify + atomically redeem once. Every outcome enforced=False; a
    rejected/replayed/failed redeem never blocks the caller (shadow)."""
    base = {
        "mode": SHADOW_GATE_MODE,
        "enforced": False,
        "outcome_unchanged": True,
        "valid": False,
        "error": None,
        "decision_id": None,
        "shadow_decision": None,
    }
    secret = _token_secret()
    if secret is None:
        return {**base, "error": "gate_unconfigured"}
    if not isinstance(token, Mapping) or not isinstance(token.get("payload"), Mapping):
        return {**base, "error": "malformed_token"}
    raw_sig = token.get("signature")
    if not isinstance(raw_sig, str) or not _SAFE_HEX64_RE.match(raw_sig):
        return {**base, "error": "bad_signature"}
    payload = dict(token["payload"])
    if not hmac.compare_digest(raw_sig, _sign_payload(secret, payload)):
        return {**base, "error": "bad_signature"}

    clean_action = normalize_protected_action(protected_action)
    if clean_action is None:
        return {**base, "error": "invalid_protected_action", "decision_id": payload.get("decision_id")}

    raw_expires = payload.get("expires_at")
    if not isinstance(raw_expires, str) or not raw_expires.strip():
        return {**base, "error": "malformed_expiry"}
    try:
        expires = datetime.fromisoformat(raw_expires)
        if expires.tzinfo is not None:
            expires = expires.astimezone(timezone.utc).replace(tzinfo=None)
    except (TypeError, ValueError):
        return {**base, "error": "malformed_expiry"}

    decision_id = payload.get("decision_id")
    nonce = payload.get("nonce")
    if not isinstance(decision_id, str) or not decision_id or not isinstance(nonce, str) or len(nonce) < 16:
        return {**base, "error": "malformed_token"}

    clean_endpoint = normalize_endpoint(endpoint)
    now = _utcnow()
    checks = [
        (payload.get("mode") == SHADOW_GATE_MODE, "wrong_mode"),
        (payload.get("site_id") == site_id, "wrong_tenant"),
        (payload.get("session_id") == session_id, "wrong_session"),
        (payload.get("endpoint") == clean_endpoint, "wrong_endpoint"),
        (payload.get("protected_action") == clean_action, "wrong_protected_action"),
        (now <= expires, "expired_token"),
    ]
    for ok, err in checks:
        if not ok:
            return {**base, "error": err, "decision_id": decision_id}

    nonce_hash = hashlib.sha256(nonce.encode()).hexdigest()
    try:
        updated = (
            db.query(ShadowGateDecision)
            .filter(
                ShadowGateDecision.decision_id == decision_id,
                ShadowGateDecision.site_id == site_id,
                ShadowGateDecision.session_id == session_id,
                ShadowGateDecision.endpoint == clean_endpoint,
                ShadowGateDecision.protected_action == clean_action,
                ShadowGateDecision.shadow_decision == payload.get("shadow_decision"),
                ShadowGateDecision.model_version == payload.get("model_version"),
                ShadowGateDecision.policy_version == payload.get("policy_version"),
                ShadowGateDecision.token_nonce_hash == nonce_hash,
                ShadowGateDecision.token_expires_at >= now,
                ShadowGateDecision.token_status == "issued",
            )
            .update(
                {"token_status": "redeemed", "redeemed_at": now},
                synchronize_session=False,
            )
        )
        if updated != 1:
            db.rollback()
            # Tenant-scoped lookup: never leak existence of another tenant's decision_id.
            exists = (
                db.query(ShadowGateDecision)
                .filter(
                    ShadowGateDecision.decision_id == decision_id,
                    ShadowGateDecision.site_id == site_id,
                )
                .first()
            )
            if exists is None:
                err_code = "unknown_decision"
            elif exists.token_status == "redeemed":
                err_code = "replayed_token"
            elif exists.token_expires_at is not None and exists.token_expires_at < now:
                err_code = "expired_token"
            else:
                err_code = "binding_mismatch"
            return {**base, "error": err_code, "decision_id": decision_id}
        db.commit()  # audit-write failure must not report success
    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        return {
            **base,
            "error": _safe_error_code("audit_write_failed", exc),
            "decision_id": decision_id,
        }
    return {
        **base,
        "valid": True,
        "decision_id": decision_id,
        "shadow_decision": payload.get("shadow_decision"),
    }


def _safe_error_code(prefix: str, exc: BaseException) -> str:
    """Returns a non-sensitive failure code without SQL/URL/secret exception text."""
    return f"{prefix}:{type(exc).__name__}"[:256]


def _run_with_timeout(fn: Callable[[], Dict[str, Any]], timeout_ms: int) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Runs a pure, DB-session-free evaluator callable in a daemon thread so a
    hung evaluator cannot block request return past ``timeout_ms``.
    """
    timeout_sec = max(0.01, float(timeout_ms) / 1000.0)
    box: Dict[str, Any] = {}
    done = threading.Event()

    def _target() -> None:
        try:
            box["result"] = fn()
        except Exception as exc:  # pragma: no cover - captured via box["error"]
            box["error"] = exc
        finally:
            done.set()

    thread = threading.Thread(target=_target, name="shadow-gate-eval", daemon=True)
    thread.start()
    finished = done.wait(timeout=timeout_sec)
    if not finished:
        return None, "evaluation_timeout"
    if "error" in box:
        return None, _safe_error_code("evaluator_error", box["error"])
    result = box.get("result")
    if not isinstance(result, Mapping):
        return None, "evaluator_invalid_output"
    return dict(result), None


def compute_shadow_decision(
    *,
    verdict: str,
    risk_score: float,
    site_risk_threshold: int = 80,
    fallback_used: bool = False,
    timeout_exceeded: bool = False,
) -> Tuple[str, List[str]]:
    """
    Pure advisory shadow policy mapper (NEVER enforced).

    Key invariants:
      - Evaluation failure / timeout -> ``unavailable`` (fail-open shadow record).
      - ``UNCERTAIN`` -> ``would_challenge`` (never ``would_block``).
      - ``AGENTIC_AI`` alone is NOT treated as malicious: below threshold yields
        ``would_allow``, at/above threshold yields ``would_challenge`` (never
        auto-``would_block``).
      - ``TRADITIONAL_AUTOMATION`` at/above threshold logs ``would_block``; below
        threshold logs ``would_challenge``.
      - ``HUMAN`` below threshold logs ``would_allow``; at/above logs
        ``would_challenge``.
    """
    if fallback_used or timeout_exceeded:
        return SHADOW_DECISION_UNAVAILABLE, [
            "evaluation_timeout" if timeout_exceeded else "server_evaluation_unavailable"
        ]

    label = (verdict or "UNCERTAIN").strip().upper()
    try:
        score = float(risk_score)
        if not math.isfinite(score):
            score = 0.0
    except (TypeError, ValueError):
        score = 0.0
    threshold = float(site_risk_threshold if site_risk_threshold is not None else 80)

    if label == "UNCERTAIN":
        return SHADOW_DECISION_CHALLENGE, ["uncertain_abstention"]
    if label == "AGENTIC_AI":
        if score >= threshold:
            return SHADOW_DECISION_CHALLENGE, ["agentic_high_risk_review"]
        return SHADOW_DECISION_ALLOW, ["agentic_not_malicious_by_default"]
    if label == "TRADITIONAL_AUTOMATION":
        if score >= threshold:
            return SHADOW_DECISION_BLOCK, ["automation_above_threshold"]
        return SHADOW_DECISION_CHALLENGE, ["automation_below_threshold"]
    if label == "HUMAN":
        if score >= threshold:
            return SHADOW_DECISION_CHALLENGE, ["human_high_risk_review"]
        return SHADOW_DECISION_ALLOW, ["human_within_threshold"]
    return SHADOW_DECISION_CHALLENGE, ["unknown_verdict_abstention"]


def _serialize_decision(
    row: ShadowGateDecision,
    *,
    duplicate: bool = False,
    idempotency_conflict: bool = False,
    enabled: bool = True,
    decision_token: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "decision_id": row.decision_id,
        "enabled": enabled,
        "mode": SHADOW_GATE_MODE,
        "enforced": False,
        "outcome_unchanged": True,
        "site_id": row.site_id,
        "session_id": row.session_id,
        "http_method": row.http_method,
        "endpoint": row.endpoint,
        "idempotency_key": row.idempotency_key,
        "duplicate": duplicate,
        "idempotency_conflict": idempotency_conflict,
        "policy_version": row.policy_version,
        "model_version": row.model_version,
        "server_verdict": row.server_verdict,
        "server_risk_score": float(row.server_risk_score or 0.0),
        "server_confidence": float(row.server_confidence or 0.0),
        "shadow_decision": row.shadow_decision,
        "probabilities": dict(row.probabilities_json or {}),
        "reason_codes": list(row.reason_codes or []),
        "latency_ms": float(row.latency_ms or 0.0),
        "fallback_used": bool(row.fallback_used),
        "failure_reason": row.failure_reason,
        "client_label_ignored": bool(row.client_label_ignored),
        "ignored_client_fields": list(row.ignored_client_fields or []),
        "original_outcome_status": row.original_outcome_status,
        "protected_action": row.protected_action,
        "token_status": row.token_status,
        "decision_token": decision_token,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def _find_existing_by_idempotency(
    db: Session, *, site_id: str, endpoint: str, idempotency_key: str
) -> Optional[ShadowGateDecision]:
    return (
        db.query(ShadowGateDecision)
        .filter(
            ShadowGateDecision.site_id == site_id,
            ShadowGateDecision.endpoint == endpoint,
            ShadowGateDecision.idempotency_key == idempotency_key,
        )
        .first()
    )


def _is_idempotency_conflict(
    existing: ShadowGateDecision,
    *,
    session_id: Optional[str],
    action_hash: Optional[str],
) -> bool:
    return (
        (existing.session_id or None) != (session_id or None)
        or (existing.action_hash or None) != (action_hash or None)
    )


def _disabled_response(
    *,
    site_id: str,
    session_id: Optional[str],
    http_method: str,
    endpoint: str,
    idempotency_key: Optional[str],
    policy_version: str,
    client_label_ignored: bool,
    ignored_client_fields: List[str],
    original_outcome_status: Optional[int],
    latency_ms: float,
    protected_action: str = "protected_action",
) -> Dict[str, Any]:
    return {
        "decision_id": None,
        "enabled": False,
        "mode": SHADOW_GATE_MODE,
        "enforced": False,
        "outcome_unchanged": True,
        "site_id": site_id,
        "session_id": session_id,
        "http_method": http_method,
        "endpoint": endpoint,
        "idempotency_key": idempotency_key,
        "duplicate": False,
        "idempotency_conflict": False,
        "policy_version": policy_version,
        "model_version": MODEL_VERSION,
        "server_verdict": "UNCERTAIN",
        "server_risk_score": 0.0,
        "server_confidence": 0.0,
        "shadow_decision": SHADOW_DECISION_UNAVAILABLE,
        "probabilities": {},
        "reason_codes": ["shadow_gate_disabled"],
        "latency_ms": latency_ms,
        "fallback_used": True,
        "failure_reason": "shadow_gate_disabled",
        "client_label_ignored": client_label_ignored,
        "ignored_client_fields": ignored_client_fields,
        "original_outcome_status": original_outcome_status,
        "protected_action": protected_action,
        "token_status": None,
        "decision_token": None,
        "created_at": None,
    }


def evaluate_and_record_shadow_gate(
    db: Session,
    *,
    site: SiteRecord,
    session_id: Optional[str],
    endpoint: str,
    http_method: str = "POST",
    idempotency_key: Optional[str] = None,
    protected_action: str = "protected_action",
    user_context_ref: Any = None,
    action_payload: Any = None,
    extra_client_fields: Optional[Mapping[str, Any]] = None,
    original_outcome_status: Optional[int] = None,
    server_evaluator: Optional[Callable[[], Dict[str, Any]]] = None,
    timeout_ms: Optional[int] = None,
    commit: bool = True,
) -> Dict[str, Any]:
    """
    Evaluates a protected action strictly in shadow mode and persists an
    immutable audit row to ``shadow_gate_decisions``.

    Guarantees:
      - Reads only tenant-scoped server-side session/verdict rows (or an
        explicit server-side evaluator callable receiving no client labels).
      - Ignores untrusted client label/decision/bypass fields while flagging
        their sanitized field names.
      - Handles duplicate ``(site_id, endpoint, idempotency_key)`` atomically
        without double-writing or crashing on concurrency races.
      - Catches DB/evaluator failures and returns a shadow ``unavailable``
        record with ``outcome_unchanged=True`` and ``enforced=False``.
    """
    t0 = time.perf_counter()
    clean_endpoint = normalize_endpoint(endpoint)
    clean_method = normalize_http_method(http_method)
    clean_key = (idempotency_key or "").strip()[:128] or None
    clean_sid = (session_id or "").strip()[:64] or None
    user_ctx_hash = hash_opaque_ref(user_context_ref)
    action_hash = hash_opaque_ref(action_payload)
    policy_version = settings.SHADOW_GATE_POLICY_VERSION
    client_label_ignored, ignored_client_fields = detect_ignored_client_fields(extra_client_fields)
    effective_timeout_ms = (
        int(timeout_ms) if timeout_ms is not None else int(settings.SHADOW_GATE_TIMEOUT_MS)
    )

    clean_action = normalize_protected_action(protected_action, default="protected_action") or "protected_action"
    if not resolve_bool_setting("SHADOW_GATE_ENABLED", settings.SHADOW_GATE_ENABLED):
        latency_ms = round(max(0.0, (time.perf_counter() - t0) * 1000.0), 3)
        return _disabled_response(
            site_id=site.site_id,
            session_id=clean_sid,
            http_method=clean_method,
            endpoint=clean_endpoint,
            idempotency_key=clean_key,
            policy_version=policy_version,
            client_label_ignored=client_label_ignored,
            ignored_client_fields=ignored_client_fields,
            original_outcome_status=original_outcome_status,
            latency_ms=latency_ms,
            protected_action=clean_action,
        )

    # Fast-path idempotency check before evaluation.
    if clean_key:
        try:
            existing = _find_existing_by_idempotency(
                db, site_id=site.site_id, endpoint=clean_endpoint, idempotency_key=clean_key
            )
            if existing is not None:
                return _serialize_decision(
                    existing,
                    duplicate=True,
                    idempotency_conflict=_is_idempotency_conflict(
                        existing, session_id=clean_sid, action_hash=action_hash
                    ),
                )
        except Exception as exc:
            logger.warning("shadow_gate_idempotency_lookup_failed site=%s err=%s", site.site_id, type(exc).__name__)

    # Server-authoritative verdict lookup or evaluation.
    server_verdict = "UNCERTAIN"
    server_risk_score = 0.0
    server_confidence = 0.0
    model_version = MODEL_VERSION
    probabilities: Dict[str, float] = {}
    fallback_used = False
    timeout_exceeded = False
    failure_reason: Optional[str] = None
    site_threshold = int(site.risk_threshold if site.risk_threshold is not None else 80)

    if server_evaluator is not None:
        eval_res, eval_err = _run_with_timeout(server_evaluator, effective_timeout_ms)
        if eval_err is not None:
            fallback_used = True
            timeout_exceeded = eval_err == "evaluation_timeout"
            failure_reason = eval_err
        else:
            raw_verdict = str(eval_res.get("predicted_label") or eval_res.get("verdict") or "UNCERTAIN").strip().upper()
            server_verdict = raw_verdict if raw_verdict in VALID_SERVER_VERDICTS else "UNCERTAIN"
            try:
                rv = float(eval_res.get("risk_score", 0.0) or 0.0)
                server_risk_score = rv if math.isfinite(rv) else 0.0
            except (TypeError, ValueError):
                server_risk_score = 0.0
            try:
                cv = float(eval_res.get("confidence", 0.0) or 0.0)
                server_confidence = cv if math.isfinite(cv) else 0.0
            except (TypeError, ValueError):
                server_confidence = 0.0
            model_version = str(eval_res.get("model_version") or MODEL_VERSION)[:64]
            raw_eval_probs = (
                eval_res["probabilities"]
                if "probabilities" in eval_res
                else eval_res.get("l2_ml_probabilities")
            )
            probabilities, prob_error = validate_probabilities(raw_eval_probs)
            if prob_error:
                # Missing or invalid probabilities: unavailable, never a
                # signed decision token (no fabricated prediction).
                fallback_used = True
                failure_reason = prob_error
    elif not clean_sid:
        fallback_used = True
        failure_reason = "missing_session_id"
    else:
        try:
            # Strict tenant scope: never leak another site's session verdict.
            sess = (
                db.query(SessionRecord)
                .filter(
                    SessionRecord.session_id == clean_sid,
                    SessionRecord.site_id == site.site_id,
                )
                .first()
            )
            if sess is None:
                fallback_used = True
                failure_reason = "session_not_found"
            else:
                raw_verdict = str(sess.predicted_label or "UNCERTAIN").strip().upper()
                server_verdict = raw_verdict if raw_verdict in VALID_SERVER_VERDICTS else "UNCERTAIN"
                server_risk_score = float(sess.risk_score or 0.0)
                server_confidence = float(sess.confidence or 0.0)
                model_version = str(sess.model_version or MODEL_VERSION)[:64]
                det: Optional[DetectionVerdict] = sess.verdict
                if det is None:
                    fallback_used = True
                    failure_reason = "missing_probabilities"
                else:
                    probabilities, prob_error = validate_probabilities(det.l2_ml_probabilities)
                    if prob_error:
                        fallback_used = True
                        failure_reason = prob_error
        except Exception as exc:
            fallback_used = True
            failure_reason = _safe_error_code("verdict_lookup_error", exc)
            logger.warning("shadow_gate_lookup_failed site=%s err=%s", site.site_id, type(exc).__name__)

    shadow_decision, reason_codes = compute_shadow_decision(
        verdict=server_verdict,
        risk_score=server_risk_score,
        site_risk_threshold=site_threshold,
        fallback_used=fallback_used,
        timeout_exceeded=timeout_exceeded,
    )
    if client_label_ignored:
        reason_codes = [*reason_codes, "untrusted_client_fields_ignored"]

    latency_ms = round(max(0.0, (time.perf_counter() - t0) * 1000.0), 3)
    now = _utcnow()
    row = ShadowGateDecision(
        decision_id=_new_decision_id(),
        site_id=site.site_id,
        session_id=clean_sid,
        http_method=clean_method,
        endpoint=clean_endpoint,
        idempotency_key=clean_key,
        user_ctx_hash=user_ctx_hash,
        action_hash=action_hash,
        mode=SHADOW_GATE_MODE,
        policy_version=policy_version,
        model_version=model_version,
        server_verdict=server_verdict,
        server_risk_score=server_risk_score,
        server_confidence=server_confidence,
        shadow_decision=shadow_decision,
        probabilities_json=probabilities,
        latency_ms=latency_ms,
        fallback_used=fallback_used,
        failure_reason=failure_reason,
        client_label_ignored=client_label_ignored,
        ignored_client_fields=ignored_client_fields,
        outcome_unchanged=True,
        original_outcome_status=original_outcome_status,
        reason_codes=reason_codes,
        protected_action=clean_action,
        created_at=now,
    )
    decision_token = None
    if probabilities and not fallback_used:
        decision_token = _issue_token(row)
        if decision_token is None:
            reason_codes = [*reason_codes, "token_not_issued_no_dedicated_secret"]
            row.reason_codes = reason_codes

    try:
        if commit:
            db.add(row)
            db.commit()
            db.refresh(row)
        else:
            with db.begin_nested():
                db.add(row)
                db.flush()
    except IntegrityError:
        if commit:
            db.rollback()
        if clean_key:
            try:
                existing = _find_existing_by_idempotency(
                    db, site_id=site.site_id, endpoint=clean_endpoint, idempotency_key=clean_key
                )
                if existing is not None:
                    return _serialize_decision(
                        existing,
                        duplicate=True,
                        idempotency_conflict=_is_idempotency_conflict(
                            existing, session_id=clean_sid, action_hash=action_hash
                        ),
                    )
            except Exception:
                pass
        return _serialize_decision(
            ShadowGateDecision(
                decision_id=None,
                site_id=site.site_id,
                session_id=clean_sid,
                http_method=clean_method,
                endpoint=clean_endpoint,
                idempotency_key=clean_key,
                policy_version=policy_version,
                model_version=model_version,
                server_verdict=server_verdict,
                server_risk_score=server_risk_score,
                server_confidence=server_confidence,
                shadow_decision=SHADOW_DECISION_UNAVAILABLE,
                probabilities_json=probabilities,
                latency_ms=latency_ms,
                fallback_used=True,
                failure_reason="db_integrity_conflict",
                client_label_ignored=client_label_ignored,
                ignored_client_fields=ignored_client_fields,
                outcome_unchanged=True,
                original_outcome_status=original_outcome_status,
                reason_codes=[*reason_codes, "db_integrity_conflict"],
                created_at=now,
            )
        )
    except Exception as exc:
        if commit:
            try:
                db.rollback()
            except Exception:
                pass
        err_code = _safe_error_code("db_write_error", exc)
        logger.warning("shadow_gate_persist_failed site=%s err=%s", site.site_id, type(exc).__name__)
        return {
            "decision_id": None,
            "enabled": True,
            "mode": SHADOW_GATE_MODE,
            "enforced": False,
            "outcome_unchanged": True,
            "site_id": site.site_id,
            "session_id": clean_sid,
            "http_method": clean_method,
            "endpoint": clean_endpoint,
            "idempotency_key": clean_key,
            "duplicate": False,
            "idempotency_conflict": False,
            "policy_version": policy_version,
            "model_version": model_version,
            "server_verdict": server_verdict,
            "server_risk_score": server_risk_score,
            "server_confidence": server_confidence,
            "shadow_decision": SHADOW_DECISION_UNAVAILABLE,
            "probabilities": probabilities,
            "reason_codes": [*reason_codes, "shadow_persist_failed"],
            "latency_ms": round(max(0.0, (time.perf_counter() - t0) * 1000.0), 3),
            "fallback_used": True,
            "failure_reason": err_code,
            "client_label_ignored": client_label_ignored,
            "ignored_client_fields": ignored_client_fields,
            "original_outcome_status": original_outcome_status,
            "protected_action": protected_action,
            "token_status": None,
            "decision_token": None,
            "created_at": None,
        }

    return _serialize_decision(row, decision_token=decision_token)


def run_shadow_gate_nonblocking(
    *,
    session_factory: Callable[[], Session],
    site_id: str,
    session_id: Optional[str],
    endpoint: str,
    http_method: str = "POST",
    idempotency_key: Optional[str] = None,
    protected_action: str = "protected_action",
    user_context_ref: Any = None,
    action_payload: Any = None,
    extra_client_fields: Optional[Mapping[str, Any]] = None,
    original_outcome_status: Optional[int] = None,
    server_evaluator: Optional[Callable[[], Dict[str, Any]]] = None,
    timeout_ms: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Isolated DB-session wrapper for downstream protected endpoints (e.g. a
    future reservation/checkout API).

    Uses its own SQLAlchemy session so shadow-gate errors or rollbacks can
    NEVER abort or modify the caller's reservation transaction.
    """
    t0 = time.perf_counter()
    clean_action = normalize_protected_action(protected_action, default="protected_action") or "protected_action"
    db: Optional[Session] = None
    try:
        db = session_factory()
        site = db.query(SiteRecord).filter(SiteRecord.site_id == site_id).first()
        if site is None:
            return {
                "decision_id": None,
                "enabled": resolve_bool_setting("SHADOW_GATE_ENABLED", settings.SHADOW_GATE_ENABLED),
                "mode": SHADOW_GATE_MODE,
                "enforced": False,
                "outcome_unchanged": True,
                "site_id": site_id,
                "session_id": session_id,
                "http_method": normalize_http_method(http_method),
                "endpoint": normalize_endpoint(endpoint),
                "idempotency_key": (idempotency_key or "").strip()[:128] or None,
                "duplicate": False,
                "idempotency_conflict": False,
                "policy_version": settings.SHADOW_GATE_POLICY_VERSION,
                "model_version": MODEL_VERSION,
                "server_verdict": "UNCERTAIN",
                "server_risk_score": 0.0,
                "server_confidence": 0.0,
                "shadow_decision": SHADOW_DECISION_UNAVAILABLE,
                "probabilities": {},
                "reason_codes": ["site_not_found"],
                "latency_ms": round(max(0.0, (time.perf_counter() - t0) * 1000.0), 3),
                "fallback_used": True,
                "failure_reason": "site_not_found",
                "client_label_ignored": False,
                "ignored_client_fields": [],
                "original_outcome_status": original_outcome_status,
                "protected_action": clean_action,
                "token_status": None,
                "decision_token": None,
                "created_at": None,
            }
        return evaluate_and_record_shadow_gate(
            db,
            site=site,
            session_id=session_id,
            endpoint=endpoint,
            http_method=http_method,
            idempotency_key=idempotency_key,
            protected_action=clean_action,
            user_context_ref=user_context_ref,
            action_payload=action_payload,
            extra_client_fields=extra_client_fields,
            original_outcome_status=original_outcome_status,
            server_evaluator=server_evaluator,
            timeout_ms=timeout_ms,
            commit=True,
        )
    except Exception as exc:
        err_code = _safe_error_code("shadow_gate_exception", exc)
        logger.warning("shadow_gate_nonblocking_failed site=%s err=%s", site_id, type(exc).__name__)
        return {
            "decision_id": None,
            "enabled": True,
            "mode": SHADOW_GATE_MODE,
            "enforced": False,
            "outcome_unchanged": True,
            "site_id": site_id,
            "session_id": session_id,
            "http_method": normalize_http_method(http_method),
            "endpoint": normalize_endpoint(endpoint),
            "idempotency_key": (idempotency_key or "").strip()[:128] or None,
            "duplicate": False,
            "idempotency_conflict": False,
            "policy_version": settings.SHADOW_GATE_POLICY_VERSION,
            "model_version": MODEL_VERSION,
            "server_verdict": "UNCERTAIN",
            "server_risk_score": 0.0,
            "server_confidence": 0.0,
            "shadow_decision": SHADOW_DECISION_UNAVAILABLE,
            "probabilities": {},
            "reason_codes": ["shadow_gate_exception"],
            "latency_ms": round(max(0.0, (time.perf_counter() - t0) * 1000.0), 3),
            "fallback_used": True,
            "failure_reason": err_code,
            "client_label_ignored": False,
            "ignored_client_fields": [],
            "original_outcome_status": original_outcome_status,
            "protected_action": clean_action,
            "token_status": None,
            "decision_token": None,
            "created_at": None,
        }
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:
                pass


def list_shadow_decisions(
    query,
    *,
    session_id: Optional[str] = None,
    shadow_decision: Optional[str] = None,
    fallback_used: Optional[bool] = None,
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    """Filters and paginates an already site-scoped ShadowGateDecision query."""
    if session_id:
        query = query.filter(ShadowGateDecision.session_id == session_id.strip())
    if shadow_decision:
        query = query.filter(ShadowGateDecision.shadow_decision == shadow_decision.strip().lower())
    if fallback_used is not None:
        query = query.filter(ShadowGateDecision.fallback_used.is_(bool(fallback_used)))
    total = query.count()
    rows = (
        query.order_by(ShadowGateDecision.created_at.desc(), ShadowGateDecision.decision_id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "mode": SHADOW_GATE_MODE,
        "enforced": False,
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_serialize_decision(r) for r in rows],
    }


def _percentile(sorted_vals: Iterable[float], pct: float) -> Optional[float]:
    vals = list(sorted_vals)
    if not vals:
        return None
    if len(vals) == 1:
        return round(vals[0], 3)
    rank = (pct / 100.0) * (len(vals) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return round(vals[lo], 3)
    weight = rank - lo
    return round(vals[lo] * (1.0 - weight) + vals[hi] * weight, 3)


def summarize_shadow_decisions(query) -> Dict[str, Any]:
    """
    Aggregates strictly real persisted counts and latency statistics from an
    already site-scoped ShadowGateDecision query. Never reports fake accuracy.
    """
    row = query.with_entities(
        func.count(ShadowGateDecision.decision_id),
        func.coalesce(
            func.sum(case((ShadowGateDecision.shadow_decision == SHADOW_DECISION_ALLOW, 1), else_=0)), 0
        ),
        func.coalesce(
            func.sum(case((ShadowGateDecision.shadow_decision == SHADOW_DECISION_CHALLENGE, 1), else_=0)), 0
        ),
        func.coalesce(
            func.sum(case((ShadowGateDecision.shadow_decision == SHADOW_DECISION_BLOCK, 1), else_=0)), 0
        ),
        func.coalesce(
            func.sum(case((ShadowGateDecision.shadow_decision == SHADOW_DECISION_UNAVAILABLE, 1), else_=0)), 0
        ),
        func.coalesce(func.sum(case((ShadowGateDecision.fallback_used.is_(True), 1), else_=0)), 0),
        func.coalesce(func.sum(case((ShadowGateDecision.client_label_ignored.is_(True), 1), else_=0)), 0),
        func.avg(ShadowGateDecision.latency_ms),
    ).one()

    total = int(row[0] or 0)
    recent_latencies = sorted(
        float(v[0])
        for v in query.with_entities(ShadowGateDecision.latency_ms)
        .order_by(ShadowGateDecision.created_at.desc())
        .limit(1000)
        .all()
        if v[0] is not None
    )
    return {
        "mode": SHADOW_GATE_MODE,
        "enforced": False,
        "enabled": resolve_bool_setting("SHADOW_GATE_ENABLED", settings.SHADOW_GATE_ENABLED),
        "policy_version": settings.SHADOW_GATE_POLICY_VERSION,
        "total_evaluated": total,
        "would_allow": int(row[1] or 0),
        "would_challenge": int(row[2] or 0),
        "would_block": int(row[3] or 0),
        "unavailable": int(row[4] or 0),
        "fallback_count": int(row[5] or 0),
        "client_label_ignored_count": int(row[6] or 0),
        "avg_latency_ms": round(float(row[7]), 3) if total > 0 and row[7] is not None else None,
        "p95_latency_ms": _percentile(recent_latencies, 95.0),
        "accuracy_available": False,
        "accuracy_reason": (
            "Insufficient verified real labelled data (dataset NO-GO); "
            "shadow mode records server-side decisions only."
        ),
    }
