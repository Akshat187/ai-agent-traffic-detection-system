"""
Shadow-Only Prevention Gate REST Endpoints.

Server-to-server evaluation (``POST /api/v1/gate/shadow/evaluate``) authenticates
strictly via a registered active site's Bearer API key (fail-closed; no
anonymous fallback). It NEVER enforces blocking or challenging and NEVER alters
a downstream reservation/checkout/payment outcome.

Read endpoints (``GET /api/v1/gate/shadow/decisions`` and ``/summary``) require
RBAC ``sessions.read`` and enforce strict per-site tenant isolation.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from apps.api.auth import (
    AdminPrincipal,
    extract_client_ip,
    filter_site_scope,
    hash_site_api_key,
    require_permission,
    verify_site_key_against_record,
)
from apps.api.config import settings
from apps.api.distributed import SharedSlidingWindowLimiter
from packages.database.db import get_db
from packages.database.models import ShadowGateDecision, SiteRecord
from packages.database.schemas import ID_PATTERN
from packages.gate.shadow import (
    VALID_SHADOW_DECISIONS,
    evaluate_and_record_shadow_gate,
    list_shadow_decisions,
    redeem_shadow_token,
    summarize_shadow_decisions,
)

router = APIRouter(prefix="/api/v1/gate/shadow", tags=["Shadow Gate"])

_IDEMPOTENCY_PATTERN = r"^[A-Za-z0-9._:-]{1,128}$"

_shadow_gate_limiter = SharedSlidingWindowLimiter(
    namespace="shadow_gate_site_ip",
    limit=settings.SHADOW_GATE_MAX_REQUESTS_PER_IP_PER_MIN,
    window_sec=60.0,
)


class ShadowGateEvaluateRequest(BaseModel):
    """
    Input for server-to-server shadow evaluation.

    ``extra="allow"`` is intentional strictly so untrusted client-supplied
    label/decision/bypass fields are detected, counted, and ignored instead of
    trusted or silently echoed back.
    """

    model_config = ConfigDict(extra="allow")

    site_id: Optional[str] = Field(None, pattern=ID_PATTERN)
    session_id: Optional[str] = Field(None, pattern=ID_PATTERN)
    endpoint: str = Field(..., min_length=1, max_length=256)
    http_method: str = Field("POST", min_length=3, max_length=10)
    idempotency_key: Optional[str] = Field(None, pattern=_IDEMPOTENCY_PATTERN)
    user_context_ref: Optional[Any] = None
    protected_action: str = Field("protected_action", min_length=1, max_length=128)
    action_payload: Optional[Dict[str, Any]] = None
    original_outcome_status: Optional[int] = Field(None, ge=100, le=599)


class ShadowGateDecisionResponse(BaseModel):
    decision_id: Optional[str] = None
    enabled: bool = True
    mode: str = "shadow"
    enforced: bool = False
    outcome_unchanged: bool = True
    site_id: str
    session_id: Optional[str] = None
    http_method: str
    endpoint: str
    idempotency_key: Optional[str] = None
    duplicate: bool = False
    idempotency_conflict: bool = False
    policy_version: str
    model_version: str
    server_verdict: str
    server_risk_score: float = 0.0
    server_confidence: float = 0.0
    shadow_decision: str
    probabilities: Dict[str, float] = Field(default_factory=dict)
    reason_codes: List[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    fallback_used: bool = False
    failure_reason: Optional[str] = None
    client_label_ignored: bool = False
    ignored_client_fields: List[str] = Field(default_factory=list)
    original_outcome_status: Optional[int] = None
    protected_action: Optional[str] = None
    token_status: Optional[str] = None
    decision_token: Optional[Dict[str, Any]] = None
    created_at: Optional[str] = None


def _verify_shadow_gate_site_access(
    request: Request,
    payload_site_id: Optional[str],
    db: Session,
) -> SiteRecord:
    """
    Fail-closed server-to-server authentication shared by shadow evaluate and redeem.
    Requires a valid Bearer site API key belonging to an active site.
    """
    auth_header = request.headers.get("authorization", "")
    bearer_token = ""
    if auth_header.lower().startswith("bearer "):
        bearer_token = auth_header[7:].strip()
    if not bearer_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer site API key is required for shadow gate evaluation.",
        )

    site_id = payload_site_id or (request.headers.get("x-sentinel-site-id") or "").strip() or None
    site: Optional[SiteRecord] = None
    if site_id:
        site = db.query(SiteRecord).filter(SiteRecord.site_id == site_id).first()
        if not site:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key or site identifier.",
            )
        if not verify_site_key_against_record(bearer_token, site):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key for the specified site.",
            )
    else:
        token_hash = hash_site_api_key(bearer_token)
        site = db.query(SiteRecord).filter(SiteRecord.api_key_hash == token_hash).first()
        if not site:
            candidates = db.query(SiteRecord).filter(SiteRecord.api_key.isnot(None)).all()
            site = next((c for c in candidates if verify_site_key_against_record(bearer_token, c)), None)
        if not site:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key.",
            )

    if not site.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Site '{site.site_id}' is currently deactivated.",
        )
    return site


def verify_shadow_gate_site_access(
    payload: ShadowGateEvaluateRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> SiteRecord:
    return _verify_shadow_gate_site_access(request, payload.site_id, db)


@router.post("/evaluate", response_model=ShadowGateDecisionResponse)
def evaluate_shadow_gate(
    payload: ShadowGateEvaluateRequest,
    request: Request,
    db: Session = Depends(get_db),
    site: SiteRecord = Depends(verify_shadow_gate_site_access),
):
    """
    Records a shadow-only server decision for a protected endpoint without
    blocking, approving, or modifying any downstream action.
    """
    rate_key = f"{site.site_id}:{extract_client_ip(request)}"
    if not _shadow_gate_limiter.hit(rate_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many shadow gate requests; retry later.",
        )

    extra_fields = dict(payload.model_extra or {})
    result = evaluate_and_record_shadow_gate(
        db,
        site=site,
        session_id=payload.session_id,
        endpoint=payload.endpoint,
        http_method=payload.http_method,
        idempotency_key=payload.idempotency_key,
        protected_action=payload.protected_action,
        user_context_ref=payload.user_context_ref,
        action_payload=payload.action_payload,
        extra_client_fields=extra_fields,
        original_outcome_status=payload.original_outcome_status,
        commit=True,
    )
    return ShadowGateDecisionResponse(**result)


@router.get("/decisions")
def get_shadow_gate_decisions(
    site_id: Optional[str] = Query(None, max_length=64),
    session_id: Optional[str] = Query(None, max_length=64),
    shadow_decision: Optional[str] = Query(None, max_length=24),
    fallback_used: Optional[bool] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=10000),
    admin: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Lists persisted shadow gate decisions strictly scoped to authorized websites."""
    if shadow_decision and shadow_decision.strip().lower() not in VALID_SHADOW_DECISIONS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"shadow_decision must be one of {sorted(VALID_SHADOW_DECISIONS)}.",
        )
    query = filter_site_scope(
        db.query(ShadowGateDecision),
        ShadowGateDecision.site_id,
        admin,
        site_id,
    )
    return list_shadow_decisions(
        query,
        session_id=session_id,
        shadow_decision=shadow_decision,
        fallback_used=fallback_used,
        limit=limit,
        offset=offset,
    )


@router.get("/summary")
def get_shadow_gate_summary(
    site_id: Optional[str] = Query(None, max_length=64),
    admin: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """
    Returns strictly real shadow gate counts and latency metrics for authorized
    websites. Accuracy is intentionally omitted while dataset status is NO-GO.
    """
    query = filter_site_scope(
        db.query(ShadowGateDecision),
        ShadowGateDecision.site_id,
        admin,
        site_id,
    )
    return summarize_shadow_decisions(query)


class ShadowGateRedeemRequest(BaseModel):
    model_config = ConfigDict(extra="allow")
    site_id: Optional[str] = Field(None, pattern=ID_PATTERN)
    session_id: Optional[str] = Field(None, pattern=ID_PATTERN)
    endpoint: str = Field(..., min_length=1, max_length=256)
    protected_action: str = Field(..., min_length=1, max_length=128)
    decision_token: Dict[str, Any]


@router.post("/redeem")
def redeem_shadow_gate(
    payload: ShadowGateRedeemRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Tenant is derived from the site API key, never trusted from body alone.
    Shadow only: valid/invalid/replayed all leave caller outcome unchanged."""
    site = _verify_shadow_gate_site_access(request, payload.site_id, db)
    rate_key = f"{site.site_id}:{extract_client_ip(request)}"
    if not _shadow_gate_limiter.hit(rate_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many shadow gate requests; retry later.",
        )
    return redeem_shadow_token(
        db,
        site_id=site.site_id,
        token=payload.decision_token,
        session_id=payload.session_id,
        endpoint=payload.endpoint,
        protected_action=payload.protected_action,
    )
