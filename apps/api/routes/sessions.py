"""
Session Ingestion and Telemetry Retrieval REST Endpoints.

A "session" is ONE PAGE VISIT (session_id == page_visit_id). Collectors send
delta chunks with an increasing ``seq``; see IngestSessionRequest for the
protocol and packages.database.repository.ingest_chunk for the rules.
"""

import hashlib
import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from packages.core.ground_truth import (
    LABEL_TRUST_DISPUTED,
    LABEL_TRUST_REVIEWED,
    LABEL_TRUST_SYNTHETIC,
    LABEL_TRUST_UNVERIFIED,
    LABEL_TRUST_VERIFIED,
    evaluate_study_consent_evidence,
)
from packages.database.db import get_db
from packages.database.models import ConsentRecord, SessionRecord, SiteRecord, VerdictHistory, SessionFeedback
from packages.database.schemas import (
    IngestSessionRequest,
    ClassificationResponse,
    SessionSummary,
    SessionDetailResponse,
    SessionFeedbackRequest,
    SessionFeedbackResponse,
    StudyConsentRequest,
    StudyConsentResponse,
)
from apps.api.auth import (
    AdminPrincipal,
    assert_site_access,
    extract_client_ip,
    filter_site_scope,
    hash_site_api_key,
    record_audit_log,
    require_permission,
    verify_site_key_against_record,
)
from apps.api.dependencies import get_detection_engine, DecisionEngine
from apps.api.config import settings
from apps.api.distributed import WORKER_ID, SharedSlidingWindowLimiter
from apps.api.observability import correlation_session_id, correlation_site_id, metrics_registry
from apps.api.routes.ws import persist_realtime_event_in_session, ws_manager
from apps.api.security import origin_matches_policy, resolve_bool_setting
from apps.api.webhooks import (
    dispatch_specific_delivery,
    enqueue_webhook_delivery,
)
from packages.database.repository import build_session_summary, ingest_chunk, IngestError, apply_source_filter

router = APIRouter(prefix="/api/v1/sessions", tags=["Sessions"])
logger = logging.getLogger("websense.ingest")


# ─── Rate limiting ───────────────────────────────────────────────────────────
# Shared sliding-window limiters (Redis-backed when REDIS_URL is configured, with
# DB-backed fallback across multiple workers).
_WINDOW_SEC = 60.0

_session_limiter = SharedSlidingWindowLimiter(
    namespace="ingest_session",
    limit=settings.INGEST_MAX_CHUNKS_PER_SESSION_PER_MIN,
    window_sec=_WINDOW_SEC,
)
_site_ip_limiter = SharedSlidingWindowLimiter(
    namespace="ingest_site_ip",
    limit=settings.INGEST_MAX_REQUESTS_PER_IP_PER_MIN,
    window_sec=_WINDOW_SEC,
)
_ip_limiter = _site_ip_limiter  # backward-compatible alias for test fixtures


def _client_ip(request: Request) -> str:
    if settings.TRUST_PROXY_HEADERS:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _origin_matches_allowed_origins(origin: Optional[str], allowed_origins: Optional[str]) -> bool:
    """Returns True if an origin string matches a comma-separated site allowed_origins policy."""
    return origin_matches_policy(origin, allowed_origins)


def _validate_site_origin(site: SiteRecord, request: Request, require_origin_when_restricted: bool = True):
    """
    Validates that the incoming request origin is authorized for the given site.
    If allowed_origins is '*', all origins are permitted.
    """
    if not site.allowed_origins or site.allowed_origins.strip() == "*":
        return True

    origin = request.headers.get("origin") or request.headers.get("referer") or ""
    if not origin:
        if require_origin_when_restricted:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Origin header or Bearer API key required for site '{site.site_id}'."
            )
        return True

    if _origin_matches_allowed_origins(origin, site.allowed_origins):
        return True

    parsed_origin = urlparse(origin)
    origin_host = f"{parsed_origin.scheme}://{parsed_origin.netloc}".rstrip("/")
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"Origin '{origin_host}' is not authorized for site '{site.site_id}'."
    )


def verify_site_access(
    payload: IngestSessionRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> Optional[SiteRecord]:
    """
    Validates site_id + Origin (browser SDK) or Authorization: Bearer ws_live_... (server-to-server).
    Supports header X-Sentinel-Site-ID if site_id omitted from body.
    """
    auth_header = request.headers.get("authorization", "")
    bearer_token = ""
    if auth_header.lower().startswith("bearer "):
        bearer_token = auth_header[7:].strip()

    site_id = payload.site_id or (request.headers.get("x-sentinel-site-id") or "").strip() or None
    site: Optional[SiteRecord] = None

    if site_id:
        site = db.query(SiteRecord).filter(SiteRecord.site_id == site_id).first()
        if not site:
            raise HTTPException(status_code=404, detail=f"Site ID '{site_id}' is not registered.")
        if not site.is_active:
            raise HTTPException(status_code=403, detail=f"Site '{site_id}' is currently deactivated.")

        if bearer_token:
            if not verify_site_key_against_record(bearer_token, site):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid API key for the specified site.",
                )
        else:
            _validate_site_origin(site, request)
    elif bearer_token:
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
            raise HTTPException(status_code=403, detail=f"Site '{site.site_id}' is currently deactivated.")

    return site


def _compute_mitigation_action(site: Optional[SiteRecord], predicted_label: str, risk_score: float) -> str:
    """
    Computes advisory mitigation action (ALLOW | CHALLENGE | BLOCK) from site policy.
    Safety guard: never hard-BLOCK sessions classified as UNCERTAIN; downgrade to CHALLENGE.
    Actual blocking/challenging is only enforced by the customer's edge/backend integration.
    """
    if not site:
        return "ALLOW"
    threshold = site.risk_threshold if site.risk_threshold is not None else 80
    mode = (site.enforcement_mode or "monitor").lower()
    if mode == "monitor":
        return "ALLOW"
    triggered = (risk_score >= threshold) or (predicted_label == "AGENTIC_AI")
    if not triggered:
        return "ALLOW"
    if mode == "block":
        if predicted_label == "UNCERTAIN":
            return "CHALLENGE"
        return "BLOCK"
    if mode == "challenge":
        return "CHALLENGE"
    return "ALLOW"


def _send_webhook_alert(webhook_url: str, secret_key: str, payload: Dict) -> None:
    """Sends an SSRF-validated, HMAC-SHA256 signed webhook alert for high-risk detections."""
    from apps.api.security import send_safe_webhook
    send_safe_webhook(webhook_url, secret_key, payload)


async def _publish_ws_and_flush_metrics(ws_event: Dict[str, Any], *, pre_persisted: bool = False) -> None:
    await ws_manager.broadcast(ws_event, pre_persisted=pre_persisted)
    metrics_registry.flush_if_due(min_interval=0.05)


@router.post("", response_model=ClassificationResponse)
def ingest_session(
    payload: IngestSessionRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    engine: DecisionEngine = Depends(get_detection_engine),
    site: Optional[SiteRecord] = Depends(verify_site_access),
):
    """
    Ingests one telemetry chunk for a page visit, rebuilds features from all
    chunks of that visit, runs the 5-layer detection engine and persists the
    verdict. Idempotent: re-sending the same (session_id, seq) returns the
    current verdict with ``duplicate=true`` and writes nothing.
    """
    site_id = site.site_id if site else payload.site_id
    tok_sid = correlation_session_id.set(payload.session_id)
    tok_site = correlation_site_id.set(site_id or "-")
    try:
        # 1. Throttle: per-(site_id, session_id) visit limit first, then per-(site_id, client_ip).
        session_rate_key = f"{site_id or 'default'}:{payload.session_id}"
        if not _session_limiter.hit(session_rate_key):
            raise HTTPException(status_code=429, detail="Too many chunks for this session; slow down.")
        tenant_ip_key = f"{site_id or 'default'}:{_client_ip(request)}"
        if not _site_ip_limiter.hit(tenant_ip_key):
            raise HTTPException(status_code=429, detail="Too many requests for this site from this address.")

        # 2. Single idempotent write path. Retry once if a concurrent request won
        #    the race to create a child row (possible on PostgreSQL).
        for attempt in (1, 2):
            try:
                result = ingest_chunk(
                    db, payload, site_id, engine,
                    max_chunks_per_session=settings.INGEST_MAX_CHUNKS_PER_SESSION,
                )
                db.commit()
                break
            except IngestError as e:
                db.rollback()
                raise HTTPException(status_code=e.status_code, detail=e.detail)
            except IntegrityError:
                db.rollback()
                if attempt == 2:
                    logger.exception("ingest_integrity_error session_id=%s", payload.session_id)
                    raise HTTPException(status_code=409, detail="Concurrent write conflict; retry.")

        action = _compute_mitigation_action(
            site,
            result.get("predicted_label", "UNCERTAIN"),
            float(result.get("risk_score", 0.0)),
        )
        result["action"] = action
        site_mode = (site.enforcement_mode or "monitor").lower() if site else "monitor"
        result["advisory_only"] = site_mode == "monitor"
        result["enforcement_enforced_by"] = "customer_integration"
        metrics_registry.record_classification(result.get("predicted_label", "UNCERTAIN"))

        if not result.get("duplicate") and not result.get("stale"):
            seq_val = int(result.get("last_seq") or payload.seq or 1)
            raw_key = f"session.classified|{site_id}|{result['session_id']}|{seq_val}"
            base_event = {
                "session_id": result["session_id"],
                "site_id": site_id,
                "predicted_label": result["predicted_label"],
                "risk_score": result["risk_score"],
                "confidence": result["confidence"],
                "action": action,
                "timestamp": time.time(),
            }
            ws_event = {
                **base_event,
                "event_id": f"ev_{hashlib.sha256(raw_key.encode('utf-8')).hexdigest()[:20]}",
                "event_type": "session.classified",
                "seq": seq_val,
            }
            pre_persisted = False
            try:
                ws_event, _ = persist_realtime_event_in_session(db, ws_event, worker_id=WORKER_ID)
                db.commit()
                pre_persisted = True
                metrics_registry.record_ws_event(persisted=1)
            except Exception as exc:
                db.rollback()
                logger.warning("ingest_realtime_outbox_failed session_id=%s err=%s", result["session_id"], type(exc).__name__)

            background_tasks.add_task(_publish_ws_and_flush_metrics, ws_event, pre_persisted=pre_persisted)

            threshold = (site.risk_threshold if site and site.risk_threshold is not None else 80)
            is_high_risk = (float(result.get("risk_score", 0.0)) >= threshold) or (result.get("predicted_label") == "AGENTIC_AI")
            if site and site.webhook_url and is_high_risk:
                delivery, created_new = enqueue_webhook_delivery(
                    db,
                    site_id=site.site_id,
                    session_id=result["session_id"],
                    webhook_url=site.webhook_url,
                    payload=base_event,
                    event_type="session.high_risk",
                    seq=seq_val,
                )
                db.commit()
                if delivery is not None and (created_new or delivery.status == "pending"):
                    background_tasks.add_task(dispatch_specific_delivery, delivery.id)

        return ClassificationResponse(**result)
    finally:
        correlation_session_id.reset(tok_sid)
        correlation_site_id.reset(tok_site)


@router.get("/study-visits")
def list_study_visits(
    visitor_id: str = Query(..., min_length=8, max_length=64),
    limit: int = Query(50, ge=1, le=50),
    db: Session = Depends(get_db),
):
    """
    Visitor-scoped lookup for /visitor/study returning non-synthetic page visits
    on the designated study site without exposing cross-tenant analytics or telemetry.
    """
    rows = (
        db.query(SessionRecord)
        .filter(
            SessionRecord.visitor_id == visitor_id,
            SessionRecord.site_id == settings.STUDY_SITE_ID,
            SessionRecord.is_synthetic.is_(False),
        )
        .order_by(SessionRecord.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "session_id": s.session_id,
            "task": s.task,
            "page_path": s.page_path,
            "predicted_label": s.predicted_label,
            "ground_truth_label": s.ground_truth_label,
            "data_source": s.data_source,
            "data_quality": s.data_quality,
            "label_trust": s.label_trust or LABEL_TRUST_UNVERIFIED,
            "label_provenance": s.label_provenance or "unlabeled",
            "consent_recorded": bool(s.consent_record is not None),
        }
        for s in rows
    ]


@router.get("", response_model=List[SessionSummary])
def list_sessions(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    label: Optional[str] = Query(None),
    site_id: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    include_synthetic: Optional[bool] = Query(None, description="Explicitly include synthetic sessions when DEMO_MODE=false"),
    journey_id: Optional[str] = Query(None, description="Only page visits of this tab journey"),
    visitor_id: Optional[str] = Query(None, description="Filter by visitor_id"),
    admin: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Lists recent page visits (one row per visit) scoped to authorized websites."""
    query = db.query(SessionRecord).order_by(SessionRecord.created_at.desc())
    query = filter_site_scope(query, SessionRecord.site_id, admin, site_id)
    if label and label != "ALL":
        query = query.filter(SessionRecord.predicted_label == label)
    demo_mode = resolve_bool_setting("DEMO_MODE", settings.DEMO_MODE)
    exclude_synth = (not demo_mode) and (include_synthetic is not True)
    query = apply_source_filter(query, source, exclude_synthetic_when_unfiltered=exclude_synth)
    if journey_id:
        query = query.filter(SessionRecord.journey_id == journey_id)
    if visitor_id:
        query = query.filter(SessionRecord.visitor_id == visitor_id)

    sessions = query.offset(offset).limit(limit).all()
    logger.info(
        "list_sessions returned=%d limit=%d offset=%d label=%s site=%s source=%s",
        len(sessions), limit, offset,
        label or "ALL", site_id or "ALL", source or "ALL",
    )
    return [build_session_summary(s) for s in sessions]


@router.get("/{session_id}/timeline")
def get_session_timeline(
    session_id: str,
    admin: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Verdict after every accepted chunk of this page visit (confidence timeline)."""
    sess_row = db.query(SessionRecord.session_id, SessionRecord.site_id).filter(SessionRecord.session_id == session_id).first()
    if not sess_row:
        raise HTTPException(status_code=404, detail="Session not found")
    assert_site_access(admin, sess_row.site_id)
    rows = (
        db.query(VerdictHistory)
        .filter(VerdictHistory.session_id == session_id)
        .order_by(VerdictHistory.seq)
        .all()
    )
    points = [
        {
            "seq": r.seq,
            "label": r.label,
            "predicted_label": r.label,
            "confidence": r.confidence,
            "risk_score": r.risk_score,
            "event_count": r.event_count,
            "evidence": r.evidence or {},
            "model_version": r.model_version,
            "created_at": r.created_at.strftime("%Y-%m-%d %H:%M:%S") if r.created_at else None,
        }
        for r in rows
    ]
    return {
        "session_id": session_id,
        "points": points,
        "timeline": points,
    }


def _build_session_detail_response(
    session_id: str,
    db: Session,
    *,
    principal: Optional[AdminPrincipal] = None,
) -> SessionDetailResponse:
    """Builds full session details including 2D trajectory coordinates, features, and layer breakdown."""
    session = db.query(SessionRecord).filter(SessionRecord.session_id == session_id).first()
    if not session:
        logger.warning("session_detail_not_found session_id=%s", session_id)
        raise HTTPException(status_code=404, detail="Session not found")
    if principal is not None:
        assert_site_access(principal, session.site_id)

    logger.info(
        "session_detail session_id=%s verdict=%s confidence=%.1f risk=%.1f site=%s",
        session_id,
        session.predicted_label or "-",
        session.confidence or 0.0,
        session.risk_score or 0.0,
        session.site_id or "-",
    )
    summary = build_session_summary(session)

    feat_dict = session.features.all_features_json if session.features and session.features.all_features_json else {}
    
    verdict_dict = {}
    if session.verdict:
        v = session.verdict
        visible_matched_id = v.l4_matched_session_id
        if (
            visible_matched_id
            and principal is not None
            and not principal.all_sites_access
            and not principal.is_super_admin
        ):
            matched_row = (
                db.query(SessionRecord.site_id)
                .filter(SessionRecord.session_id == visible_matched_id)
                .first()
            )
            if not matched_row or not principal.can_access_site(matched_row[0]):
                visible_matched_id = None
        verdict_dict = {
            "l1_rule_score": v.l1_rule_score,
            "l1_flags": v.l1_flags or [],
            "l2_ml_pred": v.l2_ml_pred,
            "l2_ml_confidence": v.l2_ml_confidence,
            "l2_ml_probabilities": v.l2_ml_probabilities or {},
            "l3_anomaly_score": v.l3_anomaly_score,
            "l3_is_anomaly": v.l3_is_anomaly,
            "l4_replay_similarity": v.l4_replay_similarity,
            "l4_matched_session_id": visible_matched_id,
            "l4_is_replay": v.l4_is_replay,
            "l5_context_valid": v.l5_context_valid,
            "l5_context_violations": v.l5_context_violations or [],
            "l5_status": v.l5_status or "not_applicable",
            "final_verdict": v.final_verdict,
            "decision_status": v.final_verdict,
            "confidence": v.confidence,
            "risk_score": v.risk_score,
            "contributing_signals": v.contributing_signals or [],
            "counter_signals": v.counter_signals or [],
            "human_explanation": v.human_explanation,
            "model_version": v.model_version
        }
        from packages.detection.engine import build_layer_evidence_and_conflict
        _layer_ev, _conflict = build_layer_evidence_and_conflict(
            ml_pred=v.l2_ml_pred or "UNCERTAIN",
            ml_conf=float(v.l2_ml_confidence or 0.0),
            ml_probs=v.l2_ml_probabilities or {},
            rule_score=float(v.l1_rule_score or 0.0),
            rule_flags=v.l1_flags or [],
            rule_mitigations=[],
            anom_score=float(v.l3_anomaly_score or 0.0),
            is_anom=bool(v.l3_is_anomaly),
            anom_reasons=[],
            replay_sim=float(v.l4_replay_similarity or 0.0),
            is_replay=bool(v.l4_is_replay),
            matched_id=visible_matched_id,
            l5_status=v.l5_status or "not_applicable",
            ctx_valid=bool(v.l5_context_valid),
            ctx_violations=v.l5_context_violations or [],
            final_verdict=v.final_verdict or "UNCERTAIN",
        )
        verdict_dict["layer_evidence"] = _layer_ev
        verdict_dict["conflict_analysis"] = _conflict

    telem_dict = {}
    if session.telemetry:
        t = session.telemetry
        telem_dict = {
            "mouse_events": t.mouse_events or [],
            "keyboard_events": t.keyboard_events or [],
            "scroll_events": t.scroll_events or [],
            "click_events": t.click_events or [],
            "browser_signals": t.browser_signals or {},
            "task_actions": t.task_actions or []
        }

    return SessionDetailResponse(
        session=summary,
        features=feat_dict,
        verdict=verdict_dict,
        telemetry=telem_dict
    )


@router.get("/{session_id}/history", response_model=SessionDetailResponse)
def get_session_history(
    session_id: str,
    admin: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Session history inspection endpoint (alias for get_session_detail)."""
    return _build_session_detail_response(session_id=session_id, db=db, principal=admin)


@router.get("/{session_id}", response_model=SessionDetailResponse)
def get_session_detail(
    session_id: str,
    admin: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Fetches full session details including 2D trajectory coordinates, features, and layer breakdown."""
    return _build_session_detail_response(session_id=session_id, db=db, principal=admin)


@router.post("/{session_id}/feedback", response_model=SessionFeedbackResponse, status_code=status.HTTP_201_CREATED)
def submit_session_feedback(
    session_id: str,
    payload: SessionFeedbackRequest,
    request: Request,
    admin: AdminPrincipal = Depends(require_permission("sessions.feedback")),
    db: Session = Depends(get_db),
):
    """
    Allows analysts/admins on /dashboard or the Chrome extension to confirm or override
    a session's predicted label, recording predicted_label & is_correct and syncing
    SessionRecord.ground_truth_label.
    """
    session = db.query(SessionRecord).filter(SessionRecord.session_id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    assert_site_access(admin, session.site_id)

    predicted = session.predicted_label or "UNCERTAIN"
    if payload.analyst_label:
        analyst_label = payload.analyst_label
    elif payload.is_correct is True:
        analyst_label = predicted
    else:
        raise HTTPException(status_code=422, detail="analyst_label is required when is_correct is not True")

    is_correct = payload.is_correct if payload.is_correct is not None else (analyst_label == predicted)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    notes_str = payload.notes or ""

    if payload.mark_disputed or analyst_label == "UNCERTAIN":
        trust_status = LABEL_TRUST_DISPUTED if payload.mark_disputed else LABEL_TRUST_UNVERIFIED
        provenance = "disputed_conflict" if payload.mark_disputed else "analyst_review"
        label_conf = 0.0
        session.ground_truth_label = analyst_label if (payload.mark_disputed and analyst_label != "UNCERTAIN") else None
        session.label_trust = trust_status
        session.label_provenance = provenance
        session.label_confidence = 0.0
        session.label_verified_at = now
    elif session.is_synthetic or (session.data_source or "").lower().startswith("synthetic"):
        trust_status = LABEL_TRUST_SYNTHETIC
        provenance = "synthetic_generator"
        label_conf = 1.0
        session.ground_truth_label = analyst_label
        session.label_trust = LABEL_TRUST_SYNTHETIC
        session.label_provenance = "synthetic_generator"
        session.label_confidence = 1.0
        session.label_verified_at = now
    elif notes_str.startswith("certain_runner_label|"):
        trust_status = LABEL_TRUST_VERIFIED
        provenance = "external_benchmark"
        label_conf = 1.0
        session.ground_truth_label = analyst_label
        session.label_trust = LABEL_TRUST_VERIFIED
        session.label_provenance = "external_benchmark"
        session.label_confidence = 1.0
        session.label_verified_at = now
    else:
        trust_status = LABEL_TRUST_REVIEWED
        provenance = "analyst_review"
        label_conf = 0.90
        session.ground_truth_label = analyst_label
        session.label_trust = LABEL_TRUST_REVIEWED
        session.label_provenance = "analyst_review"
        session.label_confidence = 0.90
        session.label_verified_at = now

    feedback = SessionFeedback(
        session_id=session_id,
        predicted_label=predicted,
        analyst_label=analyst_label,
        is_correct=is_correct,
        trust_status=trust_status,
        provenance=provenance,
        reviewer=admin.username,
        label_confidence=label_conf,
        notes=notes_str,
    )
    db.add(feedback)
    record_audit_log(
        db,
        actor=admin.username,
        actor_user_id=admin.user_id,
        auth_method=admin.auth_method,
        action="session.feedback.submit",
        target_type="session",
        target_id=session_id,
        details={
            "predicted_label": predicted,
            "analyst_label": analyst_label,
            "is_correct": is_correct,
            "trust_status": trust_status,
            "provenance": provenance,
        },
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    db.refresh(feedback)

    return SessionFeedbackResponse(
        id=feedback.id,
        session_id=feedback.session_id,
        predicted_label=feedback.predicted_label,
        analyst_label=feedback.analyst_label,
        is_correct=feedback.is_correct,
        trust_status=feedback.trust_status or trust_status,
        provenance=feedback.provenance or provenance,
        reviewer=feedback.reviewer,
        label_confidence=float(feedback.label_confidence if feedback.label_confidence is not None else label_conf),
        notes=feedback.notes or "",
        created_at=feedback.created_at.isoformat() if feedback.created_at else "",
    )


@router.post("/{session_id}/study-consent", response_model=StudyConsentResponse)
def record_human_study_consent(
    session_id: str,
    payload: StudyConsentRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Ground-Truth Verification Gate for consented real-human study submissions.
    Validates designated study site, prevents duplicate submissions, enforces
    behavioral/environmental quality evidence, and writes a server-side ConsentRecord.
    """
    if not payload.consent_granted:
        raise HTTPException(status_code=422, detail="Explicit consent_granted=true is required.")

    session = db.query(SessionRecord).filter(SessionRecord.session_id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    if session.site_id != settings.STUDY_SITE_ID:
        raise HTTPException(
            status_code=403,
            detail=f"Study consent is restricted to designated study site '{settings.STUDY_SITE_ID}'.",
        )

    if payload.visitor_id and session.visitor_id and payload.visitor_id != session.visitor_id:
        raise HTTPException(status_code=403, detail="visitor_id does not match the recorded session.")

    existing_consent = db.query(ConsentRecord).filter(ConsentRecord.session_id == session_id).first()
    if existing_consent is not None or (
        session.data_source == "real_human_consent"
        and session.label_trust in (LABEL_TRUST_VERIFIED, LABEL_TRUST_DISPUTED)
    ):
        raise HTTPException(
            status_code=409,
            detail="Study consent has already been recorded for this session.",
        )

    telem = session.telemetry
    feats = session.features
    verdict = session.verdict
    evidence_result = evaluate_study_consent_evidence(
        is_synthetic=bool(session.is_synthetic),
        data_source=session.data_source,
        data_quality=session.data_quality,
        duration_ms=float(session.duration_ms or 0.0),
        active_ms=session.active_ms,
        mouse_events=(telem.mouse_events if telem else []) or [],
        keyboard_events=(telem.keyboard_events if telem else []) or [],
        scroll_events=(telem.scroll_events if telem else []) or [],
        click_events=(telem.click_events if telem else []) or [],
        task_actions=(telem.task_actions if telem else []) or [],
        browser_signals=(telem.browser_signals if telem else {}) or {},
        webdriver_feature_flag=bool(feats.webdriver_flag) if feats else False,
        l1_flags=(verdict.l1_flags if verdict else []) or [],
        min_events=settings.STUDY_MIN_EVENTS,
        min_duration_ms=settings.STUDY_MIN_DURATION_MS,
    )

    server_now = datetime.now(timezone.utc).replace(tzinfo=None)
    form_version = settings.CONSENT_FORM_VERSION
    client_ip = _client_ip(request)
    ip_hash = hashlib.sha256(client_ip.encode("utf-8")).hexdigest() if client_ip and client_ip != "unknown" else None
    user_agent = (request.headers.get("user-agent") or "")[:512] or None

    if evidence_result.status == LABEL_TRUST_DISPUTED:
        consent_rec = ConsentRecord(
            session_id=session_id,
            visitor_id=session.visitor_id,
            site_id=session.site_id,
            consent_granted=True,
            consent_form_version=form_version,
            client_consent_timestamp=(payload.consent_timestamp or "")[:64] or None,
            server_consented_at=server_now,
            verification_status=LABEL_TRUST_DISPUTED,
            rejection_reason=evidence_result.reason,
            evidence_summary=evidence_result.evidence_summary,
            client_ip_hash=ip_hash,
            user_agent=user_agent,
        )
        session.label_trust = LABEL_TRUST_DISPUTED
        session.label_provenance = "disputed_conflict"
        session.label_confidence = 0.0
        session.ground_truth_label = None
        session.label_verified_at = server_now
        db.add(consent_rec)
        db.add(
            SessionFeedback(
                session_id=session_id,
                predicted_label=session.predicted_label or "UNCERTAIN",
                analyst_label="UNCERTAIN",
                is_correct=False,
                trust_status=LABEL_TRUST_DISPUTED,
                provenance="study_consent_disputed",
                reviewer=session.visitor_id or "participant",
                label_confidence=0.0,
                notes=f"disputed_study_consent|{evidence_result.reason or ''}"[:1000],
            )
        )
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(status_code=409, detail="Study consent has already been recorded for this session.")
        raise HTTPException(status_code=422, detail=evidence_result.reason)

    if evidence_result.status != LABEL_TRUST_VERIFIED:
        raise HTTPException(status_code=422, detail=evidence_result.reason or "Session does not qualify for study consent.")

    consent_rec = ConsentRecord(
        session_id=session_id,
        visitor_id=session.visitor_id,
        site_id=session.site_id,
        consent_granted=True,
        consent_form_version=form_version,
        client_consent_timestamp=(payload.consent_timestamp or "")[:64] or None,
        server_consented_at=server_now,
        verification_status=LABEL_TRUST_VERIFIED,
        rejection_reason=None,
        evidence_summary=evidence_result.evidence_summary,
        client_ip_hash=ip_hash,
        user_agent=user_agent,
    )
    session.ground_truth_label = "HUMAN"
    session.data_source = "real_human_consent"
    session.label_trust = LABEL_TRUST_VERIFIED
    session.label_provenance = "study_consent_verified"
    session.label_confidence = 0.95
    session.label_verified_at = server_now

    feedback = SessionFeedback(
        session_id=session_id,
        predicted_label=session.predicted_label or "UNCERTAIN",
        analyst_label="HUMAN",
        is_correct=(session.predicted_label == "HUMAN"),
        trust_status=LABEL_TRUST_VERIFIED,
        provenance="study_consent_verified",
        reviewer=session.visitor_id or "participant",
        label_confidence=0.95,
        notes=f"verified_study_consent|v={form_version}|server_ts={server_now.isoformat()}|{payload.notes}"[:1000],
    )
    db.add(consent_rec)
    db.add(feedback)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Study consent has already been recorded for this session.")
    db.refresh(consent_rec)
    db.refresh(feedback)

    return StudyConsentResponse(
        session_id=session_id,
        ground_truth_label=session.ground_truth_label,
        data_source=session.data_source,
        label_trust=session.label_trust,
        label_provenance=session.label_provenance,
        label_confidence=float(session.label_confidence or 0.95),
        verification_status=consent_rec.verification_status,
        consent_recorded=True,
        consent_id=consent_rec.id,
        consent_form_version=consent_rec.consent_form_version,
        server_consented_at=consent_rec.server_consented_at.isoformat(),
        feedback_id=feedback.id,
        evidence_summary=consent_rec.evidence_summary or {},
    )


@router.get("/{session_id}/feedback")
def get_session_feedback(
    session_id: str,
    admin: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Returns whether a session has been verified by an analyst/user and the latest feedback record."""
    session = db.query(SessionRecord).filter(SessionRecord.session_id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    assert_site_access(admin, session.site_id)

    latest = (
        db.query(SessionFeedback)
        .filter(SessionFeedback.session_id == session_id)
        .order_by(SessionFeedback.id.desc())
        .first()
    )
    if not latest:
        return {
            "verified": False,
            "label_trust": session.label_trust or LABEL_TRUST_UNVERIFIED,
            "label_provenance": session.label_provenance or "unlabeled",
            "feedback": None,
        }

    return {
        "verified": (latest.trust_status or LABEL_TRUST_REVIEWED) in (LABEL_TRUST_VERIFIED, LABEL_TRUST_REVIEWED, LABEL_TRUST_SYNTHETIC),
        "label_trust": session.label_trust or latest.trust_status or LABEL_TRUST_UNVERIFIED,
        "label_provenance": session.label_provenance or latest.provenance or "unlabeled",
        "feedback": SessionFeedbackResponse(
            id=latest.id,
            session_id=latest.session_id,
            predicted_label=latest.predicted_label,
            analyst_label=latest.analyst_label,
            is_correct=latest.is_correct,
            trust_status=latest.trust_status or LABEL_TRUST_REVIEWED,
            provenance=latest.provenance or "analyst_review",
            reviewer=latest.reviewer,
            label_confidence=float(latest.label_confidence if latest.label_confidence is not None else 0.9),
            notes=latest.notes or "",
            created_at=latest.created_at.isoformat() if latest.created_at else "",
        ),
    }
