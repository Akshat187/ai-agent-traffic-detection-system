"""
Session Ingestion and Telemetry Retrieval REST Endpoints.

A "session" is ONE PAGE VISIT (session_id == page_visit_id). Collectors send
delta chunks with an increasing ``seq``; see IngestSessionRequest for the
protocol and packages.database.repository.ingest_chunk for the rules.
"""

import csv
import hashlib
import io
import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import and_, case, func, or_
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
from apps.api.security import has_wildcard_origin_token, origin_matches_policy, resolve_bool_setting, strip_wildcard_origin_tokens
from apps.api.webhooks import (
    dispatch_specific_delivery,
    enqueue_webhook_delivery,
)
from packages.database.repository import build_session_summary, ingest_chunk, IngestError, apply_source_filter, journey_visit_count
from packages.detection.explainability import (
    build_legacy_explanation,
    legacy_layer_evidence_and_conflict,
)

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
_study_limiter = SharedSlidingWindowLimiter(
    namespace="study_ip",
    limit=settings.STUDY_MAX_REQUESTS_PER_IP_PER_MIN,
    window_sec=_WINDOW_SEC,
)


def _enforce_study_rate_limit(request: Request) -> None:
    if not _study_limiter.hit(_client_ip(request)):
        raise HTTPException(status_code=429, detail="Too many study requests; retry later.")


def _client_ip(request: Request) -> str:
    if settings.TRUST_PROXY_HEADERS:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


def _origin_matches_allowed_origins(origin: Optional[str], allowed_origins: Optional[str]) -> bool:
    """Returns True if an origin string matches a comma-separated site allowed_origins policy."""
    return origin_matches_policy(origin, allowed_origins)


def _validate_site_origin(site: SiteRecord, request: Request, require_origin_when_restricted: bool = True):
    """
    Validates that the incoming request origin is authorized for the site.

    Empty and legacy wildcard-only policies fail closed. A missing Origin
    is accepted only when the operator explicitly enabled anonymous ingest
    (local/test collectors); production requires an allowed Origin or a
    site API key.
    """
    if has_wildcard_origin_token(site.allowed_origins) and not strip_wildcard_origin_tokens(site.allowed_origins):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Site '{site.site_id}' has a legacy wildcard origin policy; configure explicit allowed origins.",
        )
    if not site.allowed_origins or not site.allowed_origins.strip():
        # Empty policy is NOT a wildcard: fail closed.
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Site '{site.site_id}' has no allowed origins configured.",
        )

    origin = request.headers.get("origin") or request.headers.get("referer") or ""
    if not origin:
        if resolve_bool_setting("ALLOW_ANONYMOUS_INGEST", settings.ALLOW_ANONYMOUS_INGEST):
            return True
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
            if getattr(site, "ownership_status", None) == "pending":
                raise HTTPException(status_code=403, detail=f"Site '{site_id}' is awaiting DNS ownership verification.")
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
            if getattr(site, "ownership_status", None) == "pending":
                raise HTTPException(status_code=403, detail=f"Site '{site.site_id}' is awaiting DNS ownership verification.")
            raise HTTPException(status_code=403, detail=f"Site '{site.site_id}' is currently deactivated.")
    elif not resolve_bool_setting("ALLOW_ANONYMOUS_INGEST", settings.ALLOW_ANONYMOUS_INGEST):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="site_id (with an allowed Origin) or a Bearer site API key is required.",
        )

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
            event_session = (
                db.query(SessionRecord)
                .filter(SessionRecord.session_id == result["session_id"])
                .first()
            )
            base_event = {
                "session_id": result["session_id"],
                "site_id": site_id,
                "predicted_label": result["predicted_label"],
                "risk_score": result["risk_score"],
                "confidence": result["confidence"],
                "action": action,
                "timestamp": time.time(),
                "is_synthetic": bool(event_session.is_synthetic) if event_session else False,
                "data_source": event_session.data_source if event_session else None,
                "label_trust": (
                    event_session.label_trust or LABEL_TRUST_UNVERIFIED
                ) if event_session else LABEL_TRUST_UNVERIFIED,
                "label_provenance": event_session.label_provenance if event_session else None,
                "ground_truth_label": event_session.ground_truth_label if event_session else None,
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
    request: Request,
    visitor_id: str = Query(..., min_length=8, max_length=64),
    limit: int = Query(50, ge=1, le=50),
    db: Session = Depends(get_db),
):
    """
    Visitor-scoped lookup for /visitor/study returning non-synthetic page visits
    on the designated study site without exposing cross-tenant analytics or telemetry.
    """
    _enforce_study_rate_limit(request)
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


# ─── Analyst query helpers ───────────────────────────────────────────────────

def _parse_created_bound(value: Optional[str], name: str) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(status_code=422, detail=f"{name} must be an ISO-8601 datetime")
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _apply_analyst_filters(
    query,
    *,
    admin: AdminPrincipal,
    label: Optional[str] = None,
    site_id: Optional[str] = None,
    source: Optional[str] = None,
    include_synthetic: Optional[bool] = None,
    journey_id: Optional[str] = None,
    visitor_id: Optional[str] = None,
    q: Optional[str] = None,
    min_risk: Optional[float] = None,
    max_risk: Optional[float] = None,
    min_confidence: Optional[float] = None,
    max_confidence: Optional[float] = None,
    label_trust: Optional[str] = None,
    review_status: Optional[str] = None,
    created_after: Optional[str] = None,
    created_before: Optional[str] = None,
):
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
    if q:
        needle = q.strip()[:128]
        if needle:
            escaped = needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            pattern = f"%{escaped}%"
            query = query.filter(or_(
                SessionRecord.session_id.ilike(pattern, escape="\\"),
                SessionRecord.visitor_id.ilike(pattern, escape="\\"),
                SessionRecord.site_id.ilike(pattern, escape="\\"),
                SessionRecord.task.ilike(pattern, escape="\\"),
                SessionRecord.page_path.ilike(pattern, escape="\\"),
                SessionRecord.page_title.ilike(pattern, escape="\\"),
                SessionRecord.data_source.ilike(pattern, escape="\\"),
            ))
    if min_risk is not None:
        query = query.filter(SessionRecord.risk_score >= min_risk)
    if max_risk is not None:
        query = query.filter(SessionRecord.risk_score <= max_risk)
    if min_confidence is not None:
        query = query.filter(SessionRecord.confidence >= min_confidence)
    if max_confidence is not None:
        query = query.filter(SessionRecord.confidence <= max_confidence)
    if label_trust:
        query = query.filter(SessionRecord.label_trust == label_trust.upper())
    if review_status:
        status_key = review_status.lower()
        if status_key == "unreviewed":
            query = query.filter(SessionRecord.label_trust == LABEL_TRUST_UNVERIFIED)
        elif status_key == "disputed":
            query = query.filter(SessionRecord.label_trust == LABEL_TRUST_DISPUTED)
        elif status_key == "reviewed":
            query = query.filter(SessionRecord.label_trust.in_(
                (LABEL_TRUST_REVIEWED, LABEL_TRUST_VERIFIED, LABEL_TRUST_SYNTHETIC)
            ))
        elif status_key == "labelled":
            query = query.filter(SessionRecord.ground_truth_label.isnot(None))
        elif status_key != "all":
            raise HTTPException(status_code=422, detail="review_status must be unreviewed, disputed, reviewed, labelled or all")
    after = _parse_created_bound(created_after, "created_after")
    before = _parse_created_bound(created_before, "created_before")
    if after:
        query = query.filter(SessionRecord.created_at >= after)
    if before:
        query = query.filter(SessionRecord.created_at <= before)
    return query


def _apply_session_sort(query, sort: str):
    sorts = {
        "recent": (SessionRecord.created_at.desc(),),
        "oldest": (SessionRecord.created_at.asc(),),
        "risk_desc": (SessionRecord.risk_score.desc(), SessionRecord.created_at.desc()),
        "risk_asc": (SessionRecord.risk_score.asc(), SessionRecord.created_at.desc()),
        "confidence_asc": (SessionRecord.confidence.asc(), SessionRecord.created_at.desc()),
        "confidence_desc": (SessionRecord.confidence.desc(), SessionRecord.created_at.desc()),
    }
    if sort not in sorts:
        raise HTTPException(status_code=422, detail=f"sort must be one of {', '.join(sorted(sorts))}")
    return query.order_by(*sorts[sort])


def _csv_safe(value: Any) -> Any:
    """Neutralise spreadsheet formula injection in analyst exports."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def _explanation_completeness_map(db: Session, session_ids: List[str]) -> Dict[str, str]:
    """Latest verdict-history completeness per session, bounded in SQL.

    A ``MAX(seq)``-per-session subquery joins back to exactly one history
    row per requested session and projects only the completeness string
    out of the evidence JSON, so exporting 1000 long-lived sessions loads
    at most 1000 small values instead of every chunk's full ~8-10 KB
    evidence. Only the latest row counts: if it carries no explanation
    the session is legacy-partial, even if an older chunk had one.
    """
    unique_ids = list(dict.fromkeys(session_ids or []))
    if not unique_ids:
        return {}
    latest = (
        db.query(
            VerdictHistory.session_id.label("session_id"),
            func.max(VerdictHistory.seq).label("max_seq"),
        )
        .filter(VerdictHistory.session_id.in_(unique_ids))
        .group_by(VerdictHistory.session_id)
        .subquery()
    )
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        completeness_expr = VerdictHistory.evidence.op("->")("explanation").op("->>")(
            "completeness"
        )
    else:  # SQLite JSON1; also the fallback for other dialects in tests
        completeness_expr = func.json_extract(
            VerdictHistory.evidence, "$.explanation.completeness"
        )
    rows = (
        db.query(VerdictHistory.session_id, completeness_expr)
        .join(
            latest,
            and_(
                VerdictHistory.session_id == latest.c.session_id,
                VerdictHistory.seq == latest.c.max_seq,
            ),
        )
        .limit(len(unique_ids))
        .all()
    )
    return {
        session_id: completeness
        for session_id, completeness in rows
        if isinstance(completeness, str) and completeness
    }


@router.get("", response_model=List[SessionSummary])
def list_sessions(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=10000),
    label: Optional[str] = Query(None),
    site_id: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    include_synthetic: Optional[bool] = Query(None, description="Explicitly include synthetic sessions when DEMO_MODE=false"),
    journey_id: Optional[str] = Query(None, description="Only page visits of this tab journey"),
    visitor_id: Optional[str] = Query(None, description="Filter by visitor_id"),
    q: Optional[str] = Query(None, max_length=128, description="Search session/visitor/site/task/page/source"),
    min_risk: Optional[float] = Query(None, ge=0, le=100),
    max_risk: Optional[float] = Query(None, ge=0, le=100),
    min_confidence: Optional[float] = Query(None, ge=0, le=100),
    max_confidence: Optional[float] = Query(None, ge=0, le=100),
    label_trust: Optional[str] = Query(None, max_length=24),
    review_status: Optional[str] = Query(None, max_length=24),
    created_after: Optional[str] = Query(None, max_length=64),
    created_before: Optional[str] = Query(None, max_length=64),
    sort: str = Query("recent", max_length=32),
    admin: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Lists page visits scoped to authorized websites, with analyst search/filter/sort."""
    query = _apply_analyst_filters(
        db.query(SessionRecord), admin=admin, label=label, site_id=site_id,
        source=source, include_synthetic=include_synthetic, journey_id=journey_id,
        visitor_id=visitor_id, q=q, min_risk=min_risk, max_risk=max_risk,
        min_confidence=min_confidence, max_confidence=max_confidence,
        label_trust=label_trust, review_status=review_status,
        created_after=created_after, created_before=created_before,
    )
    sessions = _apply_session_sort(query, sort).offset(offset).limit(limit).all()
    logger.info(
        "list_sessions returned=%d limit=%d offset=%d label=%s site=%s source=%s sort=%s",
        len(sessions), limit, offset, label or "ALL", site_id or "ALL", source or "ALL", sort,
    )
    return [build_session_summary(s) for s in sessions]


@router.get("/review-queue")
def get_review_queue(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=10000),
    site_id: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    include_synthetic: Optional[bool] = Query(None),
    admin: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Prioritised analyst queue: disputed/uncertain/high-risk/low-confidence unreviewed sessions."""
    query = _apply_analyst_filters(
        db.query(SessionRecord), admin=admin, site_id=site_id, source=source,
        include_synthetic=include_synthetic,
    )
    query = query.filter(
        SessionRecord.label_trust.in_((LABEL_TRUST_UNVERIFIED, LABEL_TRUST_DISPUTED)),
        or_(
            SessionRecord.label_trust == LABEL_TRUST_DISPUTED,
            SessionRecord.predicted_label == "UNCERTAIN",
            SessionRecord.risk_score >= 35,
            SessionRecord.confidence < 65,
        ),
    )
    priority = case(
        (SessionRecord.label_trust == LABEL_TRUST_DISPUTED, 0),
        (SessionRecord.predicted_label == "UNCERTAIN", 1),
        else_=2,
    )
    rows = (
        query.order_by(priority, SessionRecord.risk_score.desc(),
                       SessionRecord.confidence.asc(), SessionRecord.created_at.asc())
        .offset(offset).limit(limit).all()
    )
    items = []
    for rec in rows:
        reasons = []
        if rec.label_trust == LABEL_TRUST_DISPUTED:
            reasons.append("disputed_label")
        if rec.predicted_label == "UNCERTAIN":
            reasons.append("uncertain_verdict")
        if (rec.risk_score or 0) >= 70:
            reasons.append("high_risk")
        elif (rec.risk_score or 0) >= 35:
            reasons.append("elevated_risk")
        if (rec.confidence or 0) < 65:
            reasons.append("low_confidence")
        if rec.predicted_label == "HUMAN" and (rec.risk_score or 0) >= 35:
            reasons.append("human_verdict_with_elevated_risk")
        items.append({
            "session": build_session_summary(rec).model_dump(),
            "priority_score": round(float(rec.risk_score or 0) + (100.0 - float(rec.confidence or 0)) * 0.5, 2),
            "reasons": reasons or ["unreviewed"],
        })
    return {"items": items, "count": len(items), "limit": limit, "offset": offset}


@router.get("/export")
def export_sessions(
    request: Request,
    format: str = Query("json", pattern="^(json|csv)$"),
    limit: int = Query(500, ge=1, le=1000),
    label: Optional[str] = Query(None),
    site_id: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    include_synthetic: Optional[bool] = Query(None),
    q: Optional[str] = Query(None, max_length=128),
    min_risk: Optional[float] = Query(None, ge=0, le=100),
    max_risk: Optional[float] = Query(None, ge=0, le=100),
    label_trust: Optional[str] = Query(None, max_length=24),
    review_status: Optional[str] = Query(None, max_length=24),
    sort: str = Query("recent", max_length=32),
    admin: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Tenant-scoped analyst export (bounded, audited, CSV formula-safe)."""
    query = _apply_analyst_filters(
        db.query(SessionRecord), admin=admin, label=label, site_id=site_id,
        source=source, include_synthetic=include_synthetic, q=q,
        min_risk=min_risk, max_risk=max_risk, label_trust=label_trust,
        review_status=review_status,
    )
    rows = _apply_session_sort(query, sort).limit(limit + 1).all()
    truncated = len(rows) > limit
    rows = rows[:limit]
    completeness = _explanation_completeness_map(db, [r.session_id for r in rows])
    exported = []
    for rec in rows:
        item = build_session_summary(rec).model_dump()
        item["l1_flags"] = (rec.verdict.l1_flags if rec.verdict else []) or []
        item["explanation_completeness"] = completeness.get(rec.session_id, "legacy_partial")
        exported.append(item)
    record_audit_log(
        db, actor=admin.username, actor_user_id=admin.user_id,
        auth_method=admin.auth_method, action="sessions.export",
        target_type="session_export", target_id=site_id or "scoped",
        details={"format": format, "count": len(exported), "truncated": truncated,
                 "label": label, "source": source, "review_status": review_status},
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    if format == "csv":
        fields = [
            "session_id", "site_id", "visitor_id", "task", "page_path", "page_title",
            "predicted_label", "confidence", "risk_score", "ground_truth_label",
            "label_trust", "label_provenance", "data_source", "is_synthetic",
            "created_at", "l1_flags", "explanation_completeness", "explanation_snippet",
        ]
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for item in exported:
            row = {k: _csv_safe(item.get(k)) for k in fields}
            row["l1_flags"] = ";".join(item.get("l1_flags") or [])
            writer.writerow(row)
        return Response(
            content=buffer.getvalue(), media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="sentineltrace-sessions.csv"'},
        )
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "count": len(exported),
        "truncated": truncated,
        "sessions": exported,
    }


@router.get("/{session_id}/timeline")
def get_session_timeline(
    session_id: str,
    limit: int = Query(1000, ge=1, le=1000),
    offset: int = Query(0, ge=0, le=100000),
    admin: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Verdict after every accepted chunk of this page visit (confidence timeline).

    Bounded: each point carries full evidence JSON, so at most ``limit``
    (<= 1000) points are loaded per request; ``total``/``truncated``
    report whether more exist beyond the returned window.
    """
    sess_row = db.query(SessionRecord.session_id, SessionRecord.site_id).filter(SessionRecord.session_id == session_id).first()
    if not sess_row:
        raise HTTPException(status_code=404, detail="Session not found")
    assert_site_access(admin, sess_row.site_id)
    total = (
        db.query(func.count(VerdictHistory.seq))
        .filter(VerdictHistory.session_id == session_id)
        .scalar()
    ) or 0
    rows = (
        db.query(VerdictHistory)
        .filter(VerdictHistory.session_id == session_id)
        .order_by(VerdictHistory.seq)
        .offset(offset)
        .limit(limit)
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
        "total": total,
        "limit": limit,
        "offset": offset,
        "truncated": offset + len(points) < total,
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
    summary = build_session_summary(session, journey_visit_count=journey_visit_count(db, session))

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
        # Prefer the explanation recorded with the verdict; only the latest
        # history row can be current, and only when it matches the current
        # verdict — otherwise report legacy-partial honestly instead of
        # presenting an older chunk's explanation as current. One row's
        # evidence is loaded, never a window of full-evidence rows, and a
        # corrupt stored candidate degrades to legacy-partial.
        stored_explanation = None
        latest_evidence = (
            db.query(VerdictHistory.evidence)
            .filter(VerdictHistory.session_id == session_id)
            .order_by(VerdictHistory.seq.desc())
            .limit(1)
            .scalar()
        )
        evidence = latest_evidence if isinstance(latest_evidence, dict) else {}
        candidate = evidence.get("explanation")
        if isinstance(candidate, dict) and candidate.get("final_verdict") == v.final_verdict:
            try:
                matches = (
                    abs(float(candidate.get("confidence") or 0) - float(v.confidence or 0)) < 0.11
                    and abs(float(candidate.get("risk_score") or 0) - float(v.risk_score or 0)) < 0.11
                )
            except (TypeError, ValueError):
                matches = False
            if matches:
                stored_explanation = candidate
        if stored_explanation is not None:
            verdict_dict["layer_evidence"] = (
                evidence["layer_evidence"]
                if isinstance(evidence.get("layer_evidence"), dict)
                else stored_explanation.get("layer_evidence")
                if isinstance(stored_explanation.get("layer_evidence"), dict)
                else _layer_ev
            )
            verdict_dict["conflict_analysis"] = (
                evidence["conflict_analysis"]
                if isinstance(evidence.get("conflict_analysis"), dict)
                else stored_explanation.get("conflict_analysis")
                if isinstance(stored_explanation.get("conflict_analysis"), dict)
                else _conflict
            )
        else:
            # Legacy: nested unknowns are None, consistent with the
            # top-level explanation — never reconstructed as empty.
            _legacy_layer, _legacy_conflict = legacy_layer_evidence_and_conflict(
                _layer_ev, _conflict
            )
            verdict_dict["layer_evidence"] = _legacy_layer
            verdict_dict["conflict_analysis"] = _legacy_conflict
        if stored_explanation is not None:
            verdict_dict["explanation"] = stored_explanation
            rule_evidence = (stored_explanation.get("layer_evidence") or {}).get("rule_evidence") or {}
            verdict_dict["rule_mitigations"] = rule_evidence.get("mitigations") or []
            anomaly_evidence = (stored_explanation.get("layer_evidence") or {}).get("anomaly_evidence") or {}
            verdict_dict["anomaly_reasons"] = anomaly_evidence.get("reasons") or []
        else:
            verdict_dict["explanation"] = build_legacy_explanation(
                final_verdict=v.final_verdict or "UNCERTAIN",
                confidence=float(v.confidence or 0.0),
                risk_score=float(v.risk_score or 0.0),
                summary=v.human_explanation or "",
                flags=v.l1_flags or [],
                contributing_signals=v.contributing_signals or [],
                counter_signals=v.counter_signals or [],
                layer_evidence=_layer_ev,
                conflict_analysis=_conflict,
                model_version=v.model_version,
                is_synthetic=bool(session.is_synthetic),
                data_source=session.data_source,
            )
            verdict_dict["rule_mitigations"] = None
            verdict_dict["anomaly_reasons"] = None
    else:
        verdict_dict = {
            "explanation": build_legacy_explanation(
                final_verdict=session.predicted_label or "UNCERTAIN",
                confidence=float(session.confidence or 0.0),
                risk_score=float(session.risk_score or 0.0),
                summary="Analysis pending; no verdict has been recorded for this session.",
                flags=[], contributing_signals=[], counter_signals=[],
                layer_evidence={}, conflict_analysis={},
                model_version=session.model_version,
                is_synthetic=bool(session.is_synthetic),
                data_source=session.data_source,
            )
        }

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

    # Never trust a client-supplied correctness flag: table display and
    # feedback statistics must agree, so correctness is derived here.
    is_correct = analyst_label == predicted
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
        # Analyst feedback is recorded below for audit, but it must not
        # overwrite generator ground truth or turn a synthetic row into a
        # differently labelled experiment-eligible example.
        trust_status = LABEL_TRUST_SYNTHETIC
        provenance = "synthetic_generator"
        label_conf = 1.0
        session.label_trust = LABEL_TRUST_SYNTHETIC
        session.label_provenance = "synthetic_generator"
        session.label_confidence = 1.0
    elif (
        notes_str.startswith("certain_runner_label|")
        and admin.is_super_admin
        and admin.auth_method == "api_key"
    ):
        # Collector runner labels arrive with the super-admin collector
        # API key specifically: a super-admin cookie session, and any
        # ordinary analyst, must not self-elevate provenance/trust (and
        # thus training/export eligibility) via a magic notes prefix.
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
    _enforce_study_rate_limit(request)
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

    if session.visitor_id and payload.visitor_id != session.visitor_id:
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
    history_limit: int = Query(50, ge=1, le=100),
    admin: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Latest feedback plus bounded labelling history (audit trail for analysts)."""
    session = db.query(SessionRecord).filter(SessionRecord.session_id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    assert_site_access(admin, session.site_id)

    history_total = (
        db.query(SessionFeedback)
        .filter(SessionFeedback.session_id == session_id)
        .count()
    )
    rows = (
        db.query(SessionFeedback)
        .filter(SessionFeedback.session_id == session_id)
        .order_by(SessionFeedback.id.desc())
        .limit(history_limit)
        .all()
    )

    def _response(row):
        return SessionFeedbackResponse(
            id=row.id,
            session_id=row.session_id,
            predicted_label=row.predicted_label,
            analyst_label=row.analyst_label,
            is_correct=row.is_correct,
            trust_status=row.trust_status or LABEL_TRUST_REVIEWED,
            provenance=row.provenance or "analyst_review",
            reviewer=row.reviewer,
            label_confidence=float(row.label_confidence if row.label_confidence is not None else 0.9),
            notes=row.notes or "",
            created_at=row.created_at.isoformat() if row.created_at else "",
        )

    if not rows:
        return {
            "verified": False,
            "label_trust": session.label_trust or LABEL_TRUST_UNVERIFIED,
            "label_provenance": session.label_provenance or "unlabeled",
            "feedback": None,
            "history": [],
            "history_total": 0,
        }

    latest = rows[0]
    return {
        "verified": (latest.trust_status or LABEL_TRUST_REVIEWED) in (LABEL_TRUST_VERIFIED, LABEL_TRUST_REVIEWED, LABEL_TRUST_SYNTHETIC),
        "label_trust": session.label_trust or latest.trust_status or LABEL_TRUST_UNVERIFIED,
        "label_provenance": session.label_provenance or latest.provenance or "unlabeled",
        "feedback": _response(latest),
        "history": [_response(row) for row in rows],
        "history_total": history_total,
    }
