"""
Analytics and Platform Overview Statistics — WebSense v1.2.0.

Queries aggregate actor distribution, confidence, and recent session activity.
Uses new actor terminology: TRADITIONAL_AUTOMATION, AGENTIC_AI.
Legacy field names (bot_count, ai_agent_count) are preserved for API compatibility.

Phase 8 honesty rules:
- Optional ``range`` window (15m/1h/24h/7d/all); every aggregate, the
  timeline, recent activity and the synthetic/low-signal disclosure
  counts use the same window. Future-dated rows are excluded and reported
  separately instead of being clamped into "Now".
- Unknown predicted labels are reported as ``other`` — they are never
  silently folded into UNCERTAIN, and category percentages reconcile to 100.
- The timeline is aggregated in SQL over six equal buckets of the actual
  window (no unbounded row load), with bucket start/end metadata.
- Feedback accuracy accepts the same ``range`` window plus ``source``.
  Synthetic feedback (session flag, ``synthetic*`` data_source in any
  case, SYNTHETIC session label_trust, or SYNTHETIC feedback trust) is
  included by default for API compatibility and disclosed via
  ``synthetic_included_count``; pass ``include_synthetic=false`` (as the
  dashboard does) for live-only accuracy. ``trusted_real_verified``
  counts only VERIFIED/REVIEWED feedback on non-synthetic sessions.
  Legacy labels are normalised, correctness is recomputed (stored
  ``is_correct`` can be stale), confusion-matrix exclusions are
  disclosed, and accuracy carries a Wilson 95% interval plus a
  small-sample flag.
"""

import logging
import math
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session

from packages.core.ground_truth import (
    EXPERIMENT_ELIGIBLE_TRUST,
    LABEL_TRUST_DISPUTED,
    LABEL_TRUST_UNVERIFIED,
    VALID_LABEL_TRUST_STATUSES,
)
from packages.database.db import get_db
from packages.database.models import SessionFeedback, SessionRecord
from packages.database.repository import (
    apply_source_filter,
    build_session_summary,
    is_synthetic_session,
    synthetic_session_condition,
)
from packages.database.schemas import OverviewStatsResponse
from apps.api.auth import AdminPrincipal, filter_site_scope, require_any_permission
from apps.api.config import settings
from apps.api.security import resolve_bool_setting

router = APIRouter(prefix="/api/v1/stats", tags=["Statistics"])
logger = logging.getLogger("websense.stats")

RANGE_SECONDS = {"15m": 900, "1h": 3600, "24h": 86400, "7d": 604800}
LEGACY_LABELS = {"BOT": "TRADITIONAL_AUTOMATION", "AI_AGENT": "AGENTIC_AI"}
KNOWN_LABELS = ("HUMAN", "TRADITIONAL_AUTOMATION", "BOT", "AGENTIC_AI", "AI_AGENT", "UNCERTAIN")


def _normalise_label(label):
    return LEGACY_LABELS.get(label, label)


def _wilson_interval(correct, total, z=1.96):
    if total <= 0:
        return None
    p = correct / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return [round(max(0.0, centre - margin) * 100, 2),
            round(min(1.0, centre + margin) * 100, 2)]


@router.get("/overview", response_model=OverviewStatsResponse)
def get_overview_stats(
    site_id: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    range_: str = Query("all", alias="range", pattern="^(15m|1h|24h|7d|all)$",
                       description="Rolling UTC window ending now; 'all' = all history up to now"),
    include_low_signal: bool = Query(False, description="Whether to include low-signal/near-empty sessions in overview stats"),
    include_synthetic: Optional[bool] = Query(None, description="Explicitly include synthetic sessions when DEMO_MODE=false"),
    admin: AdminPrincipal = Depends(require_any_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Computes aggregated dashboard metrics scoped to authorized websites."""
    demo_mode = resolve_bool_setting("DEMO_MODE", settings.DEMO_MODE)
    demo_seed_enabled = resolve_bool_setting("ENABLE_DEMO_SEED", settings.ENABLE_DEMO_SEED)
    exclude_synth = (not demo_mode) and (include_synthetic is not True)
    now = datetime.now(timezone.utc).replace(tzinfo=None)  # stored timestamps are naive UTC
    window_end = now
    if range_ in RANGE_SECONDS:
        window_start = now - timedelta(seconds=RANGE_SECONDS[range_])
    else:
        window_start = None  # resolved from earliest row below

    def scoped(query):
        query = filter_site_scope(query, SessionRecord.site_id, admin, site_id)
        return apply_source_filter(query, source, exclude_synthetic_when_unfiltered=exclude_synth)

    base_query = scoped(db.query(SessionRecord))
    if not include_low_signal:
        base_query = base_query.filter(or_(SessionRecord.data_quality != "low_signal", SessionRecord.predicted_label == "UNCERTAIN"))

    future_dated_count = base_query.filter(SessionRecord.created_at > window_end).count()
    base_query = base_query.filter(SessionRecord.created_at <= window_end)
    ranged = window_start is not None
    if ranged:
        base_query = base_query.filter(SessionRecord.created_at >= window_start)
    else:
        earliest = base_query.with_entities(func.min(SessionRecord.created_at)).scalar()
        window_start = earliest or (window_end - timedelta(seconds=300))
        if window_start >= window_end:
            window_start = window_end - timedelta(seconds=300)

    def in_window(query):
        # Disclosure counts share the displayed window: future-dated rows
        # never count, and a ranged view only counts rows inside the range.
        # For range=all there is no lower bound (window_start above is
        # derived from the filtered base rows and would hide older
        # synthetic/low-signal rows).
        query = query.filter(SessionRecord.created_at <= window_end)
        if ranged:
            query = query.filter(SessionRecord.created_at >= window_start)
        return query

    synthetic_query = filter_site_scope(
        db.query(SessionRecord).filter(synthetic_session_condition()),
        SessionRecord.site_id, admin, site_id)
    if source and source.upper() not in ("ALL", "LIVE", "DEMO", "ALL_WITH_DEMO"):
        # Exact-source view: only synthetic rows of that source are relevant.
        # For ALL/LIVE the count is the synthetic rows excluded from the
        # live view in this window; for DEMO/ALL_WITH_DEMO it is the
        # synthetic rows included in this window.
        synthetic_query = synthetic_query.filter(SessionRecord.data_source == source)
    synthetic_session_count = in_window(synthetic_query).count()

    low_signal_count = in_window(scoped(
        db.query(SessionRecord).filter(SessionRecord.data_quality == "low_signal"))).count()

    synthetic_excluded = exclude_synth and (not source or source.upper() in ("ALL", "LIVE"))

    # One grouped query for every category count (was one COUNT per label).
    label_rows = (base_query.with_entities(SessionRecord.predicted_label, func.count())
                  .group_by(SessionRecord.predicted_label).all())
    counts = {"HUMAN": 0, "TRADITIONAL_AUTOMATION": 0, "AGENTIC_AI": 0,
              "UNCERTAIN": 0, "other": 0}
    for label, cnt in label_rows:
        key = _normalise_label(label)
        counts[key if key in counts else "other"] += int(cnt or 0)
    total = sum(counts.values())
    human_count = counts["HUMAN"]
    automation_count = counts["TRADITIONAL_AUTOMATION"]
    agentic_count = counts["AGENTIC_AI"]
    uncertain_count = counts["UNCERTAIN"]
    other_count = counts["other"]

    def pct(n):
        return round(n / total * 100.0, 1) if total > 0 else 0.0

    avg_conf, avg_risk, high_risk_count = base_query.with_entities(
        func.avg(SessionRecord.confidence),
        func.avg(SessionRecord.risk_score),
        func.sum(case((SessionRecord.risk_score >= 70, 1), else_=0)),
    ).one()
    avg_conf = avg_conf or 0.0
    avg_risk = avg_risk or 0.0
    high_risk_count = int(high_risk_count or 0)

    recent = (base_query.order_by(SessionRecord.created_at.desc(), SessionRecord.session_id.desc())
              .limit(10).all())
    recent_summaries = [build_session_summary(s) for s in recent]

    # Six equal buckets over the actual window, aggregated in SQL.
    span_seconds = max((window_end - window_start).total_seconds(), 1.0)
    bucket_seconds = span_seconds / 6.0
    boundaries = [window_start + timedelta(seconds=bucket_seconds * i) for i in range(7)]
    timeline = []
    for i in range(6):
        start, end = boundaries[i], boundaries[i + 1]
        label_fmt = "%H:%M" if span_seconds <= 2 * 86400 else "%d %b"
        timeline.append({
            "bucket": start.strftime(label_fmt) + " UTC",
            "start": start.isoformat() + "Z",
            "end": end.isoformat() + "Z",
            "human": 0, "automation": 0, "agentic": 0, "uncertain": 0, "other": 0,
        })
    bucket_case = case(
        *[(SessionRecord.created_at < boundaries[i + 1], i) for i in range(5)],
        else_=5,
    )
    bucket_rows = (base_query.with_entities(bucket_case, SessionRecord.predicted_label, func.count())
                   .group_by(bucket_case, SessionRecord.predicted_label).all())
    key_map = {"HUMAN": "human", "TRADITIONAL_AUTOMATION": "automation",
               "AGENTIC_AI": "agentic", "UNCERTAIN": "uncertain"}
    for idx, label, cnt in bucket_rows:
        timeline[int(idx)][key_map.get(_normalise_label(label), "other")] += int(cnt or 0)

    logger.info(
        "stats_overview total=%d human=%d automation=%d agentic=%d uncertain=%d other=%d "
        "range=%s site=%s source=%s",
        total, human_count, automation_count, agentic_count, uncertain_count, other_count,
        range_, site_id or "ALL", source or "ALL",
    )

    return OverviewStatsResponse(
        total_sessions=total,
        human_count=human_count, human_pct=pct(human_count),
        bot_count=automation_count, bot_pct=pct(automation_count),
        ai_agent_count=agentic_count, ai_agent_pct=pct(agentic_count),
        automation_count=automation_count, automation_pct=pct(automation_count),
        agentic_count=agentic_count, agentic_pct=pct(agentic_count),
        uncertain_count=uncertain_count, uncertain_pct=pct(uncertain_count),
        other_count=other_count, other_pct=pct(other_count),
        high_risk_count=high_risk_count,
        future_dated_count=future_dated_count,
        range=range_,
        window_start=window_start.isoformat() + "Z",
        window_end=window_end.isoformat() + "Z",
        bucket_seconds=round(bucket_seconds, 3),
        generated_at=now.isoformat() + "Z",
        avg_confidence=round(avg_conf, 1),
        avg_risk_score=round(avg_risk, 1),
        recent_activity=recent_summaries,
        detection_timeline=timeline,
        low_signal_count=low_signal_count,
        demo_mode=demo_mode,
        demo_seed_enabled=demo_seed_enabled,
        synthetic_excluded=synthetic_excluded,
        synthetic_session_count=synthetic_session_count,
    )


@router.get("/feedback")
def get_feedback_stats(
    site_id: Optional[str] = Query(None),
    source: Optional[str] = Query(None, description="Session source scope: ALL/LIVE/DEMO/ALL_WITH_DEMO or an exact data_source"),
    range_: str = Query("all", alias="range", pattern="^(15m|1h|24h|7d|all)$",
                        description="Rolling UTC window on session created_at ending now; 'all' = all history up to now"),
    include_synthetic: Optional[bool] = Query(None, description="Include synthetic feedback (default: included for API compatibility, disclosed via synthetic_included_count; dashboard passes false; source=DEMO always includes)"),
    admin: AdminPrincipal = Depends(require_any_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """
    Accuracy and 3x3 confusion matrix from trusted analyst feedback,
    scoped to authorized websites, the ``range`` window (session
    created_at) and ``source``. Synthetic feedback — session flag,
    ``synthetic*`` data_source in any case, SYNTHETIC session label_trust,
    or SYNTHETIC feedback trust_status — is included by default for API
    compatibility but disclosed; pass include_synthetic=false (as the
    dashboard does) for live-only accuracy. An explicit source=DEMO view
    always includes synthetic feedback and discloses that via
    ``include_synthetic``/``synthetic_included_count``.
    ``trusted_real_verified`` counts only VERIFIED/REVIEWED feedback on
    non-synthetic sessions, regardless of include_synthetic.
    """
    classes = ["HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"]
    source_key = (source or "ALL").strip().upper() or "ALL"
    now = datetime.now(timezone.utc).replace(tzinfo=None)  # stored timestamps are naive UTC
    window_start = now - timedelta(seconds=RANGE_SECONDS[range_]) if range_ in RANGE_SECONDS else None

    def scope_sessions(query):
        query = filter_site_scope(query, SessionRecord.site_id, admin, site_id)
        query = query.filter(SessionRecord.created_at <= now)
        if window_start is not None:
            query = query.filter(SessionRecord.created_at >= window_start)
        if source_key == "LIVE":
            query = query.filter(~synthetic_session_condition())
        elif source_key == "DEMO":
            query = query.filter(synthetic_session_condition())
        elif source_key not in ("ALL", "ALL_WITH_DEMO"):
            query = query.filter(SessionRecord.data_source == source.strip())
        return query

    # Latest feedback row per session, resolved in SQL (no full-history load).
    latest_ids = (db.query(func.max(SessionFeedback.id).label("mid"))
                  .group_by(SessionFeedback.session_id).subquery())
    fb_query = (db.query(SessionFeedback, SessionRecord)
                .join(latest_ids, SessionFeedback.id == latest_ids.c.mid)
                .join(SessionRecord, SessionFeedback.session_id == SessionRecord.session_id))
    rows = scope_sessions(fb_query).all()

    effective_include_synthetic = True if include_synthetic is None else include_synthetic
    if source_key == "DEMO":
        effective_include_synthetic = True
    trusted = []
    trusted_real_verified = 0
    disputed_count = unverified_count = synthetic_excluded_count = synthetic_included_count = 0
    for fb, sess in rows:
        trust = str(getattr(fb, "trust_status", None) or "REVIEWED").strip().upper()
        if trust == LABEL_TRUST_DISPUTED:
            disputed_count += 1
            continue
        if trust == LABEL_TRUST_UNVERIFIED or trust not in EXPERIMENT_ELIGIBLE_TRUST:
            unverified_count += 1
            continue
        is_synthetic = is_synthetic_session(sess) or trust == "SYNTHETIC"
        if is_synthetic and not effective_include_synthetic:
            synthetic_excluded_count += 1
            continue
        if is_synthetic:
            synthetic_included_count += 1
        elif trust in ("VERIFIED", "REVIEWED"):
            # Main's semantics (VERIFIED/REVIEWED only), and never synthetic:
            # SYNTHETIC-trust rows and synthetic sessions are not "real".
            trusted_real_verified += 1
        trusted.append((fb, sess))

    correct_count = scorable_count = excluded_from_confusion = 0
    cm = {pred: {true_cls: 0 for true_cls in classes} for pred in classes}
    class_counts = {c: 0 for c in classes}
    for fb, sess in trusted:
        pred = _normalise_label(fb.predicted_label or sess.predicted_label or "UNCERTAIN")
        true_lbl = _normalise_label(fb.analyst_label)
        if true_lbl not in classes:
            excluded_from_confusion += 1
            continue
        scorable_count += 1
        class_counts[true_lbl] += 1
        if pred == true_lbl:  # recomputed; stored is_correct may be stale
            correct_count += 1
        if pred in cm:
            cm[pred][true_lbl] += 1
        else:
            excluded_from_confusion += 1

    trust_query = scope_sessions(
        db.query(SessionRecord.label_trust, func.count(SessionRecord.session_id)))
    trust_breakdown = {status: 0 for status in sorted(VALID_LABEL_TRUST_STATUSES)}
    for status, cnt in trust_query.group_by(SessionRecord.label_trust).all():
        key = str(status or "").strip().upper()
        if key not in trust_breakdown:
            key = LABEL_TRUST_UNVERIFIED
        trust_breakdown[key] += int(cnt or 0)

    total_verified = len(trusted)
    accuracy = round(correct_count / scorable_count * 100.0, 2) if scorable_count > 0 else None
    return {
        "total_verified": total_verified,
        "scorable_count": scorable_count,
        "unscorable_count": total_verified - scorable_count,
        "trusted_real_verified": trusted_real_verified,
        "disputed_count": disputed_count,
        "unverified_count": unverified_count,
        "synthetic_excluded_count": synthetic_excluded_count,
        "synthetic_included_count": synthetic_included_count,
        "include_synthetic": effective_include_synthetic,
        "range": range_,
        "source": source.strip() if source and source.strip() else "ALL",
        "window_start": window_start.isoformat() + "Z" if window_start else None,
        "window_end": now.isoformat() + "Z",
        "correct_count": correct_count,
        "incorrect_count": scorable_count - correct_count,
        "accuracy_pct": accuracy,
        "accuracy_ci95": _wilson_interval(correct_count, scorable_count),
        "small_sample": scorable_count < 30,
        "classes": classes,
        "confusion_matrix": cm,
        "confusion_total": sum(sum(r.values()) for r in cm.values()),
        "excluded_from_confusion_count": excluded_from_confusion,
        "verified_class_counts": class_counts,
        "label_trust_breakdown": trust_breakdown,
    }
