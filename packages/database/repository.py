"""
Repository layer for WebSense.
Centralizes all database write/read logic so route handlers stay thin.

There are exactly two write paths:

  ingest_chunk()   live collectors (SDK / extension / legacy full-blob clients).
                   Idempotent, ownership-checked, seq-ordered. One session row
                   per page visit; every accepted chunk is stored once in
                   telemetry_chunks and features/verdict are rebuilt from ALL
                   chunks of the visit, so telemetry, features and verdict can
                   never disagree.

  create_session() bulk synthetic seeding (one complete session in one call).
"""

import logging
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List, Tuple

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DBSession
from sqlalchemy.orm.attributes import flag_modified
from sqlalchemy import func, or_

from packages.database.models import (
    SessionRecord,
    RawTelemetry,
    FeatureRecord,
    DetectionVerdict,
    TelemetryChunk,
    VerdictHistory,
)
from packages.database.schemas import SessionSummary, IngestSessionRequest
from packages.core.features import extract_all_features
from packages.core.ground_truth import resolve_ingest_ground_truth_metadata
from packages.version import MODEL_VERSION, FEATURE_SCHEMA_VERSION

logger = logging.getLogger("websense.ingest")

VALID_TASKS = ("general", "shopping", "travel", "forum", "custom")

# Privacy: the ONLY keyboard metadata fields that may ever be persisted (never characters/text).
_KB_ALLOWED = {
    "t", "interval", "hold", "is_paste",
    "is_trusted", "is_programmatic", "input_type", "length_delta",
}
_EVENT_KEYS = ("mouse_events", "keyboard_events", "scroll_events", "click_events", "task_actions")


# ─── Errors ──────────────────────────────────────────────────────────────────

class IngestError(Exception):
    """Raised for client errors in the ingest path. Routes map it to an HTTP status."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


# ─── Read helpers ────────────────────────────────────────────────────────────

def _fmt_dt(dt: Optional[datetime]) -> Optional[str]:
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else None


def synthetic_session_condition():
    """SQL condition matching synthetic sessions by any marker.

    Case-insensitive and portable: ``lower(coalesce(...))`` behaves the same
    on SQLite and PostgreSQL, unlike bare ``LIKE`` (case-insensitive on
    SQLite, case-sensitive on PostgreSQL). COALESCE keeps the condition
    non-NULL so its negation is safe for rows with NULL source/trust.
    """
    return or_(
        SessionRecord.is_synthetic.is_(True),
        func.coalesce(func.lower(SessionRecord.data_source), "").like("synthetic%"),
        func.trim(func.coalesce(func.lower(SessionRecord.label_trust), "")) == "synthetic",
    )


def is_synthetic_session(sess) -> bool:
    """Python twin of synthetic_session_condition() for loaded rows."""
    return bool(
        getattr(sess, "is_synthetic", False)
        or str(getattr(sess, "data_source", "") or "").lower().startswith("synthetic")
        or str(getattr(sess, "label_trust", "") or "").strip().upper() == "SYNTHETIC"
    )


def apply_source_filter(query, source: Optional[str], *, exclude_synthetic_when_unfiltered: bool = False):
    """Filter sessions by data source.

    Accepts:
      - ALL / None / "" → no filter (or excludes synthetic when exclude_synthetic_when_unfiltered=True)
      - ALL_WITH_DEMO → explicitly returns both live and synthetic sessions
      - LIVE → non-synthetic / non-demo traffic
      - DEMO → synthetic / demo traffic
      - any exact data_source value (e.g. realtime_sdk, chrome_extension)

    Synthetic matching (flag, ``synthetic*`` data_source in any case, or
    SYNTHETIC label_trust) is defined once in synthetic_session_condition().
    """
    if not source or source.upper() == "ALL":
        if exclude_synthetic_when_unfiltered:
            return query.filter(~synthetic_session_condition())
        return query
    key = source.upper()
    if key == "ALL_WITH_DEMO":
        return query
    if key == "LIVE":
        return query.filter(~synthetic_session_condition())
    if key == "DEMO":
        return query.filter(synthetic_session_condition())
    return query.filter(SessionRecord.data_source == source)


def build_session_summary(s: SessionRecord, journey_visit_count: int = 1) -> SessionSummary:
    explanation = s.verdict.human_explanation if s.verdict else "Analysis pending"
    wf = s.features.webdriver_flag if s.features else False
    latest_fb = s.feedbacks[0] if getattr(s, "feedbacks", None) else None
    return SessionSummary(
        session_id=s.session_id,
        site_id=s.site_id,
        visitor_id=s.visitor_id,
        task=s.task or "general",
        start_time=s.start_time or 0.0,
        duration_ms=s.duration_ms or 0.0,
        data_source=s.data_source or "realtime_sdk",
        ground_truth_label=s.ground_truth_label,
        label_trust=getattr(s, "label_trust", None) or "UNVERIFIED",
        label_provenance=getattr(s, "label_provenance", None) or "unlabeled",
        label_confidence=float(getattr(s, "label_confidence", 0.0) or 0.0),
        label_verified_at=_fmt_dt(getattr(s, "label_verified_at", None)),
        predicted_label=s.predicted_label or "UNCERTAIN",
        confidence=s.confidence or 0.0,
        risk_score=s.risk_score or 0.0,
        is_synthetic=bool(s.is_synthetic),
        created_at=_fmt_dt(s.created_at) or "",
        webdriver_flag=bool(wf),
        explanation_snippet=explanation or "",
        tab_id=s.tab_id,
        page_path=s.page_path,
        page_title=s.page_title,
        transmission_seq=s.transmission_seq,
        client_context=s.client_context,
        data_quality=getattr(s, "data_quality", "standard") or "standard",
        page_visit_id=s.session_id,
        journey_id=s.journey_id,
        previous_visit_id=s.previous_visit_id,
        journey_visit_count=max(1, int(journey_visit_count or 1)),
        page_url=s.page_url,
        custom_task=s.custom_task,
        last_seq=s.last_seq or 0,
        active_duration_ms=s.active_ms,
        updated_at=_fmt_dt(s.updated_at),
        feedback_is_correct=latest_fb.is_correct if latest_fb else None,
        feedback_label=latest_fb.analyst_label if latest_fb else None,
    )


def apply_client_context(session_rec: SessionRecord, session_dict: Dict[str, Any]) -> None:
    """Populate tab/page identification fields from client_context payload."""
    ctx = session_dict.get("client_context")
    if not ctx:
        return
    if hasattr(ctx, "model_dump"):
        ctx = ctx.model_dump()
    if not isinstance(ctx, dict):
        return
    session_rec.tab_id = ctx.get("tab_id") or session_rec.tab_id
    session_rec.page_path = (ctx.get("page_path") or "")[:256] or session_rec.page_path
    session_rec.page_title = (ctx.get("page_title") or "")[:256] or session_rec.page_title
    page_url = ctx.get("page_url") or ""
    if ctx.get("page_host"):
        page_url = ctx["page_host"] + (ctx.get("page_path") or "")
    session_rec.page_url = page_url[:512] or session_rec.page_url
    session_rec.client_context = ctx


# ─── Record builders (shared by both write paths) ────────────────────────────

def _feature_fields(features: Dict[str, Any]) -> Dict[str, Any]:
    return dict(
        mouse_mean_velocity=features.get("mean_velocity", 0.0),
        mouse_velocity_std=features.get("velocity_std", 0.0),
        mouse_acceleration_std=features.get("acceleration_std", 0.0),
        mouse_jerk_mean=features.get("jerk_mean", 0.0),
        mouse_straightness_ratio=features.get("straightness_ratio", 1.0),
        mouse_micro_corrections=features.get("micro_corrections", 0),
        mouse_direction_changes=features.get("direction_changes", 0),
        mouse_pause_ratio=features.get("pause_time_ratio", 0.0),
        mouse_low_speed_ratio=features.get("low_speed_ratio", 0.0),
        key_mean_latency=features.get("key_mean_latency", 0.0),
        key_latency_std=features.get("key_latency_std", 0.0),
        key_latency_cv=features.get("key_latency_cv", 0.0),
        key_mean_hold_time=features.get("key_mean_hold_time", 0.0),
        key_paste_count=features.get("key_paste_count", 0),
        scroll_velocity_mean=features.get("scroll_velocity_mean", 0.0),
        scroll_velocity_std=features.get("scroll_velocity_std", 0.0),
        scroll_discrete_jump_ratio=features.get("scroll_discrete_jump_ratio", 0.0),
        interaction_first_action_delay=features.get("first_action_delay_ms", 0.0),
        interaction_click_interval_std=features.get("click_interval_std", 0.0),
        interaction_density=features.get("interaction_density", 0.0),
        webdriver_flag=bool(features.get("webdriver_flag", 0.0)),
        all_features_json=features,
    )


def _verdict_fields(verdict: Dict[str, Any]) -> Dict[str, Any]:
    return dict(
        l1_rule_score=verdict["l1_rule_score"],
        l1_flags=verdict.get("l1_flags", []),
        l2_ml_pred=verdict["l2_ml_pred"],
        l2_ml_confidence=verdict.get("l2_ml_confidence", 0.0),
        l2_ml_probabilities=verdict.get("l2_ml_probabilities", {}),
        l3_anomaly_score=verdict.get("l3_anomaly_score", 0.0),
        l3_is_anomaly=verdict["l3_is_anomaly"],
        l4_replay_similarity=verdict.get("l4_replay_similarity", 0.0),
        l4_matched_session_id=verdict.get("l4_matched_session_id"),
        l4_is_replay=verdict["l4_is_replay"],
        l5_context_valid=verdict["l5_context_valid"],
        l5_context_violations=verdict.get("l5_context_violations", []),
        l5_status=verdict.get("l5_status", "not_applicable"),
        final_verdict=verdict["final_verdict"],
        confidence=verdict["confidence"],
        risk_score=verdict["risk_score"],
        contributing_signals=verdict.get("contributing_signals", []),
        counter_signals=verdict.get("counter_signals", []),
        human_explanation=verdict.get("human_explanation", ""),
        model_version=verdict.get("model_version", MODEL_VERSION),
    )


def _build_feature_record(session_id: str, features: Dict[str, Any]) -> FeatureRecord:
    return FeatureRecord(session_id=session_id, **_feature_fields(features))


def _build_verdict_record(session_id: str, verdict: Dict[str, Any]) -> DetectionVerdict:
    return DetectionVerdict(session_id=session_id, **_verdict_fields(verdict))


def _sanitize_keyboard(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    # Final enforcement point: even if schema validation is bypassed,
    # character content can never reach the DB.
    return [{k: v for k, v in e.items() if k in _KB_ALLOWED} for e in events or []]


# Navigation evidence emitted once per page visit by SDK >= 1.4.6.
# Stored in raw telemetry (so a zero-interaction visit has >=1 stored
# event), but never interaction signal: excluded from classification
# features and data-quality counts.
PAGE_VIEW_ACTION = "page_view"


def _interaction_task_actions(actions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [a for a in (actions or []) if a.get("action") != PAGE_VIEW_ACTION]


def _data_quality(events: Dict[str, List], is_synthetic: bool) -> str:
    n_mouse = len(events.get("mouse_events", []))
    n_key = len(events.get("keyboard_events", []))
    n_scroll = len(events.get("scroll_events", []))
    n_click = len(events.get("click_events", []))
    n_tasks = len(_interaction_task_actions(events.get("task_actions", [])))
    total = n_mouse + n_key + n_scroll + n_click + n_tasks
    has_signal = (
        (n_mouse >= 5)
        or n_key >= 3
        or n_tasks >= 2
        or (total >= 5 and (n_click >= 2 or n_scroll >= 2))
        or total >= 10
    )
    return "standard" if is_synthetic or (has_signal and total >= 5) else "low_signal"


# ─── Synthetic seeding path ──────────────────────────────────────────────────

def create_session(
    db: DBSession,
    session_dict: Dict[str, Any],
    features: Dict[str, Any],
    verdict: Dict[str, Any],
    data_source: str = "real",
    ground_truth_label: Optional[str] = None,
    is_synthetic: bool = False,
) -> SessionRecord:
    """
    Creates a complete session record (SessionRecord + RawTelemetry + FeatureRecord
    + DetectionVerdict) in one call. Used by synthetic seeding only; live traffic
    goes through ingest_chunk().
    """
    task = (session_dict.get("task") or "general").lower()
    if task == "community":
        task = "forum"
    if task not in VALID_TASKS:
        raise ValueError(f"Unknown task {task!r}; expected one of {VALID_TASKS}")

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    events = {k: session_dict.get(k, []) for k in _EVENT_KEYS}
    gt_meta = resolve_ingest_ground_truth_metadata(
        ground_truth_label=ground_truth_label,
        is_synthetic=is_synthetic,
        data_source=data_source,
        trusted_source=True,
    )
    session_rec = SessionRecord(
        session_id=session_dict["session_id"],
        visitor_id=session_dict.get("visitor_id"),
        task=task,
        start_time=session_dict.get("start_time"),
        end_time=session_dict.get("end_time"),
        duration_ms=session_dict.get("duration_ms", 0.0),
        active_ms=session_dict.get("active_duration_ms"),
        data_source=gt_meta["data_source"],
        ground_truth_label=gt_meta["ground_truth_label"],
        label_trust=gt_meta["label_trust"],
        label_provenance=gt_meta["label_provenance"],
        label_confidence=gt_meta["label_confidence"],
        label_verified_at=now if gt_meta["label_trust"] == "SYNTHETIC" else None,
        is_synthetic=bool(gt_meta.get("is_synthetic", is_synthetic)),
        predicted_label=verdict["final_verdict"],
        confidence=verdict["confidence"],
        risk_score=verdict["risk_score"],
        model_version=verdict.get("model_version", MODEL_VERSION),
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        last_seq=1,
        transmission_seq=1,
        created_at=now,
        updated_at=now,
        data_quality=_data_quality(events, is_synthetic),
    )
    apply_client_context(session_rec, session_dict)
    db.add(session_rec)

    db.add(RawTelemetry(
        session_id=session_dict["session_id"],
        mouse_events=events["mouse_events"],
        keyboard_events=_sanitize_keyboard(events["keyboard_events"]),
        scroll_events=events["scroll_events"],
        click_events=events["click_events"],
        browser_signals=session_dict.get("browser_signals", {}),
        task_actions=events["task_actions"],
    ))
    db.add(_build_feature_record(session_dict["session_id"], features))
    db.add(_build_verdict_record(session_dict["session_id"], verdict))
    db.add(VerdictHistory(
        session_id=session_dict["session_id"],
        seq=1,
        label=verdict["final_verdict"],
        confidence=verdict["confidence"],
        risk_score=verdict["risk_score"],
        event_count=sum(len(v) for v in events.values()),
        evidence={
            "contributing": verdict.get("contributing_signals", []),
            "counter": verdict.get("counter_signals", []),
            "l5_status": verdict.get("l5_status"),
            "explanation": verdict.get("explanation"),
            "layer_evidence": verdict.get("layer_evidence"),
            "conflict_analysis": verdict.get("conflict_analysis"),
        },
        model_version=verdict.get("model_version", MODEL_VERSION),
        created_at=now,
    ))
    return session_rec


# ─── Live ingest path ────────────────────────────────────────────────────────

def _insert_ignore(db: DBSession, model, values: Dict[str, Any]) -> bool:
    """
    INSERT ... ON CONFLICT DO NOTHING. Returns True if a row was inserted.
    Works on SQLite and PostgreSQL; other dialects fall back to a savepoint.
    """
    dialect = db.get_bind().dialect.name
    if dialect in ("sqlite", "postgresql"):
        if dialect == "sqlite":
            from sqlalchemy.dialects.sqlite import insert as dialect_insert
        else:
            from sqlalchemy.dialects.postgresql import insert as dialect_insert
        # Do NOT trust result.rowcount here: on PostgreSQL (psycopg) it is
        # -1 for INSERT ... ON CONFLICT DO NOTHING, so every chunk looked
        # like a duplicate, ingest returned early, and sessions were left
        # UNCERTAIN with no verdict/telemetry. RETURNING the primary key
        # reports an actual insert reliably on PostgreSQL and SQLite.
        pk_cols = list(model.__table__.primary_key.columns)
        stmt = (
            dialect_insert(model.__table__)
            .values(**values)
            .on_conflict_do_nothing()
            .returning(*pk_cols)
        )
        return db.execute(stmt).first() is not None
    try:
        with db.begin_nested():
            db.add(model(**values))
        return True
    except IntegrityError:
        return False


def _payload_events(payload: IngestSessionRequest) -> Dict[str, List[Dict[str, Any]]]:
    events = {
        "mouse_events": [e.model_dump() for e in payload.mouse_events],
        "keyboard_events": _sanitize_keyboard([e.model_dump(exclude_unset=True) for e in payload.keyboard_events]),
        "scroll_events": [e.model_dump() for e in payload.scroll_events],
        "click_events": [e.model_dump() for e in payload.click_events],
        "task_actions": [e.model_dump() for e in payload.task_actions],
    }
    return events


def _merge_chunks(chunks: List[TelemetryChunk]) -> Tuple[Dict[str, List], Dict[str, Any]]:
    """
    Rebuilds the full event stream of one page visit from its stored chunks.
    Starts from the newest legacy snapshot (if any) and appends every delta
    with a higher seq. Events are sorted by their page-relative time ``t`` so
    late (out-of-order) chunks land in the right place.
    """
    start = 0
    for i, c in enumerate(chunks):
        if c.kind == "snapshot":
            start = i
    merged: Dict[str, List] = {k: [] for k in _EVENT_KEYS}
    browser_signals: Dict[str, Any] = {}
    for c in chunks[start:]:
        if c.kind == "snapshot" and c is not chunks[start]:
            continue
        p = c.payload or {}
        for k in _EVENT_KEYS:
            merged[k].extend(p.get(k) or [])
        if p.get("browser_signals"):
            browser_signals = p["browser_signals"]
    for k in _EVENT_KEYS:
        merged[k].sort(key=lambda e: float(e.get("t", 0) or 0))
    return merged, browser_signals


def _journey_chain(db: DBSession, rec: SessionRecord) -> List[SessionRecord]:
    """Prior page visits in the explicit previous-visit chain, chronological.

    Exact site + visitor + journey match; same tab when current tab is
    known; max 12 prior visits within 30 minutes. A reused/stale
    journey_id alone never merges unrelated visits.
    """
    if (not rec.journey_id or not rec.visitor_id or not rec.start_time
            or not rec.previous_visit_id):
        return []
    window = 30 * 60 * 1000 if float(rec.start_time) > 10_000_000_000 else 30 * 60
    prior_visits = []
    seen = {rec.session_id}
    next_id = rec.previous_visit_id
    while next_id and next_id not in seen and len(prior_visits) < 12:
        seen.add(next_id)
        visit = db.query(SessionRecord).filter(
            SessionRecord.session_id == next_id,
            SessionRecord.site_id == rec.site_id,
            SessionRecord.visitor_id == rec.visitor_id,
            SessionRecord.journey_id == rec.journey_id,
            SessionRecord.start_time.isnot(None),
            SessionRecord.start_time <= rec.start_time,
            SessionRecord.start_time >= float(rec.start_time) - window,
        ).first()
        if visit is None or (rec.tab_id and visit.tab_id != rec.tab_id):
            break
        prior_visits.append(visit)
        next_id = visit.previous_visit_id
    return list(reversed(prior_visits))


def journey_visit_count(db: DBSession, rec: SessionRecord) -> int:
    """Page visits in this tab journey up to and including ``rec``."""
    return len(_journey_chain(db, rec)) + 1


def _journey_prior_risk(prior_visits: List[SessionRecord]) -> bool:
    """True when an earlier journey page was flagged automation/agent,
    or UNCERTAIN with risk >= 35 (the demotion floor)."""
    for visit in prior_visits:
        label = (visit.predicted_label or "").upper()
        if label in ("TRADITIONAL_AUTOMATION", "AGENTIC_AI"):
            return True
        if label == "UNCERTAIN" and float(visit.risk_score or 0) >= 35.0:
            return True
    return False


def _journey_evaluation_events(
    db: DBSession,
    rec: SessionRecord,
    current_events: Dict[str, List],
) -> Tuple[Dict[str, List], int, float, float, List[SessionRecord]]:
    """Merge prior page visits from the same tab journey for classification.

    A session row remains one page visit. Navigation/reload deliberately
    creates a new session_id, but judging each short page alone loses the
    planning/scroll evidence accumulated earlier in the same visit to the
    site. Only exact site + visitor + journey matches are used; when the
    current tab is known, prior rows must carry the same tab_id. This keeps
    tenant, visitor, and duplicate-tab isolation intact and needs no schema
    or API change. Raw telemetry storage remains page-visit-only.
    """
    prior_visits = _journey_chain(db, rec)
    if not prior_visits:
        return (current_events, 1, float(rec.start_time or 0),
                float(rec.active_ms or 0), [])

    earliest_start = min(float(v.start_time) for v in prior_visits)
    merged: Dict[str, List] = {k: [] for k in _EVENT_KEYS}
    active_ms = float(rec.active_ms or 0)

    for visit in prior_visits:
        chunks = (
            db.query(TelemetryChunk)
            .filter(TelemetryChunk.session_id == visit.session_id)
            .order_by(TelemetryChunk.seq)
            .all()
        )
        visit_events, _signals = _merge_chunks(chunks[-60:])
        offset = float(visit.start_time) - earliest_start
        # Event t values are page-relative milliseconds. Legacy start_time
        # in seconds needs the offset converted to milliseconds.
        if float(rec.start_time) <= 10_000_000_000:
            offset *= 1000
        for key in _EVENT_KEYS:
            for event in visit_events[key]:
                copied = dict(event)
                copied["t"] = float(copied.get("t", 0) or 0) + offset
                merged[key].append(copied)
        active_ms += float(visit.active_ms or 0)

    current_offset = float(rec.start_time) - earliest_start
    if float(rec.start_time) <= 10_000_000_000:
        current_offset *= 1000
    for key in _EVENT_KEYS:
        for event in current_events[key]:
            copied = dict(event)
            copied["t"] = float(copied.get("t", 0) or 0) + current_offset
            merged[key].append(copied)
        merged[key].sort(key=lambda e: float(e.get("t", 0) or 0))

    return merged, len(prior_visits) + 1, earliest_start, active_ms, prior_visits


def _response_from_record(rec: SessionRecord, **flags) -> Dict[str, Any]:
    v = rec.verdict
    return dict(
        session_id=rec.session_id,
        page_visit_id=rec.session_id,
        predicted_label=rec.predicted_label or "UNCERTAIN",
        confidence=rec.confidence or 0.0,
        risk_score=rec.risk_score or 0.0,
        l1_rule_score=(v.l1_rule_score if v else 0.0) or 0.0,
        l2_ml_pred=(v.l2_ml_pred if v else "UNCERTAIN") or "UNCERTAIN",
        l3_is_anomaly=bool(v.l3_is_anomaly) if v else False,
        l4_is_replay=bool(v.l4_is_replay) if v else False,
        l5_context_valid=bool(v.l5_context_valid) if v else True,
        l5_status=(v.l5_status if v else "not_applicable") or "not_applicable",
        contributing_signals=(v.contributing_signals if v else []) or [],
        counter_signals=(v.counter_signals if v else []) or [],
        human_explanation=(v.human_explanation if v else "Analysis pending") or "",
        model_version=rec.model_version or MODEL_VERSION,
        active_duration_ms=rec.active_ms,
        last_seq=rec.last_seq or 0,
        **flags,
    )


def _classify_record(
    db: DBSession,
    rec: SessionRecord,
    engine,
    *,
    history_seq: int,
    now: datetime,
    register_replay: bool = False,
    update_latest_history: bool = False,
) -> Tuple[Dict[str, Any], int, int]:
    """Rebuild features/verdict for one page visit from stored chunks.

    Classification is journey-aware; stored raw telemetry remains this
    page visit only. Returns (verdict, journey_visit_count, n_chunks).
    """
    sid = rec.session_id
    chunks = (
        db.query(TelemetryChunk)
        .filter(TelemetryChunk.session_id == sid)
        .order_by(TelemetryChunk.seq)
        .all()
    )
    eval_chunks = chunks[-60:] if len(chunks) > 60 else chunks
    merged, browser_signals = _merge_chunks(eval_chunks)
    (eval_events, visit_count, journey_start, journey_active_ms,
     prior_visits) = _journey_evaluation_events(db, rec, merged)
    journey_duration_ms = rec.duration_ms
    if rec.end_time and journey_start:
        scale = 1 if float(rec.end_time) > 10_000_000_000 else 1000
        journey_duration_ms = max(
            float(rec.duration_ms or 0),
            (float(rec.end_time) - journey_start) * scale,
        )

    max_eval_mouse = 2000
    eval_mouse = (
        eval_events["mouse_events"][-max_eval_mouse:]
        if len(eval_events["mouse_events"]) > max_eval_mouse
        else eval_events["mouse_events"]
    )
    session_dict: Dict[str, Any] = dict(
        session_id=sid,
        journey_id=rec.journey_id,
        journey_visit_count=visit_count,
        journey_prior_risk=_journey_prior_risk(prior_visits),
        task=rec.task,
        start_time=journey_start or rec.start_time,
        end_time=rec.end_time,
        duration_ms=journey_duration_ms,
        active_duration_ms=journey_active_ms,
        browser_signals=browser_signals,
        mouse_events=eval_mouse,
        keyboard_events=eval_events["keyboard_events"][-1000:],
        scroll_events=eval_events["scroll_events"][-1000:],
        click_events=eval_events["click_events"][-500:],
        task_actions=_interaction_task_actions(eval_events["task_actions"])[-500:],
    )
    features = extract_all_features(session_dict)
    verdict = engine.evaluate_session(
        session_id=sid,
        task=rec.task,
        session_data=session_dict,
        features=features,
        register_replay=bool(register_replay) or len(eval_mouse) >= 15,
        replay_scope=rec.site_id or "global",
        db=db,
        replay_exclude_session_ids=[v.session_id for v in prior_visits],
    )

    telem = rec.telemetry
    if telem is None:
        telem = RawTelemetry(session_id=sid)
        db.add(telem)
    max_store_events = 3000
    telem.mouse_events = merged["mouse_events"][-max_store_events:]
    telem.keyboard_events = _sanitize_keyboard(merged["keyboard_events"][-1000:])
    telem.scroll_events = merged["scroll_events"][-1000:]
    telem.click_events = merged["click_events"][-500:]
    telem.task_actions = merged["task_actions"][-500:]
    telem.browser_signals = browser_signals
    for field in ("mouse_events", "keyboard_events", "scroll_events",
                  "click_events", "task_actions", "browser_signals"):
        flag_modified(telem, field)
    db.add(telem)

    feat = rec.features
    if feat is None:
        db.add(_build_feature_record(sid, features))
    else:
        for k, v in _feature_fields(features).items():
            setattr(feat, k, v)
        flag_modified(feat, "all_features_json")
        db.add(feat)

    det = rec.verdict
    if det is None:
        db.add(_build_verdict_record(sid, verdict))
    else:
        for k, v in _verdict_fields(verdict).items():
            setattr(det, k, v)
        db.add(det)

    rec.predicted_label = verdict["final_verdict"]
    rec.confidence = verdict["confidence"]
    rec.risk_score = verdict["risk_score"]
    rec.model_version = verdict.get("model_version", MODEL_VERSION)
    rec.feature_schema_version = FEATURE_SCHEMA_VERSION
    rec.data_quality = _data_quality(eval_events, bool(rec.is_synthetic))
    rec.updated_at = now

    evidence = {
        "journey_visit_count": visit_count,
        "journey_prior_risk": session_dict["journey_prior_risk"],
        "contributing": verdict.get("contributing_signals", []),
        "counter": verdict.get("counter_signals", []),
        "l5_status": verdict.get("l5_status"),
        "explanation": verdict.get("explanation"),
        "layer_evidence": verdict.get("layer_evidence"),
        "conflict_analysis": verdict.get("conflict_analysis"),
    }
    if update_latest_history:
        latest = (
            db.query(VerdictHistory)
            .filter(VerdictHistory.session_id == sid)
            .order_by(VerdictHistory.seq.desc())
            .first()
        )
        if latest is not None:
            latest.label = verdict["final_verdict"]
            latest.confidence = verdict["confidence"]
            latest.risk_score = verdict["risk_score"]
            latest.event_count = sum(len(v) for v in eval_events.values())
            latest.evidence = evidence
            latest.model_version = verdict.get("model_version", MODEL_VERSION)
            flag_modified(latest, "evidence")
            db.add(latest)
        else:
            update_latest_history = False
    if not update_latest_history:
        _insert_ignore(db, VerdictHistory, dict(
            session_id=sid,
            seq=history_seq,
            label=verdict["final_verdict"],
            confidence=verdict["confidence"],
            risk_score=verdict["risk_score"],
            event_count=sum(len(v) for v in eval_events.values()),
            evidence=evidence,
            model_version=verdict.get("model_version", MODEL_VERSION),
            created_at=now,
        ))
    return verdict, visit_count, len(chunks)


def _recompute_journey_descendants(
    db: DBSession, rec: SessionRecord, engine, now: datetime
) -> int:
    """Reclassify later journey pages after a prior page arrives late.

    Beacon ordering is not guaranteed: page N+1 can be ingested before
    page N, judged with journey count 1, and never revisited. When a
    final/late chunk for page N lands, walk the explicit descendant
    chain (exact site + visitor + journey, same tab when known, 30-min
    window, max 12 recomputes, visited set prevents loops) and rebuild
    each descendant verdict. Returns number recomputed.
    """
    if not rec.journey_id or not rec.visitor_id or not rec.start_time:
        return 0
    window = 30 * 60 * 1000 if float(rec.start_time) > 10_000_000_000 else 30 * 60
    visited = {rec.session_id}
    queue = [rec]
    recomputed = 0
    while queue and recomputed < 12:
        current = queue.pop(0)
        children = (
            db.query(SessionRecord)
            .filter(
                SessionRecord.previous_visit_id == current.session_id,
                SessionRecord.site_id == rec.site_id,
                SessionRecord.visitor_id == rec.visitor_id,
                SessionRecord.journey_id == rec.journey_id,
                SessionRecord.start_time.isnot(None),
                SessionRecord.start_time >= current.start_time,
                SessionRecord.start_time <= float(rec.start_time) + window,
            )
            .order_by(SessionRecord.start_time)
            .all()
        )
        for child in children:
            if child.session_id in visited or recomputed >= 12:
                continue
            if rec.tab_id and child.tab_id and child.tab_id != rec.tab_id:
                continue
            if current.tab_id and child.tab_id and child.tab_id != current.tab_id:
                continue
            visited.add(child.session_id)
            _classify_record(
                db, child, engine,
                history_seq=child.last_seq or 1,
                now=now,
                update_latest_history=True,
            )
            recomputed += 1
            queue.append(child)
    if recomputed:
        logger.info(
            "journey_descendants_recomputed session_id=%s count=%s",
            rec.session_id, recomputed,
        )
    return recomputed


def ingest_chunk(
    db: DBSession,
    payload: IngestSessionRequest,
    site_id: Optional[str],
    engine,
    max_chunks_per_session: int = 2000,
) -> Dict[str, Any]:
    """
    Single authoritative write path for live telemetry. Returns a dict matching
    ClassificationResponse. Raises IngestError for client errors. The caller
    commits; on IntegrityError (concurrent first insert on non-SQLite) the caller
    should roll back and retry once.

    Rules:
      * session_id is bound to (site_id, visitor_id) at creation; a mismatch → 409.
      * delta (seq given):  seq already stored → duplicate (no writes)
                            seq < last_seq    → late chunk: stored, features
                                                rebuilt, visit metadata untouched
                            seq > last_seq+1  → gap=true, accepted
      * snapshot (legacy):  seq <= last_seq   → stale, ignored (no writes)
    """
    sid = payload.session_id
    ctx = payload.client_context
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    gt_meta = resolve_ingest_ground_truth_metadata(
        ground_truth_label=payload.ground_truth_label,
        is_synthetic=payload.is_synthetic,
        data_source=payload.data_source,
    )

    # 1. Get-or-create the page-visit row atomically.
    _insert_ignore(db, SessionRecord, dict(
        session_id=sid,
        site_id=site_id,
        visitor_id=payload.visitor_id,
        task=payload.task,
        custom_task=payload.custom_task,
        start_time=payload.start_time,
        end_time=payload.end_time,
        duration_ms=payload.duration_ms,
        active_ms=payload.active_duration_ms,
        data_source=gt_meta["data_source"],
        ground_truth_label=gt_meta["ground_truth_label"],
        label_trust=gt_meta["label_trust"],
        label_provenance=gt_meta["label_provenance"],
        label_confidence=gt_meta["label_confidence"],
        is_synthetic=bool(gt_meta.get("is_synthetic", False)),
        journey_id=payload.journey_id,
        previous_visit_id=payload.previous_visit_id,
        predicted_label="UNCERTAIN",
        confidence=0.0,
        risk_score=0.0,
        model_version=MODEL_VERSION,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        last_seq=0,
        transmission_seq=0,
        data_quality="low_signal",
        created_at=now,
        updated_at=now,
    ))
    rec = (
        db.query(SessionRecord)
        .filter(SessionRecord.session_id == sid)
        .populate_existing()
        .with_for_update()
        .one()
    )

    # 2. Ownership: a session id belongs to one visitor on one site.
    if (rec.site_id or None) != (site_id or None):
        logger.warning("ingest_rejected reason=site_mismatch session_id=%s", sid)
        raise IngestError(409, "session_id belongs to a different site")
    if rec.visitor_id and rec.visitor_id != payload.visitor_id:
        logger.warning("ingest_rejected reason=visitor_mismatch session_id=%s", sid)
        raise IngestError(409, "session_id belongs to a different visitor")
    if not rec.visitor_id and payload.visitor_id:
        rec.visitor_id = payload.visitor_id

    # 3. Resolve seq and classify the chunk.
    last_seq = rec.last_seq or 0
    if payload.is_delta:
        kind, seq = "delta", int(payload.seq)
    else:
        kind = "snapshot"
        seq = int(ctx.transmission_seq) if ctx and ctx.transmission_seq else last_seq + 1
        if seq <= last_seq:
            logger.info("ingest_stale session_id=%s seq=%s last_seq=%s", sid, seq, last_seq)
            return _response_from_record(rec, seq=seq, stale=True)

    exists = db.query(TelemetryChunk.seq).filter(
        TelemetryChunk.session_id == sid, TelemetryChunk.seq == seq
    ).first()
    # Self-heal: a stored chunk with no verdict means an earlier ingest
    # returned early (the PostgreSQL rowcount bug). Rebuild the verdict
    # from stored chunks instead of answering duplicate forever.
    heal_missing_verdict = bool(exists) and rec.verdict is None
    if exists and not heal_missing_verdict:
        return _response_from_record(rec, seq=seq, duplicate=True)

    n_chunks = db.query(TelemetryChunk).filter(TelemetryChunk.session_id == sid).count()
    if not heal_missing_verdict and n_chunks >= max_chunks_per_session:
        raise IngestError(413, "page visit exceeded the maximum number of chunks")

    is_late = seq < last_seq
    gap = kind == "delta" and seq > last_seq + 1

    # 4. Store the chunk exactly once.
    events = _payload_events(payload)
    chunk_payload = dict(events)
    chunk_payload["browser_signals"] = payload.browser_signals.model_dump()
    if heal_missing_verdict:
        inserted = False  # chunk already stored; rebuild below
    else:
        inserted = _insert_ignore(db, TelemetryChunk, dict(
            session_id=sid,
            seq=seq,
            kind=kind,
            is_final=payload.final,
            event_count=sum(len(v) for v in events.values()),
            received_at=now,
            payload=chunk_payload,
        ))
        if not inserted and rec.verdict is not None:
            # Lost a race with an identical retry that already classified.
            return _response_from_record(rec, seq=seq, duplicate=True)
        if not inserted:
            # No verdict yet: the chunk must be stored before rebuilding.
            # If the ignore-insert stored nothing (unexpected conflict),
            # insert plainly so the real error surfaces instead of
            # silently classifying an empty visit.
            stored = db.query(TelemetryChunk.seq).filter(
                TelemetryChunk.session_id == sid, TelemetryChunk.seq == seq
            ).first()
            if not stored:
                db.add(TelemetryChunk(
                    session_id=sid, seq=seq, kind=kind,
                    is_final=payload.final,
                    event_count=sum(len(v) for v in events.values()),
                    received_at=now, payload=chunk_payload,
                ))
                db.flush()

    # 5. Visit metadata only moves forward.
    if not is_late:
        rec.last_seq = seq
        rec.transmission_seq = seq
        rec.end_time = payload.end_time
        rec.duration_ms = payload.duration_ms
        if payload.active_duration_ms is not None:
            rec.active_ms = payload.active_duration_ms
        if payload.journey_id and not rec.journey_id:
            rec.journey_id = payload.journey_id
        if payload.previous_visit_id and not rec.previous_visit_id:
            rec.previous_visit_id = payload.previous_visit_id
        apply_client_context(rec, {"client_context": ctx})
    rec.updated_at = now

    # 6. Rebuild features/verdict from stored chunks (journey-aware).
    verdict, journey_visit_count, n_chunks = _classify_record(
        db, rec, engine,
        history_seq=seq,
        now=now,
        register_replay=bool(payload.final) or kind == "snapshot",
    )

    # 7. A final/late chunk may be the prior page a descendant was
    # waiting for (out-of-order beacons): reclassify descendants so
    # their verdicts include this page instead of staying count=1.
    if payload.final or is_late:
        _recompute_journey_descendants(db, rec, engine, now)

    logger.info(
        "ingest_ok session_id=%s seq=%s kind=%s last_seq=%s late=%s gap=%s final=%s chunks=%s label=%s",
        sid, seq, kind, rec.last_seq, is_late, gap, payload.final, n_chunks, verdict["final_verdict"],
    )

    return dict(
        session_id=sid,
        page_visit_id=sid,
        predicted_label=verdict["final_verdict"],
        confidence=verdict["confidence"],
        risk_score=verdict["risk_score"],
        l1_rule_score=verdict["l1_rule_score"],
        l2_ml_pred=verdict["l2_ml_pred"],
        l3_is_anomaly=verdict["l3_is_anomaly"],
        l4_is_replay=verdict["l4_is_replay"],
        l5_context_valid=verdict["l5_context_valid"],
        l5_status=verdict.get("l5_status", "not_applicable"),
        contributing_signals=verdict.get("contributing_signals", []),
        counter_signals=verdict.get("counter_signals", []),
        human_explanation=verdict.get("human_explanation", ""),
        model_version=verdict.get("model_version", MODEL_VERSION),
        active_duration_ms=rec.active_ms,
        journey_visit_count=journey_visit_count,
        seq=seq,
        last_seq=rec.last_seq,
        gap=bool(gap),
    )
