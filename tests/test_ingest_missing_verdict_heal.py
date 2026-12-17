"""Regression: PostgreSQL rowcount bug left every live session UNCERTAIN.

_insert_ignore trusted result.rowcount, which is -1 on PostgreSQL for
INSERT ... ON CONFLICT DO NOTHING, so ingest treated every first chunk
as a duplicate and never built telemetry/verdict (confidence 0,
"Analysis pending", 0 trajectory points). SQLite rowcount is 1, which
is why local tests passed while production failed.
"""

import time
import uuid

from packages.database.models import SessionRecord, TelemetryChunk
from packages.database.repository import _insert_ignore
from tests.test_sessions_architecture import make_payload


def test_insert_ignore_reports_actual_insert(db_session):
    sid = "st_" + uuid.uuid4().hex[:12]
    values = dict(session_id=sid, predicted_label="UNCERTAIN", last_seq=0)
    assert _insert_ignore(db_session, SessionRecord, values) is True
    assert _insert_ignore(db_session, SessionRecord, values) is False
    db_session.rollback()


def test_stored_chunk_without_verdict_heals_on_retry(client, db_session):
    """A session stuck by the bug (chunk stored, no verdict) must
    classify when the same seq is retried, not answer duplicate."""
    sid = "st_" + uuid.uuid4().hex[:12]
    payload = make_payload(session_id=sid, seq=1, final=True, mouse_count=30)

    # Simulate the stuck production state directly.
    db_session.add(SessionRecord(
        session_id=sid, site_id=payload["site_id"],
        visitor_id=payload["visitor_id"], task="general",
        predicted_label="UNCERTAIN", confidence=0.0, risk_score=0.0,
        last_seq=0, data_source="realtime_sdk",
        start_time=payload["start_time"], end_time=payload["end_time"],
        duration_ms=payload["duration_ms"],
    ))
    db_session.add(TelemetryChunk(
        session_id=sid, seq=1, kind="delta", is_final=True,
        event_count=len(payload["mouse_events"]),
        payload={
            "mouse_events": payload["mouse_events"],
            "keyboard_events": [], "scroll_events": [],
            "click_events": payload["click_events"], "task_actions": [],
            "browser_signals": payload["browser_signals"],
        },
    ))
    db_session.commit()

    resp = client.post("/api/v1/sessions", json=payload)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data.get("duplicate") is not True
    assert data["confidence"] > 0
    assert data["human_explanation"] != "Analysis pending"

    db_session.expire_all()
    rec = db_session.query(SessionRecord).filter_by(session_id=sid).one()
    assert rec.verdict is not None
    assert rec.telemetry is not None
    assert len(rec.telemetry.mouse_events) == 30
    assert rec.last_seq == 1

# CI retrigger: one duplicate test run failed, the other passed on identical code.
