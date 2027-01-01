"""Navigation splits page visits; classification must retain journey evidence.

Live 27 Dec 2026: six FogRescue agent attempts became 13 page-visit
sessions and one bot attempt became four. That split is intended identity
(one session_id per page visit, grouped by journey_id), but each short
page was judged alone and mostly returned HUMAN. These tests lock the
journey-aware evaluation while preserving page-only raw telemetry and
site/visitor/tab isolation.
"""
import math
import random
import time
import uuid

from apps.api.config import settings
from packages.database.models import SessionRecord


def _payload(session_id, visitor_id, journey_id, start_ms, *, agent=False,
             tab_id="tab_journey_test", previous_visit_id=None):
    if agent:
        rng = random.Random(3)
        mouse, scrolls, clicks = [], [], []
        t, x, y = 1000.0, 100.0, 100.0
        for seg in range(8):
            t += rng.uniform(3000, 5000)
            tx, ty = rng.uniform(150, 1100), rng.uniform(120, 700)
            for i in range(9):
                f = i / 8
                mouse.append({
                    "x": x + (tx - x) * f + math.sin(f * math.pi) * 50,
                    "y": y + (ty - y) * f + math.cos(f * math.pi) * 35,
                    "t": t, "type": "move",
                })
                t += rng.uniform(20, 45)
            x, y = tx, ty
            if seg == 0:
                clicks.append({"x": x, "y": y, "t": t,
                               "target_category": "navigation",
                               "is_trusted": True})
            for j in range(8):
                scrolls.append({"t": t + j * 50, "scroll_y": j * 300,
                                "delta_y": 300})
            t += 500
        duration = int(t)
        active = int(t * 0.82)
    else:
        mouse = [{"x": 100 + i * 7, "y": 150 + i * 3,
                  "t": 100 + i * 80, "type": "move"} for i in range(12)]
        scrolls = [{"t": 500, "scroll_y": 200, "delta_y": 200}]
        clicks = [{"x": 180, "y": 180, "t": 700,
                   "target_category": "button", "is_trusted": True}]
        duration, active = 3000, 2500

    return {
        "session_id": session_id,
        "page_visit_id": session_id,
        "journey_id": journey_id,
        "previous_visit_id": previous_visit_id,
        "site_id": settings.DEFAULT_SITE_ID,
        "visitor_id": visitor_id,
        "seq": 1,
        "final": True,
        "task": "general",
        "start_time": start_ms,
        "end_time": start_ms + duration,
        "duration_ms": duration,
        "active_duration_ms": active,
        "data_source": "realtime_sdk",
        "browser_signals": {
            "webdriver": False, "screen_width": 1920,
            "screen_height": 1080, "viewport_width": 1280,
            "viewport_height": 800,
            "user_agent": "Mozilla/5.0 JourneyTest/1.0",
        },
        "client_context": {
            "tab_id": tab_id, "page_path": "/rights",
            "page_url": "http://localhost:8000/rights",
            "visibility_state": "visible", "transmission_seq": 1,
            "sdk_version": "sentinel-1.4.3",
        },
        "mouse_events": mouse,
        "keyboard_events": [],
        "scroll_events": scrolls,
        "click_events": clicks,
        "task_actions": [],
    }


def _ids():
    return ("vis_" + uuid.uuid4().hex[:10],
            "jny_" + uuid.uuid4().hex[:10],
            "st_" + uuid.uuid4().hex[:12],
            "st_" + uuid.uuid4().hex[:12])


def test_navigation_page_inherits_agent_journey_evidence(client, db_session):
    visitor, journey, first, second = _ids()
    start = int(time.time() * 1000) - 120_000
    r1 = client.post("/api/v1/sessions", json=_payload(
        first, visitor, journey, start, agent=True))
    assert r1.status_code == 200, r1.text
    assert r1.json()["predicted_label"] == "UNCERTAIN"

    # Short second page alone looks human; same tab journey must not reset
    # the accumulated agent evidence to confident HUMAN.
    r2 = client.post("/api/v1/sessions", json=_payload(
        second, visitor, journey, start + 45_000,
        previous_visit_id=first))
    assert r2.status_code == 200, r2.text
    assert r2.json()["journey_visit_count"] == 2
    assert r2.json()["predicted_label"] in ("UNCERTAIN", "AGENTIC_AI")

    # Identity/raw telemetry remain one page visit per row.
    rec = db_session.query(SessionRecord).filter_by(session_id=second).one()
    assert rec.journey_id == journey
    assert len(rec.telemetry.mouse_events) == 12


def test_different_journey_does_not_inherit_agent_evidence(client):
    visitor, journey, first, second = _ids()
    start = int(time.time() * 1000) - 120_000
    assert client.post("/api/v1/sessions", json=_payload(
        first, visitor, journey, start, agent=True)).status_code == 200

    r2 = client.post("/api/v1/sessions", json=_payload(
        second, visitor, "jny_" + uuid.uuid4().hex[:10], start + 45_000,
        previous_visit_id=first))
    assert r2.status_code == 200, r2.text
    assert r2.json()["journey_visit_count"] == 1


def test_different_tab_does_not_inherit_agent_evidence(client):
    visitor, journey, first, second = _ids()
    start = int(time.time() * 1000) - 120_000
    assert client.post("/api/v1/sessions", json=_payload(
        first, visitor, journey, start, agent=True)).status_code == 200

    r2 = client.post("/api/v1/sessions", json=_payload(
        second, visitor, journey, start + 45_000,
        tab_id="tab_other_journey_test", previous_visit_id=first))
    assert r2.status_code == 200, r2.text
    assert r2.json()["journey_visit_count"] == 1


def test_flush_chunks_same_page_still_one_session(client, db_session):
    visitor, journey, first, _second = _ids()
    start = int(time.time() * 1000) - 60_000
    p1 = _payload(first, visitor, journey, start)
    p1["final"] = False
    assert client.post("/api/v1/sessions", json=p1).status_code == 200
    p2 = _payload(first, visitor, journey, start)
    p2["seq"] = 2
    p2["client_context"]["transmission_seq"] = 2
    r2 = client.post("/api/v1/sessions", json=p2)
    assert r2.status_code == 200, r2.text
    assert r2.json()["journey_visit_count"] == 1
    assert db_session.query(SessionRecord).filter_by(
        session_id=first).count() == 1


def _organic_payload(session_id, visitor_id, journey_id, start_ms,
                     previous_visit_id=None):
    """Strong-organic human page: dense zigzag mouse, many direction
    changes/micro-corrections, natural clicks and scrolls."""
    p = _payload(session_id, visitor_id, journey_id, start_ms,
                 previous_visit_id=previous_visit_id)
    mouse = []
    x, y = 200.0, 200.0
    for i in range(160):
        x += 18 if (i // 4) % 2 == 0 else -14
        y += 11 if (i // 3) % 2 == 0 else -9
        mouse.append({"x": x, "y": y, "t": 200 + i * 55, "type": "move"})
    p["mouse_events"] = mouse
    p["scroll_events"] = [
        {"t": 1000 + i * 700, "scroll_y": i * 180, "delta_y": 180}
        for i in range(8)
    ]
    p["click_events"] = [
        {"x": 300 + i * 40, "y": 300, "t": 1500 + i * 1600,
         "target_category": "button", "is_trusted": True}
        for i in range(4)
    ]
    p["duration_ms"] = 12000
    p["end_time"] = start_ms + 12000
    p["active_duration_ms"] = 10000
    return p


def test_journey_prior_risk_floor_blocks_confident_human(client, db_session):
    visitor, journey, first, second = _ids()
    start = int(time.time() * 1000) - 120_000
    r1 = client.post("/api/v1/sessions", json=_payload(
        first, visitor, journey, start, agent=True))
    assert r1.json()["predicted_label"] == "UNCERTAIN"
    assert r1.json()["risk_score"] >= 35

    r2 = client.post("/api/v1/sessions", json=_payload(
        second, visitor, journey, start + 45_000,
        previous_visit_id=first))
    assert r2.status_code == 200, r2.text
    assert r2.json()["journey_visit_count"] == 2
    assert r2.json()["predicted_label"] == "UNCERTAIN"
    assert r2.json()["confidence"] == 55.0
    assert r2.json()["risk_score"] >= 35.0
    rec = db_session.query(SessionRecord).filter_by(session_id=second).one()
    assert rec.verdict.contributing_signals


def test_strong_organic_human_exempt_from_journey_floor(client):
    visitor, journey, first, second = _ids()
    start = int(time.time() * 1000) - 120_000
    assert client.post("/api/v1/sessions", json=_payload(
        first, visitor, journey, start, agent=True)).status_code == 200
    r2 = client.post("/api/v1/sessions", json=_organic_payload(
        second, visitor, journey, start + 45_000,
        previous_visit_id=first))
    assert r2.status_code == 200, r2.text
    assert r2.json()["journey_visit_count"] == 2
    assert r2.json()["predicted_label"] == "HUMAN", r2.json()


def test_late_prior_page_recomputes_descendant(client, db_session):
    """Out-of-order beacons: page 2 arrives before page 1."""
    visitor, journey, first, second = _ids()
    start = int(time.time() * 1000) - 120_000
    r2 = client.post("/api/v1/sessions", json=_payload(
        second, visitor, journey, start + 45_000,
        previous_visit_id=first))
    assert r2.status_code == 200, r2.text
    assert r2.json()["journey_visit_count"] == 1

    r1 = client.post("/api/v1/sessions", json=_payload(
        first, visitor, journey, start, agent=True))
    assert r1.status_code == 200, r1.text

    db_session.expire_all()
    rec2 = db_session.query(SessionRecord).filter_by(session_id=second).one()
    assert rec2.predicted_label == "UNCERTAIN", rec2.predicted_label
    assert rec2.risk_score >= 35.0
    from packages.database.repository import journey_visit_count
    assert journey_visit_count(db_session, rec2) == 2


def test_late_prior_page_does_not_recompute_other_tab(client, db_session):
    visitor, journey, first, second = _ids()
    start = int(time.time() * 1000) - 120_000
    r2 = client.post("/api/v1/sessions", json=_payload(
        second, visitor, journey, start + 45_000,
        tab_id="tab_other_journey_test", previous_visit_id=first))
    assert r2.status_code == 200, r2.text
    before = r2.json()["predicted_label"]
    assert client.post("/api/v1/sessions", json=_payload(
        first, visitor, journey, start, agent=True)).status_code == 200
    db_session.expire_all()
    rec2 = db_session.query(SessionRecord).filter_by(session_id=second).one()
    assert rec2.predicted_label == before
    from packages.database.repository import journey_visit_count
    assert journey_visit_count(db_session, rec2) == 1


def test_detail_api_and_dashboard_show_journey_count(client, db_session):
    import pathlib
    visitor, journey, first, second = _ids()
    start = int(time.time() * 1000) - 120_000
    assert client.post("/api/v1/sessions", json=_payload(
        first, visitor, journey, start, agent=True)).status_code == 200
    assert client.post("/api/v1/sessions", json=_payload(
        second, visitor, journey, start + 45_000,
        previous_visit_id=first)).status_code == 200

    from apps.api.routes.sessions import _build_session_detail_response
    detail = _build_session_detail_response(second, db_session)
    assert detail.session.journey_visit_count == 2
    assert detail.session.journey_id == journey
    assert detail.session.previous_visit_id == first

    root = pathlib.Path(__file__).resolve().parent.parent
    js = (root / "apps/web/public/dashboard.js").read_text()
    html = (root / "apps/web/templates/dashboard.html").read_text()
    assert 'id="explorer-session-journey"' in html
    assert "journey_visit_count=${jc}" in js
    assert "previous_visit_id=${detail.session.previous_visit_id}" in js


def test_engine_journey_floor_and_strong_organic_guard():
    """Floor fires for non-strong HUMAN ML; dense organic mouse exempt."""
    from packages.core.features import extract_all_features
    from packages.detection.engine import DecisionEngine

    def segmented(steps):
        rng = random.Random(7)
        mouse, clicks, tasks, scrolls = [], [], [], []
        t, x, y = 1000.0, 100.0, 100.0
        for _seg in range(7):
            t += rng.uniform(1500, 3500)
            tx, ty = rng.uniform(150, 1100), rng.uniform(120, 700)
            for i in range(steps):
                f = i / (steps - 1)
                mouse.append({
                    "t": t,
                    "x": x + (tx - x) * f + math.sin(f * math.pi) * 40
                         + rng.uniform(-3, 3),
                    "y": y + (ty - y) * f + math.cos(f * math.pi) * 25
                         + rng.uniform(-3, 3),
                    "type": "mousemove",
                })
                t += rng.uniform(25, 60)
            x, y = tx, ty
            clicks.append({"t": t, "x": x, "y": y, "type": "click"})
            tasks.append({"t": t, "type": "click", "action": "click"})
            t += rng.uniform(100, 400)
            scrolls.append({"t": t, "type": "scroll", "delta_y": 300})
            tasks.append({"t": t, "type": "scroll", "action": "scroll"})
        return {
            "session_id": "synthetic_journey_floor",
            "is_synthetic": True,
            "mouse_events": mouse, "click_events": clicks,
            "keyboard_events": [], "scroll_events": scrolls,
            "task_actions": tasks, "duration_ms": t,
            "journey_prior_risk": True, "journey_visit_count": 2,
        }

    engine = DecisionEngine()
    session = segmented(14)
    verdict = engine.evaluate_session(
        session["session_id"], "general", session,
        extract_all_features(session))
    assert verdict["final_verdict"] == "UNCERTAIN"
    assert verdict["confidence"] == 55.0
    assert verdict["risk_score"] >= 35.0
    assert verdict["conflict_analysis"]["override_reason"] == \
        "journey_prior_risk_floor"

    organic = segmented(18)
    verdict = engine.evaluate_session(
        organic["session_id"], "general", organic,
        extract_all_features(organic))
    assert verdict["final_verdict"] == "HUMAN"


def test_zero_interaction_final_visit_page_view_no_self_replay(client, db_session):
    """Gate 2 run008: final /dashboard visit had 0 stored events and was
    classified TRADITIONAL_AUTOMATION by a 100% replay match to its own
    predecessor, because classification is journey-cumulative and the
    empty successor's trajectory is identical to the predecessor's.

    SDK >= 1.4.6 sends one genuine page_view navigation event per visit,
    so the presence chunk persists with >=1 stored event; page_view is
    excluded from interaction features, and same-journey prior visits
    are excluded from replay matching.
    """
    visitor, journey, first, second = _ids()
    start = int(time.time() * 1000) - 120_000
    p1 = _payload(first, visitor, journey, start)
    # Unique trajectory: the replay store is session-scoped in tests, and
    # the shared helper path would legitimately match earlier tests.
    base_x = 300 + (int(uuid.uuid4().hex[:4], 16) % 500)
    p1["mouse_events"] = [
        {"x": base_x + i * 23, "y": 200 + (i % 5) * 37,
         "t": 100 + i * 90, "type": "move"} for i in range(12)
    ]
    r1 = client.post("/api/v1/sessions", json=p1)
    assert r1.status_code == 200, r1.text

    p2 = _payload(second, visitor, journey, start + 45_000,
                  previous_visit_id=first)
    p2["final"] = False  # presence flush while tab stays open
    p2["mouse_events"] = []
    p2["scroll_events"] = []
    p2["click_events"] = []
    p2["task_actions"] = [{
        "action": "page_view", "t": 0,
        "details": {"page_path": "/dashboard"},
    }]
    p2["duration_ms"] = 2000
    p2["end_time"] = start + 47_000
    p2["active_duration_ms"] = 0
    p2["client_context"]["page_path"] = "/dashboard"
    p2["client_context"]["page_url"] = "http://localhost:8000/dashboard"
    p2["client_context"]["sdk_version"] = "sentinel-1.4.6"
    r2 = client.post("/api/v1/sessions", json=p2)
    assert r2.status_code == 200, r2.text
    body = r2.json()
    assert body["journey_visit_count"] == 2
    assert body["l4_is_replay"] is False, body
    assert body["predicted_label"] != "TRADITIONAL_AUTOMATION", body

    rec = db_session.query(SessionRecord).filter_by(session_id=second).one()
    # Exactly one stored event: the page_view navigation evidence.
    assert rec.telemetry.mouse_events == []
    assert rec.telemetry.click_events == []
    assert [a["action"] for a in rec.telemetry.task_actions] == ["page_view"]
    # page_view is not interaction signal.
    assert rec.features.all_features_json["task_action_count"] == 0
    assert rec.verdict.l4_is_replay is False
    assert rec.verdict.l4_matched_session_id is None
