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
            "sdk_version": "sentinel-1.4.2",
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
