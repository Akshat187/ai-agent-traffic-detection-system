"""Phase 8: dashboard/analytics aggregate correctness with seeded fixtures."""
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from packages.database.models import SessionFeedback, SessionRecord, SiteRecord

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def seeded(db_session):
    site_id = f"p8_{uuid.uuid4().hex[:10]}"
    db_session.add(SiteRecord(site_id=site_id, name="P8", allowed_origins="https://example.com", is_active=True))
    now = datetime.utcnow()
    rows = [
        # suffix, label, conf, risk, age, kwargs
        ("h1", "HUMAN", 80, 10, timedelta(minutes=10), {}),
        ("h2", "HUMAN", 60, 20, timedelta(hours=2), {}),
        ("bot", "BOT", 90, 80, timedelta(minutes=30), {}),
        ("agent", "AGENTIC_AI", 70, 50, timedelta(days=3), {}),
        ("unc", "UNCERTAIN", 40, 40, timedelta(minutes=20), {}),
        ("other", "WEIRD_LABEL", 50, 90, timedelta(minutes=5), {}),
        ("synth", "HUMAN", 99, 1, timedelta(minutes=5),
         {"is_synthetic": True, "data_source": "synthetic_demo", "label_trust": "SYNTHETIC"}),
        ("low", "HUMAN", 99, 1, timedelta(minutes=5), {"data_quality": "low_signal"}),
        ("future", "HUMAN", 99, 1, timedelta(hours=-2), {}),
    ]
    ids = {}
    for suffix, label, conf, risk, age, kw in rows:
        sid = f"{site_id}_{suffix}"
        ids[suffix] = sid
        db_session.add(SessionRecord(
            session_id=sid, site_id=site_id, predicted_label=label,
            confidence=conf, risk_score=risk, created_at=now - age,
            data_source=kw.pop("data_source", "realtime_sdk"), **kw,
        ))
    db_session.commit()
    yield site_id, ids
    db_session.query(SessionFeedback).filter(
        SessionFeedback.session_id.like(f"{site_id}%")).delete(synchronize_session=False)
    db_session.query(SessionRecord).filter_by(site_id=site_id).delete(synchronize_session=False)
    db_session.query(SiteRecord).filter_by(site_id=site_id).delete(synchronize_session=False)
    db_session.commit()


def _overview(client, admin_headers, site_id, **params):
    params.setdefault("site_id", site_id)
    r = client.get("/api/v1/stats/overview", params=params, headers=admin_headers)
    assert r.status_code == 200, r.text
    return r.json()


def test_overview_exact_aggregates_and_unknown_label(client, admin_headers, seeded):
    site_id, _ = seeded
    d = _overview(client, admin_headers, site_id)
    # Excludes synthetic, low-signal and future-dated rows.
    assert d["total_sessions"] == 6
    assert (d["human_count"], d["automation_count"], d["agentic_count"],
            d["uncertain_count"], d["other_count"]) == (2, 1, 1, 1, 1)
    pct_sum = d["human_pct"] + d["automation_pct"] + d["agentic_pct"] + d["uncertain_pct"] + d["other_pct"]
    assert abs(pct_sum - 100.0) < 0.6
    assert d["high_risk_count"] == 2  # risk >= 70: bot + other
    assert d["avg_confidence"] == 65.0
    assert d["avg_risk_score"] == 48.3
    assert d["future_dated_count"] == 1
    assert d["synthetic_session_count"] == 1
    assert d["low_signal_count"] == 1
    # Timeline reconciles with headline counts; unknown != uncertain.
    tl = d["detection_timeline"]
    assert sum(b["human"] for b in tl) == 2
    assert sum(b["automation"] for b in tl) == 1
    assert sum(b["agentic"] for b in tl) == 1
    assert sum(b["uncertain"] for b in tl) == 1
    assert sum(b["other"] for b in tl) == 1
    assert d["window_start"] and d["window_end"] and d["bucket_seconds"] > 0
    assert all(b["start"] < b["end"] for b in tl)


def test_overview_time_range_and_case_insensitive_source(client, admin_headers, seeded):
    site_id, _ = seeded
    d = _overview(client, admin_headers, site_id, range="1h")
    assert d["total_sessions"] == 4  # h1, bot, unc, other
    assert d["range"] == "1h"
    assert sum(b["human"] + b["automation"] + b["agentic"] + b["uncertain"] + b["other"]
               for b in d["detection_timeline"]) == 4
    assert _overview(client, admin_headers, site_id, source="all")["total_sessions"] == 6
    assert _overview(client, admin_headers, site_id, source="live")["total_sessions"] == 6
    r = client.get("/api/v1/stats/overview",
                   params={"site_id": site_id, "range": "bogus"}, headers=admin_headers)
    assert r.status_code == 422


def test_feedback_accuracy_normalised_synthetic_excluded_small_n(client, admin_headers, seeded, db_session):
    site_id, ids = seeded
    fb = [
        ("bot", "BOT", "TRADITIONAL_AUTOMATION", False, "REVIEWED"),   # stale is_correct
        ("unc", "UNCERTAIN", "HUMAN", False, "REVIEWED"),
        ("h1", "HUMAN", "HUMAN", True, "VERIFIED"),
        ("synth", "HUMAN", "HUMAN", True, "REVIEWED"),                  # synthetic session
        ("h2", "HUMAN", "HUMAN", True, "DISPUTED"),
        ("agent", "AGENTIC_AI", "AGENTIC_AI", True, "UNVERIFIED"),
    ]
    for suffix, pred, analyst, correct, trust in fb:
        db_session.add(SessionFeedback(session_id=ids[suffix], predicted_label=pred,
                                       analyst_label=analyst, is_correct=correct,
                                       trust_status=trust))
    db_session.commit()

    r = client.get("/api/v1/stats/feedback", params={"site_id": site_id, "include_synthetic": "false"}, headers=admin_headers)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["total_verified"] == 3
    assert d["correct_count"] == 2
    assert d["accuracy_pct"] == 66.67
    assert d["synthetic_excluded_count"] == 1
    assert d["confusion_total"] == 2
    assert d["excluded_from_confusion_count"] == 1  # UNCERTAIN prediction
    assert d["confusion_matrix"]["TRADITIONAL_AUTOMATION"]["TRADITIONAL_AUTOMATION"] == 1
    assert d["small_sample"] is True
    lo, hi = d["accuracy_ci95"]
    assert 0 <= lo < 66.67 < hi <= 100

    r2 = client.get("/api/v1/stats/feedback",
                    params={"site_id": site_id, "include_synthetic": "true"}, headers=admin_headers)
    assert r2.json()["total_verified"] == 4


def test_dashboard_has_no_fabricated_placeholder_data():
    js = (ROOT / "apps/web/public/dashboard.js").read_text()
    html = (ROOT / "apps/web/templates/dashboard.html").read_text()
    assert "data: [45, 30, 20, 5]" not in js
    assert "data: [4, 6, 8, 5, 9, 12]" not in js
    assert "points=\"2,24 14,20" not in html  # hardcoded KPI sparkline
    assert "data-range" in js and "selectedRange" in js  # pills wired
    assert "data-traffic-filter" in js
    assert 'id="chart-timeline"' in html and 'aria-label="Traffic classification over time chart"' in html
    assert "beginAtZero: true" in js
