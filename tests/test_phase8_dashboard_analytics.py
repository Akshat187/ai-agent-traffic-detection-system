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


def _seed_site(db_session, prefix, rows):
    """rows: (suffix, age, session_kwargs, feedback_kwargs_or_None)"""
    site_id = f"{prefix}_{uuid.uuid4().hex[:10]}"
    db_session.add(SiteRecord(site_id=site_id, name=prefix,
                              allowed_origins="https://example.com", is_active=True))
    now = datetime.utcnow()
    for suffix, age, kw, fb in rows:
        sid = f"{site_id}_{suffix}"
        kw.setdefault("predicted_label", "HUMAN")
        kw.setdefault("confidence", 80)
        kw.setdefault("risk_score", 10)
        kw.setdefault("data_source", "realtime_sdk")
        db_session.add(SessionRecord(session_id=sid, site_id=site_id,
                                     created_at=now - age, **kw))
        if fb is not None:
            fb.setdefault("predicted_label", kw["predicted_label"])
            fb.setdefault("analyst_label", "HUMAN")
            fb.setdefault("is_correct", True)
            fb.setdefault("trust_status", "VERIFIED")
            db_session.add(SessionFeedback(session_id=sid, **fb))
    db_session.commit()
    return site_id


def _cleanup(db_session, site_id):
    db_session.query(SessionFeedback).filter(
        SessionFeedback.session_id.like(f"{site_id}%")).delete(synchronize_session=False)
    db_session.query(SessionRecord).filter_by(site_id=site_id).delete(synchronize_session=False)
    db_session.query(SiteRecord).filter_by(site_id=site_id).delete(synchronize_session=False)
    db_session.commit()


def _feedback(client, admin_headers, site_id, **params):
    params.setdefault("site_id", site_id)
    r = client.get("/api/v1/stats/feedback", params=params, headers=admin_headers)
    assert r.status_code == 200, r.text
    return r.json()


def test_overview_disclosure_counts_respect_window(client, admin_headers, db_session):
    site_id = _seed_site(db_session, "p8win", [
        ("live", timedelta(minutes=10), {}, None),
        ("old_synth", timedelta(days=10),
         {"is_synthetic": True, "data_source": "synthetic_demo"}, None),
        ("recent_synth", timedelta(minutes=5), {"data_source": "Synthetic_Demo"}, None),
        ("trust_synth", timedelta(minutes=6),
         {"label_trust": "SYNTHETIC"}, None),
        ("old_low", timedelta(days=10), {"data_quality": "low_signal"}, None),
        ("recent_low", timedelta(minutes=5), {"data_quality": "low_signal"}, None),
        ("future_synth", timedelta(hours=-2),
         {"is_synthetic": True, "data_source": "synthetic_demo"}, None),
        ("future_low", timedelta(hours=-2), {"data_quality": "low_signal"}, None),
    ])
    try:
        d = _overview(client, admin_headers, site_id, range="24h")
        # Case-variant synthetic source and SYNTHETIC label_trust are not live.
        assert d["total_sessions"] == 1
        # Only in-window synthetic rows: recent_synth + trust_synth.
        assert d["synthetic_session_count"] == 2
        assert d["low_signal_count"] == 1

        d_all = _overview(client, admin_headers, site_id, range="all")
        assert d_all["total_sessions"] == 1
        assert d_all["synthetic_session_count"] == 3  # + old, future excluded
        assert d_all["low_signal_count"] == 2

        d_demo = _overview(client, admin_headers, site_id, range="24h", source="DEMO")
        assert d_demo["total_sessions"] == 2
        assert d_demo["synthetic_session_count"] == 2
        assert d_demo["synthetic_excluded"] is False

        d_live = _overview(client, admin_headers, site_id, range="24h", source="LIVE")
        assert d_live["total_sessions"] == 1
        assert d_live["synthetic_session_count"] == 2
    finally:
        _cleanup(db_session, site_id)


def test_feedback_synthetic_trust_case_variants_and_trusted_real(
        client, admin_headers, db_session):
    site_id = _seed_site(db_session, "p8fb", [
        ("clean", timedelta(minutes=10), {}, {"trust_status": "VERIFIED"}),
        ("fb_synth_trust", timedelta(minutes=10), {"label_trust": "VERIFIED"},
         {"trust_status": "SYNTHETIC"}),
        ("case_source", timedelta(minutes=10), {"data_source": "Synthetic_Demo"},
         {"trust_status": "REVIEWED"}),
        ("sess_trust", timedelta(minutes=10), {"label_trust": "synthetic"},
         {"trust_status": "REVIEWED"}),
        ("flag_synth", timedelta(minutes=10),
         {"is_synthetic": True, "data_source": "synthetic_demo"},
         {"trust_status": "REVIEWED"}),
        ("lower_trust", timedelta(minutes=10), {}, {"trust_status": "synthetic"}),
        ("unscorable", timedelta(minutes=10), {},
         {"analyst_label": "UNCERTAIN", "is_correct": False, "trust_status": "REVIEWED"}),
    ])
    try:
        d = _feedback(client, admin_headers, site_id, include_synthetic="false")
        assert d["total_verified"] == 2  # clean + unscorable only
        assert d["scorable_count"] == 1
        assert d["unscorable_count"] == 1
        assert d["correct_count"] == 1
        assert d["accuracy_pct"] == 100.0
        assert d["synthetic_excluded_count"] == 5
        assert d["synthetic_included_count"] == 0
        # VERIFIED/REVIEWED on non-synthetic sessions only (main semantics,
        # minus synthetic sessions): clean + unscorable.
        assert d["trusted_real_verified"] == 2

        # Default remains include-synthetic for API compatibility, disclosed.
        d_def = _feedback(client, admin_headers, site_id)
        assert d_def["include_synthetic"] is True
        assert d_def["total_verified"] == 7
        assert d_def["synthetic_included_count"] == 5
        assert d_def["trusted_real_verified"] == 2
        assert d_def["scorable_count"] == 6
    finally:
        _cleanup(db_session, site_id)


def test_feedback_range_and_source_scope(client, admin_headers, db_session):
    site_id = _seed_site(db_session, "p8scope", [
        ("recent", timedelta(minutes=10), {}, {}),
        ("old", timedelta(days=10), {},
         {"analyst_label": "TRADITIONAL_AUTOMATION", "is_correct": False}),
        ("chrome", timedelta(minutes=10), {"data_source": "chrome_extension"}, {}),
        ("demo", timedelta(minutes=10),
         {"is_synthetic": True, "data_source": "synthetic_demo"},
         {"trust_status": "SYNTHETIC"}),
    ])
    try:
        d = _feedback(client, admin_headers, site_id, range="24h",
                      include_synthetic="false")
        assert d["range"] == "24h"
        assert d["total_verified"] == 2  # recent + chrome; old out of window
        assert d["accuracy_pct"] == 100.0

        d_all = _feedback(client, admin_headers, site_id, range="all",
                          include_synthetic="false")
        assert d_all["total_verified"] == 3
        assert d_all["accuracy_pct"] == 66.67

        d_src = _feedback(client, admin_headers, site_id, range="24h",
                          source="realtime_sdk", include_synthetic="false")
        assert d_src["source"] == "realtime_sdk"
        assert d_src["total_verified"] == 1

        # Explicit DEMO view shows synthetic accuracy, disclosed as included.
        d_demo = _feedback(client, admin_headers, site_id, range="24h",
                           source="DEMO", include_synthetic="false")
        assert d_demo["total_verified"] == 1
        assert d_demo["synthetic_included_count"] == 1
        assert d_demo["include_synthetic"] is True
        assert d_demo["trusted_real_verified"] == 0

        d_live = _feedback(client, admin_headers, site_id, range="24h",
                           source="LIVE", include_synthetic="false")
        assert d_live["total_verified"] == 2

        r = client.get("/api/v1/stats/feedback",
                       params={"site_id": site_id, "range": "bogus"},
                       headers=admin_headers)
        assert r.status_code == 422
    finally:
        _cleanup(db_session, site_id)


def test_dashboard_other_slice_prop_bar_and_feedback_race_guard():
    js = (ROOT / "apps/web/public/dashboard.js").read_text()
    html = (ROOT / "apps/web/templates/dashboard.html").read_text()
    # Donut includes Other so slices sum to the centre total.
    assert '"Other"' in js
    assert "data.other_count" in js
    # Prop-bar / share % must not fold Other into Uncertain.
    assert "(data.uncertain_pct || 0) + (data.other_pct || 0)" not in js
    assert 'id="prop-bar-other"' in html
    assert 'id="dist-other-val"' in html
    assert ">Other<" in html
    # Feedback KPI is range/source scoped, labelled, and race-guarded.
    assert "feedbackFetchToken" in js
    assert "invalidateFeedbackStats" in js
    assert 'params.set("range", capturedRange)' in js
    assert 'params.set("source", capturedSource)' in js
    assert "feedbackScopeLabel" in js
    assert "unavailable" in js
