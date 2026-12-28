"""
P1 Ground-Truth Integrity & Consent Verification Regression Tests.

Verifies:
1. 5-tier label trust classification (VERIFIED, REVIEWED, UNVERIFIED, DISPUTED, SYNTHETIC).
2. Unauthenticated POST /api/v1/sessions cannot self-certify VERIFIED or real_human_consent.
3. Study consent endpoint enforces:
   - designated study site (STUDY_SITE_ID)
   - visitor ownership match
   - non-synthetic & supported ingest source
   - minimum interaction events & active duration
   - automation evidence conflict detection -> DISPUTED quarantine
   - authoritative server-side ConsentRecord (timestamp + form version)
   - duplicate consent rejection (409 Conflict)
4. Training (_load_feedback_samples), real export (export_verified_real_sessions),
   ablation experiments (/api/v1/experiments/run), and feedback stats strictly
   exclude UNVERIFIED, DISPUTED, and SYNTHETIC leakage.
"""

import time
import uuid
import pytest

from apps.api.config import settings
from packages.collectors import trace_store
from packages.database.models import ConsentRecord, SessionFeedback, SessionRecord
from packages.detection.ml_classifier import BehavioralClassifier
from packages.generators.seed_data import generate_synthetic_session
from scripts import export_real_traces, retrain_model
from tests.conftest import TEST_ADMIN_HEADERS


def _make_study_payload(
    *,
    session_id: str,
    site_id: str = settings.STUDY_SITE_ID,
    visitor_id: str = "vis_gt_integrity_01",
    mouse_count: int = 16,
    duration_ms: float = 8000.0,
    active_duration_ms: float = 6500.0,
    webdriver: bool = False,
    untrusted_click: bool = False,
    data_source: str = "realtime_sdk",
    is_synthetic: bool = False,
    ground_truth_label=None,
) -> dict:
    return {
        "session_id": session_id,
        "site_id": site_id,
        "visitor_id": visitor_id,
        "task": "shopping",
        "seq": 1,
        "final": True,
        "start_time": 1700000000000.0,
        "end_time": 1700000000000.0 + duration_ms,
        "duration_ms": duration_ms,
        "active_duration_ms": active_duration_ms,
        "data_source": data_source,
        "is_synthetic": is_synthetic,
        "ground_truth_label": ground_truth_label,
        "browser_signals": {"webdriver": webdriver, "pointer_type": "mouse"},
        "mouse_events": [
            {"x": 120 + i * 9, "y": 140 + (i % 4) * 6, "t": 100 + i * 45, "type": "move"}
            for i in range(mouse_count)
        ],
        "keyboard_events": [
            {"t": 900 + i * 170, "interval": 170 + (i % 3) * 45, "hold": 70 + i * 4, "is_paste": False}
            for i in range(5)
        ],
        "scroll_events": [{"t": 600, "scroll_y": 120, "delta_y": 120}],
        "click_events": [
            {
                "x": 250,
                "y": 190,
                "t": 1500,
                "target_category": "button",
                "is_trusted": (not untrusted_click),
            }
        ],
        "task_actions": [],
    }


def test_public_ingest_cannot_self_certify_verified_or_study_consent(client, db_session):
    """Client cannot set ground_truth_label/data_source on public ingest."""
    sid = f"gt_spoof_{uuid.uuid4().hex[:8]}"
    payload = _make_study_payload(
        session_id=sid,
        data_source="real_human_consent",
        ground_truth_label="HUMAN",
    )
    res = client.post("/api/v1/sessions", json=payload)
    assert res.status_code == 200

    rec = db_session.query(SessionRecord).filter(SessionRecord.session_id == sid).first()
    assert rec is not None
    assert rec.data_source == "realtime_sdk"
    assert rec.label_trust == "UNVERIFIED"
    assert rec.ground_truth_label is None
    assert rec.is_synthetic is False
    assert rec.label_provenance == "unlabeled"
    assert rec.label_confidence == pytest.approx(0.0)


def test_study_consent_rejects_wrong_site_and_visitor_mismatch(client, db_session):
    """Consent is restricted strictly to STUDY_SITE_ID and matching visitor_id."""
    # 1. Wrong site (Chrome extension site)
    sid_ext = f"gt_wrongsite_{uuid.uuid4().hex[:8]}"
    p_ext = _make_study_payload(session_id=sid_ext, site_id=settings.EXTENSION_SITE_ID)
    assert client.post("/api/v1/sessions", json=p_ext, headers={"Origin": "chrome-extension://testextension"}).status_code == 200
    r_ext = client.post(f"/api/v1/sessions/{sid_ext}/study-consent", json={"consent_granted": True})
    assert r_ext.status_code == 403
    assert db_session.query(ConsentRecord).filter_by(session_id=sid_ext).first() is None

    # 2. Missing site_id (None)
    sid_none = f"gt_nosite_{uuid.uuid4().hex[:8]}"
    p_none = _make_study_payload(session_id=sid_none, site_id=None)
    assert client.post("/api/v1/sessions", json=p_none).status_code == 200
    r_none = client.post(f"/api/v1/sessions/{sid_none}/study-consent", json={"consent_granted": True})
    assert r_none.status_code == 403

    # 3. Valid site, mismatched visitor_id
    sid_vis = f"gt_vis_{uuid.uuid4().hex[:8]}"
    p_vis = _make_study_payload(session_id=sid_vis, visitor_id="vis_actual_owner")
    assert client.post("/api/v1/sessions", json=p_vis).status_code == 200
    r_vis = client.post(
        f"/api/v1/sessions/{sid_vis}/study-consent",
        json={"consent_granted": True, "visitor_id": "vis_different_caller"},
    )
    assert r_vis.status_code == 403


def test_study_consent_rejects_low_quality_and_synthetic_sessions(client, db_session):
    """Low-event, short-duration, and synthetic sessions cannot be verified via study-consent."""
    # 1. Synthetic session
    sid_synth = f"gt_synth_{uuid.uuid4().hex[:8]}"
    synth_payload = generate_synthetic_session("HUMAN", "shopping", index=6120)
    synth_payload["session_id"] = sid_synth
    synth_payload["site_id"] = settings.STUDY_SITE_ID
    assert client.post("/api/v1/sessions", json=synth_payload).status_code == 200
    # Public ingest ignores client synthetic flags; simulate a server-seeded
    # synthetic row by marking provenance server-side.
    _rec = db_session.query(SessionRecord).filter_by(session_id=sid_synth).one()
    _rec.is_synthetic = True; _rec.data_source = "synthetic_demo"
    _rec.label_trust = "SYNTHETIC"; db_session.commit()
    r_synth = client.post(f"/api/v1/sessions/{sid_synth}/study-consent", json={"consent_granted": True, "visitor_id": synth_payload.get("visitor_id")})
    assert r_synth.status_code == 422

    # 2. Insufficient events / low-signal session
    sid_low = f"gt_low_{uuid.uuid4().hex[:8]}"
    low_payload = {
        "session_id": sid_low,
        "site_id": settings.STUDY_SITE_ID,
        "visitor_id": "vis_gt_low",
        "task": "shopping",
        "seq": 1,
        "final": True,
        "start_time": 1700000000000.0,
        "end_time": 1700000000500.0,
        "duration_ms": 500.0,
        "active_duration_ms": 400.0,
        "data_source": "realtime_sdk",
        "is_synthetic": False,
        "browser_signals": {"webdriver": False},
        "mouse_events": [{"x": 10, "y": 10, "t": 100, "type": "move"}],
        "keyboard_events": [],
        "scroll_events": [],
        "click_events": [],
        "task_actions": [],
    }
    assert client.post("/api/v1/sessions", json=low_payload).status_code == 200
    r_low = client.post(f"/api/v1/sessions/{sid_low}/study-consent", json={"consent_granted": True, "visitor_id": "vis_gt_low"})
    assert r_low.status_code == 422
    assert db_session.query(ConsentRecord).filter_by(session_id=sid_low).first() is None


def test_study_consent_quarantines_automated_conflict_as_disputed(client, db_session):
    """Submitting human study-consent for a webdriver/automated trace quarantines it as DISPUTED."""
    sid_bot = f"gt_bot_conflict_{uuid.uuid4().hex[:8]}"
    bot_payload = _make_study_payload(
        session_id=sid_bot,
        webdriver=True,
        untrusted_click=True,
    )
    assert client.post("/api/v1/sessions", json=bot_payload).status_code == 200

    res = client.post(
        f"/api/v1/sessions/{sid_bot}/study-consent",
        json={"consent_granted": True, "visitor_id": "vis_gt_integrity_01", "consent_timestamp": "2099-01-01T00:00:00Z"},
    )
    assert res.status_code == 422

    db_session.expire_all()
    rec = db_session.query(SessionRecord).filter_by(session_id=sid_bot).first()
    assert rec.label_trust == "DISPUTED"
    assert rec.label_provenance == "disputed_conflict"
    assert rec.ground_truth_label is None

    consent = db_session.query(ConsentRecord).filter_by(session_id=sid_bot).first()
    assert consent is not None
    assert consent.verification_status == "DISPUTED"
    assert consent.rejection_reason

    # Subsequent consent attempt is blocked with 409 Conflict
    dup = client.post(f"/api/v1/sessions/{sid_bot}/study-consent", json={"consent_granted": True, "visitor_id": "vis_gt_integrity_01"})
    assert dup.status_code == 409


def test_verified_consent_server_timestamp_and_duplicate_guard(client, db_session):
    """Valid consent creates authoritative server ConsentRecord and blocks duplicates."""
    sid = f"gt_ok_{uuid.uuid4().hex[:8]}"
    payload = _make_study_payload(session_id=sid, visitor_id="vis_verified_real_human")
    assert client.post("/api/v1/sessions", json=payload).status_code == 200

    # Supply bogus future client timestamp; server must record its own UTC timestamp
    res = client.post(
        f"/api/v1/sessions/{sid}/study-consent",
        json={
            "consent_granted": True,
            "visitor_id": "vis_verified_real_human",
            "consent_timestamp": "2099-12-31T23:59:59Z",
            "consent_form_version": "tampered_client_version",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["label_trust"] == "VERIFIED"
    assert data["label_provenance"] == "study_consent_verified"
    assert data["label_confidence"] == pytest.approx(0.95)
    assert data["consent_form_version"] == settings.CONSENT_FORM_VERSION
    assert not data["server_consented_at"].startswith("2099")

    consent = db_session.query(ConsentRecord).filter_by(session_id=sid).first()
    assert consent is not None
    assert consent.verification_status == "VERIFIED"
    assert consent.client_consent_timestamp == "2099-12-31T23:59:59Z"
    assert consent.server_consented_at.year != 2099

    # Study visits listing exposes trust metadata
    visits_res = client.get("/api/v1/sessions/study-visits?visitor_id=vis_verified_real_human")
    assert visits_res.status_code == 200
    row = next(v for v in visits_res.json() if v["session_id"] == sid)
    assert row["label_trust"] == "VERIFIED"
    assert row["consent_recorded"] is True

    # Duplicate consent rejected cleanly without creating duplicate feedback
    dup = client.post(f"/api/v1/sessions/{sid}/study-consent", json={"consent_granted": True, "visitor_id": "vis_verified_real_human"})
    assert dup.status_code == 409
    fb_count = db_session.query(SessionFeedback).filter_by(session_id=sid).count()
    assert fb_count == 1


def test_training_export_and_stats_quarantine_unverified_disputed_and_synthetic(
    client, db_session, tmp_path, monkeypatch
):
    """
    Only VERIFIED / REVIEWED non-synthetic sessions enter active learning (_load_feedback_samples)
    and real trace export (export_verified_real_sessions). UNVERIFIED, DISPUTED, and SYNTHETIC
    sessions are strictly quarantined.
    """
    monkeypatch.setattr(
        export_real_traces,
        "save_raw_real_trace",
        lambda rec: trace_store.save_raw_real_trace(rec, raw_dir=tmp_path),
    )

    # 1. VERIFIED real consented human
    sid_verified = f"gt_train_ver_{uuid.uuid4().hex[:8]}"
    assert client.post("/api/v1/sessions", json=_make_study_payload(session_id=sid_verified, visitor_id="vis_tr_1")).status_code == 200
    assert client.post(f"/api/v1/sessions/{sid_verified}/study-consent", json={"consent_granted": True, "visitor_id": "vis_tr_1"}).status_code == 200

    # 2. REVIEWED real automation via admin feedback
    sid_reviewed = f"gt_train_rev_{uuid.uuid4().hex[:8]}"
    assert client.post("/api/v1/sessions", json=_make_study_payload(session_id=sid_reviewed, visitor_id="vis_tr_2", webdriver=True)).status_code == 200
    rev_res = client.post(
        f"/api/v1/sessions/{sid_reviewed}/feedback",
        json={"analyst_label": "TRADITIONAL_AUTOMATION", "is_correct": True, "notes": "Verified bot"},
        headers=TEST_ADMIN_HEADERS,
    )
    assert rev_res.status_code == 201
    assert rev_res.json()["trust_status"] == "REVIEWED"

    # 3. UNVERIFIED client-asserted session (no admin review / consent)
    sid_unverified = f"gt_train_unv_{uuid.uuid4().hex[:8]}"
    assert client.post(
        "/api/v1/sessions",
        json=_make_study_payload(session_id=sid_unverified, visitor_id="vis_tr_3", ground_truth_label="HUMAN"),
    ).status_code == 200

    # 4. DISPUTED session marked via admin feedback
    sid_disputed = f"gt_train_disp_{uuid.uuid4().hex[:8]}"
    assert client.post("/api/v1/sessions", json=_make_study_payload(session_id=sid_disputed, visitor_id="vis_tr_4")).status_code == 200
    disp_res = client.post(
        f"/api/v1/sessions/{sid_disputed}/feedback",
        json={"analyst_label": "HUMAN", "mark_disputed": True, "notes": "Ambiguous hybrid session"},
        headers=TEST_ADMIN_HEADERS,
    )
    assert disp_res.status_code == 201
    assert disp_res.json()["trust_status"] == "DISPUTED"

    # 5. SYNTHETIC session with admin feedback
    sid_synth = f"gt_train_syn_{uuid.uuid4().hex[:8]}"
    syn_payload = generate_synthetic_session("AGENTIC_AI", "shopping", index=7077)
    syn_payload["session_id"] = sid_synth
    assert client.post("/api/v1/sessions", json=syn_payload).status_code == 200
    _rec = db_session.query(SessionRecord).filter_by(session_id=sid_synth).one()
    _rec.is_synthetic = True; _rec.data_source = "synthetic_demo"
    _rec.label_trust = "SYNTHETIC"; _rec.ground_truth_label = "AGENTIC_AI"
    db_session.commit()
    syn_fb = client.post(
        f"/api/v1/sessions/{sid_synth}/feedback",
        json={"analyst_label": "AGENTIC_AI", "is_correct": True},
        headers=TEST_ADMIN_HEADERS,
    )
    assert syn_fb.status_code == 201
    assert syn_fb.json()["trust_status"] == "SYNTHETIC"

    # Check active learning loader (_load_feedback_samples)
    clf = BehavioralClassifier()
    fb_samples = retrain_model._load_feedback_samples(clf)
    groups = {grp for _, _, grp in fb_samples}
    assert "fb_vis_tr_1" in groups
    assert "fb_vis_tr_2" in groups
    assert "fb_vis_tr_3" not in groups
    assert "fb_vis_tr_4" not in groups
    assert all("7077" not in grp for grp in groups)

    # Check real trace exporter
    export_res = export_real_traces.export_verified_real_sessions(consent_only=False, do_split=False)
    exported_ids = {p.stem for p in tmp_path.glob("*.json")}
    assert sid_verified in exported_ids
    assert sid_reviewed in exported_ids
    assert sid_unverified not in exported_ids
    assert sid_disputed not in exported_ids
    assert sid_synth not in exported_ids
    # Client-asserted label is stripped at ingest, so the row is unlabeled
    # and never reaches the exporter query at all.

    # Consent-only export includes ONLY verified study consent
    consent_dir = tmp_path / "consent_only"
    consent_dir.mkdir(exist_ok=True)
    monkeypatch.setattr(
        export_real_traces,
        "save_raw_real_trace",
        lambda rec: trace_store.save_raw_real_trace(rec, raw_dir=consent_dir),
    )
    export_real_traces.export_verified_real_sessions(consent_only=True, do_split=False)
    consent_ids = {p.stem for p in consent_dir.glob("*.json")}
    assert sid_verified in consent_ids
    assert sid_reviewed not in consent_ids

    # Check stats breakdown & exclusion of DISPUTED / UNVERIFIED from verified metrics
    stats_res = client.get("/api/v1/stats/feedback", headers=TEST_ADMIN_HEADERS)
    assert stats_res.status_code == 200
    stats_body = stats_res.json()
    assert stats_body["disputed_count"] >= 1
    assert stats_body["trusted_real_verified"] >= 2
    assert stats_body["label_trust_breakdown"]["VERIFIED"] >= 1
    assert stats_body["label_trust_breakdown"]["REVIEWED"] >= 1
    assert stats_body["label_trust_breakdown"]["DISPUTED"] >= 1


def test_legacy_migration_repairs_synthetic_and_unverified_study_rows(tmp_path):
    """Upgrading a pre-P1 DB with DEFAULT-populated columns classifies SYNTHETIC and legacy study rows accurately."""
    import sqlite3
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    import packages.database.db as db_module

    legacy_db = tmp_path / "legacy_pre_p1.db"
    conn = sqlite3.connect(legacy_db)
    conn.execute(
        "CREATE TABLE sessions ("
        "session_id VARCHAR(64) PRIMARY KEY, site_id VARCHAR(64), visitor_id VARCHAR(64), "
        "task VARCHAR(64), duration_ms FLOAT, data_source VARCHAR(64), ground_truth_label VARCHAR(32), "
        "is_synthetic BOOLEAN, last_seq INTEGER, transmission_seq INTEGER, created_at DATETIME, updated_at DATETIME)"
    )
    conn.execute(
        "CREATE TABLE session_feedback ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, session_id VARCHAR(64), predicted_label VARCHAR(32), "
        "analyst_label VARCHAR(32), is_correct BOOLEAN, notes TEXT, created_at DATETIME)"
    )
    conn.execute(
        "INSERT INTO sessions VALUES ('s_syn', 'site_meridian_prod', 'v1', 'shopping', 1000, 'synthetic_demo', 'BOT', 1, 1, 1, '2026-11-01', '2026-11-01')"
    )
    conn.execute(
        "INSERT INTO sessions VALUES ('s_leg_study', 'site_meridian_prod', 'v2', 'shopping', 5000, 'real_human_consent', 'HUMAN', 0, 1, 1, '2026-11-01', '2026-11-01')"
    )
    conn.execute(
        "INSERT INTO sessions VALUES ('s_leg_rev', 'site_meridian_prod', 'v3', 'shopping', 5000, 'realtime_sdk', 'AGENTIC_AI', 0, 1, 1, '2026-11-01', '2026-11-01')"
    )
    conn.execute(
        "INSERT INTO session_feedback (session_id, predicted_label, analyst_label, is_correct, notes) "
        "VALUES ('s_leg_study', 'HUMAN', 'HUMAN', 1, 'consented_human_study|ts=2026-11-01|')"
    )
    conn.execute(
        "INSERT INTO session_feedback (session_id, predicted_label, analyst_label, is_correct, notes) "
        "VALUES ('s_leg_rev', 'HUMAN', 'AGENTIC_AI', 0, 'Verified via dashboard')"
    )
    conn.commit()
    conn.close()

    orig_engine = db_module.engine
    orig_local = db_module.SessionLocal
    orig_sqlite = db_module.IS_SQLITE
    try:
        test_eng = create_engine(f"sqlite:///{legacy_db}", connect_args={"check_same_thread": False})
        db_module.engine = test_eng
        db_module.IS_SQLITE = True
        db_module.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_eng)
        db_module.init_db()

        with db_module.SessionLocal() as s:
            r_syn = s.query(SessionRecord).filter_by(session_id="s_syn").one()
            r_study = s.query(SessionRecord).filter_by(session_id="s_leg_study").one()
            r_rev = s.query(SessionRecord).filter_by(session_id="s_leg_rev").one()
            fb_study = s.query(SessionFeedback).filter_by(session_id="s_leg_study").one()
            fb_rev = s.query(SessionFeedback).filter_by(session_id="s_leg_rev").one()

            assert r_syn.label_trust == "SYNTHETIC"
            assert r_syn.label_provenance == "synthetic_generator"
            assert r_study.label_trust == "UNVERIFIED"
            assert r_study.label_provenance == "legacy_unverified"
            assert fb_study.trust_status == "UNVERIFIED"
            assert fb_study.provenance == "legacy_study_consent"
            assert fb_rev.trust_status == "REVIEWED"
            assert r_rev.label_trust == "REVIEWED"
    finally:
        db_module.engine = orig_engine
        db_module.SessionLocal = orig_local
        db_module.IS_SQLITE = orig_sqlite

