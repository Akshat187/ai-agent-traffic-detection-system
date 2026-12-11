"""Phase 7 explainability and analyst-tools regression tests."""

import uuid
from types import SimpleNamespace

from packages.core.features import extract_all_features
from packages.database.models import DetectionVerdict, SessionRecord
from packages.database.schemas import SessionFeedbackRequest
from packages.detection.engine import DecisionEngine
from packages.detection.explainability import FLAG_CATALOGUE, describe_flags
from packages.detection.rules import RuleEngine
from packages.generators.seed_data import generate_synthetic_session
from tests.conftest import TEST_ADMIN_HEADERS


def _sid(prefix):
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def test_flag_catalogue_covers_rule_outputs_and_detailed_points():
    detailed = RuleEngine().evaluate_detailed(
        {
            "webdriver_flag": 1.0,
            "straightness_ratio": 0.99,
            "path_length": 300,
            "click_count": 2,
            "mouse_event_count": 0,
            "key_event_count": 10,
            "key_latency_cv": 0.05,
            "key_mean_hold_time": 10,
            "untrusted_event_ratio": 0.9,
            "programmatic_input_ratio": 0.9,
            "duration_ms": 100,
            "total_event_count": 10,
            "first_action_delay_ms": 10,
        }
    )
    assert detailed["score"] == 100.0
    assert detailed["raw_score"] > detailed["score"]  # clamp is explicit
    assert detailed["clamp_adjustment"] < 0
    assert sum(c["points"] for c in detailed["contributions"]) == detailed["raw_score"]
    for code in detailed["flags"] + detailed["mitigations"]:
        assert code in FLAG_CATALOGUE
    described = describe_flags(detailed["flags"])
    assert all(item["title"] and item["description"] for item in described)
    assert describe_flags(["UNKNOWN_FUTURE_FLAG"])[0]["known"] is False


def test_engine_explanation_reconciles_risk_and_is_reproducible():
    engine = DecisionEngine()
    session = generate_synthetic_session(
        label="TRADITIONAL_AUTOMATION", task="shopping", subtype="deterministic", seed=42
    )
    features = extract_all_features(session)
    first = engine.evaluate_session(session["session_id"], "shopping", session, features, register_replay=False)
    second = engine.evaluate_session(session["session_id"], "shopping", session, features, register_replay=False)
    explanation = first["explanation"]
    assert explanation == second["explanation"]
    assert explanation["completeness"] == "complete"
    risk = explanation["risk_decomposition"]
    component_total = sum(c["points"] for c in risk["components"])
    assert abs(component_total + risk["adjustment_points"] - first["risk_score"]) < 0.11
    assert explanation["confidence_decomposition"]["final_confidence"] == first["confidence"]
    assert explanation["model_provenance"]["model_version"] == first["model_version"]
    assert explanation["model_provenance"]["feature_schema_version"]
    assert explanation["ml_explanation"]["method"]
    assert "not causal" in explanation["ml_explanation"]["caveat"]
    assert any("synthetic" in caveat.lower() for caveat in explanation["caveats"])


def test_low_signal_explanation_names_uncertainty_reason():
    engine = DecisionEngine(skip_bootstrap=True)
    verdict = engine.evaluate_session(
        "low_signal_phase7", "general", {"mouse_events": []}, {}, register_replay=False
    )
    assert verdict["final_verdict"] == "UNCERTAIN"
    assert verdict["explanation"]["uncertainty_reason"] == "low_signal_gate"
    assert verdict["explanation"]["risk_decomposition"]["final_risk_score"] == 0.0


def _insert_session(db, *, site_id=None, label="UNCERTAIN", risk=90.0, confidence=45.0,
                    trust="UNVERIFIED", title="Phase7 title", synthetic=False):
    sid = _sid("phase7")
    rec = SessionRecord(
        session_id=sid,
        site_id=site_id,
        visitor_id=_sid("visitor"),
        task="shopping",
        start_time=1_700_000_000_000,
        duration_ms=5000,
        data_source="synthetic_demo" if synthetic else "realtime_sdk",
        is_synthetic=synthetic,
        predicted_label=label,
        confidence=confidence,
        risk_score=risk,
        label_trust=trust,
        label_provenance="unlabeled" if trust == "UNVERIFIED" else "analyst_review",
        page_title=title,
        page_path="/phase7",
        data_quality="standard",
    )
    db.add(rec)
    db.add(DetectionVerdict(
        session_id=sid,
        l1_rule_score=80,
        l1_flags=["UNTRUSTED_SYNTHETIC_EVENTS"],
        l2_ml_pred="TRADITIONAL_AUTOMATION",
        l2_ml_confidence=70,
        l2_ml_probabilities={"HUMAN": 0.1, "TRADITIONAL_AUTOMATION": 0.7, "AGENTIC_AI": 0.2},
        final_verdict=label,
        confidence=confidence,
        risk_score=risk,
        contributing_signals=["legacy signal"],
        counter_signals=[],
        human_explanation="Legacy explanation.",
    ))
    db.commit()
    return sid


def test_analyst_search_sort_review_queue_and_export(client, db_session):
    sid = _insert_session(db_session, title="=formula-phase7-needle")
    _insert_session(db_session, label="HUMAN", risk=5, confidence=95, trust="REVIEWED")

    found = client.get(
        "/api/v1/sessions?q=formula-phase7-needle&sort=risk_desc&min_risk=80",
        headers=TEST_ADMIN_HEADERS,
    )
    assert found.status_code == 200, found.text
    assert [row["session_id"] for row in found.json()] == [sid]

    queue = client.get("/api/v1/sessions/review-queue?limit=100", headers=TEST_ADMIN_HEADERS)
    assert queue.status_code == 200, queue.text
    queued = {row["session"]["session_id"]: row for row in queue.json()["items"]}
    assert sid in queued
    assert queued[sid]["reasons"]

    exported = client.get(
        "/api/v1/sessions/export?format=json&q=formula-phase7-needle",
        headers=TEST_ADMIN_HEADERS,
    )
    assert exported.status_code == 200, exported.text
    assert exported.json()["count"] == 1
    assert exported.json()["sessions"][0]["explanation_completeness"] == "legacy_partial"

    csv_res = client.get(
        "/api/v1/sessions/export?format=csv&q=formula-phase7-needle",
        headers=TEST_ADMIN_HEADERS,
    )
    assert csv_res.status_code == 200, csv_res.text
    assert "'=formula-phase7-needle" in csv_res.text  # spreadsheet formula neutralised


def test_legacy_detail_explanation_is_explicitly_partial(client, db_session):
    sid = _insert_session(db_session, synthetic=True)
    detail = client.get(f"/api/v1/sessions/{sid}", headers=TEST_ADMIN_HEADERS)
    assert detail.status_code == 200, detail.text
    explanation = detail.json()["verdict"]["explanation"]
    assert explanation["completeness"] == "legacy_partial"
    assert "rule_mitigations" in explanation["missing_fields"]
    assert explanation["flags"][0]["code"] == "UNTRUSTED_SYNTHETIC_EVENTS"
    assert any("synthetic" in caveat.lower() for caveat in explanation["caveats"])


def test_feedback_history_and_analyst_cannot_forge_verified_provenance(client, db_session):
    from apps.api.auth import AdminPrincipal
    from apps.api.routes.sessions import submit_session_feedback

    sid = _insert_session(db_session, label="HUMAN", risk=10, confidence=80)
    analyst = AdminPrincipal(
        username="phase7-analyst",
        auth_method="cookie",
        role="analyst",
        permissions=frozenset({"sessions.feedback", "sessions.read"}),
        all_sites_access=True,
    )
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="127.0.0.1"))
    result = submit_session_feedback(
        sid,
        SessionFeedbackRequest(
            analyst_label="TRADITIONAL_AUTOMATION",
            is_correct=False,
            notes="certain_runner_label|source=forged|subtype=test",
        ),
        request,
        admin=analyst,
        db=db_session,
    )
    assert result.trust_status == "REVIEWED"
    assert result.provenance == "analyst_review"
    assert result.label_confidence == 0.9

    history = client.get(f"/api/v1/sessions/{sid}/feedback", headers=TEST_ADMIN_HEADERS)
    assert history.status_code == 200, history.text
    assert history.json()["history_total"] >= 1
    assert history.json()["history"][0]["reviewer"] == "phase7-analyst"
