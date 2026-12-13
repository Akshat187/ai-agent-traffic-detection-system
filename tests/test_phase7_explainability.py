"""Phase 7 explainability and analyst-tools regression tests."""

import uuid
from types import SimpleNamespace

from packages.core.features import extract_all_features
from packages.database.models import (
    AdminAuditLog,
    DetectionVerdict,
    SessionFeedback,
    SessionRecord,
    VerdictHistory,
)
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
    assert "uncertainty_reason" in explanation["missing_fields"]
    assert explanation["flags"][0]["code"] == "UNTRUSTED_SYNTHETIC_EVENTS"
    assert any("synthetic" in caveat.lower() for caveat in explanation["caveats"])
    # Nested unknowns agree with the top level: None, never reconstructed
    # as empty lists, and current versions are not fabricated for legacy.
    assert explanation["mitigations"] is None
    nested_rule = explanation["layer_evidence"]["rule_evidence"]
    assert nested_rule["mitigations"] is None
    assert nested_rule["contributions"] is None
    assert explanation["layer_evidence"]["anomaly_evidence"]["reasons"] is None
    assert explanation["layer_evidence"]["ml_probability"]["prediction_source"] is None
    assert explanation["layer_evidence"]["ml_probability"]["heuristic_fallback"] is None
    assert explanation["conflict_analysis"]["override_reason"] is None
    assert explanation["conflict_analysis"]["override_reason_known"] is False
    assert explanation["model_provenance"]["feature_schema_version"] is None
    verdict = detail.json()["verdict"]
    assert verdict["layer_evidence"]["rule_evidence"]["mitigations"] is None
    assert verdict["layer_evidence"]["anomaly_evidence"]["reasons"] is None
    assert verdict["rule_mitigations"] is None
    assert verdict["anomaly_reasons"] is None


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


class _BrokenSklearnModel:
    classes_ = ["HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"]

    def predict_proba(self, X):
        raise RuntimeError("broken model artifact")


def test_stale_feature_importance_cannot_crash_evaluation():
    engine = DecisionEngine()
    session = generate_synthetic_session(
        label="TRADITIONAL_AUTOMATION", task="shopping", subtype="deterministic", seed=42
    )
    features = extract_all_features(session)
    valid_feature = engine.ml.feature_names[0]
    engine.ml.metrics["feature_importance"] = [
        {"feature": "STALE_REMOVED_FEATURE", "importance": 0.9},
        {"feature": valid_feature, "importance": 0.5},
        {"feature": "ALSO_GONE", "importance": "not-a-number"},
    ]
    verdict = engine.evaluate_session(
        session["session_id"], "shopping", session, features, register_replay=False
    )
    ml_explanation = verdict["explanation"]["ml_explanation"]
    assert ml_explanation["available"] is True
    assert ml_explanation["degraded"] is True
    assert "stale_feature_importance_filtered:2" in ml_explanation["degraded_reason"]
    assert [row["feature"] for row in ml_explanation["top_features"]] == [valid_feature]
    assert all(
        item["feature"] in engine.ml.feature_names
        for item in ml_explanation["global_feature_importance"]
    )


def test_broken_model_reports_unavailable_not_uniform_and_fallback_is_honest():
    from packages.detection.ml_classifier import BehavioralClassifier

    clf = BehavioralClassifier()
    clf.is_trained = True
    clf.sklearn_model = _BrokenSklearnModel()
    clf.native_trees = []
    clf.metrics["feature_importance"] = [
        {"feature": clf.feature_names[0], "importance": 0.5}
    ]
    features = {"planning_pause_ratio": 0.5, "nav_segment_count": 3}
    provenance = clf.predict_with_provenance(features)
    assert provenance["label"] == "AGENTIC_AI"
    assert provenance["source"] == "heuristic_fallback"
    assert provenance["heuristic_fallback"] is True
    assert "RuntimeError" in provenance["degraded_reason"]

    explanation = clf.explain_features(features, "AGENTIC_AI")
    assert explanation["available"] is False
    assert explanation["degraded"] is True
    assert explanation["base_probability"] is None  # never uniform 0.333
    assert explanation["top_features"] == []

    # Through the engine, the verdict still returns and says so explicitly.
    engine = DecisionEngine(skip_bootstrap=True)
    engine.ml = clf
    session = generate_synthetic_session(
        label="AGENTIC_AI", task="shopping", subtype="trajectory_agent", seed=7
    )
    verdict = engine.evaluate_session(
        session["session_id"], "shopping", session,
        extract_all_features(session), register_replay=False,
    )
    assert verdict["ml_prediction_source"] == "heuristic_fallback"
    assert verdict["ml_heuristic_fallback"] is True
    assert verdict["explanation"]["ml_explanation"]["available"] is False
    layer_ml = verdict["explanation"]["layer_evidence"]["ml_probability"]
    assert layer_ml["prediction_source"] == "heuristic_fallback"
    assert layer_ml["heuristic_fallback"] is True
    decomposition = verdict["explanation"]["confidence_decomposition"]
    assert decomposition["ml_prediction_source"] == "heuristic_fallback"
    assert decomposition["ml_heuristic_fallback"] is True


def test_broken_sklearn_with_native_trees_degrades_but_stays_available():
    from packages.detection.ml_classifier import BehavioralClassifier, SimpleDecisionTree

    clf = BehavioralClassifier()
    tree = SimpleDecisionTree(max_depth=3)
    width = len(clf.feature_names)
    X = [[0.0] * width, [1.0] * width, [0.0] * width, [1.0] * width]
    tree.fit(X, ["HUMAN", "AGENTIC_AI", "HUMAN", "AGENTIC_AI"])
    clf.native_trees = [tree]
    clf.is_trained = True
    clf.sklearn_model = _BrokenSklearnModel()
    clf.metrics["feature_importance"] = [
        {"feature": clf.feature_names[0], "importance": 0.5}
    ]
    provenance = clf.predict_with_provenance({})
    assert provenance["source"] == "native_trees_fallback"
    assert provenance["degraded"] is True
    explanation = clf.explain_features(
        {}, provenance["label"],
        prediction_source=provenance["source"],
        prediction_degraded_reason=provenance["degraded_reason"],
    )
    assert explanation["available"] is True
    assert explanation["degraded"] is True
    assert explanation["prediction_source"] == "native_trees_fallback"
    assert explanation["base_probability"] is not None


def test_explanation_completeness_uses_latest_row_only_bounded_in_sql(db_session):
    from sqlalchemy import event

    from apps.api.routes.sessions import _explanation_completeness_map

    sid = _insert_session(db_session)
    for seq in range(1, 41):
        evidence = (
            {"explanation": {"completeness": "complete"}, "blob": "x" * 4000}
            if seq < 40 else {"blob": "x" * 4000}  # latest has no explanation
        )
        db_session.add(VerdictHistory(
            session_id=sid, seq=seq, label="UNCERTAIN", confidence=45.0,
            risk_score=90.0, evidence=evidence,
        ))
    sid2 = _insert_session(db_session)
    db_session.add(VerdictHistory(
        session_id=sid2, seq=1, label="UNCERTAIN", confidence=45.0, risk_score=90.0,
        evidence={"explanation": {"completeness": "complete"}},
    ))
    db_session.commit()

    statements = []
    engine = db_session.get_bind()

    def _capture(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", _capture)
    try:
        result = _explanation_completeness_map(db_session, [sid, sid2])
    finally:
        event.remove(engine, "before_cursor_execute", _capture)
    # Latest row wins: sid is legacy-partial (absent), not stale "complete".
    assert result == {sid2: "complete"}
    sql = " ".join(statements).lower()
    assert "max(verdict_history.seq)" in sql
    assert "json_extract" in sql
    assert "group by" in sql


def test_cookie_super_admin_cannot_elevate_but_collector_key_can(db_session):
    from apps.api.auth import AdminPrincipal
    from apps.api.routes.sessions import submit_session_feedback

    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="127.0.0.1"))
    payload = SessionFeedbackRequest(
        analyst_label="HUMAN", is_correct=True,
        notes="certain_runner_label|source=collector|subtype=test",
    )
    cookie_admin = AdminPrincipal(
        username="boss", auth_method="cookie", role="super_admin",
        all_sites_access=True,
    )
    sid = _insert_session(db_session, label="HUMAN", risk=10, confidence=80)
    result = submit_session_feedback(
        sid, payload, request, admin=cookie_admin, db=db_session
    )
    assert result.trust_status == "REVIEWED"
    assert result.provenance == "analyst_review"
    assert result.label_confidence == 0.9

    key_admin = AdminPrincipal(
        username="boss:api_key", auth_method="api_key", role="super_admin",
        all_sites_access=True,
    )
    sid2 = _insert_session(db_session, label="HUMAN", risk=10, confidence=80)
    result2 = submit_session_feedback(
        sid2, payload, request, admin=key_admin, db=db_session
    )
    assert result2.trust_status == "VERIFIED"
    assert result2.provenance == "external_benchmark"
    assert result2.label_confidence == 1.0


def test_startup_demotes_notes_elevated_verified_without_key_proof(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import packages.database.db as db_module
    from packages.database.models import Base

    engine = create_engine(f"sqlite:///{tmp_path}/demote.db")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    db = factory()

    def _session(sid, trust, provenance, ground_truth="HUMAN", synthetic=False):
        db.add(SessionRecord(
            session_id=sid, task="shopping", predicted_label="HUMAN",
            confidence=80.0, risk_score=10.0, ground_truth_label=ground_truth,
            label_trust=trust, label_provenance=provenance,
            label_confidence=1.0, is_synthetic=synthetic,
            data_source="synthetic_demo" if synthetic else "realtime_sdk",
        ))

    def _feedback(sid, reviewer, trust="VERIFIED", provenance="external_benchmark"):
        db.add(SessionFeedback(
            session_id=sid, predicted_label="HUMAN", analyst_label="HUMAN",
            is_correct=True, trust_status=trust, provenance=provenance,
            reviewer=reviewer, label_confidence=1.0,
            notes="certain_runner_label|source=x|subtype=y",
        ))

    # Forged before the gate: analyst reviewer, no key proof.
    _session("forged", "VERIFIED", "external_benchmark")
    _feedback("forged", "mallory")
    # Genuine collector: api_key reviewer plus matching audit entry.
    _session("legit", "VERIFIED", "external_benchmark")
    _feedback("legit", "boss:api_key")
    db.add(AdminAuditLog(
        actor="boss:api_key", auth_method="api_key",
        action="session.feedback.submit", target_type="session",
        target_id="legit", status="success", details={},
    ))
    # Reviewer string alone is not proof (could be a cookie username).
    _session("spoofed_reviewer", "VERIFIED", "external_benchmark")
    _feedback("spoofed_reviewer", "mallory:api_key")
    # Study-consent VERIFIED is a different provenance: untouched.
    _session("consent", "VERIFIED", "study_consent_verified")
    db.commit()
    db.close()

    orig_engine, orig_local = db_module.engine, db_module.SessionLocal
    try:
        db_module.engine = engine
        db_module.SessionLocal = factory
        db_module._add_missing_columns_and_indexes()
        # Idempotent: a second startup pass demotes nothing new.
        db_module._add_missing_columns_and_indexes()
    finally:
        db_module.engine, db_module.SessionLocal = orig_engine, orig_local

    db = factory()
    try:
        sessions = {s.session_id: s for s in db.query(SessionRecord).all()}
        assert sessions["forged"].label_trust == "REVIEWED"
        assert sessions["forged"].label_confidence == 0.9
        assert sessions["forged"].ground_truth_label == "HUMAN"  # no data loss
        assert "demoted" in sessions["forged"].label_provenance
        assert sessions["spoofed_reviewer"].label_trust == "REVIEWED"
        assert sessions["legit"].label_trust == "VERIFIED"
        assert sessions["legit"].label_provenance == "external_benchmark"
        assert sessions["consent"].label_trust == "VERIFIED"
        feedback = {f.session_id: f for f in db.query(SessionFeedback).all()}
        assert feedback["forged"].trust_status == "REVIEWED"
        assert feedback["forged"].notes.startswith("certain_runner_label|")
        assert feedback["legit"].trust_status == "VERIFIED"
        audits = (
            db.query(AdminAuditLog)
            .filter_by(action="label_provenance.demote_notes_elevated")
            .all()
        )
        # 2 feedback + 2 sessions, exactly once despite two startup passes.
        assert len(audits) == 4
        assert all(a.auth_method == "system" for a in audits)
    finally:
        db.close()
        engine.dispose()
