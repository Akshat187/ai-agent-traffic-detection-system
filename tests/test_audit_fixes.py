"""
Regression & Audit Verification Tests covering Bugs #1-#6 and Phases 1-6:
  - Bug #1: Zero disk/train leakage across train, dev, frozen test, real_dev, real_test
  - Bug #2: Strict synthetic provenance flagging (is_synthetic=True)
  - Bug #3: Challenging overlapping subtypes (straight_mouse_human, browsing_human, stealth_humanized_bot, fast_agent)
  - Bug #4: Fixed key_uniformity_score exponential scaling & vetted 50-feature vector
  - Bug #5: Structured layer_evidence, conflict_analysis, Replay linearity guard, non-destructive ML-rule fusion
  - Bug #6: Validation-only temperature + class_biases calibration separated from test evaluation
"""

import json
import random
from pathlib import Path

from fastapi.testclient import TestClient

from apps.api.config import settings
from apps.api.main import app
from packages.core.features import extract_all_features, extract_keyboard_features
from packages.detection.engine import DecisionEngine
from packages.detection.ml_classifier import BehavioralClassifier, CLASS_LABELS, FEATURE_NAMES
from packages.detection.replay import ReplayDetector
from packages.generators.seed_data import generate_synthetic_session
from scripts.check_leakage import check_disk_split_leakage
from scripts.generate_benchmarks import generate_benchmark_dataset
from tests.conftest import TEST_ADMIN_HEADERS


BASE_DIR = Path(__file__).resolve().parent.parent


def test_key_uniformity_score_separation():
    """Bug #4: exponential CV scaling separates robotic and human typing cleanly instead of collapsing near 0."""
    robotic = extract_keyboard_features([
        {"t": i * 80, "interval": 80, "hold": 12, "is_paste": False}
        for i in range(12)
    ])
    human = extract_keyboard_features([
        {"t": sum([90, 240, 110, 310, 140, 260][:i]), "interval": v, "hold": 78, "is_paste": False}
        for i, v in enumerate([90, 240, 110, 310, 140, 260, 125, 295, 160, 220])
    ])
    assert robotic["key_uniformity_score"] >= 0.90
    assert 0.15 <= human["key_uniformity_score"] <= 0.65
    assert robotic["key_uniformity_score"] - human["key_uniformity_score"] >= 0.30
    assert robotic["key_has_robotic_hold"] == 1.0
    assert human["key_has_robotic_hold"] == 0.0
    assert robotic["effective_key_hold_ms"] < 20.0
    assert human["effective_key_hold_ms"] >= 70.0


def test_calibration_uses_validation_not_test_and_optimizes_biases():
    """Bug #6: train() accepts disjoint train/val/test and optimizes temperature + class_biases on val."""
    rng = random.Random(1337)
    subtypes = {
        "HUMAN": ["organic_mouse", "browsing_human", "straight_mouse_human"],
        "TRADITIONAL_AUTOMATION": ["deterministic", "evasive", "stealth_humanized_bot"],
        "AGENTIC_AI": ["dom_agent", "fast_agent", "trajectory_agent"],
    }

    def _make_split(n_per_sub: int, base_idx: int):
        X, y = [], []
        idx = base_idx
        for cls, sts in subtypes.items():
            for st in sts:
                for _ in range(n_per_sub):
                    idx += 1
                    sess = generate_synthetic_session(cls, "shopping", index=idx, subtype=st, seed=rng.randint(1, 9_999_999))
                    feats = extract_all_features(sess)
                    X.append([float(feats.get(k, 0.0)) for k in FEATURE_NAMES])
                    y.append(cls)
        return X, y

    X_tr, y_tr = _make_split(6, 0)
    X_val, y_val = _make_split(3, 200)
    X_te, y_te = _make_split(3, 400)

    clf = BehavioralClassifier("ExtraTrees")
    metrics = clf.train(X_tr, y_tr, model_name="ExtraTrees", X_val=X_val, y_val=y_val, X_test=X_te, y_test=y_te)

    assert clf.is_trained
    assert clf.is_calibrated
    assert metrics["split_mode"] == "explicit_train_val_test"
    assert metrics["train_size"] == len(X_tr)
    assert metrics["cal_size"] == len(X_val)
    assert metrics["eval_size"] == len(X_te)
    assert 0.25 <= clf.temperature <= 5.0
    assert set(clf.class_biases.keys()) == set(CLASS_LABELS)
    # Zero-centered class bias vector
    assert abs(sum(clf.class_biases.values())) < 1e-3
    assert "ece" in metrics and "brier" in metrics


def test_decision_engine_conflict_analysis_and_human_protection():
    """Bug #5: verdict exposes structured layer_evidence & conflict_analysis, and protects straight/browsing humans."""
    engine = DecisionEngine()
    browsing = generate_synthetic_session("HUMAN", "shopping", index=701, subtype="browsing_human", seed=7771)
    straight = generate_synthetic_session("HUMAN", "shopping", index=702, subtype="straight_mouse_human", seed=7772)

    for sess in (browsing, straight):
        feats = extract_all_features(sess)
        verdict = engine.evaluate_session(sess["session_id"], "shopping", sess, feats, register_replay=False)
        assert verdict["final_verdict"] == "HUMAN", verdict.get("conflict_analysis")
        assert verdict["decision_status"] == "HUMAN"

        ev = verdict["layer_evidence"]
        assert set(["ml_probability", "rule_evidence", "anomaly_evidence", "replay_evidence", "context_evidence", "status"]) <= set(ev.keys())
        assert ev["status"] == "HUMAN"

        ca = verdict["conflict_analysis"]
        assert "formatted" in ca and "ML prediction:" in ca["formatted"]
        assert ca["final_prediction"] == "HUMAN"


def test_replay_detector_linearity_guard():
    """Distinct straight diagonal paths far apart on screen must not trigger false trajectory replay."""
    detector = ReplayDetector(similarity_threshold=0.94)
    path_a = [{"x": 100 + i * 10, "y": 120 + i * 6, "t": 100 + i * 30} for i in range(16)]
    path_far = [{"x": 700 + i * 10, "y": 520 + i * 6, "t": 200 + i * 30} for i in range(16)]

    detector.register_session("s_a", path_a)
    sim_exact, mid_exact, rep_exact = detector.check_replay("s_clone", list(path_a))
    assert rep_exact is True and sim_exact >= 0.99 and mid_exact == "s_a"

    _, _, rep_far = detector.check_replay("s_far", path_far)
    assert rep_far is False


def test_synthetic_provenance_and_leakage_audit(tmp_path):
    """Bugs #1 & #2: generated synthetic benchmarks are marked is_synthetic=True and disk splits have 0 overlap."""
    out_dir = tmp_path / "dev_probe"
    generate_benchmark_dataset(output_dir=out_dir, total_per_class=3, seed=99)
    sample_files = [p for p in out_dir.rglob("*.json") if p.name != "metadata.json"]
    assert len(sample_files) == 9
    for p in sample_files:
        payload = json.loads(p.read_text(encoding="utf-8"))
        assert payload["is_synthetic"] is True
        assert payload["visitor_id"].startswith("vis_dev_")

    assert check_disk_split_leakage(quiet=True) is True


def test_decline_consent_clears_buffers_and_session_detail_exposes_conflict_analysis():
    """Phase 7: sentinel.js declineConsent purges buffers; session detail endpoint includes conflict_analysis."""
    sdk_js = (BASE_DIR / "apps" / "web" / "public" / "sentinel.js").read_text(encoding="utf-8")
    assert "declineConsent: function" in sdk_js
    assert "currentVisit.hasSignificantSignal = false" in sdk_js
    assert "currentVisit.inFlight = null" in sdk_js

    client = TestClient(app)
    sess = generate_synthetic_session("HUMAN", "shopping", index=805, subtype="organic_mouse", seed=8805)
    sess["site_id"] = settings.DEFAULT_SITE_ID
    ingest_resp = client.post("/api/v1/sessions", json=sess)
    assert ingest_resp.status_code == 200

    detail_resp = client.get(f"/api/v1/sessions/{sess['session_id']}", headers=TEST_ADMIN_HEADERS)
    assert detail_resp.status_code == 200
    verdict = detail_resp.json()["verdict"]
    assert "layer_evidence" in verdict
    assert "conflict_analysis" in verdict
    assert verdict["decision_status"] == verdict["final_verdict"]


def test_serialized_model_loads_without_sklearn_version_warning():
    """Phase 1 CI guard: serialized artifact loads under pinned scikit-learn with zero InconsistentVersionWarning."""
    import warnings
    import joblib
    from sklearn.exceptions import InconsistentVersionWarning

    model_path = BASE_DIR / "models" / "behavioral_v1.2.joblib"
    assert model_path.exists()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", InconsistentVersionWarning)
        artifact = joblib.load(model_path)

    version_warnings = [w for w in caught if issubclass(w.category, InconsistentVersionWarning)]
    assert not version_warnings, f"Unexpected sklearn version mismatch warnings: {[str(w.message) for w in version_warnings]}"
    assert artifact["classifier"].is_trained is True
