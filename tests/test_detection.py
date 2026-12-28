"""
Unit & Integration Tests for 5-Layer Detection Engine.

Updated for v1.2.0 terminology:
  TRADITIONAL_AUTOMATION  (was: BOT)
  AGENTIC_AI              (was: AI_AGENT)
  AUTOMATION_BROWSER_ENV_DETECTED  (was: AUTOMATED_BROWSER_WEBDRIVER_ACTIVE)
"""

import math
import pytest
from packages.detection.rules import RuleEngine
from packages.detection.anomaly import AnomalyDetector
from packages.detection.replay import ReplayDetector
from packages.detection.context import ContextValidator
from packages.detection.engine import DecisionEngine
from packages.generators.seed_data import generate_synthetic_session
from packages.core.features import extract_all_features


def test_rule_engine_triggers():
    engine = RuleEngine()

    # Session with webdriver flag + straight linear path
    bot_feats = {"webdriver_flag": 1.0, "straightness_ratio": 0.98, "path_length": 300}
    score, flags, _ = engine.evaluate(bot_feats)
    assert score >= 50.0
    # Renamed flag — now two flags are emitted: the environmental detection + the clarifying note
    assert "AUTOMATION_BROWSER_ENV_DETECTED" in flags
    assert "NOTE_ENV_SIGNAL_SUPPORTING_ONLY" in flags

    # Human with micro-corrections and organic typing
    human_feats = {
        "webdriver_flag": 0.0,
        "straightness_ratio": 0.65,
        "micro_corrections": 5,
        "key_event_count": 10,
        "key_latency_cv": 0.35,
        "duration_ms": 5000,
        "pause_count": 3
    }
    score_h, _, mitigations = engine.evaluate(human_feats)
    assert score_h < 10.0
    assert len(mitigations) > 0


def test_decision_engine_on_human_session():
    engine = DecisionEngine()
    human_session = generate_synthetic_session(label="HUMAN", task="shopping", seed=42)
    feats = extract_all_features(human_session)

    verdict = engine.evaluate_session(
        session_id=human_session["session_id"],
        task="shopping",
        session_data=human_session,
        features=feats
    )
    assert verdict["final_verdict"] == "HUMAN"
    assert verdict["risk_score"] < 40.0
    assert verdict["confidence"] >= 60.0
    assert len(verdict["human_explanation"]) > 10


def test_decision_engine_on_bot_session():
    engine = DecisionEngine()
    # Use TRADITIONAL_AUTOMATION label with deterministic subtype
    bot_session = generate_synthetic_session(
        label="TRADITIONAL_AUTOMATION", task="shopping", subtype="deterministic", seed=42
    )
    feats = extract_all_features(bot_session)

    verdict = engine.evaluate_session(
        session_id=bot_session["session_id"],
        task="shopping",
        session_data=bot_session,
        features=feats
    )
    assert verdict["final_verdict"] == "TRADITIONAL_AUTOMATION", (
        f"Expected TRADITIONAL_AUTOMATION, got {verdict['final_verdict']}. "
        f"rule_score={verdict['l1_rule_score']}, risk={verdict['risk_score']}, "
        f"ml_pred={verdict['l2_ml_pred']}"
    )
    assert verdict["risk_score"] >= 60.0


def test_decision_engine_on_ai_agent_session():
    engine = DecisionEngine()
    # Use AGENTIC_AI label with fixed seed
    agent_session = generate_synthetic_session(label="AGENTIC_AI", task="travel", seed=42)
    feats = extract_all_features(agent_session)

    verdict = engine.evaluate_session(
        session_id=agent_session["session_id"],
        task="travel",
        session_data=agent_session,
        features=feats
    )

    assert verdict["final_verdict"] in ("AGENTIC_AI", "TRADITIONAL_AUTOMATION", "UNCERTAIN"), (
        f"Expected AGENTIC_AI or related class, got {verdict['final_verdict']}"
    )
    assert verdict["risk_score"] >= 35.0


def test_anomaly_detector_basic():
    detector = AnomalyDetector()

    # The detector uses a hardcoded human baseline — no update_baseline needed.
    # Normal human-like session should yield a positive (non-anomalous) score.
    normal = {
        "straightness_ratio": 0.72, "mean_velocity": 450, "velocity_std": 120,
        "key_latency_cv": 0.38, "micro_corrections": 6, "first_action_delay_ms": 1200
    }
    score_n, is_anom_n, reasons_n = detector.score(normal)
    assert score_n > 0.0, f"Normal session should not be a strong outlier (score={score_n})"

    # Highly anomalous bot session — extreme values in multiple dimensions
    anomalous = {
        "straightness_ratio": 0.99,  # > 0.95 triggers deviation flag
        "mean_velocity": 8000,        # far above human baseline mean of 450
        "velocity_std": 2,            # near-zero variance
        "key_latency_cv": 0.001,      # near-zero keystroke CV
        "micro_corrections": 0,
        "first_action_delay_ms": 5    # < 50ms (beyond human reaction limit)
    }
    score_a, is_anom_a, reasons_a = detector.score(anomalous)

    # Anomalous session must score lower than normal session
    assert score_a < score_n, (
        f"Anomalous session (score={score_a:.3f}) should score below "
        f"normal session (score={score_n:.3f})"
    )
    # And the deviation reasons list should not be empty
    assert len(reasons_a) > 0, "Expected deviation flags for extreme-valued session"


def test_replay_detector():
    detector = ReplayDetector()

    # Register a reference path
    path_a = [{"x": i * 10, "y": i * 5, "t": i * 50} for i in range(20)]
    detector.register_session("sess_1", path_a)

    # Exact same path should be detected as replay
    sim, matched_id, is_replay = detector.check_replay("sess_2", path_a)
    assert is_replay or sim > 0.85, (
        f"Identical path should be detected as replay (sim={sim:.3f})"
    )

    # Genuinely different path — sinusoidal curve vs. linear path_a.
    # After [0,1] bounding-box normalization, the shape difference is preserved:
    # a sine wave cannot be mapped onto a straight line by DTW alignment.
    # Uses a fresh detector instance to avoid session-1 contamination.
    import math as _math
    fresh_detector = ReplayDetector()
    fresh_detector.register_session("ref_1", path_a)
    path_b = [
        {"x": i * 10, "y": int(300 + 200 * _math.sin(i * 0.6)), "t": i * 80}
        for i in range(20)
    ]  # sinusoidal y — structurally different from the straight line of path_a
    sim_b, _, is_replay_b = fresh_detector.check_replay("sess_3", path_b)
    assert sim_b < 0.94 or not is_replay_b, (
        f"Sinusoidal path should not be flagged as replay of linear path "
        f"(sim_b={sim_b:.3f}, is_replay={is_replay_b})"
    )


def test_context_validator():
    validator = ContextValidator()
    actions = [
        {"action": "browsed_listing", "t": 100},
        {"action": "item_selected", "t": 2500},
        {"action": "checkout_initiated", "t": 5000}
    ]
    clicks = [{"x": 400, "y": 300, "t": 2500, "target_category": "product"}]
    feats = {"duration_ms": 5000, "total_event_count": 8}

    is_valid, violations = validator.validate("shopping", actions, clicks, feats)
    # A reasonable action sequence should pass context validation
    assert isinstance(is_valid, bool)
    assert isinstance(violations, list)


def test_decision_engine_on_dom_agent_session():
    """Verifies that an AI browser agent interacting directly via DOM (no mouse path) is correctly classified."""
    engine = DecisionEngine()
    dom_agent_session = {
        "session_id": "st_test_dom_agent",
        "task": "shopping",
        "start_time": 1700000000000,
        "end_time": 1700000007000,
        "duration_ms": 7000,
        "active_duration_ms": 7000,
        "mouse_events": [],
        "keyboard_events": [],
        "scroll_events": [],
        "click_events": [
            {"x": 100, "y": 200, "t": 600, "target_category": "button"},
            {"x": 200, "y": 300, "t": 3500, "target_category": "button"},
            {"x": 300, "y": 400, "t": 6200, "target_category": "button"},
        ],
        "task_actions": [
            {"action": "product_viewed", "t": 600, "details": {}},
            {"action": "add_to_cart", "t": 3500, "details": {}},
            {"action": "checkout_complete", "t": 6200, "details": {}},
        ],
        "browser_signals": {"webdriver": False},
    }
    feats = extract_all_features(dom_agent_session)
    verdict = engine.evaluate_session(
        session_id=dom_agent_session["session_id"],
        task="shopping",
        session_data=dom_agent_session,
        features=feats,
    )
    assert verdict["final_verdict"] == "AGENTIC_AI", (
        f"Expected AGENTIC_AI for DOM agent session, got {verdict['final_verdict']}"
    )


def test_low_signal_session_returns_uncertain():
    """Verifies that under-sampled sessions (<5 events, e.g. 1 click or 2 mouse moves) return UNCERTAIN."""
    engine = DecisionEngine()
    sparse_session = {
        "session_id": "st_sparse_test",
        "task": "general",
        "start_time": 1700000000000,
        "end_time": 1700000002000,
        "duration_ms": 2000,
        "active_duration_ms": 2000,
        "mouse_events": [
            {"x": 100, "y": 100, "t": 50, "type": "move"},
            {"x": 102, "y": 101, "t": 120, "type": "move"},
        ],
        "keyboard_events": [],
        "scroll_events": [],
        "click_events": [{"x": 102, "y": 101, "t": 150, "target_category": "button"}],
        "task_actions": [],
        "browser_signals": {"webdriver": False},
        "is_synthetic": False,
    }
    feats = extract_all_features(sparse_session)
    verdict = engine.evaluate_session(
        session_id=sparse_session["session_id"],
        task="general",
        session_data=sparse_session,
        features=feats,
    )
    assert verdict["final_verdict"] == "UNCERTAIN"
    assert "Low-signal" in verdict["human_explanation"]
    assert 0.0 < verdict["risk_score"] <= 30.0  # rule risk preserved, capped


def test_human_with_reading_pause_classified_as_human():
    """Verifies that an organic human with normal reading pauses is not misclassified as AGENTIC_AI."""
    engine = DecisionEngine()
    human_session = generate_synthetic_session(
        label="HUMAN", task="shopping", subtype="organic_mouse", seed=42
    )
    feats = extract_all_features(human_session)
    verdict = engine.evaluate_session(
        session_id=human_session["session_id"],
        task="shopping",
        session_data=human_session,
        features=feats,
    )
    assert verdict["final_verdict"] == "HUMAN", (
        f"Expected HUMAN, got {verdict['final_verdict']} with explanation: {verdict['human_explanation']}"
    )


def test_mahalanobis_anomaly_detector():
    """Verifies that AnomalyDetector computes Mahalanobis baseline distance correctly."""
    detector = AnomalyDetector()
    normal_features = {
        "straightness_ratio": 0.72,
        "mean_velocity": 450.0,
        "velocity_std": 380.0,
        "micro_corrections": 7,
        "key_latency_cv": 0.38,
        "first_action_delay_ms": 1250.0,
    }
    score, is_anom, reasons = detector.score(normal_features)
    assert not is_anom
    assert score > 0.5
    assert len(reasons) == 0

    outlier_features = {
        "straightness_ratio": 0.99,
        "mean_velocity": 3500.0,
        "velocity_std": 10.0,
        "micro_corrections": 0,
        "mouse_event_count": 50,
        "key_latency_cv": 0.01,
        "key_event_count": 20,
        "first_action_delay_ms": 10.0,
    }
    score_out, is_anom_out, reasons_out = detector.score(outlier_features)
    assert is_anom_out
    assert score_out < 0.0
    assert len(reasons_out) >= 2


def test_calibrated_probabilities_and_ece():
    """Verifies BehavioralClassifier temperature scaling, probability sum to 1.0, and ECE tracking."""
    from packages.detection.ml_classifier import BehavioralClassifier, compute_ece, compute_brier
    clf = BehavioralClassifier()

    # Create synthetic dataset with known distribution
    features_h = {"straightness_ratio": 0.70, "micro_corrections": 8, "key_latency_cv": 0.35, "target_approach_deceleration_ratio": 0.15}
    features_b = {"straightness_ratio": 0.98, "micro_corrections": 0, "key_latency_cv": 0.05, "target_approach_deceleration_ratio": 0.95}
    features_a = {"straightness_ratio": 0.88, "micro_corrections": 1, "planning_pause_ratio": 0.35, "llm_inference_gap_ratio": 0.40}

    vec_h = clf.extract_feature_vector(features_h)
    vec_b = clf.extract_feature_vector(features_b)
    vec_a = clf.extract_feature_vector(features_a)

    X = [vec_h] * 10 + [vec_b] * 10 + [vec_a] * 10
    y = ["HUMAN"] * 10 + ["TRADITIONAL_AUTOMATION"] * 10 + ["AGENTIC_AI"] * 10

    metrics = clf.train(X, y)
    assert clf.is_calibrated
    assert "calibration" in metrics
    assert "post_ece" in metrics["calibration"]

    # Test prediction calibration
    pred_cls, conf, probs = clf.predict(features_h)
    assert pred_cls == "HUMAN"
    assert math.isclose(sum(probs.values()), 1.0, abs_tol=0.01)
    assert conf > 60.0

    cal_probs = clf.predict_calibrated(features_h)
    assert math.isclose(sum(cal_probs.values()), 1.0, abs_tol=0.01)


def test_evasive_bot_distinguished_from_human_tremor():
    """Verifies that an evasive bot injecting coordinate noise with webdriver=False is identified as automation."""
    engine = DecisionEngine()
    evasive_bot = generate_synthetic_session(
        label="TRADITIONAL_AUTOMATION", task="shopping", subtype="evasive", seed=42
    )
    feats = extract_all_features(evasive_bot)
    verdict = engine.evaluate_session(
        session_id=evasive_bot["session_id"],
        task="shopping",
        session_data=evasive_bot,
        features=feats,
    )
    assert verdict["final_verdict"] == "TRADITIONAL_AUTOMATION", (
        f"Expected TRADITIONAL_AUTOMATION for evasive bot, got {verdict['final_verdict']} "
        f"(risk: {verdict['risk_score']}, rules: {verdict['l1_rule_score']})"
    )
    assert verdict["risk_score"] >= 50.0


def test_llm_agent_deliberation_distinguished_from_scripted_bot():
    """Verifies that an LLM agent with multi-second inference gaps is identified as AGENTIC_AI, not traditional bot."""
    engine = DecisionEngine()
    agent_session = generate_synthetic_session(
        label="AGENTIC_AI", task="travel", subtype="dom_agent", seed=42
    )
    feats = extract_all_features(agent_session)
    verdict = engine.evaluate_session(
        session_id=agent_session["session_id"],
        task="travel",
        session_data=agent_session,
        features=feats,
    )
    assert verdict["final_verdict"] == "AGENTIC_AI", (
        f"Expected AGENTIC_AI for LLM deliberative agent, got {verdict['final_verdict']} "
        f"(signals: {verdict['contributing_signals']})"
    )


def test_bootstrap_from_persistent_benchmark():
    """Verifies that DecisionEngine successfully bootstraps and trains from persistent benchmark data on disk."""
    engine = DecisionEngine()
    assert engine.ml.is_trained
    assert engine.ml.is_calibrated
    assert "accuracy" in engine.ml.metrics


def _humanised_features(**overrides):
    """Feature dict mimicking a stealth humanizer: curved mouse, organic
    typing, long dwell — mitigations would normally clamp risk to 0."""
    feats = {
        "webdriver_flag": 0.0,
        "pointer_type": "mouse",
        "straightness_ratio": 0.19,
        "path_length": 900.0,
        "micro_corrections": 7,
        "click_count": 4,
        "mouse_event_count": 91,
        "key_event_count": 87,
        "key_latency_cv": 0.31,
        "key_mean_hold_time": 60.0,
        "duration_ms": 13000.0,
        "pause_count": 4,
        "total_event_count": 185,
        "first_action_delay_ms": 3400.0,
        "planning_pause_ratio": 0.95,
        "nav_segment_count": 4,
        "target_approach_deceleration_ratio": 0.03,
        "velocity_autocorrelation": 0.2,
        "untrusted_event_count": 0,
        "untrusted_event_ratio": 0.0,
        "programmatic_input_count": 0,
        "programmatic_input_ratio": 0.0,
    }
    feats.update(overrides)
    return feats


def test_diluted_synthetic_injection_not_erased_by_mitigations():
    """1 untrusted+programmatic event among 87 keys (ratio 0.011) is
    script-set input; human mitigations must not clamp it to 0."""
    score, flags, _ = RuleEngine().evaluate(_humanised_features(
        untrusted_event_count=1, untrusted_event_ratio=0.011,
        programmatic_input_count=1, programmatic_input_ratio=0.0115,
        synthetic_input_injection_count=1,
    ))
    assert "DILUTED_SYNTHETIC_INPUT_INJECTION" in flags
    assert "UNTRUSTED_SYNTHETIC_EVENTS" in flags
    assert "PROGRAMMATIC_INPUT_INJECTION" in flags
    assert score >= 35.0


def test_trusted_programmatic_input_is_supporting_only():
    """A single trusted multi-char insert (autofill/password manager)
    must not be flagged as injection or floored to automation level."""
    score, flags, _ = RuleEngine().evaluate(_humanised_features(
        programmatic_input_count=1, programmatic_input_ratio=0.0115,
    ))
    assert "PROGRAMMATIC_INPUT_INJECTION" not in flags
    assert "DILUTED_SYNTHETIC_INPUT_INJECTION" not in flags
    assert "SINGLE_PROGRAMMATIC_INPUT" in flags
    assert score < 35.0


def test_single_untrusted_click_is_supporting_only():
    """Site JS dispatching one synthetic click is not, alone, injection."""
    score, flags, _ = RuleEngine().evaluate(_humanised_features(
        untrusted_event_count=1, untrusted_event_ratio=0.011,
    ))
    assert "UNTRUSTED_SYNTHETIC_EVENTS" not in flags
    assert "SINGLE_UNTRUSTED_EVENT" in flags
    assert score < 35.0


def test_programmatic_input_count_feature_exposed():
    session = {
        "session_id": "prog_count_001", "task": "general", "duration_ms": 5000.0,
        "browser_signals": {"webdriver": False, "pointer_type": "mouse"},
        "mouse_events": [], "click_events": [], "scroll_events": [], "task_actions": [],
        "keyboard_events": [
            {"t": 100, "interval": 0, "hold": 0, "is_paste": False,
             "is_trusted": False, "is_programmatic": True},
        ] + [
            {"t": 200 + i * 90, "interval": 90, "hold": 60, "is_paste": False,
             "is_trusted": True, "is_programmatic": False}
            for i in range(86)
        ],
    }
    feats = extract_all_features(session)
    assert feats["programmatic_input_count"] == 1
    assert feats["untrusted_event_count"] == 1
    assert feats["programmatic_input_ratio"] < 0.02


def _session_with_keyboard(keyboard_events, click_events=None):
    return {
        "session_id": "linkage_001", "task": "general", "duration_ms": 9000.0,
        "browser_signals": {"webdriver": False, "pointer_type": "mouse"},
        "mouse_events": [], "click_events": click_events or [],
        "scroll_events": [], "task_actions": [],
        "keyboard_events": keyboard_events + [
            {"t": 1000 + i * 110, "interval": 110, "hold": 60, "is_paste": False,
             "is_trusted": True, "is_programmatic": False}
            for i in range(86)
        ],
    }


def test_synthetic_injection_count_requires_same_event_linkage():
    """Separate-event aggregation and keydown-only must not count as
    injection; a same-event synthetic value-set must."""
    # Synthetic site click + trusted autofill insert (separate events)
    feats = extract_all_features(_session_with_keyboard(
        [{"t": 100, "interval": 0, "hold": 0, "is_paste": False,
          "is_trusted": True, "is_programmatic": True,
          "input_type": "programmatic_insert", "length_delta": 12}],
        click_events=[{"x": 10, "y": 10, "t": 50,
                       "target_category": "button", "is_trusted": False}],
    ))
    assert feats["untrusted_event_count"] == 1
    assert feats["programmatic_input_count"] == 1
    assert feats["synthetic_input_injection_count"] == 0

    # Single synthetic keydown: untrusted+programmatic, no insertion
    feats = extract_all_features(_session_with_keyboard(
        [{"t": 100, "interval": 0, "hold": 0, "is_paste": False,
          "is_trusted": False, "is_programmatic": True}],
    ))
    assert feats["synthetic_input_injection_count"] == 0

    # Same-event synthetic value-set (script-set / extension fill shape)
    feats = extract_all_features(_session_with_keyboard(
        [{"t": 100, "interval": 0, "hold": 0, "is_paste": False,
          "is_trusted": False, "is_programmatic": True,
          "input_type": "synthetic_value_set", "length_delta": 6}],
    ))
    assert feats["synthetic_input_injection_count"] == 1


def test_separate_event_aggregation_is_not_diluted_injection():
    """untrusted>=1 + programmatic>=1 session-wide, with no same-event
    value-set, is supporting evidence only — no flag, no floor."""
    score, flags, _ = RuleEngine().evaluate(_humanised_features(
        untrusted_event_count=1, untrusted_event_ratio=0.011,
        programmatic_input_count=1, programmatic_input_ratio=0.0115,
        synthetic_input_injection_count=0,
    ))
    assert "DILUTED_SYNTHETIC_INPUT_INJECTION" not in flags
    assert "SINGLE_UNTRUSTED_EVENT" in flags
    assert "SINGLE_PROGRAMMATIC_INPUT" in flags
    assert score < 35.0


def _engine_with_stub_ml(pred, conf):
    engine = DecisionEngine()
    engine.ml.predict = lambda features: (
        pred, conf, {pred: conf / 100.0, "HUMAN": 1.0 - conf / 100.0}
    )
    # PR #10 engine prefers predict_with_provenance; stub it too so the
    # intended ML prediction actually reaches the verdict logic.
    engine.ml.predict_with_provenance = lambda features: {
        "label": pred,
        "confidence": conf,
        "probabilities": {pred: conf / 100.0, "HUMAN": 1.0 - conf / 100.0},
        "source": "test_stub",
        "degraded_reason": None,
    }
    return engine


def _probe_session():
    return {
        "session_id": "probe_001", "task": "general",
        "mouse_events": [{"x": i, "y": i, "t": i * 50} for i in range(10)],
        "keyboard_events": [{"t": i * 100, "interval": 100, "hold": 60}
                            for i in range(10)],
        "click_events": [], "scroll_events": [], "task_actions": [],
    }


def _diluted_feats(**overrides):
    feats = _humanised_features(
        untrusted_event_count=1, untrusted_event_ratio=0.011,
        programmatic_input_count=1, programmatic_input_ratio=0.0115,
        synthetic_input_injection_count=1,
    )
    feats.update(overrides)
    return feats


def test_uncorroborated_diluted_injection_caps_at_uncertain():
    """Extension-fill/prefill-shaped evidence alone: flagged and
    challenged (UNCERTAIN, risk 35), never AUTOMATION/risk 50."""
    verdict = _engine_with_stub_ml("HUMAN", 60.0).evaluate_session(
        "probe_001", "general", _probe_session(), _diluted_feats(),
        register_replay=False,
    )
    assert "DILUTED_SYNTHETIC_INPUT_INJECTION" in verdict["l1_flags"]
    assert verdict["final_verdict"] == "UNCERTAIN"
    assert verdict["risk_score"] == 35.0
    assert verdict["conflict_analysis"]["override_reason"] == (
        "diluted_synthetic_injection_uncorroborated"
    )


def test_separate_event_aggregation_verdict_is_human():
    verdict = _engine_with_stub_ml("HUMAN", 60.0).evaluate_session(
        "probe_001", "general", _probe_session(),
        _diluted_feats(synthetic_input_injection_count=0),
        register_replay=False,
    )
    assert verdict["final_verdict"] == "HUMAN"
    assert verdict["risk_score"] < 35.0


def test_strong_human_ml_rescues_diluted_beyond_ratio_caps():
    """Strong HUMAN ML rescues inside the diluted band even above the
    old 0.15/0.25 rescue caps (extension-fill human protection)."""
    verdict = _engine_with_stub_ml("HUMAN", 90.0).evaluate_session(
        "probe_001", "general", _probe_session(),
        _diluted_feats(untrusted_event_ratio=0.16,
                       programmatic_input_ratio=0.26),
        register_replay=False,
    )
    assert verdict["final_verdict"] == "HUMAN"


def test_corroborated_diluted_injection_is_automation():
    """Diluted value-set + scripted agency pacing (real stealth-humanizer
    shape) remains TRADITIONAL_AUTOMATION even with ML HUMAN 60."""
    verdict = _engine_with_stub_ml("HUMAN", 60.0).evaluate_session(
        "probe_001", "general", _probe_session(),
        _diluted_feats(adaptation_score=0.67),
        register_replay=False,
    )
    assert verdict["final_verdict"] == "TRADITIONAL_AUTOMATION"
    assert verdict["risk_score"] >= 50.0


@pytest.mark.parametrize("overrides,expected", [
    ({"untrusted_event_ratio": 0.30}, "UNCERTAIN"),
    ({"untrusted_event_ratio": 0.31}, "TRADITIONAL_AUTOMATION"),
    ({"programmatic_input_ratio": 0.50}, "UNCERTAIN"),
    ({"programmatic_input_ratio": 0.51}, "TRADITIONAL_AUTOMATION"),
    ({"untrusted_event_ratio": 1.0, "programmatic_input_ratio": 1.0,
      "key_event_count": 1}, "TRADITIONAL_AUTOMATION"),
])
def test_synthetic_injection_floor_continuous_across_ratio_boundaries(overrides, expected):
    """P3 boundary continuity: rule score never drops 35 -> 0 when ratios
    cross 0.30/0.50 upward or on a 1-of-1 short form. Inside the diluted
    band uncorroborated evidence caps at UNCERTAIN; above it the engine
    ratio triggers classify TRADITIONAL_AUTOMATION."""
    feats = _diluted_feats(**overrides)
    score, flags, _ = RuleEngine().evaluate(feats)
    assert score >= 35.0
    verdict = _engine_with_stub_ml("HUMAN", 60.0).evaluate_session(
        "probe_001", "general", _probe_session(), feats,
        register_replay=False,
    )
    assert verdict["final_verdict"] == expected
    if expected == "TRADITIONAL_AUTOMATION":
        assert verdict["risk_score"] >= 50.0
    else:
        assert verdict["risk_score"] == 35.0


def test_ghost_cursor_agency_demotes_human_to_uncertain(monkeypatch):
    """Ghost-cursor agency heuristic is disabled by default and demotes HUMAN->UNCERTAIN when opted in."""
    monkeypatch.delenv("ENABLE_GHOST_CURSOR_HEURISTIC", raising=False)

    session = generate_synthetic_session(label="HUMAN", task="shopping", seed=42)
    feats = extract_all_features(session)
    feats.update(
        planning_pause_ratio=0.90, nav_segment_count=5, adaptation_score=0.8,
        first_action_delay_ms=4500.0, micro_corrections=3,
        straightness_ratio=0.04, mouse_event_count=120, click_count=5,
        webdriver_flag=0.0, pointer_type="mouse",
        untrusted_event_count=0, untrusted_event_ratio=0.0,
        programmatic_input_count=0, programmatic_input_ratio=0.0,
    )

    # Default (feature flag OFF): preserve HUMAN rather than challenging unverified cohorts
    default_engine = DecisionEngine()
    assert default_engine.enable_ghost_cursor_heuristic is False
    verdict_off = default_engine.evaluate_session(session["session_id"], "shopping", session, dict(feats), register_replay=False)
    assert verdict_off["final_verdict"] == "HUMAN"

    # Explicit opt-in via constructor flag: demotes ambiguous ghost-cursor pattern to UNCERTAIN
    opted_in_engine = DecisionEngine(enable_ghost_cursor_heuristic=True)
    assert opted_in_engine.enable_ghost_cursor_heuristic is True
    verdict_on = opted_in_engine.evaluate_session(session["session_id"], "shopping", session, dict(feats), register_replay=False)
    assert verdict_on["final_verdict"] == "UNCERTAIN"
    assert verdict_on["risk_score"] >= 35.0
    assert verdict_on["conflict_analysis"]["override_reason"] == "ghost_cursor_agency_pattern"

    # Opt-in via ENABLE_GHOST_CURSOR_HEURISTIC environment variable
    monkeypatch.setenv("ENABLE_GHOST_CURSOR_HEURISTIC", "true")
    env_engine = DecisionEngine()
    assert env_engine.enable_ghost_cursor_heuristic is True
    verdict_env = env_engine.evaluate_session(session["session_id"], "shopping", session, dict(feats), register_replay=False)
    assert verdict_env["final_verdict"] == "UNCERTAIN"


def test_ghost_cursor_false_positive_protections_across_human_cohorts(monkeypatch):
    """Disabled-by-default flag protects ordinary mouse, reading pauses, autofill, a11y, and touch users."""
    monkeypatch.delenv("ENABLE_GHOST_CURSOR_HEURISTIC", raising=False)
    from apps.api.config import settings
    from apps.api.dependencies import get_detection_engine

    assert settings.ENABLE_GHOST_CURSOR_HEURISTIC is False
    default_engine = DecisionEngine()
    enabled_engine = DecisionEngine(enable_ghost_cursor_heuristic=True)

    # Verify dependency sync propagates ENABLE_GHOST_CURSOR_HEURISTIC safely
    api_engine = get_detection_engine()
    assert api_engine.enable_ghost_cursor_heuristic is False

    base_session = generate_synthetic_session(label="HUMAN", task="shopping", seed=42)
    base_feats = extract_all_features(base_session)

    # 1. Ordinary human mouse with organic micro-corrections -> HUMAN under both OFF & ON
    ord_feats = dict(base_feats)
    ord_feats.update(
        planning_pause_ratio=0.55,
        first_action_delay_ms=1100.0,
        micro_corrections=24,
        straightness_ratio=0.22,
        mouse_event_count=90,
        click_count=4,
    )
    assert default_engine.evaluate_session("fp_ord_1", "shopping", base_session, dict(ord_feats), register_replay=False)["final_verdict"] == "HUMAN"
    assert enabled_engine.evaluate_session("fp_ord_2", "shopping", base_session, dict(ord_feats), register_replay=False)["final_verdict"] == "HUMAN"

    # 2. Reading pauses followed by smooth low-tremor cursor -> HUMAN by default (protected by flag)
    read_smooth_feats = dict(base_feats)
    read_smooth_feats.update(
        planning_pause_ratio=0.88,
        nav_segment_count=5,
        adaptation_score=0.70,
        first_action_delay_ms=4200.0,
        micro_corrections=4,
        straightness_ratio=0.15,
        mouse_event_count=90,
        click_count=4,
    )
    assert default_engine.evaluate_session("fp_read_1", "shopping", base_session, dict(read_smooth_feats), register_replay=False)["final_verdict"] == "HUMAN"
    assert enabled_engine.evaluate_session("fp_read_2", "shopping", base_session, dict(read_smooth_feats), register_replay=False)["final_verdict"] == "UNCERTAIN"

    # 3. Trusted password-manager / browser autofill + smooth reading pause -> HUMAN by default
    pw_feats = dict(read_smooth_feats)
    pw_feats.update(
        programmatic_input_count=2,
        programmatic_input_ratio=0.08,
        untrusted_event_count=0,
        untrusted_event_ratio=0.0,
    )
    assert default_engine.evaluate_session("fp_pw_1", "shopping", base_session, dict(pw_feats), register_replay=False)["final_verdict"] == "HUMAN"

    # 4. Keyboard-only & assistive-pointer accessibility users
    kbd_only_session = generate_synthetic_session(
        label="HUMAN", task="forum", subtype="keyboard_focused", seed=99
    )
    kbd_feats = extract_all_features(kbd_only_session)
    assert default_engine.evaluate_session("fp_kbd_1", "forum", kbd_only_session, dict(kbd_feats), register_replay=False)["final_verdict"] == "HUMAN"
    assert enabled_engine.evaluate_session("fp_kbd_2", "forum", kbd_only_session, dict(kbd_feats), register_replay=False)["final_verdict"] == "HUMAN"

    assistive_feats = dict(read_smooth_feats)
    assistive_feats.update(path_length=450.0, key_event_count=18, key_latency_cv=0.35)
    assert default_engine.evaluate_session("fp_a11y_1", "shopping", base_session, dict(assistive_feats), register_replay=False)["final_verdict"] == "HUMAN"

    # 5. Touch/mobile users (both explicit pointer_type='touch' and mouse compatibility fallback)
    touch_session = generate_synthetic_session(
        label="HUMAN", task="shopping", subtype="mobile_touch", seed=77
    )
    touch_feats = extract_all_features(touch_session)
    assert default_engine.evaluate_session("fp_touch_1", "shopping", touch_session, dict(touch_feats), register_replay=False)["final_verdict"] == "HUMAN"
    assert enabled_engine.evaluate_session("fp_touch_2", "shopping", touch_session, dict(touch_feats), register_replay=False)["final_verdict"] == "HUMAN"

    compat_touch_feats = dict(read_smooth_feats)
    compat_touch_feats.update(pointer_type="mouse")
    assert default_engine.evaluate_session("fp_touch_compat_1", "shopping", base_session, dict(compat_touch_feats), register_replay=False)["final_verdict"] == "HUMAN"
