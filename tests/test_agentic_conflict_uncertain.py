"""Corroborated agentic cadence must not be confident HUMAN.

Live miss 27 Dec 2026 (session st_my5c1s3n_wq9t29w): an explicit
AI-agent visit across 7+ Muhurat sections with planning pauses was
classified HUMAN 75% / risk 5. Planning-pause and inference-gap flags
both fired (0 rule points by design), natural-mouse/dwell mitigations
cancelled the risk points, ML said HUMAN at only 65%, and the anomaly
layer said OUTLIER.

The synthetic session below is labelled synthetic honestly; it matches
that signal profile (both agentic flags, segmented navigation, anomaly
outlier, unconfident HUMAN ML), it is not a real captured trace. The
fix demotes this corroborated conflict to UNCERTAIN (challenge), never
asserts AGENTIC_AI on cadence alone, because a human reading with
pauses can fire either flag alone and the real-human false-positive
rate is unmeasured.
"""
import math
import random

from packages.core.features import extract_all_features
from packages.detection.engine import DecisionEngine
from packages.generators.seed_data import generate_synthetic_session


def _segmented_session(steps_per_segment=10, pause_range=(1500, 3500),
                       segments=7):
    """Goal-directed segmented navigation with deliberation pauses and
    organic-looking curved mouse bursts (agent-shaped, synthetic)."""
    rng = random.Random(7)
    mouse, clicks, tasks, scrolls = [], [], [], []
    t = 1000.0
    x, y = 100.0, 100.0
    for _seg in range(segments):
        t += rng.uniform(*pause_range)
        tx, ty = rng.uniform(150, 1100), rng.uniform(120, 700)
        for i in range(steps_per_segment):
            f = i / (steps_per_segment - 1)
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
        "session_id": "synthetic_agentic_conflict_regression",
        "is_synthetic": True,
        "data_source": "synthetic_regression_live_agent_profile",
        "mouse_events": mouse, "click_events": clicks,
        "keyboard_events": [], "scroll_events": scrolls,
        "task_actions": tasks, "duration_ms": t,
    }


def test_corroborated_agentic_conflict_not_confident_human():
    session = _segmented_session()
    feats = extract_all_features(session)
    verdict = DecisionEngine().evaluate_session(
        session["session_id"], "general", session, feats)
    # Signal profile matches the live miss.
    assert "PLANNING_PAUSE_DELIBERATION_PATTERN" in verdict["l1_flags"]
    assert "LLM_TOKEN_INFERENCE_DELIBERATION_CADENCE" in verdict["l1_flags"]
    assert feats["nav_segment_count"] >= 3
    assert verdict["l3_is_anomaly"] is True
    assert verdict["l2_ml_pred"] == "HUMAN"
    assert verdict["l2_ml_confidence"] < 75.0  # not strong-human ML
    # Demoted to UNCERTAIN, not asserted AGENTIC_AI on cadence alone.
    assert verdict["final_verdict"] == "UNCERTAIN"
    assert verdict["risk_score"] >= 35.0
    assert verdict["conflict_analysis"]["override_reason"] == \
        "corroborated_agentic_conflict"
    assert any("agentic" in s.lower()
               for s in verdict["contributing_signals"])


def test_strong_ml_human_shaped_session_stays_human():
    # Same segmented shape with denser organic mouse data: ML is
    # confidently HUMAN, so the conflict demotion must not flip it.
    session = _segmented_session(steps_per_segment=18)
    feats = extract_all_features(session)
    verdict = DecisionEngine().evaluate_session(
        session["session_id"], "general", session, feats)
    assert verdict["l2_ml_pred"] == "HUMAN"
    assert verdict["l2_ml_confidence"] >= 75.0
    assert verdict["final_verdict"] == "HUMAN"


def test_synthetic_human_subtypes_stay_human():
    engine = DecisionEngine()
    for subtype in ("organic_mouse", "keyboard_focused", "mobile_touch",
                    "browsing_human", "copy_paste_filler", "fast_power_user"):
        session = generate_synthetic_session(
            label="HUMAN", task="shopping", seed=42, subtype=subtype)
        feats = extract_all_features(session)
        verdict = engine.evaluate_session(
            session["session_id"], "shopping", session, feats)
        assert verdict["final_verdict"] == "HUMAN", (subtype, verdict)
