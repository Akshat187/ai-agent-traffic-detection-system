"""Scroll-heavy agentic pacing must not be confident HUMAN.

Live misses 27 Dec 2026 on FogRescue: agent sessions classified HUMAN
96-97% / risk 0-5 with planning_pause_ratio 0.93-0.98, both agentic
cadence flags (0 rule points), anomaly outlier, ML HUMAN 97-98%, only
4-8 micro-corrections over 63-82 trajectory points and
scroll_to_click_ratio 56-63. Strong ML exempted them from
corroborated_agentic_conflict, and too few clicks failed
scripted_agency_pattern's click_count >= 3 gate inside
extreme_agentic_pacing.

Sessions below are synthetic and labelled as such; they match the live
signal profile, they are not captured traces. The fix demotes only to
UNCERTAIN (challenge), never AGENTIC_AI, because a slow real reader
could in principle match and the real-human false-positive rate is
unmeasured.
"""
import math
import random

from packages.core.features import extract_all_features
from packages.detection.engine import DecisionEngine
from packages.generators.seed_data import generate_synthetic_session


def _scroll_heavy_session(segments=8, steps=9, scrolls_per=8,
                          pause_range=(3000, 5000), clicks=1, seed=3,
                          keys=0, pointer_type=None):
    """Segmented mouse bursts, long deliberation pauses, many scrolls,
    almost no clicks (FogRescue agent profile, synthetic)."""
    rng = random.Random(seed)
    mouse, click_events, scrolls, keyboard = [], [], [], []
    t = 1000.0
    x, y = 100.0, 100.0
    for seg in range(segments):
        t += rng.uniform(*pause_range)
        tx, ty = rng.uniform(150, 1100), rng.uniform(120, 700)
        for i in range(steps):
            f = i / (steps - 1)
            mouse.append({
                "t": t,
                "x": x + (tx - x) * f + math.sin(f * math.pi) * 50
                     + rng.uniform(-3, 3),
                "y": y + (ty - y) * f + math.cos(f * math.pi) * 35
                     + rng.uniform(-3, 3),
                "type": "mousemove",
            })
            t += rng.uniform(20, 45)
        x, y = tx, ty
        if seg < clicks:
            click_events.append({"t": t, "x": x, "y": y, "type": "click"})
        for j in range(scrolls_per):
            scrolls.append({"t": t + j * 50, "type": "scroll",
                            "delta_y": 300})
        t += scrolls_per * 50 + rng.uniform(50, 150)
        if keys and seg == segments - 1:
            for _ in range(keys):
                iv = rng.uniform(120, 420)
                keyboard.append({"t": t, "interval": iv,
                                 "hold": rng.uniform(70, 150),
                                 "is_trusted": True})
                t += iv
    session = {
        "session_id": "synthetic_scroll_heavy_agent_regression",
        "is_synthetic": True,
        "data_source": "synthetic_regression_live_agent_profile",
        "mouse_events": mouse, "click_events": click_events,
        "keyboard_events": keyboard, "scroll_events": scrolls,
        "task_actions": [], "duration_ms": t,
        # SDK reports a bounded active window; live planning ratios
        # were 0.93-0.98 against that window.
        "active_duration_ms": t * 0.82,
    }
    if pointer_type:
        session["browser_signals"] = {"pointer_type": pointer_type}
    return session


def _verdict(session):
    feats = extract_all_features(session)
    verdict = DecisionEngine().evaluate_session(
        session["session_id"], "general", session, feats)
    return feats, verdict


def test_fogrescue_scroll_heavy_agent_not_confident_human():
    feats, verdict = _verdict(_scroll_heavy_session())
    # Signal profile matches the live FogRescue misses.
    assert feats["planning_pause_ratio"] >= 0.90
    assert feats["scroll_to_click_ratio"] >= 25.0
    assert feats["click_count"] <= 2
    assert feats["micro_corrections"] <= 8
    assert "PLANNING_PAUSE_DELIBERATION_PATTERN" in verdict["l1_flags"]
    assert "LLM_TOKEN_INFERENCE_DELIBERATION_CADENCE" in verdict["l1_flags"]
    assert verdict["l3_is_anomaly"] is True
    assert verdict["l2_ml_pred"] == "HUMAN"
    assert verdict["l2_ml_confidence"] >= 75.0  # strong ML, still demoted
    assert verdict["final_verdict"] == "UNCERTAIN"
    assert verdict["risk_score"] >= 35.0
    assert verdict["conflict_analysis"]["override_reason"] == \
        "scroll_heavy_agentic_pacing"


def test_slow_reader_with_clicks_stays_human():
    # Same pauses/scrolls but the reader actually clicks through
    # sections: scroll-to-click ratio collapses, no demotion.
    session = _scroll_heavy_session(clicks=8, pause_range=(1500, 2500))
    session["active_duration_ms"] = session["duration_ms"]
    feats, verdict = _verdict(session)
    assert feats["scroll_to_click_ratio"] < 25.0
    assert verdict["final_verdict"] == "HUMAN"


def test_scroll_heavy_human_moderate_pauses_stays_human():
    # Scroll-heavy browsing at human pause scale: planning ratio
    # below the extreme threshold, no demotion.
    session = _scroll_heavy_session(pause_range=(900, 1600))
    session["active_duration_ms"] = session["duration_ms"]
    feats, verdict = _verdict(session)
    assert feats["planning_pause_ratio"] < 0.90
    assert verdict["final_verdict"] == "HUMAN"


def test_organic_typing_exempt():
    # Organic typing rhythm is human evidence the demotion must respect.
    _feats, verdict = _verdict(_scroll_heavy_session(keys=12))
    assert verdict["final_verdict"] == "HUMAN"


def test_touch_exempt():
    _feats, verdict = _verdict(
        _scroll_heavy_session(pointer_type="touch"))
    assert verdict["final_verdict"] == "HUMAN"


def test_synthetic_human_subtypes_stay_human():
    engine = DecisionEngine()
    for subtype in ("organic_mouse", "keyboard_focused", "mobile_touch",
                    "browsing_human", "copy_paste_filler",
                    "fast_power_user"):
        session = generate_synthetic_session(
            label="HUMAN", task="shopping", seed=42, subtype=subtype)
        feats = extract_all_features(session)
        verdict = engine.evaluate_session(
            session["session_id"], "shopping", session, feats)
        assert verdict["final_verdict"] == "HUMAN", (subtype, verdict)
