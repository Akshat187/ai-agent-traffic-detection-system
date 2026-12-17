"""Extreme agentic pacing must not be classified confident HUMAN.

Live miss 17 Dec 2026 (session st_mxr540a9_zg3lthy): an automated browser
agent on FogRescue was classified HUMAN, risk 5, confidence 97%, although
its rationale listed agentic signals (planning_pause_ratio 1.0, segmented
bursts, goal-directed pauses, adaptation) and rule score was 0. Organic
kinematics + strong HUMAN ML vetoed the agentic profile and counter-signals
cancelled the pacing risk points.

The synthetic session below is labelled synthetic honestly; it matches the
live session's signal profile, it is not a real captured trace. The fix
demotes this extreme pacing combination to UNCERTAIN (challenge), never
asserts AGENTIC_AI on pacing alone, because a long-reading real human could
in principle match and the real-human false-positive rate is unmeasured.
"""
import math
import random

from packages.core.features import extract_all_features
from packages.detection.engine import DecisionEngine
from packages.generators.seed_data import generate_synthetic_session


def _synthetic_agent_profile_session(pause_range=(6000, 12000), segments=8):
    """CDP-style agent: long deliberation pauses, segmented curved mouse
    bursts with micro-corrections, organic typing, adaptive actions."""
    rng = random.Random(7)
    mouse, clicks, keys, tasks, scrolls = [], [], [], [], []
    t = 4000.0
    x, y = 100.0, 100.0
    for seg in range(segments):
        t += rng.uniform(*pause_range)
        tx, ty = rng.uniform(150, 1100), rng.uniform(120, 700)
        steps = 18
        for i in range(steps):
            f = i / (steps - 1)
            mouse.append({
                "t": t,
                "x": x + (tx - x) * f + math.sin(f * math.pi) * 60 + rng.uniform(-3, 3),
                "y": y + (ty - y) * f + math.cos(f * math.pi) * 40 + rng.uniform(-3, 3),
                "type": "mousemove",
            })
            t += rng.uniform(25, 60)
        x, y = tx, ty
        clicks.append({"t": t, "x": x, "y": y, "type": "click"})
        tasks.append({"t": t, "type": "click", "action": "click"})
        t += rng.uniform(200, 600)
        if seg in (2, 5):
            for _ in range(6):
                iv = rng.uniform(120, 420)
                keys.append({"t": t, "interval": iv, "hold": rng.uniform(70, 150),
                             "is_trusted": True})
                t += iv
            tasks.append({"t": t, "type": "type", "action": "type"})
        scrolls.append({"t": t, "type": "scroll", "delta_y": rng.uniform(200, 600)})
        tasks.append({"t": t, "type": "scroll", "action": "scroll"})
    return {
        "session_id": "synthetic_agent_profile_regression",
        "is_synthetic": True,
        "data_source": "synthetic_regression_live_agent_profile",
        "mouse_events": mouse, "click_events": clicks,
        "keyboard_events": keys, "scroll_events": scrolls,
        "task_actions": tasks, "duration_ms": t,
    }


def test_extreme_agentic_pacing_not_confident_human():
    session = _synthetic_agent_profile_session()
    feats = extract_all_features(session)
    # Signal profile matches the live miss.
    assert feats["planning_pause_ratio"] >= 0.85
    assert feats["nav_segment_count"] >= 6
    assert feats["adaptation_score"] >= 0.75
    verdict = DecisionEngine().evaluate_session(
        session["session_id"], "general", session, feats)
    assert verdict["final_verdict"] == "UNCERTAIN"
    assert verdict["risk_score"] >= 35.0
    assert any("agentic" in s.lower()
               for s in verdict["contributing_signals"])


def test_moderate_pacing_human_stays_human():
    # Same shape but human-scale pauses: planning ratio well below extreme.
    session = _synthetic_agent_profile_session(pause_range=(900, 1600))
    feats = extract_all_features(session)
    assert feats["planning_pause_ratio"] < 0.85
    verdict = DecisionEngine().evaluate_session(
        session["session_id"], "general", session, feats)
    assert verdict["final_verdict"] == "HUMAN"


def test_synthetic_human_subtypes_stay_human():
    # Password-manager-adjacent / keyboard / mobile / browsing humans must
    # not be flipped by the pacing demotion.
    engine = DecisionEngine()
    for subtype in ("organic_mouse", "keyboard_focused", "mobile_touch",
                    "browsing_human", "copy_paste_filler", "fast_power_user"):
        session = generate_synthetic_session(
            label="HUMAN", task="shopping", seed=42, subtype=subtype)
        feats = extract_all_features(session)
        verdict = engine.evaluate_session(
            session["session_id"], "shopping", session, feats)
        assert verdict["final_verdict"] == "HUMAN", (subtype, verdict)
