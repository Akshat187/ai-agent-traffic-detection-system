"""
Layer 1: Rule-Based Detection Engine.

Applies deterministic heuristics and behavioral physics thresholds to distinguish
actor classes. Environment signals (webdriver) are supporting evidence only —
they never independently determine the final classification.

Signal Hierarchy:
  STRONGER — behavioral / contextual:
    - action timing patterns
    - trajectory characteristics
    - typing rhythm
    - scrolling behavior
    - interaction diversity
    - planning pauses

  SUPPORTING — environmental:
    - browser automation indicators (webdriver)
    - browser characteristics
    - environment inconsistencies
"""

from typing import Dict, Any, Tuple, List


class RuleEngine:
    """Configurable rule-based detection engine with explainable point scoring.

    Scores indicate automation likelihood — high scores indicate TRADITIONAL_AUTOMATION
    or AGENTIC_AI patterns. webdriver flag contributes at reduced weight as a
    supporting environmental signal, not primary evidence.
    """

    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {
            # Behavioral signals (strong) — can each independently shift score
            "zero_mouse_with_clicks_penalty": 40.0,
            "perfect_straightness_penalty": 30.0,
            "uniform_keystrokes_penalty": 35.0,
            "instant_completion_penalty": 35.0,
            "superhuman_reaction_penalty": 25.0,
            "planning_pause_bonus": 20.0,       # Supporting agentic pattern
            "segmented_trajectory_bonus": 15.0, # Supporting agentic pattern

            # Environmental signals (supporting only) — reduced weight
            "webdriver_supporting_penalty": 20.0,  # Was 50 — now supporting signal only

            # Human mitigation bonuses
            "human_micro_correction_bonus": 30.0,
            "human_keystroke_jitter_bonus": 20.0,
            "human_dwell_bonus": 15.0,
        }

    def evaluate(self, features: Dict[str, Any]) -> Tuple[float, List[str], List[str]]:
        """
        Evaluates features and returns (rule_score 0-100, automation_flags, human_signals).

        Signal hierarchy is respected:
          - Behavioral signals contribute first and at full weight
          - Environmental signals (webdriver) contribute at reduced weight as supporting evidence
          - Absence of webdriver does NOT indicate human behavior
        """
        risk = 0.0
        flags = []
        mitigations = []

        # ── BEHAVIORAL SIGNALS (primary) ──────────────────────────────────────

        # 1. Clicks present but zero or almost no mouse movement
        # Mobile/touch users and keyboard-only a11y/screen-reader users naturally lack mouse hover paths.
        click_count = features.get("click_count", 0)
        mouse_count = features.get("mouse_event_count", 0)
        key_count = features.get("key_event_count", 0)
        key_cv = features.get("key_latency_cv", 0.0)
        key_hold = features.get("key_mean_hold_time", 0.0)
        # Fast human typists routinely average 25-34ms holds; require <18ms or (<25ms with robotic CV <0.10)
        has_robotic_hold = (0.0 < key_hold < 18.0) or (0.0 < key_hold < 25.0 and key_cv < 0.10)
        is_touch_session = (
            features.get("pointer_type") == "touch"
        ) and not features.get("webdriver_flag")
        is_a11y_keyboard = (
            mouse_count < 3
            and key_count >= 4
            and key_cv >= 0.20
            and not has_robotic_hold
            and not features.get("webdriver_flag")
        )
        if click_count > 0 and mouse_count < 3:
            if is_touch_session:
                mitigations.append("MOBILE_TOUCH_INTERACTION")
            elif is_a11y_keyboard:
                mitigations.append("ACCESSIBILITY_KEYBOARD_NAVIGATION")
            else:
                risk += self.config["zero_mouse_with_clicks_penalty"]
                flags.append("DOM_CLICKS_WITHOUT_MOUSE_TRAJECTORY")

        # 2. Perfectly straight mouse movements (automation signature)
        straightness = features.get("straightness_ratio", 1.0)
        path_length = features.get("path_length", 0.0)
        if straightness > 0.96 and path_length > 150:
            risk += self.config["perfect_straightness_penalty"]
            flags.append("ABNORMAL_LINEAR_MOUSE_PATH")

        # 3. Uniform typing cadence (guarded for short key sequences) or robotic key hold speed
        is_uniform_keys = (key_count >= 10 and key_cv < 0.18) or (key_count >= 4 and key_cv < 0.11)
        if key_count >= 4 and (is_uniform_keys or has_robotic_hold):
            risk += self.config["uniform_keystrokes_penalty"]
            flags.append("SYNTHETIC_UNIFORM_KEYSTROKE_CADENCE")

        # 3b. Untrusted synthetic DOM events (isTrusted === false) or programmatic input injection
        untrusted_ratio = features.get("untrusted_event_ratio", 0.0)
        prog_input_ratio = features.get("programmatic_input_ratio", 0.0)
        if untrusted_ratio > 0.30:
            risk += 35.0
            flags.append("UNTRUSTED_SYNTHETIC_EVENTS")
        if prog_input_ratio > 0.50:
            risk += 25.0
            flags.append("PROGRAMMATIC_INPUT_INJECTION")

        # 4. Instantaneous task completion (<300ms with multiple events)
        duration_ms = features.get("duration_ms", 1000.0)
        total_events = features.get("total_event_count", 0)
        if duration_ms < 300.0 and total_events >= 5:
            risk += self.config["instant_completion_penalty"]
            flags.append("IMPOSSIBLE_SUB_SECOND_TASK_COMPLETION")

        # 5. Superhuman first action delay (<40ms from page load)
        first_action = features.get("first_action_delay_ms", 500.0)
        if 0 < first_action < 40.0:
            risk += self.config["superhuman_reaction_penalty"]
            flags.append("SUPERHUMAN_FIRST_ACTION_LATENCY")

        # 6. Agentic: planning pauses detected (deliberate pre-action deliberation)
        planning_pause_ratio = features.get("planning_pause_ratio", 0.0)
        nav_segments = features.get("nav_segment_count", 0)
        if planning_pause_ratio > 0.30 and nav_segments >= 3:
            flags.append("PLANNING_PAUSE_DELIBERATION_PATTERN")
            # Note: this is an agentic signal, not an automation risk boost

        # 7. Segmented trajectory (agentic hallmark)
        if nav_segments >= 4 and straightness > 0.80 and straightness < 0.98:
            flags.append("SEGMENTED_GOAL_DIRECTED_TRAJECTORY")

        # 8. Evasive Bot Artificial Jitter Detection
        # Evasive bots add artificial jitter to simulate tremor, but they lack human neuromuscular
        # target deceleration (Fitts's law), have sparse micro-corrections (<25), and uniform typing cadence.
        target_decel = features.get("target_approach_deceleration_ratio", 1.0)
        autocorr = features.get("velocity_autocorrelation", 0.0)
        if (straightness < 0.80 and features.get("micro_corrections", 0) < 30 and target_decel > 0.35 and 
            (key_count >= 4 and (key_cv < 0.22 or has_robotic_hold))):
            risk += 35.0
            flags.append("ARTIFICIAL_GAUSSIAN_JITTER_DETECTED")

        # 9. LLM Token Inference Deliberation Cadence (Agentic pattern)
        llm_gap_ratio = features.get("llm_inference_gap_ratio", 0.0)
        if llm_gap_ratio > 0.25:
            flags.append("LLM_TOKEN_INFERENCE_DELIBERATION_CADENCE")

        # ── ENVIRONMENTAL SIGNALS (supporting only) ───────────────────────────

        # 10. Browser automation environment (SUPPORTING SIGNAL ONLY)
        # This signal supports but does not determine classification.
        # Absence does NOT prove human behavior — sophisticated agents mask this.
        if features.get("webdriver_flag", 0.0) == 1.0:
            risk += self.config["webdriver_supporting_penalty"]
            flags.append("AUTOMATION_BROWSER_ENV_DETECTED")
            # Add clarifying note that this is environmental evidence
            flags.append("NOTE_ENV_SIGNAL_SUPPORTING_ONLY")

        # ── HUMAN MITIGATION SIGNALS ──────────────────────────────────────────

        micro_corrections = features.get("micro_corrections", 0)
        has_robotic_hold = (0.0 < key_hold < 35.0)
        is_artificial_jitter = ("ARTIFICIAL_GAUSSIAN_JITTER_DETECTED" in flags)

        if (micro_corrections >= 3 and straightness < 0.85 and not is_artificial_jitter and
            (key_count < 4 or (key_cv >= 0.20 and not has_robotic_hold))):
            risk -= self.config["human_micro_correction_bonus"]
            mitigations.append("NATURAL_MOUSE_MICRO_JITTER_DETECTED")

        # Fitts's Law Target Approach Deceleration (human motor control confirmation)
        target_decel = features.get("target_approach_deceleration_ratio", 1.0)
        if target_decel < 0.45 and straightness < 0.90 and autocorr > 0.05 and not is_artificial_jitter:
            risk -= 20.0
            mitigations.append("FITTS_LAW_HOMING_DECELERATION_DETECTED")

        if key_count >= 5 and key_cv > 0.20 and not has_robotic_hold:
            risk -= self.config["human_keystroke_jitter_bonus"]
            mitigations.append("ORGANIC_KEYSTROKE_TIMING_VARIATION")

        if duration_ms > 8000.0 and features.get("pause_count", 0) >= 1 and not has_robotic_hold:
            risk -= self.config["human_dwell_bonus"]
            mitigations.append("NATURAL_COGNITIVE_DWELL_TIME")

        rule_score = max(0.0, min(100.0, risk))
        return round(rule_score, 2), flags, mitigations

    def evaluate_detailed(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """Same scoring as evaluate(), plus applied points and clamp transparency."""
        score, flags, mitigations = self.evaluate(features)
        points_by_code = {
            "DOM_CLICKS_WITHOUT_MOUSE_TRAJECTORY": self.config["zero_mouse_with_clicks_penalty"],
            "ABNORMAL_LINEAR_MOUSE_PATH": self.config["perfect_straightness_penalty"],
            "SYNTHETIC_UNIFORM_KEYSTROKE_CADENCE": self.config["uniform_keystrokes_penalty"],
            "UNTRUSTED_SYNTHETIC_EVENTS": 35.0,
            "PROGRAMMATIC_INPUT_INJECTION": 25.0,
            "IMPOSSIBLE_SUB_SECOND_TASK_COMPLETION": self.config["instant_completion_penalty"],
            "SUPERHUMAN_FIRST_ACTION_LATENCY": self.config["superhuman_reaction_penalty"],
            "PLANNING_PAUSE_DELIBERATION_PATTERN": 0.0,
            "SEGMENTED_GOAL_DIRECTED_TRAJECTORY": 0.0,
            "ARTIFICIAL_GAUSSIAN_JITTER_DETECTED": 35.0,
            "LLM_TOKEN_INFERENCE_DELIBERATION_CADENCE": 0.0,
            "AUTOMATION_BROWSER_ENV_DETECTED": self.config["webdriver_supporting_penalty"],
            "NOTE_ENV_SIGNAL_SUPPORTING_ONLY": 0.0,
            "MOBILE_TOUCH_INTERACTION": 0.0,
            "ACCESSIBILITY_KEYBOARD_NAVIGATION": 0.0,
            "NATURAL_MOUSE_MICRO_JITTER_DETECTED": -self.config["human_micro_correction_bonus"],
            "FITTS_LAW_HOMING_DECELERATION_DETECTED": -20.0,
            "ORGANIC_KEYSTROKE_TIMING_VARIATION": -self.config["human_keystroke_jitter_bonus"],
            "NATURAL_COGNITIVE_DWELL_TIME": -self.config["human_dwell_bonus"],
        }
        contributions = [
            {"code": code, "kind": "flag", "points": float(points_by_code.get(code, 0.0))}
            for code in flags
        ] + [
            {"code": code, "kind": "mitigation", "points": float(points_by_code.get(code, 0.0))}
            for code in mitigations
        ]
        raw_score = round(sum(item["points"] for item in contributions), 2)
        return {
            "score": score,
            "raw_score": raw_score,
            "clamp_adjustment": round(score - raw_score, 2),
            "flags": flags,
            "mitigations": mitigations,
            "contributions": contributions,
        }




