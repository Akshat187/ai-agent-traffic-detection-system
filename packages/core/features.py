"""
Comprehensive Feature Extraction Pipeline for WebSense — v1.2.0

Translates raw multivariant telemetry into unified numerical behavioral feature vectors.

Feature Groups:
  1. Mouse Kinematics      — trajectory, velocity, acceleration, micro-corrections
  2. Keyboard Timing       — interval CV, hold duration (NO character content)
  3. Scroll Dynamics       — velocity, jump patterns, burst behavior
  4. Interaction Rhythm    — task pacing, first-action delay, click intervals
  5. Agency Profile        — planning pauses, nav segments, adaptation, diversity
  6. Environment Signals   — browser flags (supporting evidence only)
"""

import math
from typing import List, Dict, Any
from packages.core.kinematics import calculate_kinematics


def extract_keyboard_features(keyboard_events: List[Dict[str, Any]]) -> Dict[str, float]:
    """
    Extracts privacy-safe keyboard timing dynamics.
    Note: NO text or character contents are ever inspected or processed.
    """
    if not keyboard_events:
        return {
            "key_event_count": 0,
            "key_mean_latency": 0.0,
            "key_latency_std": 0.0,
            "key_latency_cv": 0.0,
            "key_mean_hold_time": 0.0,
            "key_hold_time_std": 0.0,
            "key_hold_valid": 0.0,
            "effective_key_hold_ms": 60.0,
            "key_has_robotic_hold": 0.0,
            "key_paste_count": 0,
            "key_paste_ratio": 0.0,
            "key_burst_count": 0,
            "key_uniformity_score": 0.0
        }

    intervals = []
    holds = []
    pastes = 0
    bursts = 0

    for ev in keyboard_events:
        if ev.get("is_paste", False):
            pastes += 1
        inv = float(ev.get("interval", 0.0))
        hld = float(ev.get("hold", 0.0))
        if inv > 0:
            intervals.append(inv)
            if inv > 1000.0:  # Pause between typing bursts
                bursts += 1
        if hld > 0:
            holds.append(hld)

    def stats(arr):
        if not arr:
            return 0.0, 0.0
        m = sum(arr) / len(arr)
        v = sum((x - m) ** 2 for x in arr) / len(arr)
        return m, math.sqrt(v)

    mean_int, std_int = stats(intervals)
    mean_hld, std_hld = stats(holds)
    
    # Coefficient of variation (CV = std / mean). Bots often have near-0 CV (<0.05) or rigid intervals.
    latency_cv = (std_int / mean_int) if mean_int > 0 else 0.0

    # Scale-free uniformity score in (0, 1]: 1.0 = perfectly uniform intervals, lower = human variance
    uniformity = math.exp(-3.0 * latency_cv) if intervals else 0.0
    paste_ratio = (pastes / len(keyboard_events)) if keyboard_events else 0.0
    hold_valid = 1.0 if len(holds) >= 2 else 0.0
    effective_hold = mean_hld if len(holds) >= 2 else 60.0
    has_robotic_hold = (
        1.0
        if (len(holds) >= 3 and (mean_hld < 18.0 or (mean_hld < 25.0 and latency_cv < 0.10)))
        else 0.0
    )

    return {
        "key_event_count": len(keyboard_events),
        "key_mean_latency": round(mean_int, 2),
        "key_latency_std": round(std_int, 2),
        "key_latency_cv": round(latency_cv, 4),
        "key_mean_hold_time": round(mean_hld, 2),
        "key_hold_time_std": round(std_hld, 2),
        "key_hold_valid": hold_valid,
        "effective_key_hold_ms": round(effective_hold, 2),
        "key_has_robotic_hold": has_robotic_hold,
        "key_paste_count": pastes,
        "key_paste_ratio": round(paste_ratio, 4),
        "key_burst_count": bursts,
        "key_uniformity_score": round(uniformity, 4)
    }


def extract_scroll_features(scroll_events: List[Dict[str, Any]]) -> Dict[str, float]:
    """Extracts scrolling motion velocity, burstiness, and discrete jump patterns."""
    if not scroll_events or len(scroll_events) < 2:
        return {
            "scroll_event_count": len(scroll_events) if scroll_events else 0,
            "scroll_total_distance": 0.0,
            "scroll_velocity_mean": 0.0,
            "scroll_velocity_std": 0.0,
            "scroll_velocity_cv": 0.0,
            "scroll_direction_changes": 0,
            "scroll_discrete_jump_ratio": 0.0,
            "scroll_burst_count": 0
        }

    deltas = []
    velocities = []
    dir_changes = 0
    discrete_jumps = 0
    bursts = 0
    total_dist = 0.0

    for i in range(1, len(scroll_events)):
        prev = scroll_events[i - 1]
        curr = scroll_events[i]
        dt = max(1.0, float(curr.get("t", 0) - prev.get("t", 0)))
        dy = float(curr.get("scroll_y", 0) - prev.get("scroll_y", 0))
        abs_dy = abs(dy)
        total_dist += abs_dy
        deltas.append(abs_dy)

        vel = (abs_dy / dt) * 1000.0
        velocities.append(vel)

        # Direction flip
        if i > 1:
            prev_dy = float(prev.get("scroll_y", 0) - scroll_events[i - 2].get("scroll_y", 0))
            if (dy * prev_dy) < 0:
                dir_changes += 1

        # Discrete jump (e.g. scrollTo instant teleport > 300px in single step)
        if abs_dy > 300 and dt < 30:
            discrete_jumps += 1
        if dt > 800:
            bursts += 1

    mean_v = sum(velocities) / len(velocities) if velocities else 0.0
    var_v = sum((x - mean_v) ** 2 for x in velocities) / len(velocities) if velocities else 0.0
    std_v = math.sqrt(var_v)
    cv_v = (std_v / mean_v) if mean_v > 1e-5 else 0.0
    jump_ratio = (discrete_jumps / len(scroll_events)) if scroll_events else 0.0

    return {
        "scroll_event_count": len(scroll_events),
        "scroll_total_distance": round(total_dist, 2),
        "scroll_velocity_mean": round(mean_v, 2),
        "scroll_velocity_std": round(std_v, 2),
        "scroll_velocity_cv": round(cv_v, 4),
        "scroll_direction_changes": dir_changes,
        "scroll_discrete_jump_ratio": round(jump_ratio, 4),
        "scroll_burst_count": bursts
    }


def extract_interaction_features(
    start_time: float,
    end_time: float,
    click_events: List[Dict[str, Any]],
    task_actions: List[Dict[str, Any]],
    mouse_events: List[Dict[str, Any]],
    keyboard_events: List[Dict[str, Any]]
) -> Dict[str, float]:
    """Extracts overall task pacing, cognitive latency, and interaction rhythm."""
    duration_ms = max(100.0, float(end_time - start_time)) if end_time >= start_time else 1000.0
    
    # First action delay (time from page load until first interaction)
    first_timestamps = []
    if mouse_events:
        first_timestamps.append(mouse_events[0].get("t", 0))
    if keyboard_events:
        first_timestamps.append(keyboard_events[0].get("t", 0))
    if click_events:
        first_timestamps.append(click_events[0].get("t", 0))
    if task_actions:
        first_timestamps.append(task_actions[0].get("t", 0))

    first_action_delay = min(first_timestamps) if first_timestamps else 0.0

    # Click interval variance
    click_intervals = []
    for i in range(1, len(click_events)):
        dt = float(click_events[i].get("t", 0) - click_events[i - 1].get("t", 0))
        if dt > 0:
            click_intervals.append(dt)

    mean_click_inv = sum(click_intervals) / len(click_intervals) if click_intervals else 0.0
    var_click_inv = sum((x - mean_click_inv) ** 2 for x in click_intervals) / len(click_intervals) if click_intervals else 0.0
    std_click_inv = math.sqrt(var_click_inv)

    total_events = (
        len(mouse_events) +
        len(keyboard_events) +
        len(click_events) +
        len(task_actions)
    )
    interaction_density = (total_events / (duration_ms / 1000.0)) if duration_ms > 0 else 0.0

    # Mouse-to-click hover/aiming gap (ms between last mousemove before a click and the click)
    mouse_to_click_gaps = []
    if mouse_events and click_events:
        m_times = sorted(float(m.get("t", 0)) for m in mouse_events)
        for clk in click_events:
            ct = float(clk.get("t", 0))
            prior_t = [mt for mt in m_times if mt <= ct]
            if prior_t:
                mouse_to_click_gaps.append(min(5000.0, max(0.0, ct - prior_t[-1])))
    mouse_to_click_gap_mean = (
        sum(mouse_to_click_gaps) / len(mouse_to_click_gaps)
        if mouse_to_click_gaps
        else 0.0
    )

    return {
        "duration_ms": round(duration_ms, 2),
        "first_action_delay_ms": round(first_action_delay, 2),
        "click_count": len(click_events),
        "click_mean_interval": round(mean_click_inv, 2),
        "click_interval_std": round(std_click_inv, 2),
        "mouse_to_click_gap_mean_ms": round(mouse_to_click_gap_mean, 2),
        "task_action_count": len(task_actions),
        "total_event_count": total_events,
        "interaction_density": round(interaction_density, 2)
    }


def extract_agency_profile_features(
    task_actions: List[Dict[str, Any]],
    mouse_events: List[Dict[str, Any]],
    duration_ms: float,
    click_events: List[Dict[str, Any]] = None,
) -> Dict[str, float]:
    """
    Extracts observable behavioral signals that may indicate autonomous decision-making.

    These are treated as evidence, not proof. Sophisticated human actors may produce
    similar signals, and sophisticated agents may suppress them.

    Agency Profile Features:
      - planning_pause_ratio: fraction of session time in pauses > 800ms (deliberation)
      - nav_segment_count: number of distinct linear path segments (segmented navigation)
      - action_interval_variance: variance between consecutive task action timestamps
      - adaptation_score: ratio of actions after major pauses (context-dependent selection)
      - interaction_diversity_score: entropy of interaction type usage
      - llm_inference_gap_ratio: fraction of session in 1.2s - 6.5s pauses (LLM token generation window)
      - action_burstiness_score: ratio of rapid sub-actions (<400ms) executed after inference pauses
      - cursor_teleport_ratio: fraction of clicks executing without preceding mouse trajectory
    """
    PLANNING_PAUSE_THRESHOLD_MS = 800.0
    LLM_INFERENCE_MIN_MS = 1200.0
    LLM_INFERENCE_MAX_MS = 6500.0

    # -- Cursor Teleport Ratio ---------------------------------------------------------
    # In DOM-direct agents (e.g. Stagehand), clicks happen without preceding continuous movement.
    clicks = click_events or []
    teleport_count = 0
    if clicks:
        if not mouse_events or len(mouse_events) < 3:
            teleport_count = len(clicks)
        else:
            m_points = [(float(m.get("x", 0)), float(m.get("y", 0)), float(m.get("t", 0))) for m in mouse_events]
            for clk in clicks:
                cx, cy, ct = float(clk.get("x", 0)), float(clk.get("y", 0)), float(clk.get("t", 0))
                prior = [p for p in m_points if p[2] <= ct]
                if not prior:
                    teleport_count += 1
                else:
                    last_m = prior[-1]
                    dist = math.sqrt((cx - last_m[0]) ** 2 + (cy - last_m[1]) ** 2)
                    dt = max(1.0, ct - last_m[2])
                    # If cursor was > 180px away and jumped with dt < 30ms or without points
                    if dist > 180.0 and dt < 40.0:
                        teleport_count += 1

    cursor_teleport_ratio = round(teleport_count / len(clicks), 4) if clicks else 0.0
    has_teleport_signature = cursor_teleport_ratio > 0.70

    # -- Action intervals from task_actions (primary bot-vs-agent signal) ---------------
    # LLM-driven agents have 1-5 s gaps between consecutive actions (model inference wait),
    # typically followed by rapid <400ms action bursts or cursor teleports.
    # Human reading/thinking pauses lack these low-entropy post-pause bursts.
    action_intervals = []
    action_interval_mean_ms = 0.0
    task_pause_end_times = []
    llm_gaps_ms = 0.0
    burst_actions = 0

    if len(task_actions) >= 2:
        for i in range(1, len(task_actions)):
            raw_t_curr = task_actions[i].get("t", 0)
            raw_t_prev = task_actions[i - 1].get("t", 0)
            dt = float(raw_t_curr) - float(raw_t_prev)
            if dt > 0:
                action_intervals.append(dt)
                if dt > PLANNING_PAUSE_THRESHOLD_MS:
                    task_pause_end_times.append(float(raw_t_curr))
                # Burstiness: rapid follow-up action (<400ms) after an LLM deliberation pause (>1200ms)
                if i >= 2:
                    prev_dt = float(task_actions[i - 1].get("t", 0)) - float(task_actions[i - 2].get("t", 0))
                    if prev_dt >= LLM_INFERENCE_MIN_MS and dt < 400.0:
                        burst_actions += 1

                # Only count LLM inference gap if followed by a <400ms action burst or high cursor teleportation
                if LLM_INFERENCE_MIN_MS <= dt <= LLM_INFERENCE_MAX_MS:
                    next_dt = None
                    if i + 1 < len(task_actions):
                        next_dt = float(task_actions[i + 1].get("t", 0)) - float(raw_t_curr)
                    if has_teleport_signature or (next_dt is not None and 0 < next_dt < 400.0):
                        llm_gaps_ms += dt

    if action_intervals:
        action_interval_mean_ms = round(
            sum(action_intervals) / len(action_intervals), 2
        )
        mean_ai = action_interval_mean_ms
        var_ai = (
            sum((x - mean_ai) ** 2 for x in action_intervals) / len(action_intervals)
        )
        action_interval_variance = round(math.sqrt(var_ai), 2)
        action_interval_cv = round(action_interval_variance / max(1.0, mean_ai), 4)
    else:
        action_interval_variance = 0.0
        action_interval_cv = 0.0

    # Pause duration distribution entropy across multi-scale temporal buckets
    all_gaps = list(action_intervals)
    if len(mouse_events) >= 2:
        for i in range(1, len(mouse_events)):
            g = float(mouse_events[i].get("t", 0)) - float(mouse_events[i - 1].get("t", 0))
            if g >= 120.0:
                all_gaps.append(g)
    if len(all_gaps) >= 2:
        bins = [0, 0, 0, 0, 0]
        for g in all_gaps:
            if g < 400.0:
                bins[0] += 1
            elif g < 800.0:
                bins[1] += 1
            elif g < 2000.0:
                bins[2] += 1
            elif g < 6500.0:
                bins[3] += 1
            else:
                bins[4] += 1
        tot_g = sum(bins)
        p_ent = 0.0
        for b in bins:
            if b > 0:
                pb = b / tot_g
                p_ent -= pb * math.log2(pb)
        pause_entropy = round(p_ent / math.log2(len(bins)), 4)
    else:
        pause_entropy = 0.0

    action_burstiness_score = (
        round(burst_actions / max(1, len(task_actions) - 1), 4)
        if len(task_actions) >= 2
        else 0.0
    )

    # -- Planning pause ratio & LLM inference gap ratio ---------------------------------
    # Merge overlapping pause intervals (> 800 ms) from mouse and task_actions so pauses
    # are never double-counted toward 1.0 when typing/reading between actions.
    pause_intervals = []
    mouse_pause_end_times = []
    if len(mouse_events) >= 2:
        for i in range(1, len(mouse_events)):
            t_prev = float(mouse_events[i - 1].get("t", 0))
            t_curr = float(mouse_events[i].get("t", 0))
            dt = t_curr - t_prev
            if dt > PLANNING_PAUSE_THRESHOLD_MS:
                pause_intervals.append((t_prev, t_curr))
                mouse_pause_end_times.append(t_curr)
            # Only count mouse-level LLM gaps when corroborated by action bursts or cursor teleports
            if LLM_INFERENCE_MIN_MS <= dt <= LLM_INFERENCE_MAX_MS and (has_teleport_signature or burst_actions > 0):
                llm_gaps_ms += dt

    if len(task_actions) >= 2:
        for i in range(1, len(task_actions)):
            t_prev = float(task_actions[i - 1].get("t", 0))
            t_curr = float(task_actions[i].get("t", 0))
            if (t_curr - t_prev) > PLANNING_PAUSE_THRESHOLD_MS:
                pause_intervals.append((t_prev, t_curr))

    # Merge overlapping intervals
    planning_pause_ms = 0.0
    if pause_intervals:
        pause_intervals.sort(key=lambda iv: iv[0])
        merged_start, merged_end = pause_intervals[0]
        for s_iv, e_iv in pause_intervals[1:]:
            if s_iv <= merged_end:
                merged_end = max(merged_end, e_iv)
            else:
                planning_pause_ms += max(0.0, merged_end - merged_start)
                merged_start, merged_end = s_iv, e_iv
        planning_pause_ms += max(0.0, merged_end - merged_start)

    planning_pause_ratio = (
        (planning_pause_ms / duration_ms) if duration_ms > 0 else 0.0
    )
    planning_pause_ratio = round(min(1.0, planning_pause_ratio), 4)

    llm_inference_gap_ratio = (
        (llm_gaps_ms / duration_ms) if duration_ms > 0 else 0.0
    )
    llm_inference_gap_ratio = round(min(1.0, llm_inference_gap_ratio), 4)

    # -- Navigation segment count -------------------------------------------------------
    # Distinct cursor segments separated by pauses > 400 ms.
    # High count + moderate straightness = agentic hallmark.
    nav_segments = 0
    if len(mouse_events) >= 4:
        segment_pause_threshold = 400.0
        in_segment = False
        for i in range(1, len(mouse_events)):
            dt = (
                float(mouse_events[i].get("t", 0))
                - float(mouse_events[i - 1].get("t", 0))
            )
            if dt > segment_pause_threshold:
                if in_segment:
                    nav_segments += 1
                in_segment = False
            else:
                in_segment = True
        if in_segment:
            nav_segments += 1

    # -- Adaptation score --------------------------------------------------------------
    # Ratio of task actions that occur within 3 s after a planning pause.
    # Higher = more context-sensitive action selection (agentic indicator).
    all_pause_end_times = mouse_pause_end_times + task_pause_end_times
    actions_after_pause = 0
    if task_actions and all_pause_end_times:
        action_times = [float(a.get("t", 0)) for a in task_actions]
        for at in action_times:
            for pet in all_pause_end_times:
                if 0 <= (at - pet) <= 3000:
                    actions_after_pause += 1
                    break

    adaptation_score = round(
        (actions_after_pause / len(task_actions)) if task_actions else 0.0,
        4,
    )

    # -- Interaction diversity score ---------------------------------------------------
    # Shannon entropy of interaction-type usage (mouse, task).
    # Higher diversity = more human-like or agentic; zero = narrow automation.
    type_counts = {"mouse": len(mouse_events), "task": len(task_actions)}
    total = sum(type_counts.values())
    if total > 0:
        entropy = 0.0
        for count in type_counts.values():
            if count > 0:
                p = count / total
                entropy -= p * math.log2(p)
        max_entropy = math.log2(len(type_counts))
        interaction_diversity_score = round(
            entropy / max_entropy if max_entropy > 0 else 0.0, 4
        )
    else:
        interaction_diversity_score = 0.0

    return {
        "planning_pause_ratio": planning_pause_ratio,
        "llm_inference_gap_ratio": llm_inference_gap_ratio,
        "action_burstiness_score": action_burstiness_score,
        "cursor_teleport_ratio": cursor_teleport_ratio,
        "nav_segment_count": nav_segments,
        "action_interval_variance": action_interval_variance,
        "action_interval_cv": action_interval_cv,
        "action_interval_mean_ms": action_interval_mean_ms,
        "pause_entropy": pause_entropy,
        "adaptation_score": adaptation_score,
        "interaction_diversity_score": interaction_diversity_score,
    }


def extract_all_features(session_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Master feature extraction pipeline — v1.2.0.

    Combines:
      - Mouse kinematics (velocity, jerk, straightness, micro-corrections)
      - Keyboard timing dynamics (interval CV, hold durations — NO character content)
      - Scroll dynamics (velocity, jump patterns)
      - Interaction rhythm (pacing, first-action delay)
      - Agency profile signals (planning pauses, nav segments, adaptation)
      - Browser environment signals (supporting evidence only)
    """
    mouse_evs = session_data.get("mouse_events", [])
    kb_evs = session_data.get("keyboard_events", [])
    scroll_evs = session_data.get("scroll_events", [])
    click_evs = session_data.get("click_events", [])
    task_acts = session_data.get("task_actions", [])
    browser = session_data.get("browser_signals", {})
    start_t = float(session_data.get("start_time", 0.0))
    end_t = float(session_data.get("end_time", start_t + session_data.get("duration_ms", 1000.0)))

    # Normalize timestamps: detect if values are Unix seconds (1e9..2e10 range) vs milliseconds.
    # Seed data sends ms (~1.7e12), extension now also sends ms.
    # Guard against legacy payloads that may still send seconds.
    _MS_THRESHOLD = 1e10  # If timestamp > 10 billion, it's already in ms (Unix ms epoch)
    if 0 < start_t < _MS_THRESHOLD and 0 < end_t < _MS_THRESHOLD:
        # Looks like Unix seconds — convert to ms for consistent duration computation
        start_t *= 1000.0
        end_t *= 1000.0

    # Use payload's explicit duration_ms if timestamps are unreliable (e.g. relative t=0)
    payload_duration = session_data.get("duration_ms")
    if payload_duration and float(payload_duration) > 0:
        duration_ms = max(100.0, float(payload_duration))
    elif end_t >= start_t and end_t > 0:
        duration_ms = max(100.0, float(end_t - start_t))
    else:
        duration_ms = 1000.0

    # --- Effective duration for ratio features -----------------------------------
    # Prefer active_duration_ms (bounded engagement window, excludes idle gaps).
    # If the client is an older version that doesn't send it, fall back to raw
    # duration_ms capped at 10 minutes so one idle-open tab can't silently
    # collapse planning_pause_ratio and interaction_density toward zero.
    MAX_EFFECTIVE_DURATION_MS = 600_000.0  # 10 minutes
    raw_active = session_data.get("active_duration_ms")
    if raw_active is not None and float(raw_active) > 0:
        effective_duration_ms = max(100.0, float(raw_active))
    else:
        # Older client: cap raw tab-lifetime duration at 10 min
        effective_duration_ms = max(100.0, min(duration_ms, MAX_EFFECTIVE_DURATION_MS))

    effective_actions = task_acts
    if len(effective_actions) < 2:
        # On real external sites (task='general'), task_actions is empty.
        # Derive discrete action timestamps from clicks, scroll bursts, and key bursts.
        derived: List[Dict[str, Any]] = []
        for c in click_evs:
            derived.append({"action": "click", "t": float(c.get("t", 0))})
        for sc in scroll_evs:
            st = float(sc.get("t", 0))
            if not derived or abs(st - derived[-1]["t"]) >= 300.0:
                derived.append({"action": "scroll", "t": st})
        for kb in kb_evs:
            kt = float(kb.get("t", 0))
            if not derived or abs(kt - derived[-1]["t"]) >= 350.0:
                derived.append({"action": "key_burst", "t": kt})
        derived.sort(key=lambda a: a["t"])
        if len(derived) >= 2:
            effective_actions = derived

    vp_w = float(browser.get("viewport_width", browser.get("screen_width", 1280)) or 1280)
    vp_h = float(browser.get("viewport_height", browser.get("screen_height", 720)) or 720)
    kinematics = calculate_kinematics(mouse_evs, viewport_width=vp_w, viewport_height=vp_h)
    keyboard = extract_keyboard_features(kb_evs)
    scroll = extract_scroll_features(scroll_evs)
    interaction = extract_interaction_features(start_t, end_t, click_evs, effective_actions, mouse_evs, kb_evs)
    agency = extract_agency_profile_features(effective_actions, mouse_evs, effective_duration_ms, click_evs)

    # Environment signals — lowest weight, supporting evidence only
    webdriver = bool(browser.get("webdriver", False))
    touch = bool(browser.get("touch_support", False))
    pointer_type = str(browser.get("pointer_type", "mouse") or "mouse").lower()
    if pointer_type == "touch":
        touch = True
    hardware_threads = int(browser.get("hardware_concurrency", 4) or 4)

    # Trust & programmatic input signals (detects synthetic DOM .click() / page.fill() / Input.insertText)
    trust_checks = (
        [c.get("is_trusted") for c in click_evs if "is_trusted" in c]
        + [k.get("is_trusted") for k in kb_evs if "is_trusted" in k]
        + [
            a.get("details", {}).get("trusted")
            for a in task_acts
            if isinstance(a.get("details"), dict) and "trusted" in a.get("details", {})
        ]
    )
    untrusted_count = sum(1 for t in trust_checks if t is False)
    untrusted_event_ratio = round(untrusted_count / len(trust_checks), 4) if trust_checks else 0.0
    is_trusted_session = 0.0 if untrusted_count > 0 else 1.0

    prog_count = sum(1 for k in kb_evs if k.get("is_programmatic") is True)
    programmatic_input_ratio = round(prog_count / len(kb_evs), 4) if kb_evs else 0.0

    # Same-event linkage: count only keyboard events that are themselves
    # an untrusted programmatic value-set/insert. Session-wide aggregation
    # of untrusted_count + prog_count cannot distinguish script-set input
    # from unrelated human signals (a synthetic site click plus trusted
    # autofill, or one synthetic keydown with no insertion at all), so the
    # diluted-injection rule keys off this count, never the aggregate.
    # Note an extension password-manager fill or site prefill produces the
    # identical same-event signature; the engine therefore caps an
    # uncorroborated diluted flag at UNCERTAIN/challenge (see engine.py).
    def _is_synthetic_value_set(k: Dict[str, Any]) -> bool:
        if k.get("is_trusted") is not False or k.get("is_programmatic") is not True:
            return False
        if k.get("is_paste"):
            return False
        input_type = str(k.get("input_type") or "")
        if "paste" in input_type.lower():
            return False
        if input_type == "synthetic_value_set":
            return True
        try:
            length_delta = abs(float(k.get("length_delta") or 0))
        except (TypeError, ValueError):
            length_delta = 0.0
        return length_delta > 1 or (input_type.startswith("insert") and length_delta >= 1)

    synthetic_injection_count = sum(1 for k in kb_evs if _is_synthetic_value_set(k))
    scroll_to_click_ratio = round(len(scroll_evs) / max(1, len(click_evs)), 4) if (scroll_evs or click_evs) else 0.0

    features = {
        **kinematics,
        **keyboard,
        **scroll,
        **interaction,
        **agency,
        "scroll_to_click_ratio": scroll_to_click_ratio,
        # Presence indicators so ML distinguishes "no typing" from "0ms programmatic typing"
        "has_mouse_events": 1.0 if len(mouse_evs) >= 3 else 0.0,
        "has_keyboard_events": 1.0 if len(kb_evs) >= 1 else 0.0,
        "has_scroll_events": 1.0 if len(scroll_evs) >= 2 else 0.0,
        # Environmental & trust signals
        "webdriver_flag": 1.0 if webdriver else 0.0,
        "touch_support": 1.0 if touch else 0.0,
        "pointer_type": pointer_type,
        "hardware_concurrency": float(hardware_threads),
        "is_trusted": is_trusted_session,
        "untrusted_event_count": untrusted_count,
        "untrusted_event_ratio": untrusted_event_ratio,
        # Absolute count alongside the ratio: a single synthetic_value_set
        # among 87 typed keys is ratio 0.011, but it is still script-set
        # input. Ratio-only thresholds let attackers dilute that evidence
        # by typing the rest of the form "organically" (stealth humanizer).
        "programmatic_input_count": prog_count,
        "programmatic_input_ratio": programmatic_input_ratio,
        # Same-event untrusted programmatic value-sets only (see above).
        "synthetic_input_injection_count": synthetic_injection_count,
        # Expose both durations for dashboard display and diagnostics
        "active_duration_ms": round(effective_duration_ms, 2),
        # Override duration_ms in features dict with effective value so rules.py
        # reads the correct bounded duration for dwell-time checks.
        "duration_ms": round(effective_duration_ms, 2),
    }

    return features

