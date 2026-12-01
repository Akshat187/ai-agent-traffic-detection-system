"""
Kinematics and Motion Dynamics Calculation Engine for WebSense.
Computes high-resolution physical motion metrics from 2D mouse trajectory data.
"""

import math
from typing import List, Dict, Any, Tuple


def compute_distance(p1: Tuple[float, float], p2: Tuple[float, float]) -> float:
    """Euclidean distance between two 2D points."""
    return math.sqrt((p2[0] - p1[0]) ** 2 + (p2[1] - p1[1]) ** 2)


def compute_angle(p1: Tuple[float, float], p2: Tuple[float, float]) -> float:
    """Direction angle in radians from p1 to p2."""
    return math.atan2(p2[1] - p1[1], p2[0] - p1[0])


def angle_diff(a1: float, a2: float) -> float:
    """Absolute angular difference wrapped to [0, pi]."""
    diff = abs(a1 - a2) % (2 * math.pi)
    if diff > math.pi:
        diff = 2 * math.pi - diff
    return diff


def _empty_kinematics(n: int = 0) -> Dict[str, float]:
    return {
        "mouse_event_count": n,
        "path_length": 0.0,
        "direct_distance": 0.0,
        "straightness_ratio": 1.0,
        "segment_straightness_mean": 1.0,
        "normalized_path_length": 0.0,
        "mean_velocity": 0.0,
        "normalized_mean_velocity": 0.0,
        "velocity_std": 0.0,
        "velocity_cv": 0.0,
        "velocity_iqr_ratio": 0.0,
        "max_velocity": 0.0,
        "mean_acceleration": 0.0,
        "acceleration_std": 0.0,
        "jerk_mean": 0.0,
        "jerk_std": 0.0,
        "direction_changes": 0,
        "micro_corrections": 0,
        "micro_corrections_per_event": 0.0,
        "micro_corrections_per_sec": 0.0,
        "dt_cv": 0.0,
        "pause_count": 0,
        "pause_time_ratio": 0.0,
        "low_speed_ratio": 0.0,
        "curvature_mean": 0.0,
        "angular_velocity_mean": 0.0,
        "jerk_to_velocity_ratio": 0.0,
        "target_approach_deceleration_ratio": 1.0,
        "velocity_autocorrelation": 0.0,
    }


def calculate_kinematics(
    mouse_events: List[Dict[str, Any]],
    viewport_width: float = 1280.0,
    viewport_height: float = 720.0,
) -> Dict[str, float]:
    """
    Extracts deep kinematic motion features from raw mouse events.
    Events format: [{'x': float, 'y': float, 't': float, 'type': str}, ...]
    """
    if not mouse_events or len(mouse_events) < 2:
        return _empty_kinematics(len(mouse_events) if mouse_events else 0)

    # Filter distinct temporal points
    cleaned_events = [mouse_events[0]]
    for ev in mouse_events[1:]:
        if ev["t"] > cleaned_events[-1]["t"] or (ev["x"] != cleaned_events[-1]["x"] or ev["y"] != cleaned_events[-1]["y"]):
            cleaned_events.append(ev)

    n = len(cleaned_events)
    if n < 2:
        return _empty_kinematics(n)

    # 1. Trajectory segments
    distances = []
    dt_list = []
    velocities = []
    angles = []
    path_length = 0.0

    for i in range(1, n):
        p_prev = (cleaned_events[i - 1]["x"], cleaned_events[i - 1]["y"])
        p_curr = (cleaned_events[i]["x"], cleaned_events[i]["y"])
        dist = compute_distance(p_prev, p_curr)
        dt = max(1.0, float(cleaned_events[i]["t"] - cleaned_events[i - 1]["t"]))  # ms
        
        path_length += dist
        distances.append(dist)
        dt_list.append(dt)
        vel = (dist / dt) * 1000.0  # px / sec
        velocities.append(vel)
        angles.append(compute_angle(p_prev, p_curr))

    direct_distance = compute_distance(
        (cleaned_events[0]["x"], cleaned_events[0]["y"]),
        (cleaned_events[-1]["x"], cleaned_events[-1]["y"])
    )
    
    # Straightness ratio (0 to 1; 1 = perfectly straight robot line, <0.75 = natural curved human trajectory)
    straightness_ratio = (direct_distance / path_length) if path_length > 0 else 1.0
    straightness_ratio = min(1.0, max(0.0, straightness_ratio))

    # 2. Accelerations (d_vel / dt)
    accelerations = []
    for i in range(1, len(velocities)):
        dv = velocities[i] - velocities[i - 1]
        dt = (dt_list[i] + dt_list[i - 1]) / 2.0
        acc = (dv / max(1.0, dt)) * 1000.0  # px / sec^2
        accelerations.append(acc)

    # 3. Jerk (d_acc / dt)
    jerks = []
    for i in range(1, len(accelerations)):
        da = accelerations[i] - accelerations[i - 1]
        dt = dt_list[i]
        jerk = (da / max(1.0, dt)) * 1000.0  # px / sec^3
        jerks.append(abs(jerk))

    # 4. Direction changes & micro-corrections
    direction_changes = 0
    micro_corrections = 0
    angle_diffs = []

    for i in range(1, len(angles)):
        ad = angle_diff(angles[i], angles[i - 1])
        angle_diffs.append(ad)
        # Direction change threshold (> 45 deg)
        if ad > (math.pi / 4.0):
            direction_changes += 1
        # Micro-correction: small sharp angle jitter (between 15 deg and 90 deg with small distance)
        if (math.pi / 12.0) <= ad <= (math.pi / 2.0) and distances[i] < 35:
            micro_corrections += 1

    # 5. Pauses and Low-Speed Analysis
    total_time = sum(dt_list)
    pause_time = 0.0
    pause_count = 0
    low_speed_time = 0.0

    for i, vel in enumerate(velocities):
        dt = dt_list[i]
        if vel < 10.0:  # nearly still
            pause_time += dt
            if dt > 150.0:
                pause_count += 1
        elif vel < 100.0:  # low speed fine movement
            low_speed_time += dt

    pause_time_ratio = (pause_time / total_time) if total_time > 0 else 0.0
    low_speed_ratio = (low_speed_time / total_time) if total_time > 0 else 0.0

    # 6. Fitts's Law Target Approach Deceleration Ratio
    # Natural human movements exhibit sharp deceleration (homing phase) during final ~20% of path.
    # Synthetic/evasive bots maintain constant velocity or terminate abruptly without deceleration.
    if len(velocities) >= 5:
        split_idx = int(len(velocities) * 0.8)
        early_vels = velocities[:split_idx]
        final_vels = velocities[split_idx:]
        max_early = max(early_vels) if early_vels else 1.0
        mean_final = sum(final_vels) / len(final_vels) if final_vels else 0.0
        target_approach_decel = mean_final / max(1.0, max_early)
    else:
        target_approach_decel = 1.0

    # 7. Lag-1 Velocity Autocorrelation
    # In organic movement, physiological momentum creates positive autocorrelation between successive velocity deltas.
    # In evasive bots injecting uncorrelated Gaussian noise (dx ~ N(0, sigma^2)), consecutive deltas have negative/near-zero autocorrelation.
    vel_diffs = [velocities[i] - velocities[i - 1] for i in range(1, len(velocities))]
    if len(vel_diffs) >= 4:
        m_vd = sum(vel_diffs) / len(vel_diffs)
        var_vd = sum((x - m_vd) ** 2 for x in vel_diffs)
        if var_vd > 1e-5:
            cov = sum((vel_diffs[i] - m_vd) * (vel_diffs[i + 1] - m_vd) for i in range(len(vel_diffs) - 1))
            autocorr = cov / var_vd
        else:
            autocorr = 0.0
    else:
        autocorr = 0.0

    # Summary statistics helper
    def mean_std(arr):
        if not arr:
            return 0.0, 0.0
        m = sum(arr) / len(arr)
        variance = sum((x - m) ** 2 for x in arr) / len(arr)
        return m, math.sqrt(variance)

    mean_vel, std_vel = mean_std(velocities)
    mean_acc, std_acc = mean_std([abs(a) for a in accelerations])
    mean_jerk, std_jerk = mean_std(jerks)
    mean_curv, _ = mean_std(angle_diffs)
    mean_dt, std_dt = mean_std(dt_list)

    # Scale-normalized & distribution metrics (viewport- and sample-rate-invariant)
    vp_diag = max(100.0, math.hypot(float(viewport_width or 1280.0), float(viewport_height or 720.0)))
    norm_path_length = path_length / vp_diag
    norm_mean_vel = mean_vel / vp_diag
    velocity_cv = (std_vel / mean_vel) if mean_vel > 1e-5 else 0.0
    dt_cv = (std_dt / mean_dt) if mean_dt > 1e-5 else 0.0

    if len(velocities) >= 4:
        sorted_v = sorted(velocities)
        p25 = sorted_v[len(sorted_v) // 4]
        p50 = sorted_v[len(sorted_v) // 2]
        p75 = sorted_v[(3 * len(sorted_v)) // 4]
        velocity_iqr_ratio = (p75 - p25) / max(1.0, p50)
    else:
        velocity_iqr_ratio = 0.0

    # Per-stroke straightness (avoids multi-target back-and-forth collapse to ~0.1)
    seg_straight_vals = []
    seg_start = 0
    for i in range(1, n):
        gap = float(cleaned_events[i]["t"] - cleaned_events[i - 1]["t"])
        if gap > 180.0 or i == n - 1:
            end_idx = i - 1 if gap > 180.0 else i
            if end_idx - seg_start >= 2:
                seg_len = sum(distances[seg_start:end_idx])
                if seg_len > 25.0:
                    seg_direct = compute_distance(
                        (cleaned_events[seg_start]["x"], cleaned_events[seg_start]["y"]),
                        (cleaned_events[end_idx]["x"], cleaned_events[end_idx]["y"]),
                    )
                    seg_straight_vals.append(min(1.0, seg_direct / seg_len))
            seg_start = i
    segment_straightness_mean = (
        sum(seg_straight_vals) / len(seg_straight_vals)
        if seg_straight_vals
        else straightness_ratio
    )

    micro_per_event = micro_corrections / max(1, n)
    micro_per_sec = micro_corrections / max(0.1, total_time / 1000.0) if total_time > 0 else 0.0

    # 8. Jerk-to-Velocity Ratio (Minimum Jerk Principle)
    # Biological arm movement minimizes jerk relative to movement scale.
    # Artificially jittered coordinates blow up 3rd derivative finite differences (jerk >> velocity).
    jerk_to_vel_ratio = (mean_jerk / (mean_vel + 1.0)) if mean_vel >= 0 else 0.0

    return {
        "mouse_event_count": n,
        "path_length": round(path_length, 2),
        "direct_distance": round(direct_distance, 2),
        "straightness_ratio": round(straightness_ratio, 4),
        "segment_straightness_mean": round(segment_straightness_mean, 4),
        "normalized_path_length": round(norm_path_length, 4),
        "mean_velocity": round(mean_vel, 2),
        "normalized_mean_velocity": round(norm_mean_vel, 4),
        "velocity_std": round(std_vel, 2),
        "velocity_cv": round(velocity_cv, 4),
        "velocity_iqr_ratio": round(velocity_iqr_ratio, 4),
        "max_velocity": round(max(velocities) if velocities else 0.0, 2),
        "mean_acceleration": round(mean_acc, 2),
        "acceleration_std": round(std_acc, 2),
        "jerk_mean": round(mean_jerk, 2),
        "jerk_std": round(std_jerk, 2),
        "direction_changes": direction_changes,
        "micro_corrections": micro_corrections,
        "micro_corrections_per_event": round(micro_per_event, 4),
        "micro_corrections_per_sec": round(micro_per_sec, 4),
        "dt_cv": round(dt_cv, 4),
        "pause_count": pause_count,
        "pause_time_ratio": round(pause_time_ratio, 4),
        "low_speed_ratio": round(low_speed_ratio, 4),
        "curvature_mean": round(mean_curv, 4),
        "angular_velocity_mean": round(mean_curv / (total_time / 1000.0), 4) if total_time > 0 else 0.0,
        "jerk_to_velocity_ratio": round(jerk_to_vel_ratio, 4),
        "target_approach_deceleration_ratio": round(target_approach_decel, 4),
        "velocity_autocorrelation": round(autocorr, 4),
    }

