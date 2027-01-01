"""
Model & Feature-Group Comparison Experiment for SentinelTrace (Dev & LOSO Only).

Evaluates multiple classifier families and feature-group candidates on the
exact same clean visitor-grouped splits:
  - Internal Train (60%) -> Calibration (20%) -> Untouched Internal Test (20%)
  - Unseen Synthetic Dev Split (data/dev/)
  - Unseen Real Browser Bot Dev Split (data/real/dev/)
  - Leave-One-Subtype-Out (LOSO) zero-shot generalization on unseen subtypes

NEVER reads or touches frozen data/test/ or data/real/test/.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.core.features import extract_all_features
from packages.detection.dataset_splits import (
    DEV_DIR,
    REAL_DEV_DIR,
    assert_not_frozen_test,
    extract_subtype,
    load_traces_from_dir,
    normalize_class_label,
)
from packages.detection.ml_classifier import (
    CLASS_LABELS,
    FEATURE_NAMES,
    BehavioralClassifier,
    evaluate_probability_metrics,
)
from packages.generators.seed_data import generate_synthetic_session
from scripts.train_model import (
    ALL_SUBTYPES,
    load_labeled_dataset_with_subtypes,
    visitor_grouped_3way_split,
    visitor_grouped_split,
)

BASELINE_26_FEATURES = [
    "straightness_ratio",
    "mean_velocity",
    "velocity_std",
    "acceleration_std",
    "jerk_mean",
    "micro_corrections",
    "direction_changes",
    "pause_time_ratio",
    "jerk_to_velocity_ratio",
    "target_approach_deceleration_ratio",
    "velocity_autocorrelation",
    "key_latency_cv",
    "key_uniformity_score",
    "scroll_velocity_std",
    "scroll_discrete_jump_ratio",
    "interaction_density",
    "first_action_delay_ms",
    "planning_pause_ratio",
    "llm_inference_gap_ratio",
    "action_burstiness_score",
    "cursor_teleport_ratio",
    "nav_segment_count",
    "action_interval_variance",
    "adaptation_score",
    "interaction_diversity_score",
    "webdriver_flag",
]

CANDIDATE_FEATURE_GROUPS: Dict[str, List[str]] = {
    "baseline_26": BASELINE_26_FEATURES,
    "+keyboard_holds_and_paste": BASELINE_26_FEATURES + [
        "key_mean_hold_time",
        "key_hold_time_std",
        "key_paste_ratio",
    ],
    "+normalized_kinematics": BASELINE_26_FEATURES + [
        "key_mean_hold_time",
        "key_hold_time_std",
        "key_paste_ratio",
        "segment_straightness_mean",
        "normalized_path_length",
        "normalized_mean_velocity",
        "velocity_cv",
        "velocity_iqr_ratio",
        "dt_cv",
        "micro_corrections_per_event",
    ],
    "+rhythm_and_trust": BASELINE_26_FEATURES + [
        "key_mean_hold_time",
        "key_hold_time_std",
        "key_paste_ratio",
        "segment_straightness_mean",
        "normalized_path_length",
        "normalized_mean_velocity",
        "velocity_cv",
        "velocity_iqr_ratio",
        "dt_cv",
        "micro_corrections_per_event",
        "mouse_to_click_gap_mean_ms",
        "scroll_to_click_ratio",
        "action_interval_cv",
        "pause_entropy",
        "untrusted_event_ratio",
        "programmatic_input_ratio",
    ],
    "+presence_and_trust": BASELINE_26_FEATURES + [
        "has_mouse_events",
        "has_keyboard_events",
        "has_scroll_events",
        "key_event_count",
        "key_mean_hold_time",
        "key_hold_time_std",
        "key_paste_ratio",
        "segment_straightness_mean",
        "normalized_path_length",
        "normalized_mean_velocity",
        "velocity_cv",
        "velocity_iqr_ratio",
        "dt_cv",
        "micro_corrections_per_event",
        "mouse_to_click_gap_mean_ms",
        "scroll_to_click_ratio",
        "action_interval_cv",
        "pause_entropy",
        "untrusted_event_ratio",
        "programmatic_input_ratio",
    ],
    "+vetted_v2": BASELINE_26_FEATURES + [
        "has_mouse_events",
        "has_keyboard_events",
        "has_scroll_events",
        "key_event_count",
        "effective_key_hold_ms",
        "key_hold_valid",
        "key_has_robotic_hold",
        "key_hold_time_std",
        "key_paste_ratio",
        "segment_straightness_mean",
        "normalized_path_length",
        "normalized_mean_velocity",
        "velocity_cv",
        "velocity_iqr_ratio",
        "dt_cv",
        "micro_corrections_per_event",
        "micro_corrections_per_sec",
        "scroll_velocity_cv",
        "mouse_to_click_gap_mean_ms",
        "scroll_to_click_ratio",
        "action_interval_cv",
        "pause_entropy",
        "untrusted_event_ratio",
        "programmatic_input_ratio",
    ],
    "vetted_v2_normalized": [
        # Normalized / improved kinematics (replacing raw mean_velocity & raw micro_corrections)
        "straightness_ratio",
        "segment_straightness_mean",
        "normalized_path_length",
        "normalized_mean_velocity",
        "velocity_cv",
        "velocity_iqr_ratio",
        "dt_cv",
        "acceleration_std",
        "jerk_mean",
        "micro_corrections_per_event",
        "micro_corrections_per_sec",
        "direction_changes",
        "pause_time_ratio",
        "jerk_to_velocity_ratio",
        "target_approach_deceleration_ratio",
        "velocity_autocorrelation",
        # Keyboard (Sentinel-safe effective hold + exponential uniformity)
        "has_keyboard_events",
        "key_event_count",
        "key_latency_cv",
        "key_uniformity_score",
        "key_hold_valid",
        "effective_key_hold_ms",
        "key_has_robotic_hold",
        "key_hold_time_std",
        "key_paste_ratio",
        # Scroll & interaction
        "has_mouse_events",
        "has_scroll_events",
        "scroll_velocity_std",
        "scroll_velocity_cv",
        "scroll_discrete_jump_ratio",
        "interaction_density",
        "first_action_delay_ms",
        "mouse_to_click_gap_mean_ms",
        "scroll_to_click_ratio",
        # Agentic rhythm & agency
        "planning_pause_ratio",
        "llm_inference_gap_ratio",
        "action_burstiness_score",
        "cursor_teleport_ratio",
        "nav_segment_count",
        "action_interval_variance",
        "action_interval_cv",
        "pause_entropy",
        "adaptation_score",
        "interaction_diversity_score",
        # Supporting environment / trust signals
        "webdriver_flag",
        "untrusted_event_ratio",
        "programmatic_input_ratio",
    ],
}

MODEL_CANDIDATES = [
    "LogisticRegression",
    "RandomForest",
    "ExtraTrees",
    "GradientBoosting",
    "HistGradientBoosting",
]


def _extract_split_features(traces: List[Dict[str, Any]], feature_names: List[str]):
    X, y = [], []
    for tr in traces:
        lbl = normalize_class_label(tr.get("ground_truth_label") or tr.get("label"))
        if lbl not in CLASS_LABELS:
            continue
        f = extract_all_features(tr)
        X.append([float(f.get(k, 0.0)) for k in feature_names])
        y.append(lbl)
    return X, y


def _eval_clf_on_vectors(clf: BehavioralClassifier, X: List[List[float]], y: List[str]) -> Dict[str, Any]:
    preds, probs = [], []
    for vec in X:
        lbl, _, p = clf.predict_vector(vec)
        preds.append(lbl)
        probs.append(p)
    return evaluate_probability_metrics(y, preds, probs)


def run_feature_ablation(dev_traces, real_dev_traces) -> List[Dict[str, Any]]:
    print("\n=== FEATURE GROUP ABLATION (ExtraTrees on Clean Splits) ===")
    import random
    results = []
    # Pre-generate training pool once so all feature groups see identical sessions
    rng = random.Random(202601)
    session_pool = []
    for cls, st_list in ALL_SUBTYPES.items():
        for task in ["shopping", "travel", "forum"]:
            for st in st_list:
                for i in range(12):
                    s = generate_synthetic_session(
                        cls, task, index=i, subtype=st, seed=rng.randint(1000000, 9999999)
                    )
                    f = extract_all_features(s)
                    session_pool.append((f, cls, f"train_synth_{cls}_{st}_{i}"))

    dev_feats = [(extract_all_features(t), normalize_class_label(t.get("ground_truth_label") or t.get("label"))) for t in dev_traces]
    rdev_feats = [(extract_all_features(t), normalize_class_label(t.get("ground_truth_label") or t.get("label"))) for t in real_dev_traces]

    for group_name, feat_list in CANDIDATE_FEATURE_GROUPS.items():
        samples = [
            ([float(f.get(k, 0.0)) for k in feat_list], cls, grp)
            for f, cls, grp in session_pool
        ]
        X_tr, y_tr, X_val, y_val, X_te, y_te = visitor_grouped_3way_split(samples)
        clf = BehavioralClassifier(model_type="ExtraTrees")
        clf.feature_names = list(feat_list)
        clf.train(X_tr, y_tr, model_name="ExtraTrees", X_val=X_val, y_val=y_val, X_test=X_te, y_test=y_te)

        X_dev = [[float(f.get(k, 0.0)) for k in feat_list] for f, c in dev_feats if c in CLASS_LABELS]
        y_dev = [c for _, c in dev_feats if c in CLASS_LABELS]
        X_rdev = [[float(f.get(k, 0.0)) for k in feat_list] for f, c in rdev_feats if c in CLASS_LABELS]
        y_rdev = [c for _, c in rdev_feats if c in CLASS_LABELS]
        dev_m = _eval_clf_on_vectors(clf, X_dev, y_dev)
        rdev_m = _eval_clf_on_vectors(clf, X_rdev, y_rdev)
        int_m = clf.metrics

        print(
            f"  {group_name:<28s} (d={len(feat_list):2d}) | "
            f"IntTest F1={int_m['f1']:.4f} | SynthDev Acc={dev_m['accuracy']:.4f} F1={dev_m['f1']:.4f} ECE={dev_m['ece']:.4f} | "
            f"RealDevBot Acc={rdev_m['accuracy']:.4f}"
        )
        results.append({
            "feature_group": group_name,
            "n_features": len(feat_list),
            "internal_test": {"accuracy": int_m["accuracy"], "macro_f1": int_m["f1"], "ece": int_m["ece"]},
            "synth_dev": {"accuracy": dev_m["accuracy"], "macro_f1": dev_m["f1"], "ece": dev_m["ece"]},
            "real_dev_bots": {"accuracy": rdev_m["accuracy"], "ece": rdev_m["ece"]},
        })
    return results


def run_model_comparison(dev_traces, real_dev_traces, feature_names: List[str]) -> List[Dict[str, Any]]:
    print("\n=== MODEL COMPARISON ON IDENTICAL CLEAN SPLITS & LOSO ===")
    import random
    rng = random.Random(202601)
    raw_samples = []
    for cls, st_list in ALL_SUBTYPES.items():
        for task in ["shopping", "travel", "forum"]:
            for st in st_list:
                for i in range(12):
                    s = generate_synthetic_session(
                        cls, task, index=i, subtype=st, seed=rng.randint(1000000, 9999999)
                    )
                    f = extract_all_features(s)
                    vec = [float(f.get(k, 0.0)) for k in feature_names]
                    raw_samples.append((vec, cls, f"train_synth_{cls}_{st}_{i}", st))

    samples = [(v, c, g) for v, c, g, _ in raw_samples]
    X_tr, y_tr, X_val, y_val, X_te, y_te = visitor_grouped_3way_split(samples)
    X_dev, y_dev = _extract_split_features(dev_traces, feature_names)
    X_rdev, y_rdev = _extract_split_features(real_dev_traces, feature_names)

    loso_targets = ["stealth_humanized_bot", "straight_mouse_human", "fast_agent", "evasive", "mobile_touch"]
    models_to_try = list(MODEL_CANDIDATES)
    for opt_pkg, opt_name in (("xgboost", "XGBoost"), ("lightgbm", "LightGBM")):
        try:
            __import__(opt_pkg)
            models_to_try.append(opt_name)
        except ImportError:
            pass

    results = []
    for m_name in models_to_try:
        clf = BehavioralClassifier(model_type=m_name)
        clf.feature_names = list(feature_names)
        clf.train(X_tr, y_tr, model_name=m_name, X_val=X_val, y_val=y_val, X_test=X_te, y_test=y_te)

        int_m = clf.metrics
        dev_m = _eval_clf_on_vectors(clf, X_dev, y_dev)
        rdev_m = _eval_clf_on_vectors(clf, X_rdev, y_rdev)

        # LOSO generalization across key challenging unseen subtypes
        loso_scores = {}
        for st in loso_targets:
            held = [t for t in dev_traces if extract_subtype(t) == st]
            if not held:
                continue
            sub_samples = [(v, c, g) for v, c, g, s_st in raw_samples if s_st != st]
            lx_tr, ly_tr, lx_val, ly_val = visitor_grouped_split(sub_samples, val_ratio=0.25, seed=42)
            l_clf = BehavioralClassifier(model_type=m_name)
            l_clf.feature_names = list(feature_names)
            l_clf.train(lx_tr, ly_tr, model_name=m_name, X_val=lx_val, y_val=ly_val)
            X_h, y_h = _extract_split_features(held, feature_names)
            hm = _eval_clf_on_vectors(l_clf, X_h, y_h)
            loso_scores[st] = hm["accuracy"]

        loso_mean = round(sum(loso_scores.values()) / max(1, len(loso_scores)), 4)
        print(
            f"  {m_name:<22s} | IntF1={int_m['f1']:.4f} | "
            f"DevAcc={dev_m['accuracy']:.4f} DevF1={dev_m['f1']:.4f} DevECE={dev_m['ece']:.4f} Brier={dev_m['brier']:.4f} | "
            f"RealDev={rdev_m['accuracy']:.4f} | LOSO_mean={loso_mean:.4f} {loso_scores}"
        )
        results.append({
            "model": m_name,
            "internal_test": {"accuracy": int_m["accuracy"], "macro_f1": int_m["f1"], "ece": int_m["ece"], "brier": int_m["brier"]},
            "synth_dev": {"accuracy": dev_m["accuracy"], "macro_f1": dev_m["f1"], "ece": dev_m["ece"], "brier": dev_m["brier"]},
            "real_dev_bots": {"accuracy": rdev_m["accuracy"], "ece": rdev_m["ece"]},
            "loso_mean_accuracy": loso_mean,
            "loso_by_subtype": loso_scores,
        })
    return results


def main():
    assert_not_frozen_test(DEV_DIR, action="compare models on")
    assert_not_frozen_test(REAL_DEV_DIR, action="compare models on")
    dev_traces = load_traces_from_dir(DEV_DIR)
    real_dev_traces = load_traces_from_dir(REAL_DEV_DIR)

    ablation = run_feature_ablation(dev_traces, real_dev_traces)
    # Pick candidate group with all vetted features (or best dev+real generalization)
    best_group = max(
        ablation,
        key=lambda r: (r["real_dev_bots"]["accuracy"], r["synth_dev"]["macro_f1"], -r["synth_dev"]["ece"]),
    )
    chosen_features = CANDIDATE_FEATURE_GROUPS[best_group["feature_group"]]
    print(f"\nSelected feature group: {best_group['feature_group']} ({len(chosen_features)} features)")

    comparison = run_model_comparison(dev_traces, real_dev_traces, chosen_features)
    out = BASE_DIR / "data" / "reports" / "model_comparison_report.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as fp:
        json.dump({
            "feature_ablation": ablation,
            "selected_feature_group": best_group["feature_group"],
            "selected_features": chosen_features,
            "model_comparison": comparison,
        }, fp, indent=2)
    print(f"\nSaved model comparison report to {out}")


if __name__ == "__main__":
    main()
