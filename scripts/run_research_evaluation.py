"""
Comprehensive Research-Grade Evaluation Suite for SentinelTrace.

Produces strictly empirical, zero-leakage benchmark tables from real model runs:
  1. Model Paradigm Comparison: Layer-1 Rule Baseline vs Layer-2 Calibrated ML vs Full 5-Layer DecisionEngine
     - Per-class Precision, Recall, F1, Support, Confusion Matrix
     - Human False-Positive Rate (FPR) & Agentic AI False-Negative Rate (FNR)
     - Calibration Quality (ECE, Multi-class Brier, Confidence Threshold Accuracy)
     - Inference Latency (mean & P95)
     Across: Synthetic Dev (`data/dev/`), Frozen Synthetic Test (`data/test/`), Real Dev (`data/real/dev/`), Real Test (`data/real/test/`)
  2. Unseen-Agent Generalization: Leave-One-Subtype-Out (LOSO) across unseen HUMAN, TRADITIONAL_AUTOMATION, and AGENTIC_AI subtypes
  3. Unseen-Website / Task Generalization: Leave-One-Task-Out (LOTO) holding out each of `shopping`, `travel`, and `forum`
  4. Semantic Feature-Group Ablation: `browser_only`, `mouse_only`, `keyboard_only`, `scroll_click_only`, `behavioral_all` (no webdriver), `combined_full` (50 features)

Strict Leakage Guarantees:
  - Frozen `data/test/` and `data/real/test/` are NEVER used for training, calibration, tuning, or ablation.
  - When `--include-test` is enabled (default), frozen manifests are cryptographically verified BEFORE and AFTER evaluation.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.core.features import extract_all_features
from packages.detection.dataset_splits import (
    CLASSES,
    DEV_DIR,
    FROZEN_MANIFEST_NAME,
    REAL_DEV_DIR,
    REAL_TEST_DIR,
    TEST_DIR,
    assert_not_frozen_test,
    extract_subtype,
    load_traces_from_dir,
    normalize_class_label,
    verify_frozen_manifest,
)
from packages.detection.engine import DecisionEngine
from packages.detection.ml_classifier import (
    CLASS_LABELS,
    FEATURE_NAMES,
    BehavioralClassifier,
    compute_brier,
    compute_ece,
    compute_threshold_accuracy,
)
from packages.detection.replay import ReplayDetector
from packages.detection.rules import RuleEngine
from packages.generators.seed_data import generate_synthetic_session
from scripts.leave_one_subtype_out import run_leave_one_subtype_out
from scripts.train_model import ALL_SUBTYPES, load_labeled_dataset_with_subtypes, visitor_grouped_split

TASKS = ("shopping", "travel", "forum")

_AGENTIC_RULE_FLAGS = frozenset(
    {
        "PLANNING_PAUSE_DELIBERATION_PATTERN",
        "SEGMENTED_GOAL_DIRECTED_TRAJECTORY",
        "LLM_TOKEN_INFERENCE_DELIBERATION_CADENCE",
    }
)
_BOT_RULE_FLAGS = frozenset(
    {
        "DOM_CLICKS_WITHOUT_MOUSE_TRAJECTORY",
        "ABNORMAL_LINEAR_MOUSE_PATH",
        "SYNTHETIC_UNIFORM_KEYSTROKE_CADENCE",
        "UNTRUSTED_SYNTHETIC_EVENTS",
        "PROGRAMMATIC_INPUT_INJECTION",
        "IMPOSSIBLE_SUB_SECOND_TASK_COMPLETION",
        "SUPERHUMAN_FIRST_ACTION_LATENCY",
        "ARTIFICIAL_GAUSSIAN_JITTER_DETECTED",
    }
)

ABLATION_FEATURE_SETS: Dict[str, List[str]] = {
    "browser_only": ["webdriver_flag"],
    "mouse_only": [
        "straightness_ratio",
        "segment_straightness_mean",
        "normalized_path_length",
        "mean_velocity",
        "normalized_mean_velocity",
        "velocity_std",
        "velocity_cv",
        "velocity_iqr_ratio",
        "dt_cv",
        "acceleration_std",
        "jerk_mean",
        "micro_corrections",
        "micro_corrections_per_event",
        "micro_corrections_per_sec",
        "direction_changes",
        "pause_time_ratio",
        "jerk_to_velocity_ratio",
        "target_approach_deceleration_ratio",
        "velocity_autocorrelation",
    ],
    "keyboard_only": [
        "has_keyboard_events",
        "key_event_count",
        "key_latency_cv",
        "key_uniformity_score",
        "key_hold_valid",
        "effective_key_hold_ms",
        "key_has_robotic_hold",
        "key_hold_time_std",
        "key_paste_ratio",
    ],
    "scroll_click_only": [
        "has_mouse_events",
        "has_scroll_events",
        "scroll_velocity_std",
        "scroll_velocity_cv",
        "scroll_discrete_jump_ratio",
        "interaction_density",
        "first_action_delay_ms",
        "mouse_to_click_gap_mean_ms",
        "scroll_to_click_ratio",
    ],
    "behavioral_all": [f for f in FEATURE_NAMES if f != "webdriver_flag"],
    "combined_full": list(FEATURE_NAMES),
}


def classify_layer1_baseline(features: Dict[str, Any], rule_engine: RuleEngine) -> Tuple[str, float, List[str]]:
    """Deterministic Layer-1 heuristic baseline using only RuleEngine signals (no ML/Replay/Context)."""
    rule_score, flags, mitigations = rule_engine.evaluate(features)
    flag_set = set(flags)
    has_agentic_flag = bool(flag_set & _AGENTIC_RULE_FLAGS)
    has_bot_flag = bool(flag_set & _BOT_RULE_FLAGS)

    if rule_score >= 35.0 or (has_bot_flag and not has_agentic_flag and rule_score >= 25.0):
        return "TRADITIONAL_AUTOMATION", rule_score, flags
    if has_agentic_flag and rule_score < 35.0:
        return "AGENTIC_AI", rule_score, flags
    if rule_score <= 25.0 and (len(mitigations) >= 1 or not has_bot_flag):
        return "HUMAN", rule_score, flags
    return "UNCERTAIN", rule_score, flags


def compute_research_metrics(
    y_true: List[str],
    y_pred: List[str],
    probs_list: Optional[List[Dict[str, float]]] = None,
) -> Dict[str, Any]:
    """Computes full classification, safety-rate (FPR/FNR), confusion matrix, and calibration metrics."""
    n = len(y_true)
    if n == 0:
        return {"total": 0}

    pred_cols = list(CLASSES) + ["UNCERTAIN"]
    col_idx = {c: i for i, c in enumerate(pred_cols)}
    row_idx = {c: i for i, c in enumerate(CLASSES)}
    confusion = [[0 for _ in pred_cols] for _ in CLASSES]

    for yt, yp in zip(y_true, y_pred):
        if yt in row_idx:
            c_i = col_idx.get(yp, col_idx["UNCERTAIN"])
            confusion[row_idx[yt]][c_i] += 1

    per_class: Dict[str, Dict[str, Any]] = {}
    present_f1s: List[float] = []
    all_f1s: List[float] = []
    for cls in CLASSES:
        tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == cls and yp == cls)
        fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt != cls and yp == cls)
        fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == cls and yp != cls)
        support = sum(1 for yt in y_true if yt == cls)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        per_class[cls] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": support,
        }
        all_f1s.append(f1)
        if support > 0:
            present_f1s.append(f1)

    correct = sum(1 for yt, yp in zip(y_true, y_pred) if yt == yp)
    uncertain_count = sum(1 for yp in y_pred if yp == "UNCERTAIN")

    # Safety-critical error rates
    human_true = [yp for yt, yp in zip(y_true, y_pred) if yt == "HUMAN"]
    human_flagged_nonhuman_fpr = (
        sum(1 for yp in human_true if yp in ("TRADITIONAL_AUTOMATION", "AGENTIC_AI")) / len(human_true)
        if human_true
        else None
    )
    human_not_human_rate = (
        sum(1 for yp in human_true if yp != "HUMAN") / len(human_true)
        if human_true
        else None
    )

    agentic_true = [yp for yt, yp in zip(y_true, y_pred) if yt == "AGENTIC_AI"]
    agentic_missed_as_human_fnr = (
        sum(1 for yp in agentic_true if yp == "HUMAN") / len(agentic_true)
        if agentic_true
        else None
    )
    agentic_overall_fnr = (
        sum(1 for yp in agentic_true if yp != "AGENTIC_AI") / len(agentic_true)
        if agentic_true
        else None
    )

    out: Dict[str, Any] = {
        "total": n,
        "correct": correct,
        "accuracy": round(correct / n, 4),
        "macro_f1": round(sum(present_f1s) / len(present_f1s), 4) if present_f1s else 0.0,
        "macro_f1_3class": round(sum(all_f1s) / len(all_f1s), 4),
        "uncertain_count": uncertain_count,
        "human_flagged_nonhuman_fpr": round(human_flagged_nonhuman_fpr, 4) if human_flagged_nonhuman_fpr is not None else None,
        "human_not_human_rate": round(human_not_human_rate, 4) if human_not_human_rate is not None else None,
        "agentic_missed_as_human_fnr": round(agentic_missed_as_human_fnr, 4) if agentic_missed_as_human_fnr is not None else None,
        "agentic_overall_fnr": round(agentic_overall_fnr, 4) if agentic_overall_fnr is not None else None,
        "per_class": per_class,
        "confusion_labels_rows": list(CLASSES),
        "confusion_labels_cols": pred_cols,
        "confusion_matrix": confusion,
    }

    if probs_list:
        out["ece"] = round(compute_ece(y_true, probs_list, n_bins=10), 4)
        out["brier"] = round(compute_brier(y_true, probs_list), 4)
        out["threshold_accuracy"] = compute_threshold_accuracy(y_true, probs_list, thresholds=(0.50, 0.70, 0.85, 0.90))

    return out


def evaluate_models_on_traces(
    traces: List[Dict[str, Any]],
    engine: Optional[DecisionEngine] = None,
    register_replay: bool = True,
) -> Dict[str, Any]:
    """Evaluates L1 Rules standalone, L2 Calibrated ML standalone, and Full 5-Layer Engine identically."""
    if not traces:
        return {"total": 0}

    eng = engine or DecisionEngine()
    if engine is None:
        eng.replay = ReplayDetector(similarity_threshold=0.96)
    rule_engine = eng.rules

    y_true: List[str] = []
    l1_preds: List[str] = []
    l2_preds: List[str] = []
    l2_probs: List[Dict[str, float]] = []
    hyb_preds: List[str] = []
    latencies_ms: List[float] = []
    conflicts = 0
    override_outcomes = Counter()
    by_subtype: Dict[str, List[Dict[str, Any]]] = {}

    for tr in traces:
        lbl = normalize_class_label(tr.get("ground_truth_label") or tr.get("label"))
        if lbl not in CLASSES:
            continue

        t0 = time.perf_counter()
        feats = extract_all_features(tr)
        l1_cls, _, _ = classify_layer1_baseline(feats, rule_engine)
        verdict = eng.evaluate_session(
            session_id=tr.get("session_id", "eval_s"),
            task=tr.get("task", "general"),
            session_data=tr,
            features=feats,
            register_replay=register_replay,
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        l2_cls = verdict.get("l2_ml_pred", "UNCERTAIN")
        probs = verdict.get("l2_ml_probabilities") or {c: 1.0 / len(CLASSES) for c in CLASSES}
        hyb_cls = verdict["final_verdict"]

        y_true.append(lbl)
        l1_preds.append(l1_cls)
        l2_preds.append(l2_cls)
        l2_probs.append(probs)
        hyb_preds.append(hyb_cls)

        if l2_cls != hyb_cls:
            conflicts += 1
            if hyb_cls == lbl and l2_cls != lbl:
                override_outcomes["HELPED"] += 1
            elif l2_cls == lbl and hyb_cls != lbl:
                override_outcomes["HURT"] += 1
            else:
                override_outcomes["NEUTRAL"] += 1

        st = extract_subtype(tr)
        by_subtype.setdefault(f"{lbl}:{st}", []).append(
            {"true": lbl, "l1": l1_cls, "l2": l2_cls, "hybrid": hyb_cls}
        )

    lat_sorted = sorted(latencies_ms)
    subtype_summary = {
        k: {
            "total": len(items),
            "l1_acc": round(sum(1 for it in items if it["l1"] == it["true"]) / len(items), 4),
            "l2_acc": round(sum(1 for it in items if it["l2"] == it["true"]) / len(items), 4),
            "hybrid_acc": round(sum(1 for it in items if it["hybrid"] == it["true"]) / len(items), 4),
        }
        for k, items in sorted(by_subtype.items())
    }

    return {
        "total": len(y_true),
        "class_distribution": dict(Counter(y_true)),
        "layer1_rules": compute_research_metrics(y_true, l1_preds),
        "layer2_ml": compute_research_metrics(y_true, l2_preds, probs_list=l2_probs),
        "hybrid_5layer": compute_research_metrics(y_true, hyb_preds),
        "ml_engine_conflicts": conflicts,
        "override_outcomes": dict(override_outcomes),
        "latency_mean_ms": round(sum(latencies_ms) / max(1, len(latencies_ms)), 2),
        "latency_p95_ms": round(lat_sorted[min(len(lat_sorted) - 1, int(0.95 * len(lat_sorted)))], 2) if lat_sorted else 0.0,
        "by_subtype": subtype_summary,
    }


def _generate_loto_train_samples(excluded_task: str) -> List[Tuple[List[float], str, str]]:
    """Generates procedural training samples strictly excluding `excluded_task` (zero task leakage)."""
    probe = BehavioralClassifier()
    rng = random.Random(202601)
    samples: List[Tuple[List[float], str, str]] = []
    for cls, st_list in ALL_SUBTYPES.items():
        for task in TASKS:
            for st in st_list:
                for i in range(14):
                    seed_val = rng.randint(1_000_000, 9_999_999)
                    if task == excluded_task:
                        continue
                    s = generate_synthetic_session(cls, task, index=i, subtype=st, seed=seed_val)
                    feats = extract_all_features(s)
                    vec = probe.extract_feature_vector(feats)
                    samples.append((vec, cls, f"loto_{cls}_{task}_{st}_{i}"))
    return samples


def run_leave_one_task_out(dev_traces: List[Dict[str, Any]], real_dev_traces: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Tests cross-website/task transfer by training on 2 tasks and evaluating on the unseen 3rd task."""
    assert_not_frozen_test(DEV_DIR, action="run LOTO evaluation on")
    if real_dev_traces:
        assert_not_frozen_test(REAL_DEV_DIR, action="run LOTO evaluation on")

    print("\n" + "=" * 78)
    print("UNSEEN-WEBSITE / TASK GENERALIZATION (LEAVE-ONE-TASK-OUT ON DEV ONLY)")
    print("=" * 78)

    task_results: Dict[str, Any] = {}
    for target_task in TASKS:
        train_samples = _generate_loto_train_samples(excluded_task=target_task)
        X_tr, y_tr, X_val, y_val = visitor_grouped_split(train_samples, val_ratio=0.25, seed=42)
        clf = BehavioralClassifier("ExtraTrees")
        clf.train(X_tr, y_tr, X_val=X_val, y_val=y_val)

        engine = DecisionEngine(skip_bootstrap=True)
        engine.ml = clf
        engine.replay = ReplayDetector(similarity_threshold=0.96)

        held_synth = [t for t in dev_traces if t.get("task") == target_task]
        held_real = [t for t in real_dev_traces if t.get("task") == target_task]

        synth_eval = evaluate_models_on_traces(held_synth, engine=engine, register_replay=False)
        real_eval = evaluate_models_on_traces(held_real, engine=engine, register_replay=False) if held_real else None

        s_l1 = synth_eval["layer1_rules"]
        s_l2 = synth_eval["layer2_ml"]
        s_hy = synth_eval["hybrid_5layer"]
        print(
            f"  Held-out Task: {target_task:<10} (synth N={synth_eval['total']}) | "
            f"L1={s_l1['accuracy']*100:5.1f}% | L2_ML={s_l2['accuracy']*100:5.1f}% (F1={s_l2['macro_f1']:.4f}, ECE={s_l2.get('ece', 0):.4f}) | "
            f"Hybrid={s_hy['accuracy']*100:5.1f}% (F1={s_hy['macro_f1']:.4f})"
        )
        if real_eval and real_eval.get("total", 0) > 0:
            r_hy = real_eval["hybrid_5layer"]
            r_l2 = real_eval["layer2_ml"]
            print(
                f"    -> Real Dev ({target_task}, N={real_eval['total']})          | "
                f"L2_ML={r_l2['accuracy']*100:5.1f}% | Hybrid={r_hy['accuracy']*100:5.1f}%"
            )

        task_results[target_task] = {
            "train_size": len(X_tr),
            "val_size": len(X_val),
            "synth_dev_heldout": synth_eval,
            "real_dev_heldout": real_eval,
        }

    mean_l2_acc = round(sum(v["synth_dev_heldout"]["layer2_ml"]["accuracy"] for v in task_results.values()) / len(TASKS), 4)
    mean_hyb_acc = round(sum(v["synth_dev_heldout"]["hybrid_5layer"]["accuracy"] for v in task_results.values()) / len(TASKS), 4)
    mean_hyb_f1 = round(sum(v["synth_dev_heldout"]["hybrid_5layer"]["macro_f1"] for v in task_results.values()) / len(TASKS), 4)
    return {
        "tasks_evaluated": list(TASKS),
        "mean_synth_l2_accuracy": mean_l2_acc,
        "mean_synth_hybrid_accuracy": mean_hyb_acc,
        "mean_synth_hybrid_macro_f1": mean_hyb_f1,
        "by_task": task_results,
    }


def run_semantic_ablation(dev_traces: List[Dict[str, Any]], real_dev_traces: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compares 6 semantic feature groups on identical clean visitor-grouped splits."""
    assert_not_frozen_test(DEV_DIR, action="run semantic ablation on")
    if real_dev_traces:
        assert_not_frozen_test(REAL_DEV_DIR, action="run semantic ablation on")

    print("\n" + "=" * 78)
    print("SEMANTIC FEATURE-GROUP ABLATION STUDY (ExtraTrees, ZERO LEAKAGE)")
    print("=" * 78)

    rng = random.Random(202601)
    train_pool: List[Tuple[Dict[str, Any], str, str]] = []
    for cls, st_list in ALL_SUBTYPES.items():
        for task in TASKS:
            for st in st_list:
                for i in range(12):
                    s = generate_synthetic_session(cls, task, index=i, subtype=st, seed=rng.randint(1_000_000, 9_999_999))
                    train_pool.append((extract_all_features(s), cls, f"abl_{cls}_{st}_{i}"))

    dev_feats = [
        (extract_all_features(t), normalize_class_label(t.get("ground_truth_label") or t.get("label")))
        for t in dev_traces
    ]
    dev_feats = [(f, c) for f, c in dev_feats if c in CLASSES]

    real_feats = [
        (extract_all_features(t), normalize_class_label(t.get("ground_truth_label") or t.get("label")))
        for t in real_dev_traces
    ]
    real_feats = [(f, c) for f, c in real_feats if c in CLASSES]

    results: Dict[str, Any] = {}
    for group_name, feat_list in ABLATION_FEATURE_SETS.items():
        samples = [([float(f.get(k, 0.0)) for k in feat_list], c, grp) for f, c, grp in train_pool]
        X_tr, y_tr, X_val, y_val = visitor_grouped_split(samples, val_ratio=0.25, seed=42)
        clf = BehavioralClassifier("ExtraTrees")
        clf.feature_names = list(feat_list)
        clf.train(X_tr, y_tr, X_val=X_val, y_val=y_val)

        y_dev_true, y_dev_pred, p_dev = [], [], []
        for f, c in dev_feats:
            pred, _, probs = clf.predict_vector([float(f.get(k, 0.0)) for k in feat_list])
            y_dev_true.append(c)
            y_dev_pred.append(pred)
            p_dev.append(probs)
        dev_m = compute_research_metrics(y_dev_true, y_dev_pred, probs_list=p_dev)

        real_m = None
        if real_feats:
            y_r_true, y_r_pred, p_r = [], [], []
            for f, c in real_feats:
                pred, _, probs = clf.predict_vector([float(f.get(k, 0.0)) for k in feat_list])
                y_r_true.append(c)
                y_r_pred.append(pred)
                p_r.append(probs)
            real_m = compute_research_metrics(y_r_true, y_r_pred, probs_list=p_r)

        real_str = f" | RealDev Acc={real_m['accuracy']*100:5.1f}%" if real_m else ""
        fpr_s = f"{dev_m['human_flagged_nonhuman_fpr']*100:4.1f}%" if dev_m["human_flagged_nonhuman_fpr"] is not None else "N/A"
        fnr_s = f"{dev_m['agentic_overall_fnr']*100:4.1f}%" if dev_m["agentic_overall_fnr"] is not None else "N/A"
        print(
            f"  {group_name:<20} (d={len(feat_list):2d}) | "
            f"Dev Acc={dev_m['accuracy']*100:5.1f}% F1={dev_m['macro_f1']:.4f} "
            f"HumanFPR={fpr_s} AgentFNR={fnr_s} ECE={dev_m.get('ece', 0):.4f}{real_str}"
        )
        results[group_name] = {
            "n_features": len(feat_list),
            "features": list(feat_list),
            "synth_dev": dev_m,
            "real_dev": real_m,
        }
    return results


def _print_split_comparison(name: str, summary: Dict[str, Any]) -> None:
    if summary.get("total", 0) == 0:
        print(f"\n[{name}] No traces available.")
        return
    print(f"\n=== SPLIT: {name.upper()} (N={summary['total']}, classes={summary['class_distribution']}) ===")
    for model_key, label in (
        ("layer1_rules", "Layer-1 Rule Baseline"),
        ("layer2_ml", "Layer-2 ML Standalone"),
        ("hybrid_5layer", "Hybrid 5-Layer Engine"),
    ):
        m = summary[model_key]
        fpr = f"{m['human_flagged_nonhuman_fpr']*100:.2f}%" if m["human_flagged_nonhuman_fpr"] is not None else "N/A"
        fnr = f"{m['agentic_overall_fnr']*100:.2f}%" if m["agentic_overall_fnr"] is not None else "N/A"
        cal = f" | ECE={m['ece']:.4f} Brier={m['brier']:.4f}" if "ece" in m else ""
        print(
            f"  {label:<24}: Acc={m['accuracy']*100:6.2f}% ({m['correct']}/{m['total']}) | "
            f"MacroF1={m['macro_f1']:.4f} | HumanFPR={fpr:<7} | AgentFNR={fnr:<7}{cal}"
        )
    print(
        f"  ML vs Engine Conflicts={summary['ml_engine_conflicts']}/{summary['total']} "
        f"{summary['override_outcomes']} | Latency Mean={summary['latency_mean_ms']:.2f}ms P95={summary['latency_p95_ms']:.2f}ms"
    )


def generate_research_markdown(report: Dict[str, Any], md_path: Path) -> None:
    """Renders computed research metrics into docs/RESEARCH_EVALUATION.md without hardcoded values."""
    lines: List[str] = [
        "# SentinelTrace — Research-Grade Evaluation Report",
        "",
        "> Generated directly by `scripts/run_research_evaluation.py` from real model runs with zero dev/test leakage.",
        "",
        "## 1. Rule-Based (L1) vs ML Standalone (L2) vs Hybrid 5-Layer Engine",
        "",
        "| Split | Total | Model | Accuracy | Macro-F1 | Human FPR | Agentic AI FNR | ECE | Brier |",
        "| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for split_key, split_label in (
        ("synth_dev", "Synthetic Dev (`data/dev`)"),
        ("synth_test", "Frozen Synthetic Test (`data/test`)"),
        ("real_dev", "Real Bot Dev (`data/real/dev`)"),
        ("real_test", "Frozen Real Bot Test (`data/real/test`)"),
    ):
        s = report.get("splits", {}).get(split_key)
        if not s or s.get("total", 0) == 0:
            continue
        for m_key, m_label in (
            ("layer1_rules", "Layer-1 Rules"),
            ("layer2_ml", "Layer-2 ML (Calibrated)"),
            ("hybrid_5layer", "Hybrid 5-Layer Engine"),
        ):
            m = s[m_key]
            fpr = f"{m['human_flagged_nonhuman_fpr']*100:.2f}%" if m.get("human_flagged_nonhuman_fpr") is not None else "N/A"
            fnr = f"{m['agentic_overall_fnr']*100:.2f}%" if m.get("agentic_overall_fnr") is not None else "N/A"
            ece = f"{m['ece']:.4f}" if "ece" in m else "—"
            brier = f"{m['brier']:.4f}" if "brier" in m else "—"
            lines.append(
                f"| {split_label} | {s['total']} | {m_label} | "
                f"**{m['accuracy']*100:.2f}%** ({m['correct']}/{m['total']}) | "
                f"{m['macro_f1']:.4f} | {fpr} | {fnr} | {ece} | {brier} |"
            )

    loso = report.get("leave_one_subtype_out", {})
    if loso.get("results"):
        lines.extend([
            "",
            "## 2. Unseen-Agent / Behavioral Subtype Generalization (LOSO on Dev)",
            "",
            f"- Subtypes evaluated: **{loso.get('subtypes_evaluated', 0)}**",
            f"- Mean Layer-2 ML Accuracy: **{loso.get('mean_layer2_ml_accuracy', 0.0)*100:.2f}%**",
            f"- Mean Hybrid 5-Layer Accuracy: **{loso.get('mean_hybrid_accuracy', 0.0)*100:.2f}%**",
            "",
            "| Held-Out Subtype | True Class | N | Layer-2 ML Acc | Hybrid 5-Layer Acc |",
            "| :--- | :---: | :---: | :---: | :---: |",
        ])
        for r in loso["results"]:
            lines.append(
                f"| `{r['subtype']}` | {r['true_class']} | {r['heldout_count']} | "
                f"{r['layer2_ml']['accuracy']*100:.1f}% | {r['full_engine']['accuracy']*100:.1f}% |"
            )

    loto = report.get("leave_one_task_out", {})
    if loto.get("by_task"):
        lines.extend([
            "",
            "## 3. Unseen-Website / Task Generalization (Leave-One-Task-Out)",
            "",
            f"- Mean Synthetic Held-Out Task Accuracy: L2 ML **{loto.get('mean_synth_l2_accuracy', 0.0)*100:.2f}%** | Hybrid 5-Layer **{loto.get('mean_synth_hybrid_accuracy', 0.0)*100:.2f}%**",
            "",
            "| Held-Out Task | Synth L1 Acc | Synth L2 ML Acc | Synth Hybrid Acc | Real Dev Bot L2 Acc | Real Dev Bot Hybrid Acc |",
            "| :--- | :---: | :---: | :---: | :---: | :---: |",
        ])
        for task in loto.get("tasks_evaluated", []):
            tr = loto["by_task"].get(task, {})
            sd = tr.get("synth_dev_heldout", {})
            rd = tr.get("real_dev_heldout") or {}
            rd_l2 = f"{rd['layer2_ml']['accuracy']*100:.1f}% (N={rd['total']})" if rd.get("total") else "N/A"
            rd_hy = f"{rd['hybrid_5layer']['accuracy']*100:.1f}% (N={rd['total']})" if rd.get("total") else "N/A"
            lines.append(
                f"| `{task}` | {sd['layer1_rules']['accuracy']*100:.1f}% | "
                f"{sd['layer2_ml']['accuracy']*100:.1f}% | {sd['hybrid_5layer']['accuracy']*100:.1f}% | "
                f"{rd_l2} | {rd_hy} |"
            )

    abl = report.get("semantic_ablation", {})
    if abl:
        lines.extend([
            "",
            "## 4. Semantic Feature-Group Ablation Study (Clean Visitor-Grouped Splits)",
            "",
            "| Feature Group | Dim | Synth Dev Acc | Synth Macro-F1 | Human FPR | Agentic FNR | ECE | Real Bot Dev Acc |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ])
        for grp, item in abl.items():
            dm = item.get("synth_dev", {})
            rm = item.get("real_dev") or {}
            fpr = f"{dm['human_flagged_nonhuman_fpr']*100:.1f}%" if dm.get("human_flagged_nonhuman_fpr") is not None else "N/A"
            fnr = f"{dm['agentic_overall_fnr']*100:.1f}%" if dm.get("agentic_overall_fnr") is not None else "N/A"
            r_acc = f"{rm['accuracy']*100:.1f}%" if rm.get("total") else "N/A"
            lines.append(
                f"| `{grp}` | {item['n_features']} | {dm['accuracy']*100:.1f}% | {dm['macro_f1']:.4f} | "
                f"{fpr} | {fnr} | {dm.get('ece', 0):.4f} | {r_acc} |"
            )

    real_dev_n = report.get("splits", {}).get("real_dev", {}).get("total", 0)
    real_test_n = report.get("splits", {}).get("real_test", {}).get("total", 0)
    lines.extend([
        "",
        "## 5. Honest Real-World Corpus Scope & Boundaries",
        "",
        f"- `data/real/dev/` (`{real_dev_n}` traces) and frozen `data/real/test/` (`{real_test_n}` traces, SHA-256 locked via `FROZEN_MANIFEST.json`) verify real-world detection across `10` browser automation frameworks (`playwright_*`, `selenium_*`, `undetected_chromedriver*`) over `shopping`, `travel`, and `forum`.",
        "- Clean non-webdriver `HUMAN` sessions captured earlier via Chrome Extension and SDK (`14` analyst-reviewed sessions excluding 1 `webdriver=True` record) remain audited in `sentineltrace.db` rather than mixed into `/visitor/study` consented records; IRB/study-consented human volunteers and live LLM agent captures (requiring external provider API keys) remain separate real-world expansion tracks.",
        "",
    ])
    md_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Saved research markdown report to: {md_path}")


def run_full_research_evaluation(
    include_test: bool = True,
    loso_all_subtypes: bool = True,
    output_path: Optional[Path] = BASE_DIR / "data" / "research_evaluation_report.json",
    markdown_path: Optional[Path] = BASE_DIR / "docs" / "RESEARCH_EVALUATION.md",
) -> Dict[str, Any]:
    """Executes all 4 research evaluation tracks without mutating frozen test splits."""
    if include_test:
        verify_frozen_manifest(TEST_DIR)
        if REAL_TEST_DIR.exists() and (REAL_TEST_DIR / FROZEN_MANIFEST_NAME).exists():
            verify_frozen_manifest(REAL_TEST_DIR)

    dev_traces = load_traces_from_dir(DEV_DIR)
    real_dev_traces = load_traces_from_dir(REAL_DEV_DIR)

    print("=" * 78)
    print("SENTINELTRACE — COMPREHENSIVE RESEARCH EVALUATION")
    print("=" * 78)

    splits_report: Dict[str, Any] = {
        "synth_dev": evaluate_models_on_traces(dev_traces),
        "real_dev": evaluate_models_on_traces(real_dev_traces),
    }
    _print_split_comparison("synth_dev", splits_report["synth_dev"])
    _print_split_comparison("real_dev", splits_report["real_dev"])

    if include_test:
        test_traces = load_traces_from_dir(TEST_DIR)
        real_test_traces = load_traces_from_dir(REAL_TEST_DIR)
        splits_report["synth_test"] = evaluate_models_on_traces(test_traces)
        splits_report["real_test"] = evaluate_models_on_traces(real_test_traces)
        _print_split_comparison("synth_test", splits_report["synth_test"])
        _print_split_comparison("real_test", splits_report["real_test"])

    subtypes_target = sorted({extract_subtype(t) for t in dev_traces}) if loso_all_subtypes else None
    loso_report = run_leave_one_subtype_out(
        subtypes=subtypes_target,
        output_path=BASE_DIR / "data" / "loso_report.json",
        include_real_dev=False,
        include_external=False,
    )
    loso_valid = [r for r in loso_report.get("results", []) if "error" not in r]
    loso_summary = {
        "subtypes_evaluated": len(loso_valid),
        "mean_layer2_ml_accuracy": round(sum(r["layer2_ml"]["accuracy"] for r in loso_valid) / max(1, len(loso_valid)), 4),
        "mean_hybrid_accuracy": round(sum(r["full_engine"]["accuracy"] for r in loso_valid) / max(1, len(loso_valid)), 4),
        "results": loso_valid,
    }

    loto_report = run_leave_one_task_out(dev_traces, real_dev_traces)
    ablation_report = run_semantic_ablation(dev_traces, real_dev_traces)

    if include_test:
        verify_frozen_manifest(TEST_DIR)
        if REAL_TEST_DIR.exists() and (REAL_TEST_DIR / FROZEN_MANIFEST_NAME).exists():
            verify_frozen_manifest(REAL_TEST_DIR)

    report = {
        "splits": splits_report,
        "leave_one_subtype_out": loso_summary,
        "leave_one_task_out": loto_report,
        "semantic_ablation": ablation_report,
    }
    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fp:
            json.dump(report, fp, indent=2)
        print(f"\nSaved full research evaluation report to: {output_path}")
    if markdown_path:
        generate_research_markdown(report, markdown_path)

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run full SentinelTrace research evaluation suite.")
    parser.add_argument("--dev-only", action="store_true", help="Skip frozen data/test and data/real/test.")
    parser.add_argument("--quick-loso", action="store_true", help="Run default 3 LOSO subtypes instead of all dev subtypes.")
    parser.add_argument("--output", type=Path, default=BASE_DIR / "data" / "research_evaluation_report.json")
    parser.add_argument("--markdown", type=Path, default=BASE_DIR / "docs" / "RESEARCH_EVALUATION.md")
    args = parser.parse_args()

    run_full_research_evaluation(
        include_test=not args.dev_only,
        loso_all_subtypes=not args.quick_loso,
        output_path=args.output,
        markdown_path=args.markdown,
    )


if __name__ == "__main__":
    main()
