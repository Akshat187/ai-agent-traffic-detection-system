"""
Dev-Set Threshold Tuning Script for SentinelTrace.

Tunes DecisionEngine thresholds strictly on data/dev/ (and optional data/real/dev/)
using coordinate search over Macro-F1 and Human false-positive rate.
NEVER reads, tunes on, or touches frozen data/test/.

Saves tuned thresholds to models/thresholds_dev.json.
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
    CLASSES,
    DEV_DIR,
    REAL_DEV_DIR,
    assert_not_frozen_test,
    load_traces_from_dir,
    normalize_class_label,
)
from packages.detection.engine import DEFAULT_THRESHOLDS, DecisionEngine
from packages.detection.replay import ReplayDetector


def _load_dev_dataset(include_real_dev: bool = True) -> List[Tuple[Dict[str, Any], Dict[str, Any], str]]:
    assert_not_frozen_test(DEV_DIR, action="tune thresholds on")
    traces = load_traces_from_dir(DEV_DIR)
    if include_real_dev and REAL_DEV_DIR.exists():
        assert_not_frozen_test(REAL_DEV_DIR, action="tune thresholds on")
        traces.extend(load_traces_from_dir(REAL_DEV_DIR))

    dataset: List[Tuple[Dict[str, Any], Dict[str, Any], str]] = []
    for tr in traces:
        lbl = normalize_class_label(tr.get("ground_truth_label") or tr.get("label"))
        if lbl not in CLASSES:
            continue
        feats = extract_all_features(tr)
        dataset.append((tr, feats, lbl))
    return dataset


class _CachedReplay:
    """Replays precomputed Layer-4 DTW results in O(1) across threshold trials."""
    def __init__(self, cache: Dict[str, Tuple[float, Any, bool]]):
        self.cache = cache

    def check_replay(self, session_id: str, _mouse_events: Any, **_kwargs: Any):
        return self.cache.get(session_id, (0.0, None, False))

    def register_session(self, _session_id: str, _mouse_events: Any, **_kwargs: Any):
        return None


def _precompute_replay_cache(
    dataset: List[Tuple[Dict[str, Any], Dict[str, Any], str]],
) -> Dict[str, Tuple[float, Any, bool]]:
    detector = ReplayDetector(similarity_threshold=0.96)
    cache: Dict[str, Tuple[float, Any, bool]] = {}
    for tr, _, _ in dataset:
        sid = tr["session_id"]
        mev = tr.get("mouse_events", [])
        cache[sid] = detector.check_replay(sid, mev)
        detector.register_session(sid, mev)
    return cache


def _evaluate_thresholds(
    dataset: List[Tuple[Dict[str, Any], Dict[str, Any], str]],
    base_ml,
    thresholds: Dict[str, float],
    replay_cache: Dict[str, Tuple[float, Any, bool]],
) -> Dict[str, Any]:
    engine = DecisionEngine(thresholds=thresholds, skip_bootstrap=True)
    engine.ml = base_ml
    engine.replay = _CachedReplay(replay_cache)

    y_true: List[str] = []
    y_pred: List[str] = []

    for tr, feats, lbl in dataset:
        verdict = engine.evaluate_session(
            session_id=tr["session_id"],
            task=tr.get("task", "general"),
            session_data=tr,
            features=feats,
            register_replay=True,
        )
        y_true.append(lbl)
        y_pred.append(verdict["final_verdict"])

    f1s: List[float] = []
    per_class: Dict[str, Dict[str, float]] = {}
    for cls in CLASSES:
        tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == cls and yp == cls)
        fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt != cls and yp == cls)
        fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == cls and yp != cls)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        f1s.append(f1)
        per_class[cls] = {"precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4)}

    accuracy = sum(1 for yt, yp in zip(y_true, y_pred) if yt == yp) / len(y_true) if y_true else 0.0
    macro_f1 = sum(f1s) / len(f1s) if f1s else 0.0
    human_fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == "HUMAN" and yp != "HUMAN")
    uncertain_count = sum(1 for yp in y_pred if yp == "UNCERTAIN")

    return {
        "accuracy": round(accuracy, 4),
        "macro_f1": round(macro_f1, 4),
        "human_errors": human_fp,
        "uncertain_count": uncertain_count,
        "per_class": per_class,
        "total": len(y_true),
    }


class _CachedML:
    """Caches unchanging Layer-2 ML predictions across threshold coordinate sweeps."""

    def __init__(self, base_ml: Any, dataset: List[Tuple[Dict[str, Any], Dict[str, Any], str]]):
        self.base_ml = base_ml
        self.pred_cache: Dict[int, Any] = {
            id(feats): base_ml.predict(feats)
            for _, feats, _ in dataset
        }

    def predict(self, features: Dict[str, Any]):
        key = id(features)
        if key in self.pred_cache:
            return self.pred_cache[key]
        return self.base_ml.predict(features)

    def predict_with_provenance(self, features: Dict[str, Any]):
        label, conf, probs = self.predict(features)
        return label, conf, probs, {"source": "cached_ml", "model_available": True}


def tune_thresholds_on_dev(
    output_path: Path = BASE_DIR / "models" / "thresholds_dev.json",
    include_real_dev: bool = True,
) -> Dict[str, Any]:
    dataset = _load_dev_dataset(include_real_dev=include_real_dev)
    if not dataset:
        raise RuntimeError(f"No dev traces found in {DEV_DIR}")

    bootstrap_engine = DecisionEngine()
    base_ml = _CachedML(bootstrap_engine.ml, dataset)
    replay_cache = _precompute_replay_cache(dataset)

    current_thresholds = dict(DEFAULT_THRESHOLDS)
    baseline_metrics = _evaluate_thresholds(dataset, base_ml, current_thresholds, replay_cache)
    best_thresholds = dict(current_thresholds)
    best_metrics = dict(baseline_metrics)

    search_space: Dict[str, List[float]] = {
        "ml_human_override_conf": [65.0, 70.0, 75.0, 80.0],
        "rule_automation_med": [30.0, 35.0, 40.0, 45.0],
        "rule_automation_high": [50.0, 55.0, 60.0],
        "ml_agentic_conf_med": [60.0, 65.0, 68.0, 72.0],
        "ml_automation_conf": [60.0, 65.0, 70.0, 75.0],
        "ml_fallback_conf": [70.0, 74.0, 78.0, 82.0],
        "human_max_risk_score": [25.0, 30.0, 35.0],
        "human_max_rule_score": [25.0, 30.0, 35.0],
        "planning_pause_min": [0.25, 0.30, 0.35],
        "llm_gap_min": [0.15, 0.20, 0.25],
        "target_decel_human_max": [0.30, 0.35, 0.40],
        "linear_straightness_med": [0.90, 0.92, 0.94],
    }

    def _score_key(m: Dict[str, Any]) -> Tuple[float, float, int]:
        # Prefer higher macro_f1, then higher accuracy, then fewer human errors
        return (m["macro_f1"], m["accuracy"], -m["human_errors"])

    # Two coordinate-descent passes over dev set
    for _pass in range(2):
        improved = False
        for param, candidates in search_space.items():
            for val in candidates:
                trial = dict(best_thresholds)
                trial[param] = float(val)
                metrics = _evaluate_thresholds(dataset, base_ml, trial, replay_cache)
                if _score_key(metrics) > _score_key(best_metrics):
                    best_thresholds = trial
                    best_metrics = metrics
                    improved = True
        if not improved:
            break

    payload = {
        "tuned_on": "dev",
        "dev_size": len(dataset),
        "baseline_metrics": baseline_metrics,
        "tuned_metrics": best_metrics,
        "thresholds": best_thresholds,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fp:
        json.dump(payload, fp, indent=2)

    print(f"Threshold tuning complete on DEV set ({len(dataset)} traces).")
    print(f"Baseline dev : acc={baseline_metrics['accuracy']:.4f}, macro_f1={baseline_metrics['macro_f1']:.4f}, human_err={baseline_metrics['human_errors']}")
    print(f"Tuned dev    : acc={best_metrics['accuracy']:.4f}, macro_f1={best_metrics['macro_f1']:.4f}, human_err={best_metrics['human_errors']}")
    print(f"Saved tuned thresholds to {output_path}")
    return payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Tune DecisionEngine thresholds strictly on data/dev/.")
    parser.add_argument(
        "--output",
        type=Path,
        default=BASE_DIR / "models" / "thresholds_dev.json",
        help="Destination JSON path for tuned thresholds.",
    )
    parser.add_argument(
        "--no-real-dev",
        action="store_true",
        help="Exclude data/real/dev/ even if present.",
    )
    args = parser.parse_args()
    tune_thresholds_on_dev(output_path=args.output, include_real_dev=not args.no_real_dev)
