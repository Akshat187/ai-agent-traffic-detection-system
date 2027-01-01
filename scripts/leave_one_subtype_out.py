"""
Leave-One-Subtype-Out (LOSO) Generalization Evaluation for SentinelTrace.

Tests zero-shot generalization to unseen behavioral subtypes by training
BehavioralClassifier (and calibrating temperature T) WITHOUT a target subtype,
then evaluating BOTH Layer-2 ML alone and the full 5-Layer DecisionEngine on
the left-out subtype in data/dev/ (NEVER touching frozen data/test/).

Default held-out subtypes:
  - hybrid_agent   (true class: AGENTIC_AI)
  - evasive        (true class: TRADITIONAL_AUTOMATION)
  - mobile_touch   (true class: HUMAN)

Usage:
  python scripts/leave_one_subtype_out.py
  python scripts/leave_one_subtype_out.py --all-subtypes
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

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
from packages.detection.engine import DecisionEngine
from packages.detection.ml_classifier import BehavioralClassifier
from packages.detection.replay import ReplayDetector
from scripts.train_model import (
    load_external_empirical_dataset,
    load_labeled_dataset_with_subtypes,
    visitor_grouped_split,
)

DEFAULT_LOSO_SUBTYPES = ["hybrid_agent", "evasive", "mobile_touch"]


def _load_dev_pool(include_real_dev: bool = True) -> List[Dict[str, Any]]:
    assert_not_frozen_test(DEV_DIR, action="run LOSO evaluation on")
    traces = load_traces_from_dir(DEV_DIR)
    if include_real_dev and REAL_DEV_DIR.exists():
        assert_not_frozen_test(REAL_DEV_DIR, action="run LOSO evaluation on")
        traces.extend(load_traces_from_dir(REAL_DEV_DIR))
    return traces


class _CachedBatchML:
    """Caches vectorized Layer-2 predictions across LOSO evaluation passes."""

    def __init__(self, base_ml: BehavioralClassifier, feats_list: List[Dict[str, Any]]):
        self.base_ml = base_ml
        self.cache: Dict[int, tuple] = {}
        vectors = [base_ml.extract_feature_vector(f) for f in feats_list]
        raw_probs = base_ml._raw_proba_batch(vectors) if vectors else []
        for f, raw in zip(feats_list, raw_probs):
            cal = base_ml.apply_calibration(raw) if base_ml.is_calibrated else raw
            pred = max(cal, key=cal.get)
            conf = round(cal[pred] * 100.0, 2)
            self.cache[id(f)] = (pred, conf, cal)

    def predict(self, features: Dict[str, Any]):
        key = id(features)
        if key in self.cache:
            return self.cache[key]
        return self.base_ml.predict(features)


def run_loso_for_subtype(
    target_subtype: str,
    dev_traces: List[Dict[str, Any]],
    ext_samples: List,
    full_train_pool: Optional[List] = None,
    precomputed_dev_feats: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    # 1. Build training + calibration set strictly WITHOUT target_subtype or dev leakage
    if full_train_pool is not None:
        train_pool = [item for item in full_train_pool if item[3] != target_subtype]
    else:
        train_pool = load_labeled_dataset_with_subtypes(
            exclude_subtypes=(target_subtype,),
            include_real_dev=False,
        )
    samples = [(vec, lbl, grp) for vec, lbl, grp, _ in train_pool]
    if ext_samples:
        samples.extend(ext_samples)

    X_train, y_train, X_val, y_val = visitor_grouped_split(samples, val_ratio=0.25, seed=42)
    clf = BehavioralClassifier()
    clf.train(X_train, y_train, X_val=X_val, y_val=y_val)

    # 2. Partition dev_traces into left-out subtype vs remaining seen subtypes
    heldout = [t for t in dev_traces if extract_subtype(t) == target_subtype]
    seen = [t for t in dev_traces if extract_subtype(t) != target_subtype]
    if not heldout:
        return {"subtype": target_subtype, "error": "No traces found in data/dev/ for this subtype."}

    true_class = normalize_class_label(heldout[0].get("ground_truth_label") or heldout[0].get("label"))

    feat_map = (
        precomputed_dev_feats
        if precomputed_dev_feats is not None
        else {tr["session_id"]: extract_all_features(tr) for tr in dev_traces}
    )
    cached_ml = _CachedBatchML(clf, list(feat_map.values()))

    # 3. Evaluate Layer-2 ML alone and full 5-Layer DecisionEngine on held-out subtype
    engine = DecisionEngine(skip_bootstrap=True)
    engine.ml = cached_ml
    engine.replay = ReplayDetector(similarity_threshold=0.96)

    ml_preds: List[str] = []
    ml_confs: List[float] = []
    eng_preds: List[str] = []
    eng_confs: List[float] = []
    eng_risks: List[float] = []
    misclassified_examples: List[Dict[str, Any]] = []

    for tr in heldout:
        feats = feat_map[tr["session_id"]]
        ml_cls, ml_conf, _ = cached_ml.predict(feats)
        ml_preds.append(ml_cls)
        ml_confs.append(ml_conf)

        verdict = engine.evaluate_session(
            session_id=tr["session_id"],
            task=tr.get("task", "general"),
            session_data=tr,
            features=feats,
            register_replay=False,
        )
        eng_cls = verdict["final_verdict"]
        eng_preds.append(eng_cls)
        eng_confs.append(verdict["confidence"])
        eng_risks.append(verdict["risk_score"])

        if eng_cls != true_class and len(misclassified_examples) < 5:
            misclassified_examples.append({
                "session_id": tr["session_id"],
                "ml_pred": ml_cls,
                "ml_conf": ml_conf,
                "engine_pred": eng_cls,
                "risk_score": verdict["risk_score"],
                "l1_flags": verdict.get("l1_flags", []),
            })

    # 4. Also measure baseline accuracy on the remaining SEEN subtypes in dev for comparison
    seen_ml_correct = 0
    seen_eng_correct = 0
    for tr in seen:
        lbl = normalize_class_label(tr.get("ground_truth_label") or tr.get("label"))
        feats = feat_map[tr["session_id"]]
        ml_cls, _, _ = cached_ml.predict(feats)
        if ml_cls == lbl:
            seen_ml_correct += 1
        verdict = engine.evaluate_session(
            session_id=tr["session_id"],
            task=tr.get("task", "general"),
            session_data=tr,
            features=feats,
            register_replay=False,
        )
        if verdict["final_verdict"] == lbl:
            seen_eng_correct += 1

    n_held = len(heldout)
    n_seen = max(1, len(seen))
    ml_correct = sum(1 for p in ml_preds if p == true_class)
    eng_correct = sum(1 for p in eng_preds if p == true_class)

    return {
        "subtype": target_subtype,
        "true_class": true_class,
        "heldout_count": n_held,
        "train_size": len(X_train),
        "val_size": len(X_val),
        "layer2_ml": {
            "accuracy": round(ml_correct / n_held, 4),
            "correct": ml_correct,
            "total": n_held,
            "mean_confidence": round(sum(ml_confs) / n_held, 2),
            "pred_distribution": dict(Counter(ml_preds)),
        },
        "full_engine": {
            "accuracy": round(eng_correct / n_held, 4),
            "correct": eng_correct,
            "total": n_held,
            "mean_confidence": round(sum(eng_confs) / n_held, 2),
            "mean_risk_score": round(sum(eng_risks) / n_held, 2),
            "pred_distribution": dict(Counter(eng_preds)),
        },
        "seen_subtypes_dev": {
            "count": len(seen),
            "layer2_ml_accuracy": round(seen_ml_correct / n_seen, 4),
            "full_engine_accuracy": round(seen_eng_correct / n_seen, 4),
        },
        "sample_engine_errors": misclassified_examples,
    }


def run_leave_one_subtype_out(
    subtypes: List[str] = None,
    output_path: Path = BASE_DIR / "data" / "reports" / "loso_report.json",
    include_real_dev: bool = True,
    include_external: bool = False,
) -> Dict[str, Any]:
    dev_traces = _load_dev_pool(include_real_dev=include_real_dev)
    available_subtypes = sorted({extract_subtype(t) for t in dev_traces})
    targets = subtypes or [s for s in DEFAULT_LOSO_SUBTYPES if s in available_subtypes]

    probe = BehavioralClassifier()
    ext_samples = load_external_empirical_dataset(probe) if include_external else []
    full_train_pool = load_labeled_dataset_with_subtypes(include_real_dev=False)
    precomputed_dev_feats = {tr["session_id"]: extract_all_features(tr) for tr in dev_traces}

    print("=" * 78)
    print("SENTINELTRACE — LEAVE-ONE-SUBTYPE-OUT (LOSO) GENERALIZATION SUITE (DEV ONLY)")
    print("=" * 78)

    results = []
    for st in targets:
        res = run_loso_for_subtype(
            st,
            dev_traces,
            ext_samples,
            full_train_pool=full_train_pool,
            precomputed_dev_feats=precomputed_dev_feats,
        )
        results.append(res)
        if "error" in res:
            print(f"[SKIP] {st}: {res['error']}")
            continue
        ml_r = res["layer2_ml"]
        eng_r = res["full_engine"]
        seen_r = res["seen_subtypes_dev"]
        print(
            f"\nHeld-out Subtype: {st} (True Class: {res['true_class']}, N={res['heldout_count']})"
        )
        print(
            f"  Seen-Subtypes Dev Baseline : ML={seen_r['layer2_ml_accuracy']*100:5.1f}% | "
            f"Full Engine={seen_r['full_engine_accuracy']*100:5.1f}%"
        )
        print(
            f"  Unseen Subtype (Layer-2 ML): {ml_r['accuracy']*100:5.1f}% "
            f"({ml_r['correct']}/{ml_r['total']}) | preds={ml_r['pred_distribution']}"
        )
        print(
            f"  Unseen Subtype (5-L Engine): {eng_r['accuracy']*100:5.1f}% "
            f"({eng_r['correct']}/{eng_r['total']}) | preds={eng_r['pred_distribution']}"
        )

    summary = {
        "evaluation_split": "dev",
        "subtypes_tested": [r["subtype"] for r in results],
        "results": results,
    }
    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fp:
            json.dump(summary, fp, indent=2)
        print(f"\nSaved LOSO report to: {output_path}")

    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run leave-one-subtype-out generalization tests on data/dev/.")
    parser.add_argument(
        "--subtypes",
        nargs="+",
        default=None,
        help="Specific subtypes to hold out (default: hybrid_agent evasive mobile_touch).",
    )
    parser.add_argument(
        "--all-subtypes",
        action="store_true",
        help="Evaluate leaving out every subtype present in data/dev/.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=BASE_DIR / "data" / "reports" / "loso_report.json",
        help="Output JSON report path.",
    )
    parser.add_argument(
        "--include-external",
        action="store_true",
        help="Opt-in external traces (default matches train_model.py without synthetic download fallback).",
    )
    args = parser.parse_args()

    selected = None
    if args.all_subtypes:
        pool = _load_dev_pool()
        selected = sorted({extract_subtype(t) for t in pool})
    elif args.subtypes:
        selected = args.subtypes

    run_leave_one_subtype_out(subtypes=selected, output_path=args.output, include_external=args.include_external)
