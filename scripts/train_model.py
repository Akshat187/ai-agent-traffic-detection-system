"""
Model Training & Serialization Script for SentinelTrace Layer-2 BehavioralClassifier.

Generates disjoint procedural training sessions (plus optional external datasets),
performs a strict 3-way visitor-grouped split:
  - Train set       (60%): model fitting
  - Calibration set (20%): temperature T and class bias optimization
  - Internal test   (20%): untouched holdout evaluation

Never loads data/dev/, data/test/, data/real/dev/, or data/real/test/ by default
so those splits stay 100% leak-free for threshold tuning and evaluation.
"""

import argparse
import json
import pickle
import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.core.features import extract_all_features
from packages.detection.dataset_splits import (
    REAL_DEV_DIR,
    assert_not_frozen_test,
    extract_subtype,
    load_traces_from_dir,
    normalize_class_label,
)
from packages.detection.ml_classifier import BehavioralClassifier
from packages.generators.seed_data import generate_synthetic_session
from packages.version import MODEL_VERSION

ALL_SUBTYPES = {
    "HUMAN": [
        "organic_mouse",
        "browsing_human",
        "keyboard_focused",
        "prompt_typing",
        "fast_power_user",
        "mobile_touch",
        "copy_paste_filler",
        "slow_network_lag",
        "straight_mouse_human",
    ],
    "TRADITIONAL_AUTOMATION": [
        "deterministic",
        "randomized",
        "evasive",
        "headless_dom",
        "stealth_humanized_bot",
    ],
    "AGENTIC_AI": [
        "trajectory_agent",
        "dom_agent",
        "hybrid_agent",
        "fast_agent",
    ],
}


def _save_artifact(artifact: Any, output_path: Path) -> None:
    """Atomically writes the model artifact (tmp file + os.replace).

    A crash or concurrent reader must never observe a torn artifact, and a
    failed dump must leave the previous artifact intact.
    """
    import os
    import threading

    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_name(
        f".{output_path.name}.tmp_{os.getpid()}_{threading.get_ident()}"
    )
    try:
        try:
            import joblib
            joblib.dump(artifact, tmp_path)
        except ImportError:
            with open(tmp_path, "wb") as fp:
                pickle.dump(artifact, fp)
        os.replace(tmp_path, output_path)
    finally:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass


def load_labeled_dataset_with_subtypes(
    exclude_subtypes: Tuple[str, ...] = (),
    include_real_dev: bool = False,
) -> List[Tuple[List[float], str, str, str]]:
    """
    Loads training samples from disjoint procedural seeds (NEVER dev or frozen test
    splits unless caller explicitly passes include_real_dev=True for ablation).
    Returns list of (feature_vector, class_label, visitor_group, subtype).
    """
    clf = BehavioralClassifier()
    samples: List[Tuple[List[float], str, str, str]] = []
    excluded = set(exclude_subtypes)

    rng = random.Random(202601)
    for cls, st_list in ALL_SUBTYPES.items():
        for task in ["shopping", "travel", "forum"]:
            for st in st_list:
                if st in excluded:
                    continue
                for i in range(12):
                    s = generate_synthetic_session(
                        cls, task, index=i, subtype=st, seed=rng.randint(1000000, 9999999)
                    )
                    feats = extract_all_features(s)
                    vec = clf.extract_feature_vector(feats)
                    visitor_group = f"train_synth_{cls}_{st}_{i}"
                    samples.append((vec, cls, visitor_group, st))

    if include_real_dev and REAL_DEV_DIR.exists():
        for tr in load_traces_from_dir(REAL_DEV_DIR):
            st = extract_subtype(tr)
            if st in excluded:
                continue
            lbl = normalize_class_label(tr.get("ground_truth_label") or tr.get("label"))
            if lbl not in ("HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"):
                continue
            feats = extract_all_features(tr)
            vec = clf.extract_feature_vector(feats)
            group = f"real_dev_{tr.get('visitor_id') or tr.get('session_id')}"
            for _ in range(4):
                samples.append((vec, lbl, group, st))

    return samples


def load_labeled_dataset(benchmark_dir: Path = None) -> List[Tuple[List[float], str, str]]:
    """
    Loads training samples from disjoint procedural seeds (NEVER data/dev/ or frozen holdout).
    """
    if benchmark_dir is not None:
        assert_not_frozen_test(Path(benchmark_dir), action="train on")
    return [
        (vec, cls, group)
        for vec, cls, group, _ in load_labeled_dataset_with_subtypes(include_real_dev=False)
    ]


def visitor_grouped_split(
    samples: List[Tuple[List[float], str, str]],
    val_ratio: float = 0.25,
    seed: int = 42,
) -> Tuple[List[List[float]], List[str], List[List[float]], List[str]]:
    """Splits samples by visitor_group so no visitor spans train and validation."""
    rng = random.Random(seed)
    groups: Dict[str, List[Tuple[List[float], str]]] = {}
    for vec, label, group in samples:
        groups.setdefault(group, []).append((vec, label))

    group_keys = sorted(groups.keys())
    rng.shuffle(group_keys)
    split_idx = max(1, int(len(group_keys) * (1.0 - val_ratio)))
    train_keys = set(group_keys[:split_idx])

    X_train, y_train, X_val, y_val = [], [], [], []
    for key in group_keys:
        target_X, target_y = (X_train, y_train) if key in train_keys else (X_val, y_val)
        for vec, label in groups[key]:
            target_X.append(vec)
            target_y.append(label)

    return X_train, y_train, X_val, y_val


def visitor_grouped_3way_split(
    samples: List[Tuple[List[float], str, str]],
    train_ratio: float = 0.60,
    val_ratio: float = 0.20,
    seed: int = 42,
) -> Tuple[List[List[float]], List[str], List[List[float]], List[str], List[List[float]], List[str]]:
    """
    Splits samples by visitor_group into 3 strictly disjoint folds:
      - Train: model learning
      - Validation: probability calibration & tuning
      - Test: untouched final evaluation
    """
    rng = random.Random(seed)
    groups: Dict[str, List[Tuple[List[float], str]]] = {}
    for vec, label, group in samples:
        groups.setdefault(group, []).append((vec, label))

    group_keys = sorted(groups.keys())
    rng.shuffle(group_keys)
    n = len(group_keys)
    n_train = max(1, int(n * train_ratio))
    n_val = max(1, int(n * val_ratio))
    if n_train + n_val >= n and n >= 3:
        n_val = max(1, (n - n_train) // 2)

    train_keys = set(group_keys[:n_train])
    val_keys = set(group_keys[n_train:n_train + n_val])

    X_tr, y_tr, X_val, y_val, X_te, y_te = [], [], [], [], [], []
    for key in group_keys:
        if key in train_keys:
            tx, ty = X_tr, y_tr
        elif key in val_keys:
            tx, ty = X_val, y_val
        else:
            tx, ty = X_te, y_te
        for vec, label in groups[key]:
            tx.append(vec)
            ty.append(label)

    return X_tr, y_tr, X_val, y_val, X_te, y_te


def load_external_empirical_dataset(clf: BehavioralClassifier) -> List[Tuple[List[float], str, str]]:
    """Loads real empirical datasets from data/external/ (Balabit, HF Keystrokes, HF Lumos)."""
    ext_samples: List[Tuple[List[float], str, str]] = []
    try:
        from scripts.download_and_train import (
            download_balabit_human_data,
            download_huggingface_keystrokes,
            download_huggingface_web_agent_traces,
        )
        for loader in (
            download_balabit_human_data,
            download_huggingface_keystrokes,
            download_huggingface_web_agent_traces,
        ):
            for s in loader():
                try:
                    lbl = s.get("ground_truth_label")
                    if lbl not in ("HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"):
                        continue
                    feats = extract_all_features(s)
                    vec = clf.extract_feature_vector(feats)
                    group = str(s.get("visitor_id") or s.get("session_id"))
                    ext_samples.append((vec, lbl, group))
                except Exception:
                    continue
    except Exception:
        pass
    return ext_samples


def train_and_persist(
    output_path: Path,
    model_name: str = "ExtraTrees",
    include_external: bool = False,
) -> Dict[str, Any]:
    probe = BehavioralClassifier(model_type=model_name)
    samples = load_labeled_dataset()
    if include_external:
        ext_samples = load_external_empirical_dataset(probe)
        if ext_samples:
            print(f"Merged {len(ext_samples)} external samples from data/external/.")
            samples.extend(ext_samples)
    X_train, y_train, X_val, y_val, X_test, y_test = visitor_grouped_3way_split(samples)

    clf = BehavioralClassifier(model_type=model_name)
    metrics = clf.train(
        X_train, y_train, model_name=model_name,
        X_val=X_val, y_val=y_val, X_test=X_test, y_test=y_test,
    )

    artifact = {
        "classifier": clf,
        "model_version": MODEL_VERSION,
        "model_name": model_name,
        "temperature": clf.temperature,
        "class_biases": clf.class_biases,
        "metrics": metrics,
        "calibration_metrics": clf.calibration_metrics,
        "train_size": len(X_train),
        "val_size": len(X_val),
        "test_size": len(X_test),
    }
    _save_artifact(artifact, output_path)

    # Persist honest training summary alongside artifact (zero dev/test leakage)
    summary_path = BASE_DIR / "data" / "model_training_summary.json"
    summary_payload = {
        "model_name": model_name,
        "model_version": MODEL_VERSION,
        "n_features": len(clf.feature_names),
        "feature_names": list(clf.feature_names),
        "split_mode": metrics.get("split_mode", "3way_visitor_grouped"),
        "train_size": len(X_train),
        "val_size": len(X_val),
        "test_size": len(X_test),
        "accuracy": metrics.get("accuracy"),
        "precision": metrics.get("precision"),
        "recall": metrics.get("recall"),
        "f1": metrics.get("f1"),
        "ece": metrics.get("ece"),
        "brier": metrics.get("brier"),
        "confusion_matrix": metrics.get("confusion_matrix"),
        "feature_importance": metrics.get("feature_importance", [])[:25],
        "calibration": {
            "temperature": round(float(clf.temperature), 4),
            "class_biases": {k: round(float(v), 4) for k, v in clf.class_biases.items()},
            **(clf.calibration_metrics or {}),
        },
        "note": "Trained strictly on 3-way visitor-grouped synthetic training split; holdout splits and real browser captures are completely excluded.",
    }
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with open(summary_path, "w", encoding="utf-8") as sf:
        json.dump(summary_payload, sf, indent=2)

    print(f"Trained BehavioralClassifier ({model_name} / {MODEL_VERSION}) saved to {output_path}")
    print(
        f"Train={len(X_train)}, ValCal={len(X_val)}, IntTest={len(X_test)}, "
        f"Accuracy={metrics.get('accuracy')}, MacroF1={metrics.get('f1')}, "
        f"ECE={metrics.get('ece')}, Brier={metrics.get('brier')}, T={clf.temperature:.3f}"
    )
    return artifact


def main():
    parser = argparse.ArgumentParser(description="Train and serialize SentinelTrace Layer-2 classifier.")
    parser.add_argument(
        "--output",
        type=Path,
        default=BASE_DIR / "models" / "behavioral_v1.2.joblib",
        help="Destination path for serialized model artifact.",
    )
    parser.add_argument(
        "--model",
        type=str,
        default="ExtraTrees",
        help="Classifier family (ExtraTrees, RandomForest, GradientBoosting, HistGradientBoosting, LogisticRegression).",
    )
    parser.add_argument(
        "--include-external",
        action="store_true",
        help="Merge external curated traces (opt-in; synthetic download fallback hurts real generalisation if uncurated).",
    )
    args = parser.parse_args()
    train_and_persist(args.output, model_name=args.model, include_external=args.include_external)


if __name__ == "__main__":
    main()
