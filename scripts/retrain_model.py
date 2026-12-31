"""
Active Learning & Drift-Gated Retrain Pipeline for SentinelTrace.

Safety invariants:
  - Blocks training and model promotion (NO-GO) whenever qualifying real
    VERIFIED / REVIEWED ``HUMAN`` or ``AGENTIC_AI`` feedback counts or distinct
    visitor groups fall below the minimums from ``docs/COLLECTION_PLAN.md``
    (``scripts.collection_status.TARGETS``).
  - No feedback oversampling (``REAL_FEEDBACK_WEIGHT = 1``; each training
    sample appears exactly once).
  - Strict visitor-group-disjoint 3-way split separating:
      1. train      (model fitting)
      2. calibration (``X_val`` / ``y_val`` passed to ``candidate.train``)
      3. gate test  (untouched holdout used solely by the promotion gate)
  - Never reads or modifies the frozen test split.
"""

import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple, Union

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.core.features import extract_all_features
from packages.core.ground_truth import REAL_TRAINING_ELIGIBLE_TRUST
import packages.database.db as db_module
from packages.database.models import SessionFeedback, SessionRecord
from packages.detection.dataset_splits import (
    DEV_DIR,
    REAL_DEV_DIR,
    assert_not_frozen_test,
    load_traces_from_dir,
    normalize_class_label,
)
from packages.detection.ml_classifier import BehavioralClassifier, compute_ece
from packages.version import MODEL_VERSION
from scripts.collection_status import TARGETS
from scripts.train_model import (
    load_labeled_dataset,
    load_external_empirical_dataset,
    visitor_grouped_3way_split,
    _save_artifact,
)

# No oversampling / duplication of real feedback samples.
REAL_FEEDBACK_WEIGHT = 1
MIN_QUALIFYING_HUMAN = int(TARGETS["HUMAN"])
MIN_QUALIFYING_AGENT = int(TARGETS["AGENTIC_AI"])
MIN_QUALIFYING_GROUPS_PER_CLASS = 3
_REQUIRED_GATE_CLASSES = ("HUMAN", "AGENTIC_AI")


def _load_artifact(path: Path) -> Any:
    from packages.detection.model_artifact import load_artifact

    return load_artifact(path)


def _load_feedback_samples(clf: BehavioralClassifier) -> List[Tuple[List[float], str, str]]:
    """
    Loads latest VERIFIED / REVIEWED non-synthetic session labels from session_feedback
    (strictly excluding UNVERIFIED, DISPUTED, SYNTHETIC, low_signal, and runner dev/test splits).
    """
    db_module.init_db()
    db = db_module.SessionLocal()
    feedback_samples: List[Tuple[List[float], str, str]] = []
    real_dev_sids = set()
    for _eval_dir in (REAL_DEV_DIR, BASE_DIR / "data" / "real" / "test",
                      BASE_DIR / "data" / "dev", BASE_DIR / "data" / "test",
                      BASE_DIR / "data" / "benchmarks"):
        if _eval_dir.exists():
            real_dev_sids |= {tr.get("session_id") for tr in load_traces_from_dir(_eval_dir)}
    try:
        rows = db.query(SessionFeedback).order_by(SessionFeedback.id.desc()).all()
        seen_sessions = set()
        for fb in rows:
            if fb.session_id in seen_sessions:
                continue
            seen_sessions.add(fb.session_id)
            if fb.analyst_label == "UNCERTAIN":
                continue
            # Exclude collector-tagged runner sessions so dev/test real corpora stay leak-free
            if (fb.notes or "").startswith("certain_runner_label|"):
                continue
            if fb.session_id in real_dev_sids:
                continue
            fb_trust = getattr(fb, "trust_status", None)
            if fb_trust not in REAL_TRAINING_ELIGIBLE_TRUST:
                continue
            sess = db.query(SessionRecord).filter(SessionRecord.session_id == fb.session_id).first()
            if not sess or sess.is_synthetic or (sess.data_source or "").lower().startswith("synthetic"):
                continue
            if getattr(sess, "label_trust", None) not in REAL_TRAINING_ELIGIBLE_TRUST:
                continue
            if getattr(sess, "data_quality", "standard") == "low_signal":
                continue
            if sess.features and sess.features.all_features_json:
                vec = clf.extract_feature_vector(sess.features.all_features_json)
                group = str(sess.visitor_id or sess.session_id)
                feedback_samples.append((vec, fb.analyst_label, f"fb_{group}"))
    finally:
        db.close()
    return feedback_samples


def _evaluate_classifier_on_vectors(
    clf: BehavioralClassifier,
    X: List[List[float]],
    y: List[str],
) -> Tuple[float, float]:
    """Computes (macro_f1, ece) on pre-extracted (X, y) samples."""
    classes = ["HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"]
    if not X or not y:
        return 0.0, 1.0

    y_pred, probs_list = [], []
    for vec in X:
        pred, _, probs = clf.predict_vector(vec)
        y_pred.append(pred)
        probs_list.append(probs)

    present_classes = [c for c in classes if c in y]
    f1s = []
    for cls in present_classes:
        tp = sum(1 for yt, yp in zip(y, y_pred) if yt == cls and yp == cls)
        fp = sum(1 for yt, yp in zip(y, y_pred) if yt != cls and yp == cls)
        fn = sum(1 for yt, yp in zip(y, y_pred) if yt == cls and yp != cls)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1s.append((2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0)

    macro_f1 = sum(f1s) / len(f1s) if f1s else 0.0
    ece = compute_ece(y, probs_list, n_bins=10)
    return macro_f1, ece


def _evaluate_classifier_on_dev(clf: BehavioralClassifier) -> Tuple[float, float]:
    """Returns (macro_f1, ece) of a BehavioralClassifier on the dev split (data/dev + data/real/dev)."""
    assert_not_frozen_test(DEV_DIR, action="evaluate retrain gate")
    classes = ["HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"]
    traces = load_traces_from_dir(DEV_DIR)
    if REAL_DEV_DIR.exists():
        traces.extend(load_traces_from_dir(REAL_DEV_DIR))

    y_true, y_pred, probs_list = [], [], []
    for trace in traces:
        cls = normalize_class_label(trace.get("ground_truth_label") or trace.get("label"))
        if cls not in classes:
            continue
        feats = extract_all_features(trace)
        pred, _, probs = clf.predict(feats)
        y_true.append(cls)
        y_pred.append(pred)
        probs_list.append(probs)

    if not y_true:
        return 0.0, 1.0

    f1s = []
    for cls in classes:
        tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == cls and yp == cls)
        fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt != cls and yp == cls)
        fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == cls and yp != cls)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1s.append((2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0)

    macro_f1 = sum(f1s) / len(f1s)
    ece = compute_ece(y_true, probs_list, n_bins=10)
    return macro_f1, ece


def evaluate_training_readiness(
    fb_samples: List[Tuple[List[float], str, str]],
    *,
    min_human: int = MIN_QUALIFYING_HUMAN,
    min_agent: int = MIN_QUALIFYING_AGENT,
    min_groups_per_class: int = MIN_QUALIFYING_GROUPS_PER_CLASS,
) -> Dict[str, Any]:
    """Fail-closed NO-GO guard checking qualifying HUMAN/AGENTIC_AI counts and visitor groups."""
    class_counts: Counter[str] = Counter()
    groups_by_class: Dict[str, Set[str]] = {}
    for _vec, raw_label, group in fb_samples:
        lbl = normalize_class_label(raw_label)
        class_counts[lbl] += 1
        groups_by_class.setdefault(lbl, set()).add(str(group))

    qualifying_counts = {
        "HUMAN": int(class_counts.get("HUMAN", 0)),
        "AGENTIC_AI": int(class_counts.get("AGENTIC_AI", 0)),
        "TRADITIONAL_AUTOMATION": int(class_counts.get("TRADITIONAL_AUTOMATION", 0)),
    }
    qualifying_groups = {
        cls: len(groups_by_class.get(cls, set()))
        for cls in ("HUMAN", "AGENTIC_AI", "TRADITIONAL_AUTOMATION")
    }
    reasons: List[str] = []
    if qualifying_counts["HUMAN"] < min_human:
        reasons.append(f"qualifying_human_below_minimum:{qualifying_counts['HUMAN']}<{min_human}")
    if qualifying_counts["AGENTIC_AI"] < min_agent:
        reasons.append(f"qualifying_agent_below_minimum:{qualifying_counts['AGENTIC_AI']}<{min_agent}")
    for cls in _REQUIRED_GATE_CLASSES:
        if qualifying_groups[cls] < min_groups_per_class:
            reasons.append(f"qualifying_{cls.lower()}_groups_below_minimum:{qualifying_groups[cls]}<{min_groups_per_class}")

    return {
        "ready": len(reasons) == 0,
        "reasons": reasons,
        "qualifying_counts": qualifying_counts,
        "qualifying_groups": qualifying_groups,
        "min_required": {
            "HUMAN": min_human,
            "AGENTIC_AI": min_agent,
            "groups_per_class": min_groups_per_class,
        },
    }


def _split_samples_3way_with_groups(
    samples: List[Tuple[List[float], str, str]],
    *,
    train_ratio: float = 0.60,
    cal_ratio: float = 0.20,
    seed: int = 99,
) -> Tuple[
    List[List[float]], List[str], Set[str],
    List[List[float]], List[str], Set[str],
    List[List[float]], List[str], Set[str],
]:
    """Splits samples into strictly visitor-group-disjoint train / calibration / gate folds."""
    import random

    rng = random.Random(seed)
    by_group: Dict[str, List[Tuple[List[float], str]]] = {}
    for vec, label, group in samples:
        by_group.setdefault(str(group), []).append((vec, label))

    group_keys = sorted(by_group.keys())
    rng.shuffle(group_keys)
    n = len(group_keys)
    if n < 3:
        return [], [], set(), [], [], set(), [], [], set()

    n_train = max(1, int(n * train_ratio))
    n_cal = max(1, int(n * cal_ratio))
    if n_train + n_cal >= n:
        n_cal = 1
        n_train = max(1, n - 2)

    train_groups = set(group_keys[:n_train])
    cal_groups = set(group_keys[n_train:n_train + n_cal])
    gate_groups = set(group_keys[n_train + n_cal:])

    assert not (train_groups & cal_groups)
    assert not (train_groups & gate_groups)
    assert not (cal_groups & gate_groups)

    X_tr, y_tr, X_cal, y_cal, X_gate, y_gate = [], [], [], [], [], []
    for key in group_keys:
        if key in train_groups:
            tx, ty = X_tr, y_tr
        elif key in cal_groups:
            tx, ty = X_cal, y_cal
        else:
            tx, ty = X_gate, y_gate
        for vec, label in by_group[key]:
            tx.append(vec)
            ty.append(label)

    return X_tr, y_tr, train_groups, X_cal, y_cal, cal_groups, X_gate, y_gate, gate_groups


def retrain_with_regression_gate(
    model_path: Path,
    return_details: bool = False,
    *,
    min_qualifying_human: int = MIN_QUALIFYING_HUMAN,
    min_qualifying_agent: int = MIN_QUALIFYING_AGENT,
    min_qualifying_groups_per_class: int = MIN_QUALIFYING_GROUPS_PER_CLASS,
) -> Union[bool, Dict[str, Any]]:
    """
    Retrains with qualifying real feedback ONLY when HUMAN/AGENTIC_AI minimums pass.

    No feedback oversampling (1x). Calibration (``X_val``) and regression-gate
    test data (``X_gate``) are strictly visitor-group-disjoint and never overlap.
    """
    probe = BehavioralClassifier()
    fb_samples = _load_feedback_samples(probe)
    readiness = evaluate_training_readiness(
        fb_samples,
        min_human=min_qualifying_human,
        min_agent=min_qualifying_agent,
        min_groups_per_class=min_qualifying_groups_per_class,
    )
    if not readiness["ready"]:
        print(f"BLOCKED (NO-GO): refusing to train or promote model — {readiness['reasons']}")
        if return_details:
            return {
                "promoted": False,
                "blocked": True,
                "gate_mode": "blocked_insufficient_qualifying_real_data",
                "reasons": readiness["reasons"],
                "feedback_count": len(fb_samples),
                "qualifying_counts": readiness["qualifying_counts"],
                "qualifying_groups": readiness["qualifying_groups"],
                "min_required": readiness["min_required"],
                "baseline_f1": None,
                "candidate_f1": None,
                "baseline_ece": None,
                "candidate_ece": None,
            }
        return False

    (
        X_fb_tr, y_fb_tr, fb_tr_groups,
        X_fb_cal, y_fb_cal, fb_cal_groups,
        X_fb_gate, y_fb_gate, fb_gate_groups,
    ) = _split_samples_3way_with_groups(fb_samples, train_ratio=0.60, cal_ratio=0.20, seed=99)

    split_issues: List[str] = []
    if not X_fb_tr or not X_fb_cal or not X_fb_gate:
        split_issues.append("empty_3way_feedback_fold")
    for cls in _REQUIRED_GATE_CLASSES:
        if cls not in y_fb_cal:
            split_issues.append(f"calibration_fold_missing_class:{cls}")
        if cls not in y_fb_gate:
            split_issues.append(f"gate_fold_missing_class:{cls}")
    if split_issues:
        print(f"BLOCKED (NO-GO): invalid disjoint 3-way split — {split_issues}")
        if return_details:
            return {
                "promoted": False,
                "blocked": True,
                "gate_mode": "blocked_invalid_disjoint_split",
                "reasons": split_issues,
                "feedback_count": len(fb_samples),
                "qualifying_counts": readiness["qualifying_counts"],
                "qualifying_groups": readiness["qualifying_groups"],
                "min_required": readiness["min_required"],
                "baseline_f1": None,
                "candidate_f1": None,
                "baseline_ece": None,
                "candidate_ece": None,
            }
        return False

    base_samples = load_labeled_dataset()
    ext_samples = (
        load_external_empirical_dataset(probe)
        if os.getenv("RETRAIN_INCLUDE_EXTERNAL", "").strip().lower() in ("1", "true", "yes")
        else []
    )
    print(f"Loaded {len(base_samples)} base + {len(ext_samples)} external + {len(fb_samples)} qualifying feedback samples.")

    # Separate base train / calibration / gate folds (disjoint visitor groups).
    X_base_tr, y_base_tr, X_base_cal, y_base_cal, _X_base_gate, _y_base_gate = visitor_grouped_3way_split(
        base_samples + ext_samples, train_ratio=0.60, val_ratio=0.20, seed=42
    )

    # 1x real feedback (no 8x oversampling, no 2x calibration duplication).
    # Gate fold (X_fb_gate, y_fb_gate) never enters training or calibration.
    X_train = list(X_base_tr) + list(X_fb_tr)
    y_train = list(y_base_tr) + list(y_fb_tr)

    X_cal = list(X_base_cal) + list(X_fb_cal)
    y_cal = list(y_base_cal) + list(y_fb_cal)

    candidate = BehavioralClassifier()
    metrics = candidate.train(X_train, y_train, X_val=X_cal, y_val=y_cal)

    # Regression gate evaluates STRICTLY on untouched holdout (X_fb_gate + dev split),
    # never on training or calibration feedback folds or frozen test files.
    if model_path.exists():
        artifact = _load_artifact(model_path)
        current = artifact["classifier"] if isinstance(artifact, dict) else artifact
    else:
        current = None

    cand_real_f1, cand_real_ece = _evaluate_classifier_on_vectors(candidate, X_fb_gate, y_fb_gate)
    cand_dev_f1, cand_dev_ece = _evaluate_classifier_on_dev(candidate)
    cand_f1 = 0.50 * cand_real_f1 + 0.50 * cand_dev_f1
    cand_ece = 0.50 * cand_real_ece + 0.50 * cand_dev_ece
    if current:
        base_real_f1, base_real_ece = _evaluate_classifier_on_vectors(current, X_fb_gate, y_fb_gate)
        base_dev_f1, base_dev_ece = _evaluate_classifier_on_dev(current)
        base_f1 = 0.50 * base_real_f1 + 0.50 * base_dev_f1
        base_ece = 0.50 * base_real_ece + 0.50 * base_dev_ece
    else:
        base_f1, base_ece = 0.0, 1.0
    gate_mode = "real_disjoint_gate_plus_dev_holdout"

    print(f"[{gate_mode}] Baseline : F1={base_f1:.4f}, ECE={base_ece:.4f}")
    print(f"[{gate_mode}] Candidate: F1={cand_f1:.4f}, ECE={cand_ece:.4f}")

    promoted = (cand_f1 >= base_f1) and (cand_ece <= base_ece + 0.02)
    if promoted:
        artifact = {
            "classifier": candidate,
            "model_version": MODEL_VERSION,
            "temperature": candidate.temperature,
            "metrics": metrics,
            "calibration_metrics": candidate.calibration_metrics,
            "feedback_count": len(fb_samples),
            "split_groups": {
                "train": len(fb_tr_groups),
                "calibration": len(fb_cal_groups),
                "gate_test": len(fb_gate_groups),
            },
        }
        _save_artifact(artifact, model_path)
        print(f"PROMOTED new model artifact to {model_path}")
    else:
        print("REJECTED candidate model: failed regression gate.")

    if return_details:
        return {
            "promoted": promoted,
            "blocked": False,
            "gate_mode": gate_mode,
            "feedback_count": len(fb_samples),
            "qualifying_counts": readiness["qualifying_counts"],
            "qualifying_groups": readiness["qualifying_groups"],
            "split_sizes": {
                "fb_train": len(X_fb_tr),
                "fb_calibration": len(X_fb_cal),
                "fb_gate_test": len(X_fb_gate),
                "train_groups": len(fb_tr_groups),
                "calibration_groups": len(fb_cal_groups),
                "gate_test_groups": len(fb_gate_groups),
            },
            "baseline_f1": round(base_f1, 4),
            "candidate_f1": round(cand_f1, 4),
            "baseline_ece": round(base_ece, 4),
            "candidate_ece": round(cand_ece, 4),
        }
    return promoted


if __name__ == "__main__":
    # Same MODEL_PATH the engine and retrain route honour.
    _model_path = os.getenv("MODEL_PATH", "").strip()
    retrain_with_regression_gate(
        Path(_model_path) if _model_path else BASE_DIR / "models" / "behavioral_v1.2.joblib"
    )
