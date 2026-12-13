"""
Layer 2: Supervised Behavioral Machine Learning Classifier.
Classifies sessions into HUMAN, TRADITIONAL_AUTOMATION, AGENTIC_AI, or UNCERTAIN
using extracted kinematics and agentic behavior signals.

Actor Classes:
  HUMAN                  — organic human browser interaction
  TRADITIONAL_AUTOMATION — deterministic scripted automation (Playwright, Selenium)
  AGENTIC_AI             — goal-driven adaptive browser agent
"""

import logging
import math
import random
from typing import Dict, Any, List, Tuple, Optional

logger = logging.getLogger("websense.ml")

# Standard feature keys used in training and inference
FEATURE_NAMES = [
    # Mouse kinematics
    "straightness_ratio",
    "mean_velocity",
    "velocity_std",
    "acceleration_std",
    "jerk_mean",
    "micro_corrections",
    "direction_changes",
    "pause_time_ratio",
    # Advanced kinematics & physics metrics (Fitts's law, minimum jerk, momentum)
    "jerk_to_velocity_ratio",
    "target_approach_deceleration_ratio",
    "velocity_autocorrelation",
    # Keyboard timing
    "key_latency_cv",
    "key_uniformity_score",
    # Scroll / interaction
    "scroll_velocity_std",
    "scroll_discrete_jump_ratio",
    "interaction_density",
    "first_action_delay_ms",
    # Agentic agency profile signals (LLM inference gaps & burstiness)
    "planning_pause_ratio",
    "llm_inference_gap_ratio",
    "action_burstiness_score",
    "cursor_teleport_ratio",
    "nav_segment_count",
    "action_interval_variance",
    "adaptation_score",
    "interaction_diversity_score",
    # Environment (supporting only)
    "webdriver_flag",
    # Vetted v2 additions (modality presence, normalized kinematics, key hold, rhythm, trust)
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
]

# Actor class labels — updated terminology
CLASS_LABELS = ["HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"]

# Legacy label mapping for backward compatibility
LEGACY_LABEL_MAP = {
    "BOT": "TRADITIONAL_AUTOMATION",
    "AI_AGENT": "AGENTIC_AI",
}


def normalize_label(label: str) -> str:
    """Maps legacy labels to current terminology."""
    return LEGACY_LABEL_MAP.get(label, label)


class SimpleDecisionTree:
    """Lightweight interpretable decision tree classifier with Gini impurity feature rankings."""

    def __init__(self, max_depth: int = 5, min_samples_split: int = 4):
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.tree = None
        self.feature_importances_ = []

    def fit(self, X: List[List[float]], y: List[str]):
        if not X or not y:
            return self
        data = [X[i] + [y[i]] for i in range(len(X))]
        n_features = len(X[0])
        self.feature_importances_ = [0.0] * n_features
        total_samples = len(data)
        self.tree = self._build_tree(data, depth=0, total_samples=total_samples)
        tot = sum(self.feature_importances_)
        if tot > 0:
            self.feature_importances_ = [v / tot for v in self.feature_importances_]
        return self

    def _entropy(self, labels: List[str]) -> float:
        if not labels:
            return 0.0
        counts = {}
        for l in labels:
            counts[l] = counts.get(l, 0) + 1
        ent = 0.0
        n = len(labels)
        for c in counts.values():
            p = c / n
            ent -= p * math.log2(p)
        return ent

    def _split(self, data: List[List[Any]], feature_idx: int, threshold: float):
        left, right = [], []
        for row in data:
            if row[feature_idx] <= threshold:
                left.append(row)
            else:
                right.append(row)
        return left, right

    def _best_split(self, data: List[List[Any]]):
        labels = [row[-1] for row in data]
        base_entropy = self._entropy(labels)
        best_gain = 0.0
        best_crit = None
        n_features = len(data[0]) - 1

        for feat in range(n_features):
            vals = sorted(list(set(row[feat] for row in data)))
            # Sample thresholds for speed if too many distinct values
            if len(vals) > 20:
                step = max(1, len(vals) // 20)
                sampled_vals = [vals[i] for i in range(0, len(vals), step)]
            else:
                sampled_vals = vals

            for i in range(len(sampled_vals) - 1):
                thresh = (sampled_vals[i] + sampled_vals[i + 1]) / 2.0
                left, right = self._split(data, feat, thresh)
                if not left or not right:
                    continue
                p_left = len(left) / len(data)
                p_right = len(right) / len(data)
                info_gain = base_entropy - (p_left * self._entropy([r[-1] for r in left]) +
                                            p_right * self._entropy([r[-1] for r in right]))
                if info_gain > best_gain:
                    best_gain = info_gain
                    best_crit = (feat, thresh, left, right, info_gain)

        return best_crit

    def _build_tree(self, data: List[List[Any]], depth: int, total_samples: int):
        labels = [row[-1] for row in data]
        counts = {}
        for l in labels:
            counts[l] = counts.get(l, 0) + 1
        majority = max(counts, key=counts.get) if counts else "HUMAN"

        # Base conditions
        if depth >= self.max_depth or len(set(labels)) == 1 or len(data) < self.min_samples_split:
            probs = {lbl: counts.get(lbl, 0) / len(labels) for lbl in CLASS_LABELS}
            return {"leaf": True, "label": majority, "probs": probs, "samples": len(data)}

        split = self._best_split(data)
        if not split:
            probs = {lbl: counts.get(lbl, 0) / len(labels) for lbl in CLASS_LABELS}
            return {"leaf": True, "label": majority, "probs": probs, "samples": len(data)}

        feat, thresh, left, right, gain = split
        if feat < len(self.feature_importances_):
            self.feature_importances_[feat] += (len(data) / total_samples) * gain

        return {
            "leaf": False,
            "feature": feat,
            "threshold": thresh,
            "left": self._build_tree(left, depth + 1, total_samples),
            "right": self._build_tree(right, depth + 1, total_samples)
        }

    def predict_one(self, x: List[float]) -> Tuple[str, Dict[str, float]]:
        curr = self.tree
        if not curr:
            return "UNCERTAIN", {l: 0.33 for l in CLASS_LABELS}

        while not curr.get("leaf", False):
            feat = curr["feature"]
            thresh = curr["threshold"]
            if x[feat] <= thresh:
                curr = curr["left"]
            else:
                curr = curr["right"]

        return curr["label"], curr["probs"]



def compute_ece(y_true: List[str], probs_list: List[Dict[str, float]], n_bins: int = 10) -> float:
    """
    Computes Expected Calibration Error (ECE) across confidence bins.
    ECE = sum_m (|B_m| / N) * |acc(B_m) - conf(B_m)|
    """
    if not y_true or not probs_list:
        return 0.0

    bins = [[] for _ in range(n_bins)]
    for yt, p_dict in zip(y_true, probs_list):
        top_cls = max(p_dict, key=p_dict.get)
        conf = p_dict[top_cls]
        correct = 1.0 if top_cls == yt else 0.0
        bin_idx = min(n_bins - 1, max(0, int(conf * n_bins)))
        bins[bin_idx].append((conf, correct))

    ece = 0.0
    total_n = len(y_true)
    for b in bins:
        if not b:
            continue
        bin_size = len(b)
        avg_conf = sum(x[0] for x in b) / bin_size
        avg_acc = sum(x[1] for x in b) / bin_size
        ece += (bin_size / total_n) * abs(avg_acc - avg_conf)

    return round(ece, 4)


def compute_brier(y_true: List[str], probs_list: List[Dict[str, float]]) -> float:
    """Computes multi-class Brier score = (1/N) * sum_i sum_k (p_ik - y_ik)^2."""
    if not y_true or not probs_list:
        return 0.0
    total_brier = 0.0
    for yt, p_dict in zip(y_true, probs_list):
        for c in CLASS_LABELS:
            y_indicator = 1.0 if c == yt else 0.0
            p = p_dict.get(c, 0.0)
            total_brier += (p - y_indicator) ** 2
    return round(total_brier / len(y_true), 4)


def compute_threshold_accuracy(
    y_true: List[str],
    probs_list: List[Dict[str, float]],
    thresholds: Tuple[float, ...] = (0.50, 0.60, 0.70, 0.80, 0.90),
) -> Dict[str, Dict[str, Any]]:
    """Computes accuracy and coverage at confidence thresholds from calibrated probabilities."""
    total = len(y_true)
    report: Dict[str, Dict[str, Any]] = {}
    if total == 0 or not probs_list:
        return report

    preds_and_conf = []
    for yt, p_dict in zip(y_true, probs_list):
        top_cls = max(p_dict, key=p_dict.get)
        conf = float(p_dict.get(top_cls, 0.0))
        preds_and_conf.append((yt, top_cls, conf))

    for thr in thresholds:
        subset = [(yt, yp) for yt, yp, c in preds_and_conf if c >= thr]
        cnt = len(subset)
        acc = (sum(1 for yt, yp in subset if yt == yp) / cnt) if cnt > 0 else None
        report[f"{thr:.2f}"] = {
            "count": cnt,
            "coverage": round(cnt / total, 4),
            "accuracy": round(acc, 4) if acc is not None else None,
        }
    return report


def evaluate_probability_metrics(
    y_true: List[str],
    y_pred: List[str],
    probs_list: List[Dict[str, float]],
) -> Dict[str, Any]:
    """Computes full classification & calibration scorecard for a prediction set."""
    n = len(y_true)
    if n == 0:
        return {
            "accuracy": 0.0,
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "per_class": {},
            "confusion_matrix": [[0] * len(CLASS_LABELS) for _ in CLASS_LABELS],
            "ece": 0.0,
            "brier": 0.0,
            "confidence_thresholds": {},
            "support": 0,
        }

    cm_dict = {c1: {c2: 0 for c2 in CLASS_LABELS} for c1 in CLASS_LABELS}
    for yt, yp in zip(y_true, y_pred):
        if yt in cm_dict:
            cm_dict[yt][yp] = cm_dict[yt].get(yp, 0) + 1
    cm = [[cm_dict[r].get(c, 0) for c in CLASS_LABELS] for r in CLASS_LABELS]

    per_class: Dict[str, Dict[str, Any]] = {}
    present_classes = [c for c in CLASS_LABELS if c in y_true]
    f1s, precs, recs = [], [], []
    for c in CLASS_LABELS:
        tp = cm_dict[c][c]
        fp = sum(cm_dict[other][c] for other in CLASS_LABELS if other != c)
        fn = sum(cm_dict[c][other] for other in CLASS_LABELS if other != c)
        sup = sum(1 for yt in y_true if yt == c)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        per_class[c] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": sup,
        }
        if c in present_classes:
            precs.append(prec)
            recs.append(rec)
            f1s.append(f1)

    acc = sum(1 for yt, yp in zip(y_true, y_pred) if yt == yp) / n
    return {
        "accuracy": round(acc, 4),
        "precision": round(sum(precs) / len(precs), 4) if precs else 0.0,
        "recall": round(sum(recs) / len(recs), 4) if recs else 0.0,
        "f1": round(sum(f1s) / len(f1s), 4) if f1s else 0.0,
        "per_class": per_class,
        "confusion_matrix": cm,
        "ece": compute_ece(y_true, probs_list, n_bins=10),
        "brier": compute_brier(y_true, probs_list),
        "confidence_thresholds": compute_threshold_accuracy(y_true, probs_list),
        "support": n,
    }


class BehavioralClassifier:
    """Supervised Behavioral Classifier with Feature Importance and Confidence Scoring.

    Distinguishes three actor classes:
      - HUMAN: organic interaction with natural motor variability
      - TRADITIONAL_AUTOMATION: deterministic scripted execution
      - AGENTIC_AI: goal-driven adaptive browser behavior

    Features probability calibration via Platt / Temperature Scaling,
    producing true empirical posterior probabilities with bounded Expected
    Calibration Error (ECE).
    """

    def __init__(self, model_type: str = "ExtraTrees"):
        self.model_type = model_type
        self.feature_names = FEATURE_NAMES
        self.sklearn_model = None
        self.native_trees: List[SimpleDecisionTree] = []
        self.is_trained = False
        self.metrics = {}
        self.temperature = 1.0
        self.class_biases = {c: 0.0 for c in CLASS_LABELS}
        self.is_calibrated = False
        self.calibration_metrics = {}

    def extract_feature_vector(self, features: Dict[str, Any]) -> List[float]:
        return [float(features.get(k, 0.0)) for k in self.feature_names]

    def apply_calibration(self, raw_probs: Dict[str, float]) -> Dict[str, float]:
        """
        Applies temperature and bias calibration to raw probability distribution.
        z_k = ln(p_k) - mean(ln(p))
        s_k = z_k / T + b_k
        p_calibrated = softmax(s)
        """
        logits = {}
        for c in CLASS_LABELS:
            p = max(1e-5, float(raw_probs.get(c, 0.0)))
            logits[c] = math.log(p)

        mean_logit = sum(logits.values()) / len(logits)
        scaled = {}
        for c in CLASS_LABELS:
            scaled[c] = ((logits[c] - mean_logit) / max(0.05, self.temperature)) + self.class_biases.get(c, 0.0)

        max_s = max(scaled.values())
        exp_s = {c: math.exp(scaled[c] - max_s) for c in CLASS_LABELS}
        sum_exp = sum(exp_s.values())
        return {c: round(exp_s[c] / sum_exp, 4) for c in CLASS_LABELS}

    @staticmethod
    def _validated_probs(probs: Dict[str, float]) -> Dict[str, float]:
        """Reject non-finite/negative/empty probability rows from a broken model."""
        cleaned = {}
        for c in CLASS_LABELS:
            value = float(probs.get(c, 0.0))
            if not math.isfinite(value) or value < 0.0:
                raise ValueError(f"invalid probability for {c}: {value!r}")
            cleaned[c] = value
        if sum(cleaned.values()) <= 0.0:
            raise ValueError("probability row sums to zero")
        return cleaned

    def _raw_proba_one_with_source(
        self, vec: List[float]
    ) -> Tuple[Optional[Dict[str, float]], str, Optional[str]]:
        """Uncalibrated probabilities plus which model actually produced them.

        Returns ``(probs, source, degraded_reason)``; ``probs`` is ``None``
        (source ``"unavailable"``) when no trained model could predict, so
        callers must fall back explicitly instead of inventing a uniform
        distribution and presenting it as a model output.
        """
        sklearn_error: Optional[str] = None
        if self.sklearn_model is not None:
            try:
                probs = self.sklearn_model.predict_proba([vec])[0]
                classes = list(self.sklearn_model.classes_)
                return self._validated_probs({
                    c: float(probs[classes.index(c)]) if c in classes else 0.0
                    for c in CLASS_LABELS
                }), "sklearn_model", None
            except Exception as exc:
                sklearn_error = f"sklearn_predict_failed:{type(exc).__name__}"
                logger.warning("sklearn predict_proba failed: %s", exc)

        if self.native_trees:
            try:
                accum = {c: 0.0 for c in CLASS_LABELS}
                for dt in self.native_trees:
                    _, p = dt.predict_one(vec)
                    for c in CLASS_LABELS:
                        accum[c] += float(p.get(c, 0.0))
                n_t = len(self.native_trees)
                native = self._validated_probs(
                    {c: round(accum[c] / n_t, 4) for c in CLASS_LABELS}
                )
            except Exception as exc:
                logger.warning("native tree prediction failed: %s", exc)
                reason = sklearn_error or f"native_predict_failed:{type(exc).__name__}"
                return None, "unavailable", reason
            if sklearn_error:
                return native, "native_trees_fallback", sklearn_error
            return native, "native_trees", None

        return None, "unavailable", sklearn_error

    def _raw_proba_one(self, vec: List[float]) -> Optional[Dict[str, float]]:
        """Computes uncalibrated class probabilities for one feature vector."""
        probs, _source, _reason = self._raw_proba_one_with_source(vec)
        return probs

    def _raw_proba_batch_strict(
        self, X: List[List[float]]
    ) -> Tuple[Optional[List[Dict[str, float]]], str, Optional[str]]:
        """Batched probabilities with no fabricated rows.

        Returns ``(rows, source, degraded_reason)`` where ``rows`` is
        ``None`` if any vector could not be predicted by a real model.
        Explanation code must use this: substituting uniform probabilities
        for a broken model would report a confident-looking 0.333 base
        probability and zero deltas for a verdict the heuristic produced.
        """
        if not X:
            return [], "unavailable", "empty_batch"
        sklearn_error: Optional[str] = None
        if self.sklearn_model is not None:
            try:
                probs_mat = self.sklearn_model.predict_proba(X)
                classes = list(self.sklearn_model.classes_)
                idx_map = {c: classes.index(c) for c in CLASS_LABELS if c in classes}
                rows = [
                    self._validated_probs(
                        {c: float(row[idx_map[c]]) if c in idx_map else 0.0 for c in CLASS_LABELS}
                    )
                    for row in probs_mat
                ]
                if len(rows) != len(X):
                    raise ValueError(
                        f"predict_proba returned {len(rows)} rows for {len(X)} vectors"
                    )
                return rows, "sklearn_model", None
            except Exception as exc:
                sklearn_error = f"sklearn_predict_failed:{type(exc).__name__}"
                logger.warning("sklearn batch predict_proba failed: %s", exc)

        rows = []
        source = "native_trees"
        reason = sklearn_error
        for vec in X:
            probs, vec_source, vec_reason = self._raw_proba_one_with_source(vec)
            if probs is None:
                return None, "unavailable", vec_reason or sklearn_error
            rows.append(probs)
            source = vec_source
            reason = vec_reason or reason
        return rows, source, reason

    def _raw_proba_batch(self, X: List[List[float]]) -> List[Dict[str, float]]:
        """Batched probabilities for training/calibration maths only.

        Rows a broken model cannot predict become uniform so calibration
        and training-evaluation metrics degrade to chance instead of
        crashing. Never use this for a served verdict or its explanation;
        use :meth:`_raw_proba_batch_strict` there.
        """
        if not X:
            return []
        rows, _source, _reason = self._raw_proba_batch_strict(X)
        if rows is not None:
            return rows
        uniform = {c: 1.0 / len(CLASS_LABELS) for c in CLASS_LABELS}
        return [self._raw_proba_one(vec) or dict(uniform) for vec in X]

    def calibrate(self, X_val: List[List[float]], y_val: List[str]):
        """
        Optimizes temperature T and zero-centered class biases b_k to minimize
        regularized Negative Log-Likelihood (NLL) on a dedicated validation set,
        and records pre/post Expected Calibration Error (ECE) and Brier score.
        """
        if not X_val or not y_val or len(X_val) < 4:
            return

        y_val = [normalize_label(lbl) for lbl in y_val]
        raw_probs_list = self._raw_proba_batch(X_val)
        pre_ece = compute_ece(y_val, raw_probs_list)
        pre_brier = compute_brier(y_val, raw_probs_list)

        # Precompute centered log-probabilities
        logits_rows = []
        for p_dict in raw_probs_list:
            logs = [math.log(max(1e-5, p_dict.get(c, 0.0))) for c in CLASS_LABELS]
            mean_l = sum(logs) / len(logs)
            logits_rows.append([l - mean_l for l in logs])

        label_indices = [CLASS_LABELS.index(lbl) if lbl in CLASS_LABELS else 0 for lbl in y_val]

        def _nll(T: float, biases: List[float]) -> float:
            t_safe = max(0.05, float(T))
            total = 0.0
            for z, target_idx in zip(logits_rows, label_indices):
                scaled = [(z[k] / t_safe) + biases[k] for k in range(len(CLASS_LABELS))]
                max_s = max(scaled)
                exps = [math.exp(s - max_s) for s in scaled]
                p_true = max(1e-7, exps[target_idx] / sum(exps))
                total -= math.log(p_true)
            # Mild L2 penalty keeps class biases well-behaved on smaller validation sets
            reg = 1e-3 * sum(b * b for b in biases)
            return (total / len(logits_rows)) + reg

        best_T = 1.0
        best_biases = [0.0] * len(CLASS_LABELS)
        best_loss = float("inf")

        try:
            from scipy.optimize import minimize

            def _obj(params):
                T_val = float(params[0])
                raw_b = list(params[1:])
                mean_b = sum(raw_b) / len(raw_b)
                centered_b = [b - mean_b for b in raw_b]
                return _nll(T_val, centered_b)

            # Multi-start over candidate temperatures so optimization avoids flat spots
            for init_T in (0.6, 1.0, 1.5):
                res = minimize(
                    _obj,
                    x0=[init_T, 0.0, 0.0, 0.0],
                    bounds=[(0.25, 3.5), (-1.5, 1.5), (-1.5, 1.5), (-1.5, 1.5)],
                    method="L-BFGS-B",
                )
                if res.fun < best_loss:
                    best_loss = float(res.fun)
                    best_T = float(res.x[0])
                    raw_b = list(res.x[1:])
                    mean_b = sum(raw_b) / len(raw_b)
                    best_biases = [b - mean_b for b in raw_b]
        except Exception:
            # Pure-Python grid + coordinate-search fallback when scipy is unavailable
            for i in range(65):
                T = round(0.25 + i * 0.05, 2)
                loss = _nll(T, best_biases)
                if loss < best_loss:
                    best_loss = loss
                    best_T = T
            for _ in range(2):
                for k in range(len(CLASS_LABELS)):
                    for delta in (-0.6, -0.3, -0.15, -0.05, 0.0, 0.05, 0.15, 0.3, 0.6):
                        cand = list(best_biases)
                        cand[k] = delta
                        mean_b = sum(cand) / len(cand)
                        cand = [b - mean_b for b in cand]
                        loss = _nll(best_T, cand)
                        if loss < best_loss:
                            best_loss = loss
                            best_biases = cand

        self.temperature = round(best_T, 4)
        self.class_biases = {c: round(best_biases[i], 4) for i, c in enumerate(CLASS_LABELS)}
        self.is_calibrated = True

        cal_probs_list = [self.apply_calibration(p) for p in raw_probs_list]
        post_ece = compute_ece(y_val, cal_probs_list)
        post_brier = compute_brier(y_val, cal_probs_list)

        self.calibration_metrics = {
            "temperature": round(self.temperature, 3),
            "class_biases": dict(self.class_biases),
            "val_samples": len(X_val),
            "pre_ece": pre_ece,
            "post_ece": post_ece,
            "ece_reduction_pct": round(max(0.0, (pre_ece - post_ece) / max(0.001, pre_ece) * 100.0), 1),
            "pre_brier": pre_brier,
            "post_brier": post_brier,
            "brier_reduction_pct": round(max(0.0, (pre_brier - post_brier) / max(0.001, pre_brier) * 100.0), 1),
            "status": "calibrated",
        }

    @staticmethod
    def _build_sklearn_estimator(model_name: str):
        """Constructs the requested sklearn/gradient-boosting classifier."""
        from sklearn.ensemble import (
            ExtraTreesClassifier,
            GradientBoostingClassifier,
            HistGradientBoostingClassifier,
            RandomForestClassifier,
        )
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import StandardScaler

        key = (model_name or "ExtraTrees").strip()
        if key == "LogisticRegression":
            return Pipeline([
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=1500, C=1.0, random_state=42)),
            ])
        if key == "ExtraTrees":
            return ExtraTreesClassifier(
                n_estimators=120, max_depth=10, min_samples_leaf=2, random_state=42
            )
        if key == "GradientBoosting":
            return GradientBoostingClassifier(
                n_estimators=100, max_depth=4, learning_rate=0.08, subsample=0.85, random_state=42
            )
        if key == "HistGradientBoosting":
            return HistGradientBoostingClassifier(
                max_iter=120, max_depth=6, learning_rate=0.08, random_state=42
            )
        if key == "XGBoost":
            from xgboost import XGBClassifier  # type: ignore
            return XGBClassifier(
                n_estimators=120, max_depth=5, learning_rate=0.08, subsample=0.85,
                colsample_bytree=0.85, eval_metric="mlogloss", random_state=42,
            )
        if key == "LightGBM":
            from lightgbm import LGBMClassifier  # type: ignore
            return LGBMClassifier(
                n_estimators=120, max_depth=6, learning_rate=0.08, subsample=0.85,
                verbose=-1, random_state=42,
            )
        return RandomForestClassifier(
            n_estimators=120, max_depth=8, min_samples_leaf=2, random_state=42
        )

    def _compute_feature_importances(
        self, clf: Any, X_eval: List[List[float]], y_eval: List[str]
    ) -> List[Dict[str, Any]]:
        """Extracts normalized feature importances from trees, linear coefs, or permutation."""
        raw_imp = None
        est = clf.named_steps["clf"] if hasattr(clf, "named_steps") and "clf" in clf.named_steps else clf
        if hasattr(est, "feature_importances_"):
            raw_imp = [float(v) for v in est.feature_importances_]
        elif hasattr(est, "coef_"):
            coefs = est.coef_
            raw_imp = [
                sum(abs(float(row[j])) for row in coefs) / max(1, len(coefs))
                for j in range(len(self.feature_names))
            ]
        elif X_eval and y_eval:
            try:
                from sklearn.inspection import permutation_importance
                perm = permutation_importance(clf, X_eval, y_eval, n_repeats=5, random_state=42)
                raw_imp = [max(0.0, float(v)) for v in perm.importances_mean]
            except Exception:
                raw_imp = None

        if not raw_imp:
            return []
        tot = sum(raw_imp)
        if tot > 0:
            raw_imp = [v / tot for v in raw_imp]
        items = [
            {"feature": k, "importance": round(float(v), 4)}
            for k, v in zip(self.feature_names, raw_imp)
        ]
        items.sort(key=lambda x: x["importance"], reverse=True)
        return items

    def train(
        self,
        X: List[List[float]],
        y: List[str],
        model_name: str = "ExtraTrees",
        X_val: Optional[List[List[float]]] = None,
        y_val: Optional[List[str]] = None,
        X_test: Optional[List[List[float]]] = None,
        y_test: Optional[List[str]] = None,
    ):
        """
        Trains behavioral classifier using strict separation between:
          1. Training data (model fitting)
          2. Validation data (temperature & bias calibration)
          3. Untouched test data (final evaluation metrics)

        When explicit (X_val, y_val) are omitted and len(X) >= 18, automatically
        performs a 60% train / 20% validation-calibration / 20% untouched test split
        so calibration NEVER touches the reported test metrics.
        """
        if not X or len(X) < 6:
            return {"error": "Dataset too small for training"}

        y = [normalize_label(lbl) for lbl in y]
        self.model_type = model_name
        self.sklearn_model = None
        self.native_trees = []
        self.is_calibrated = False
        self.temperature = 1.0
        self.class_biases = {c: 0.0 for c in CLASS_LABELS}

        # Partition cleanly when caller does not supply explicit splits
        if X_val is not None and y_val is not None:
            X_tr, y_tr = X, [normalize_label(l) for l in y]
            X_cal, y_cal = X_val, [normalize_label(l) for l in y_val]
            if X_test is not None and y_test is not None:
                X_eval, y_eval = X_test, [normalize_label(l) for l in y_test]
                split_mode = "explicit_train_val_test"
            else:
                X_eval, y_eval = X_cal, y_cal
                split_mode = "explicit_train_val"
        else:
            split_mode = "internal_3way_60_20_20"
            try:
                from sklearn.model_selection import train_test_split
                strat = y if len(set(y)) > 1 and min(y.count(c) for c in set(y)) >= 3 else None
                if len(X) >= 18 and strat is not None:
                    X_tr, X_tmp, y_tr, y_tmp = train_test_split(
                        X, y, test_size=0.40, random_state=42, stratify=strat
                    )
                    strat_tmp = y_tmp if len(set(y_tmp)) > 1 and min(y_tmp.count(c) for c in set(y_tmp)) >= 2 else None
                    X_cal, X_eval, y_cal, y_eval = train_test_split(
                        X_tmp, y_tmp, test_size=0.50, random_state=42, stratify=strat_tmp
                    )
                else:
                    split_mode = "internal_2way_small_sample"
                    strat_s = y if len(set(y)) > 1 and min(y.count(c) for c in set(y)) >= 2 else None
                    X_tr, X_cal, y_tr, y_cal = train_test_split(
                        X, y, test_size=0.25, random_state=42, stratify=strat_s
                    )
                    X_eval, y_eval = X_cal, y_cal
            except Exception:
                rng_split = random.Random(42)
                indices = list(range(len(X)))
                rng_split.shuffle(indices)
                n_tr = max(2, int(len(X) * 0.60))
                n_cal = max(1, int(len(X) * 0.20))
                X_tr = [X[i] for i in indices[:n_tr]]
                y_tr = [y[i] for i in indices[:n_tr]]
                X_cal = [X[i] for i in indices[n_tr:n_tr + n_cal]] or X_tr
                y_cal = [y[i] for i in indices[n_tr:n_tr + n_cal]] or y_tr
                X_eval = [X[i] for i in indices[n_tr + n_cal:]] or X_cal
                y_eval = [y[i] for i in indices[n_tr + n_cal:]] or y_cal

        fallback_reason = None
        try:
            clf = self._build_sklearn_estimator(model_name)
            clf.fit(X_tr, y_tr)
            self.sklearn_model = clf
            self.is_trained = True

            # Calibrate strictly on validation set (never X_eval when split_mode is 3-way)
            self.calibrate(X_cal, y_cal)

            # Evaluate on untouched eval/test split with calibrated probabilities
            eval_raw_probs = self._raw_proba_batch(X_eval)
            eval_cal_probs = [
                self.apply_calibration(p) if self.is_calibrated else p
                for p in eval_raw_probs
            ]
            y_pred_eval = [max(p, key=p.get) for p in eval_cal_probs]
            eval_metrics = evaluate_probability_metrics(y_eval, y_pred_eval, eval_cal_probs)
            importances = self._compute_feature_importances(clf, X_eval, y_eval)

            self.metrics = {
                **eval_metrics,
                "feature_importance": importances,
                "model_name": model_name,
                "split_mode": split_mode,
                "train_size": len(X_tr),
                "cal_size": len(X_cal),
                "eval_size": len(X_eval),
                "calibration": self.calibration_metrics,
            }
            return self.metrics
        except Exception as exc:
            fallback_reason = f"{type(exc).__name__}: {exc}"
            logger.warning(
                "Falling back to NativeEnsemble(%s) because sklearn training failed: %s",
                model_name,
                fallback_reason,
            )

        # Native Python Ensemble fallback — only used if sklearn/estimator unavailable
        rng_native = random.Random(42)
        self.native_trees = []
        for _ in range(15):
            sample_idx = [rng_native.randint(0, len(X_tr) - 1) for _ in range(len(X_tr))]
            X_s = [X_tr[i] for i in sample_idx]
            y_s = [y_tr[i] for i in sample_idx]
            dt = SimpleDecisionTree(max_depth=6).fit(X_s, y_s)
            self.native_trees.append(dt)

        self.is_trained = True
        self.calibrate(X_cal, y_cal)

        eval_raw_probs = self._raw_proba_batch(X_eval)
        eval_cal_probs = [
            self.apply_calibration(p) if self.is_calibrated else p
            for p in eval_raw_probs
        ]
        y_pred_eval = [max(p, key=p.get) for p in eval_cal_probs]
        eval_metrics = evaluate_probability_metrics(y_eval, y_pred_eval, eval_cal_probs)

        n_feats = len(self.feature_names)
        feat_imp_sum = [0.0] * n_feats
        for dt in self.native_trees:
            for idx, imp in enumerate(dt.feature_importances_):
                if idx < n_feats:
                    feat_imp_sum[idx] += imp
        tot_imp = sum(feat_imp_sum)
        if tot_imp > 0:
            feat_imp_sum = [v / tot_imp for v in feat_imp_sum]
        else:
            feat_imp_sum = [1.0 / max(1, n_feats)] * n_feats

        importances = [
            {"feature": k, "importance": round(float(v), 4)}
            for k, v in zip(self.feature_names, feat_imp_sum)
        ]
        importances.sort(key=lambda x: x["importance"], reverse=True)

        self.metrics = {
            **eval_metrics,
            "feature_importance": importances,
            "model_name": f"NativeEnsemble({model_name})",
            "split_mode": split_mode,
            "train_size": len(X_tr),
            "cal_size": len(X_cal),
            "eval_size": len(X_eval),
            "calibration": self.calibration_metrics,
            "fallback_reason": fallback_reason,
            "note": "Native Python ensemble fallback — separate train/calibration/eval splits.",
        }
        return self.metrics

    def predict_with_provenance(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """Prediction plus honest provenance of what produced it.

        ``source`` is ``sklearn_model`` / ``native_trees`` /
        ``native_trees_fallback`` (sklearn model present but failing) /
        ``heuristic_fallback`` (no model could predict: untrained or
        broken). Explanations must not present heuristic-fallback
        probabilities as model output, so the engine threads this through
        instead of guessing from ``is_trained``.
        """
        vec = self.extract_feature_vector(features)
        raw_prob_dict, source, degraded_reason = self._raw_proba_one_with_source(vec)

        if raw_prob_dict is not None:
            calibrated_probs = self.apply_calibration(raw_prob_dict) if self.is_calibrated else raw_prob_dict
            top_class = max(calibrated_probs, key=calibrated_probs.get)
            conf = calibrated_probs[top_class] * 100.0
            return {
                "label": top_class,
                "confidence": round(conf, 2),
                "probabilities": calibrated_probs,
                "source": source,
                "degraded": source == "native_trees_fallback",
                "degraded_reason": degraded_reason,
                "heuristic_fallback": False,
            }

        label, conf, probs = self._heuristic_fallback(features)
        return {
            "label": label,
            "confidence": conf,
            "probabilities": probs,
            "source": "heuristic_fallback",
            "degraded": True,
            "degraded_reason": degraded_reason or (
                "model_untrained" if not self.is_trained else "no_usable_trained_model"
            ),
            "heuristic_fallback": True,
        }

    def predict(self, features: Dict[str, Any]) -> Tuple[str, float, Dict[str, float]]:
        """
        Returns (predicted_class, calibrated_confidence_score 0-100, calibrated_probability_distribution).
        Output is one of: HUMAN, TRADITIONAL_AUTOMATION, AGENTIC_AI
        """
        result = self.predict_with_provenance(features)
        return result["label"], result["confidence"], result["probabilities"]

    def _heuristic_fallback(
        self, features: Dict[str, Any]
    ) -> Tuple[str, float, Dict[str, float]]:
        # Calibrated heuristic fallback if untrained or the model is broken
        straightness = features.get("straightness_ratio", 0.8)
        micro_c = features.get("micro_corrections", 0)
        key_cv = features.get("key_latency_cv", 0.4)
        key_hold = features.get("key_mean_hold_time", 60.0)
        key_count = features.get("key_event_count", 0)
        planning_pause = features.get("planning_pause_ratio", 0.0)
        adaptation = features.get("adaptation_score", 0.0)
        nav_segments = features.get("nav_segment_count", 0)
        llm_gap = features.get("llm_inference_gap_ratio", 0.0)
        jerk_ratio = features.get("jerk_to_velocity_ratio", 0.0)

        if (planning_pause > 0.25 and nav_segments >= 2) or (adaptation > 0.35 and planning_pause > 0.15) or llm_gap > 0.20:
            return "AGENTIC_AI", 84.0, {
                "HUMAN": 0.10, "TRADITIONAL_AUTOMATION": 0.06, "AGENTIC_AI": 0.84
            }

        if (key_count >= 4 and (key_cv < 0.18 or (0 < key_hold < 35.0))) or (straightness > 0.94 and (key_cv < 0.22 or micro_c <= 2)) or jerk_ratio > 45.0:
            return "TRADITIONAL_AUTOMATION", 86.0, {
                "HUMAN": 0.08, "TRADITIONAL_AUTOMATION": 0.86, "AGENTIC_AI": 0.06
            }

        if micro_c >= 3 and straightness < 0.88 and (key_count < 4 or (key_cv >= 0.25 and key_hold >= 40.0)):
            return "HUMAN", 88.0, {
                "HUMAN": 0.88, "TRADITIONAL_AUTOMATION": 0.06, "AGENTIC_AI": 0.06
            }

        return "HUMAN", 65.0, {
            "HUMAN": 0.65, "TRADITIONAL_AUTOMATION": 0.20, "AGENTIC_AI": 0.15
        }

    def predict_calibrated(self, features: Dict[str, Any]) -> Dict[str, float]:
        """Returns calibrated posterior probability distribution over CLASS_LABELS."""
        _, _, probs = self.predict(features)
        return probs

    # ── Ablation experiment helpers ────────────────────────────────────────────

    def train_on_vectors(
        self,
        X: List[List[float]],
        y: List[str],
        feature_names: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Trains directly on pre-projected feature vectors (used by experiments.py).
        """
        orig_names = self.feature_names
        if feature_names:
            self.feature_names = feature_names
        result = self.train(X, y, model_name="ExtraTrees")
        if feature_names:
            self.feature_names = orig_names
        return result

    def predict_vector(self, x: List[float]) -> Tuple[str, float, Dict[str, float]]:
        """
        Predicts directly from a pre-projected float vector (used by experiments.py).
        """
        raw_prob_dict = self._raw_proba_one(x)
        if raw_prob_dict is not None:
            calibrated = self.apply_calibration(raw_prob_dict) if self.is_calibrated else raw_prob_dict
            top_class = max(calibrated, key=calibrated.get)
            return top_class, round(calibrated[top_class] * 100.0, 2), calibrated

        return "UNCERTAIN", 33.0, {c: 0.33 for c in CLASS_LABELS}

    def explain_features(
        self,
        features: Dict[str, Any],
        predicted_label: str,
        top_n: int = 8,
        prediction_source: Optional[str] = None,
        prediction_degraded_reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Per-session occlusion explanation for the ML layer.

        Candidates are the highest global-importance features. Each candidate
        is replaced with the explicit reference value 0.0 in one batched
        prediction; delta is the change in calibrated probability for the ML
        predicted class. This is a model-sensitivity audit, not causal proof
        and deltas are not expected to sum to the probability.

        This method never raises and never fabricates probabilities: a
        stale feature-importance artifact, a broken model, or malformed
        feature values degrade to ``available: False`` (or a degraded
        native-tree explanation) so the explanation layer cannot fail a
        verdict evaluation that already succeeded.
        """
        caveat = (
            "Occlusion deltas describe this model's sensitivity to replacing a "
            "feature with 0.0; they are not causal evidence and need not sum "
            "to the class probability."
        )

        def _unavailable(reason: str, importance=None) -> Dict[str, Any]:
            return {
                "available": False,
                "degraded": True,
                "method": "occlusion_to_zero_unavailable",
                "predicted_label": predicted_label,
                "prediction_source": prediction_source or "unavailable",
                "base_probability": None,
                "top_features": [],
                "global_feature_importance": importance or [],
                "unavailable_reason": reason,
                "caveat": caveat,
            }

        try:
            if prediction_source == "heuristic_fallback":
                return _unavailable(
                    prediction_degraded_reason or "heuristic_fallback_prediction"
                )
            if self.sklearn_model is None and not self.native_trees:
                return _unavailable(
                    prediction_degraded_reason
                    or ("model_untrained" if not self.is_trained else "no_usable_trained_model")
                )

            # Cached importance from a loaded artifact may name features a
            # newer schema removed (or carry malformed values). Filter to
            # the live schema instead of crashing on feature_names.index().
            known = set(self.feature_names)
            importance = []
            seen = set()
            stale_count = 0
            for item in self.get_feature_importance() or []:
                if not isinstance(item, dict):
                    stale_count += 1
                    continue
                name = item.get("feature")
                if name not in known or name in seen:
                    stale_count += 1
                    continue
                try:
                    value = float(item.get("importance", 0.0))
                except (TypeError, ValueError):
                    stale_count += 1
                    continue
                if not math.isfinite(value):
                    stale_count += 1
                    continue
                seen.add(name)
                importance.append({"feature": name, "importance": round(value, 6)})
            importance_by_feature = {i["feature"]: i["importance"] for i in importance}
            candidates = [i["feature"] for i in importance[: max(1, top_n)]]
            if not candidates:
                candidates = list(self.feature_names[: max(1, top_n)])

            base_vec = self.extract_feature_vector(features)
            index_by_feature = {name: idx for idx, name in enumerate(self.feature_names)}
            vectors = [base_vec]
            for name in candidates:
                vec = list(base_vec)
                vec[index_by_feature[name]] = 0.0
                vectors.append(vec)

            raw_batch, batch_source, batch_reason = self._raw_proba_batch_strict(vectors)
            if raw_batch is None:
                # Broken model: report unavailable, never uniform 0.333
                # probabilities dressed up as an available explanation.
                return _unavailable(
                    batch_reason or prediction_degraded_reason or "model_prediction_failed",
                    importance=importance[:10],
                )
            calibrated = [
                self.apply_calibration(p) if self.is_calibrated else p for p in raw_batch
            ]
            base_probability = float(calibrated[0].get(predicted_label, 0.0))
            rows = []
            for name, probs in zip(candidates, calibrated[1:]):
                occluded_probability = float(probs.get(predicted_label, 0.0))
                rows.append({
                    "feature": name,
                    "value": round(float(features.get(name, 0.0)), 6),
                    "reference_value": 0.0,
                    "global_importance": round(importance_by_feature.get(name, 0.0), 6),
                    "probability_delta": round(base_probability - occluded_probability, 6),
                    "occluded_probability": round(occluded_probability, 6),
                })
            rows.sort(key=lambda item: (-abs(item["probability_delta"]), item["feature"]))

            degraded_reasons = []
            if batch_source == "native_trees_fallback" or batch_reason:
                degraded_reasons.append(batch_reason or "native_trees_fallback")
            if stale_count:
                degraded_reasons.append(
                    f"stale_feature_importance_filtered:{stale_count}"
                )
            if not self.is_trained:
                degraded_reasons.append("model_not_marked_trained")
            return {
                "available": True,
                "degraded": bool(degraded_reasons),
                "degraded_reason": ";".join(degraded_reasons) or None,
                "method": "batched_occlusion_to_zero",
                "predicted_label": predicted_label,
                "prediction_source": batch_source,
                "base_probability": round(base_probability, 6),
                "top_features": rows,
                "global_feature_importance": importance[:10],
                "caveat": caveat,
            }
        except Exception as exc:  # explanation must never fail evaluation
            logger.warning("occlusion explanation failed: %s", exc)
            return _unavailable(f"explanation_failed:{type(exc).__name__}")

    def get_feature_importance(
        self, feature_names: Optional[List[str]] = None
    ) -> List[Dict[str, Any]]:
        """Returns feature importance from trained sklearn model or cached/native metrics."""
        if self.metrics.get("feature_importance"):
            return self.metrics["feature_importance"]
        if self.sklearn_model and hasattr(self.sklearn_model, "feature_importances_"):
            names = feature_names or self.feature_names
            pairs = list(zip(names, self.sklearn_model.feature_importances_))
            pairs.sort(key=lambda x: x[1], reverse=True)
            return [{"feature": k, "importance": round(float(v), 5)} for k, v in pairs]
        return []
