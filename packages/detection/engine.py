"""
Unified Actor Inference Engine — WebSense v1.2.0

Harmonizes behavioral, environmental, and contextual signals across all 5 layers
into a single explainable actor classification with confidence and risk scores.

Actor Classes:
  HUMAN                  — organic human browser interaction
  TRADITIONAL_AUTOMATION — deterministic scripted automation (e.g. Playwright, Selenium)
  AGENTIC_AI             — goal-driven adaptive browser agent (e.g. LLM-driven web agents)
  UNCERTAIN              — insufficient evidence for confident classification

Classification Disclaimer:
  Output is an evidence-based behavioral estimate. It does not directly identify
  the software or model controlling the browser. Sophisticated agents may exhibit
  behavior indistinguishable from human interaction.

Signal Hierarchy:
  Behavioral/Contextual signals (primary weight: 0.75)
  Environmental signals (supporting weight: 0.25)
"""

import json
import logging
import os
import time
from pathlib import Path
from typing import Dict, Any, List, Optional
from packages.detection.rules import RuleEngine
from packages.detection.ml_classifier import BehavioralClassifier
from packages.detection.anomaly import AnomalyDetector
from packages.detection.replay import ReplayDetector
from packages.detection.context import ContextValidator
from packages.detection.explainability import build_explanation
from packages.version import FEATURE_SCHEMA_VERSION, MODEL_VERSION

logger = logging.getLogger("websense.engine")

# Tasks that have Layer-5 workflow rules. Every other task is "not_applicable".
WORKFLOW_TASKS = ("shopping", "travel", "forum")

# Tunable decision thresholds (tuned strictly on data/dev/, never data/test/).
DEFAULT_THRESHOLDS: Dict[str, float] = {
    "target_decel_human_max": 0.35,
    "linear_straightness_high": 0.95,
    "linear_straightness_med": 0.92,
    "key_cv_automation_max": 0.18,
    "planning_pause_min": 0.30,
    "llm_gap_min": 0.20,
    "action_burst_min": 0.30,
    "cursor_teleport_min": 0.70,
    "ml_agentic_conf_med": 68.0,
    "ml_agentic_conf_high": 90.0,
    "ml_automation_conf": 65.0,
    "ml_human_override_conf": 75.0,
    "ml_fallback_conf": 78.0,
    "rule_automation_high": 55.0,
    "rule_automation_med": 35.0,
    "human_max_risk_score": 30.0,
    "human_max_rule_score": 30.0,
}


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def load_thresholds(thresholds_path: Optional[Path] = None) -> Dict[str, float]:
    """Loads dev-tuned decision thresholds if present, falling back to DEFAULT_THRESHOLDS."""
    cfg = dict(DEFAULT_THRESHOLDS)
    path = thresholds_path or (
        Path(__file__).resolve().parent.parent.parent / "models" / "thresholds_dev.json"
    )
    if path.exists():
        try:
            with open(path, "r", encoding="utf-8") as fp:
                loaded = json.load(fp)
            if isinstance(loaded, dict):
                src = loaded.get("thresholds", loaded)
                import math as _math
                for k, v in src.items():
                    if k in cfg and isinstance(v, (int, float)) and not isinstance(v, bool):
                        fv = float(v)
                        if _math.isfinite(fv) and 0.0 <= fv <= 10000.0:
                            cfg[k] = fv
        except Exception:
            pass
    return cfg


def build_layer_evidence_and_conflict(
    ml_pred: str,
    ml_conf: float,
    ml_probs: Optional[Dict[str, float]],
    rule_score: float,
    rule_flags: List[str],
    rule_mitigations: Optional[List[str]],
    anom_score: float,
    is_anom: bool,
    anom_reasons: List[str],
    replay_sim: float,
    is_replay: bool,
    matched_id: Optional[str],
    l5_status: str,
    ctx_valid: bool,
    ctx_violations: List[str],
    final_verdict: str,
    thresholds: Optional[Dict[str, float]] = None,
    override_reason: Optional[str] = None,
    rule_detail: Optional[Dict[str, Any]] = None,
    ml_prediction_source: Optional[str] = None,
    ml_degraded_reason: Optional[str] = None,
) -> tuple:
    """
    Constructs structured per-layer evidence (ML probability, Rule, Anomaly,
    Replay, Context, final Status) and conflict analysis comparing Layer-2 ML
    against deterministic/anomaly/replay/context layers.
    """
    th = thresholds or DEFAULT_THRESHOLDS
    flags = list(rule_flags or [])
    mitigations = list(rule_mitigations or [])

    agentic_flags = {
        "PLANNING_PAUSE_DELIBERATION_PATTERN",
        "LLM_TOKEN_INFERENCE_DELIBERATION_CADENCE",
        "SEGMENTED_GOAL_DIRECTED_TRAJECTORY",
    }
    if (agentic_flags & set(flags)) and rule_score < th["rule_automation_high"]:
        rule_implied = "AGENTIC_AI"
    elif rule_score >= th["rule_automation_med"]:
        rule_implied = "TRADITIONAL_AUTOMATION"
    elif rule_score <= th["human_max_rule_score"] and "ABNORMAL_LINEAR_MOUSE_PATH" not in flags:
        rule_implied = "HUMAN"
    else:
        rule_implied = "UNCERTAIN"

    disagreeing_layers: List[str] = []
    if ml_pred != "UNCERTAIN" and ml_pred != final_verdict:
        disagreeing_layers.append("ML")
    if rule_implied != "UNCERTAIN" and rule_implied != final_verdict:
        disagreeing_layers.append("Rule")
    if is_anom and final_verdict == "HUMAN":
        disagreeing_layers.append("Anomaly")
    if is_replay and final_verdict != "TRADITIONAL_AUTOMATION":
        disagreeing_layers.append("Replay")
    if not ctx_valid and final_verdict == "HUMAN":
        disagreeing_layers.append("Context")

    ctx_label = (
        "Valid"
        if l5_status == "valid"
        else ("Violated" if l5_status == "violated" or not ctx_valid else "N/A")
    )

    layer_evidence = {
        "ml_probability": {
            "predicted": ml_pred,
            "confidence": round(float(ml_conf), 2),
            "probabilities": {k: round(float(v), 4) for k, v in (ml_probs or {}).items()},
            # Honest provenance: heuristic-fallback probabilities are not
            # model output and must not be presented as such.
            "prediction_source": ml_prediction_source,
            "heuristic_fallback": ml_prediction_source == "heuristic_fallback",
            "degraded": bool(ml_degraded_reason),
            "degraded_reason": ml_degraded_reason,
        },
        "rule_evidence": {
            "score": round(float(rule_score), 2),
            "raw_score": (rule_detail or {}).get("raw_score"),
            "clamp_adjustment": (rule_detail or {}).get("clamp_adjustment"),
            "flags": flags,
            "mitigations": mitigations,
            "contributions": (rule_detail or {}).get("contributions", []),
            "implied_class": rule_implied,
        },
        "anomaly_evidence": {
            "score": round(float(anom_score), 3),
            "is_anomaly": bool(is_anom),
            "reasons": list(anom_reasons or []),
        },
        "replay_evidence": {
            "similarity": round(float(replay_sim), 4),
            "is_replay": bool(is_replay),
            "matched_session_id": matched_id,
        },
        "context_evidence": {
            "status": l5_status,
            "valid": bool(ctx_valid),
            "violations": list(ctx_violations or []),
        },
        "status": final_verdict,
    }

    ml_overridden = ml_pred != "UNCERTAIN" and ml_pred != final_verdict
    conflict_analysis = {
        "has_conflict": ml_overridden or bool(disagreeing_layers),
        "ml_overridden": ml_overridden,
        "ml_prediction": ml_pred,
        "ml_confidence": round(float(ml_conf), 2),
        "rule_score": round(float(rule_score), 2),
        "rule_implied": rule_implied,
        "anomaly": bool(is_anom),
        "replay": bool(is_replay),
        "context_status": l5_status,
        "context_valid": bool(ctx_valid),
        "final_prediction": final_verdict,
        "disagreeing_layers": disagreeing_layers,
        "override_reason": override_reason,
        "formatted": (
            f"ML prediction: {ml_pred} | ML confidence: {ml_conf:.1f}% | "
            f"Rule score: {rule_score:.1f} | Anomaly: {is_anom} | "
            f"Replay: {is_replay} | Context: {ctx_label} | Final prediction: {final_verdict}"
        ),
    }
    return layer_evidence, conflict_analysis


class DecisionEngine:
    """Master Actor Inference Engine for WebSense.

    Synthesizes evidence from 5 detection layers to classify web sessions into:
      HUMAN | TRADITIONAL_AUTOMATION | AGENTIC_AI | UNCERTAIN

    The final verdict is an evidence-based behavioral estimate, not a direct
    identification of the underlying software or AI model.
    """

    def __init__(
        self,
        thresholds: Optional[Dict[str, float]] = None,
        thresholds_path: Optional[Path] = None,
        skip_bootstrap: bool = False,
        enable_ghost_cursor_heuristic: Optional[bool] = None,
    ):
        self.thresholds = dict(DEFAULT_THRESHOLDS)
        self.thresholds.update(load_thresholds(thresholds_path))
        if thresholds:
            for k, v in thresholds.items():
                if k in self.thresholds:
                    self.thresholds[k] = float(v)
        self._ghost_cursor_flag_explicit: Optional[bool] = (
            None
            if enable_ghost_cursor_heuristic is None
            else bool(enable_ghost_cursor_heuristic)
        )
        self.rules = RuleEngine()
        self.ml = BehavioralClassifier()
        self.anomaly = AnomalyDetector()
        self.replay = ReplayDetector(similarity_threshold=0.96)
        self.context = ContextValidator()
        self.conflict_log: List[Dict[str, Any]] = []
        self.ml_init_status = "uninitialized"
        self.ml_init_error: Optional[str] = None
        self.ml_init_warning: Optional[str] = None
        # True when an artifact was refused by integrity verification
        # (tamper/corruption/missing digest). Operator surfaces must show
        # this as degraded, never as a healthy loaded model.
        self.ml_integrity_failure = False
        # "pinned" | "sidecar" | "unverified_allowed" | None
        self.ml_artifact_verification: Optional[str] = None
        if not skip_bootstrap:
            self._bootstrap_ml()

    def record_model_loaded(self, verification: Optional[str] = None) -> None:
        """Record a successful artifact load (bootstrap or hot reload)."""
        self.ml_artifact_verification = verification
        self.ml_init_error = None
        self.ml_integrity_failure = False
        if verification == "unverified_allowed":
            self.ml_init_status = "loaded_artifact_unverified"
            self.ml_init_warning = (
                "Model artifact loaded WITHOUT integrity verification "
                "(ALLOW_UNVERIFIED_MODEL_ARTIFACT dev allowance)."
            )
        else:
            self.ml_init_status = "loaded_artifact"
            self.ml_init_warning = None

    def record_model_load_failure(
        self, error: str, *, integrity_failure: bool = False
    ) -> None:
        """Record a refused/failed artifact load so health shows degraded."""
        self.ml_init_error = error
        if integrity_failure:
            self.ml_integrity_failure = True

    def ml_health_status(self) -> Dict[str, Any]:
        """Honest ML health for operator surfaces (health/readyz/dashboard).

        "healthy" only for a verified loaded artifact or a clean procedural
        bootstrap with no artifact problem. Any integrity failure, load
        error, unverified-allowance load, or untrained classifier is
        "degraded" -- a procedural fallback after tamper must never read
        as healthy / "Loaded & Calibrated" just because it is trained.
        """
        trained = bool(getattr(self.ml, "is_trained", False))
        degraded = (
            not trained
            or self.ml_integrity_failure
            or bool(self.ml_init_error)
            or bool(self.ml_init_warning)
            or self.ml_init_status
            not in ("loaded_artifact", "bootstrapped_procedural")
        )
        return {
            "status": "degraded" if degraded else "healthy",
            "model_trained": trained,
            "init_status": self.ml_init_status,
            "ml_init_status": self.ml_init_status,
            "ml_init_error": self.ml_init_error,
            "ml_init_warning": self.ml_init_warning,
            "integrity_failure": self.ml_integrity_failure,
            "artifact_verification": self.ml_artifact_verification,
        }

    @property
    def enable_ghost_cursor_heuristic(self) -> bool:
        """Feature flag for the ghost-cursor HUMAN->UNCERTAIN demotion heuristic.

        Disabled by default (`ENABLE_GHOST_CURSOR_HEURISTIC=false`) until
        representative real-human traces confirm acceptable false-positive rates
        for trackpad reading pauses, password managers, assistive pointers, and
        mobile compatibility events.
        """
        if self._ghost_cursor_flag_explicit is not None:
            return self._ghost_cursor_flag_explicit
        return _env_bool("ENABLE_GHOST_CURSOR_HEURISTIC", False)

    @enable_ghost_cursor_heuristic.setter
    def enable_ghost_cursor_heuristic(self, value: Optional[bool]) -> None:
        self._ghost_cursor_flag_explicit = None if value is None else bool(value)

    def _bootstrap_ml(self):
        """Loads pre-trained behavioral classifier artifact if present, else trains on disjoint procedural seeds (NEVER dev or frozen test data)."""
        try:
            from packages.core.features import extract_all_features
            from packages.detection.model_artifact import (
                ModelArtifactIntegrityError,
                load_artifact,
                verify_artifact,
            )

            # MODEL_PATH (same env the retrain route honours via settings)
            # overrides the bundled artifact, so a custom-path model does
            # not silently revert to the bundled one on restart.
            explicit_model_path = os.getenv("MODEL_PATH", "").strip()
            model_path = (
                Path(explicit_model_path)
                if explicit_model_path
                else Path(__file__).resolve().parent.parent.parent / "models" / "behavioral_v1.2.joblib"
            )
            if model_path.exists():
                try:
                    # Verify first so the verification source (pin/sidecar/
                    # unverified allowance) can be surfaced in health;
                    # load_artifact re-verifies before unpickling.
                    verification = verify_artifact(model_path)
                    artifact = load_artifact(model_path)
                    loaded_clf = (
                        artifact["classifier"]
                        if isinstance(artifact, dict) and "classifier" in artifact
                        else artifact
                    )
                    if isinstance(loaded_clf, BehavioralClassifier) and getattr(loaded_clf, "is_trained", False):
                        self.ml = loaded_clf
                        self.record_model_loaded(verification)
                        return
                    logger.warning("Model artifact at %s was invalid or untrained; retraining from procedural seeds.", model_path)
                    self.record_model_load_failure(
                        f"Invalid or untrained artifact at {model_path}"
                    )
                except ModelArtifactIntegrityError as load_exc:
                    logger.warning("Refused model artifact %s (%s); retraining from procedural seeds. Health is DEGRADED until a verified artifact loads.", model_path, load_exc)
                    self.record_model_load_failure(
                        f"Artifact load failed: {type(load_exc).__name__}: {load_exc}",
                        integrity_failure=True,
                    )
                except Exception as load_exc:
                    logger.warning("Failed to load model artifact %s (%s); retraining from procedural seeds.", model_path, load_exc)
                    self.record_model_load_failure(
                        f"Artifact load failed: {type(load_exc).__name__}: {load_exc}"
                    )
            elif explicit_model_path:
                # An explicitly configured artifact that is missing is an
                # operator error / possible deletion, not a clean cold start.
                logger.warning("MODEL_PATH artifact %s does not exist; retraining from procedural seeds. Health is DEGRADED.", model_path)
                self.record_model_load_failure(
                    f"MODEL_PATH artifact not found: {model_path}"
                )

            # Fallback bootstrap strictly uses disjoint procedural training seeds (never dev/ or frozen holdout)
            from packages.generators.seed_data import generate_synthetic_session
            import random
            rng = random.Random(202601)
            X, y = [], []
            subtypes = {
                "HUMAN": [
                    "organic_mouse", "browsing_human", "keyboard_focused", "prompt_typing",
                    "fast_power_user", "mobile_touch", "copy_paste_filler",
                    "slow_network_lag", "straight_mouse_human",
                ],
                "TRADITIONAL_AUTOMATION": [
                    "deterministic", "randomized", "evasive", "headless_dom",
                    "stealth_humanized_bot",
                ],
                "AGENTIC_AI": ["trajectory_agent", "dom_agent", "hybrid_agent", "fast_agent"],
            }
            for cls, st_list in subtypes.items():
                for task in ["shopping", "travel", "forum"]:
                    for st in st_list:
                        for i in range(6):
                            s = generate_synthetic_session(cls, task, index=i, subtype=st, seed=rng.randint(1000000, 9999999))
                            f = extract_all_features(s)
                            X.append(self.ml.extract_feature_vector(f))
                            y.append(cls)

            metrics = self.ml.train(X, y)
            if isinstance(metrics, dict) and "error" in metrics:
                self.ml_init_status = "training_error"
                training_error = str(metrics["error"])
                # Preserve any artifact integrity/load error: it is the
                # operator-actionable root cause, not the fallback's error.
                self.ml_init_error = (
                    f"{self.ml_init_error}; procedural training error: {training_error}"
                    if self.ml_init_error
                    else training_error
                )
                logger.warning("Procedural ML bootstrap returned error: %s", self.ml_init_error)
            elif self.ml_init_error:
                # Procedural fallback is serving, but only because the
                # artifact was refused/missing/invalid: degraded, and
                # distinguishable from a clean no-artifact cold start.
                self.ml_init_status = "degraded_procedural_fallback"
            else:
                self.ml_init_status = "bootstrapped_procedural"
        except Exception as e:
            self.ml_init_status = "heuristic_fallback"
            bootstrap_error = f"{type(e).__name__}: {e}"
            self.ml_init_error = (
                f"{self.ml_init_error}; bootstrap error: {bootstrap_error}"
                if self.ml_init_error
                else bootstrap_error
            )
            logger.warning("ML bootstrap failed — classifier will use heuristic fallback. Error: %s", self.ml_init_error)
            print(f"[WebSense] WARNING: ML bootstrap failed — classifier will use heuristic fallback. Error: {e}")

    def _model_provenance(self) -> Dict[str, Any]:
        return {
            "model_version": MODEL_VERSION,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "ml_init_status": self.ml_init_status,
            "ml_model_type": getattr(self.ml, "model_type", None),
            "ml_is_trained": bool(getattr(self.ml, "is_trained", False)),
            "ml_is_calibrated": bool(getattr(self.ml, "is_calibrated", False)),
            "calibration_metrics": getattr(self.ml, "calibration_metrics", {}) or {},
            "feature_count": len(getattr(self.ml, "feature_names", []) or []),
            "thresholds": dict(self.thresholds),
            "provenance_completeness": "complete",
        }

    def _ml_explanation(
        self,
        features: Dict[str, Any],
        ml_pred: str,
        prediction_source: Optional[str] = None,
        prediction_degraded_reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Occlusion explanation that can never fail verdict evaluation.

        Any failure (stale artifact, broken model, wrapped classifier)
        degrades to ``available: False`` with a reason; the verdict that
        was already computed is returned unchanged.
        """
        caveat = (
            "Per-session ML contributions are unavailable for this verdict; "
            "occlusion deltas are model sensitivity, not causal evidence."
        )
        explain = getattr(self.ml, "explain_features", None)
        if not callable(explain):
            return {
                "available": False,
                "degraded": True,
                "method": "unavailable_wrapped_classifier",
                "predicted_label": ml_pred,
                "prediction_source": prediction_source,
                "base_probability": None,
                "top_features": [],
                "global_feature_importance": [],
                "unavailable_reason": "classifier_wrapper_has_no_explain_features",
                "caveat": caveat,
            }
        try:
            try:
                result = explain(
                    features,
                    ml_pred,
                    prediction_source=prediction_source,
                    prediction_degraded_reason=prediction_degraded_reason,
                )
            except TypeError:
                # Wrapped/legacy classifier with the old two-arg signature.
                result = explain(features, ml_pred)
        except Exception as exc:
            logger.warning("ML explanation failed; verdict unaffected: %s", exc)
            return {
                "available": False,
                "degraded": True,
                "method": "occlusion_to_zero_unavailable",
                "predicted_label": ml_pred,
                "prediction_source": prediction_source,
                "base_probability": None,
                "top_features": [],
                "global_feature_importance": [],
                "unavailable_reason": f"explanation_failed:{type(exc).__name__}",
                "caveat": caveat,
            }
        if not isinstance(result, dict) or "available" not in result:
            return {
                "available": False,
                "degraded": True,
                "method": "occlusion_to_zero_unavailable",
                "predicted_label": ml_pred,
                "prediction_source": prediction_source,
                "base_probability": None,
                "top_features": [],
                "global_feature_importance": [],
                "unavailable_reason": "explanation_returned_invalid_payload",
                "caveat": caveat,
            }
        return result

    def evaluate_session(
        self,
        session_id: str,
        task: str,
        session_data: Dict[str, Any],
        features: Dict[str, Any],
        register_replay: bool = True,
        replay_scope: str = "global",
        db: Optional[Any] = None,
        replay_exclude_session_ids=None,
    ) -> Dict[str, Any]:
        """
        Executes all 5 detection layers and synthesizes a unified actor verdict.

        register_replay: add this trajectory to the replay cache. The ingest path
        evaluates a page visit after every chunk, so it passes True only once
        (on the final chunk) to avoid filling the cache with snapshots of one visit.

        Signal hierarchy respected throughout:
          - Behavioral evidence drives classification
          - Environmental signals (webdriver) are supporting only
          - No single signal determines the final class
        """
        t_eval_start = time.perf_counter()
        n_mouse = len(session_data.get("mouse_events", []))
        n_key = len(session_data.get("keyboard_events", []))
        n_click = len(session_data.get("click_events", []))
        n_scroll = len(session_data.get("scroll_events", []))
        n_tasks = len(session_data.get("task_actions", []))
        total_interactions = n_mouse + n_key + n_click + n_scroll + n_tasks

        is_synthetic = bool(session_data.get("is_synthetic"))

        # Layer 1 Rules: evaluate flags and environmental signals
        rule_detail = self.rules.evaluate_detailed(features)
        rule_score = rule_detail["score"]
        rule_flags = rule_detail["flags"]
        rule_mitigations = rule_detail["mitigations"]

        # Minimum interaction gating:
        # A session must have minimum behavioral signal to perform reliable classification.
        # Sparse sessions (< 5 total events or single isolated click/key without trajectory)
        # have degenerate statistical distributions and cannot distinguish Human vs Bot vs Agent.
        has_sufficient_signal = is_synthetic or (
            (n_mouse >= 5 and features.get("path_length", 0) >= 15)
            or n_key >= 3
            or n_tasks >= 2
            or (features.get("pointer_type") == "touch" and (n_click + n_scroll) >= 2)
            or (total_interactions >= 5 and (n_click >= 2 or n_scroll >= 2))
            or total_interactions >= 10
        )

        if total_interactions == 0 or not has_sufficient_signal:
            reason = (
                "zero events recorded"
                if total_interactions == 0
                else f"insufficient events ({total_interactions} recorded; minimum 5 diverse events required for kinematic analysis)"
            )
            layer_evidence, conflict_analysis = build_layer_evidence_and_conflict(
                ml_pred="UNCERTAIN",
                ml_conf=50.0,
                ml_probs={"UNCERTAIN": 1.0},
                rule_score=rule_score if rule_score > 0 else 0.0,
                rule_flags=rule_flags,
                rule_mitigations=rule_mitigations,
                anom_score=0.0,
                is_anom=False,
                anom_reasons=[],
                replay_sim=0.0,
                is_replay=False,
                matched_id=None,
                l5_status="not_applicable",
                ctx_valid=True,
                ctx_violations=[],
                final_verdict="UNCERTAIN",
                thresholds=self.thresholds,
                override_reason="low_signal_gate",
                rule_detail=rule_detail,
            )
            from apps.api.observability import metrics_registry
            metrics_registry.record_detection_latency((time.perf_counter() - t_eval_start) * 1000.0)
            low_risk = round(min(30.0, max(0.0, float(rule_score))), 1)  # capped: sparse data must not seed journey floor alone
            low_verdict = "TRADITIONAL_AUTOMATION" if (features.get("webdriver_flag",0.0)==1.0 and rule_score>=60.0) else "UNCERTAIN"
            low_conf = 70.0 if low_verdict!="UNCERTAIN" else 50.0
            low_signal_signals = [
                f"Low-signal telemetry: {reason}. Rule risk {low_risk} preserved (not zeroed).",
                *rule_flags,
            ]
            low_signal_explanation_text = (
                f"Classification is Uncertain (50% confidence). "
                f"Low-signal telemetry: {reason}. "
                f"The session does not contain sufficient kinematic or temporal data to reliably determine actor class. "
                f"Classification is an evidence-based behavioral estimate."
            )
            explanation = build_explanation(
                final_verdict=low_verdict, confidence=low_conf, risk_score=low_risk,
                summary=low_signal_explanation_text,
                layer_evidence=layer_evidence, conflict_analysis=conflict_analysis,
                contributing_signals=low_signal_signals, counter_signals=[],
                risk_components=[{"code": "low_signal_gate", "label": "Low-signal gate (rule risk preserved)", "points": low_risk}],
                risk_adjustment_points=0.0, risk_adjustments=[],
                confidence_decomposition={"method": "fixed_low_signal_gate", "final_confidence": 50.0},
                ml_explanation={"available": False, "method": "not_run_low_signal_gate", "top_features": [], "caveat": "ML was not run because the low-signal gate fired; this is not causal evidence."},
                model_provenance=self._model_provenance(),
                uncertainty_reason="low_signal_gate", is_synthetic=is_synthetic,
                data_source=session_data.get("data_source"),
            )
            return {
                "final_verdict": low_verdict,
                "decision_status": low_verdict,
                "confidence": low_conf,
                "risk_score": low_risk,
                "l1_rule_score": rule_score if rule_score > 0 else 0.0,
                "l1_flags": rule_flags,
                "l2_ml_pred": "UNCERTAIN",
                "l2_ml_confidence": 50.0,
                "l2_ml_probabilities": {"UNCERTAIN": 1.0},
                "l3_anomaly_score": 0.0,
                "l3_is_anomaly": False,
                "l4_replay_similarity": 0.0,
                "l4_matched_session_id": None,
                "l4_is_replay": False,
                "l5_context_valid": True,
                "l5_status": "not_applicable",
                "contributing_signals": low_signal_signals,
                "counter_signals": [],
                "human_explanation": low_signal_explanation_text,
                "layer_evidence": layer_evidence,
                "conflict_analysis": conflict_analysis,
                "explanation": explanation,
                "rule_mitigations": rule_mitigations,
                "anomaly_reasons": [],
                "fallback_used": True,
                "model_version": MODEL_VERSION,
            }

        from apps.api.observability import metrics_registry

        # --- Layer 1: Rules ---
        t_l1 = time.perf_counter()
        rule_detail = self.rules.evaluate_detailed(features)
        rule_score = rule_detail["score"]
        rule_flags = rule_detail["flags"]
        rule_mitigations = rule_detail["mitigations"]
        metrics_registry.record_layer_latency("L1", (time.perf_counter() - t_l1) * 1000.0)

        # --- Layer 2: Behavioral ML ---
        t_l2 = time.perf_counter()
        if hasattr(self.ml, "predict_with_provenance"):
            _ml_result = self.ml.predict_with_provenance(features)
            ml_pred = _ml_result["label"]
            ml_conf = _ml_result["confidence"]
            ml_probs = _ml_result["probabilities"]
            ml_prediction_source = _ml_result.get("source")
            ml_degraded_reason = _ml_result.get("degraded_reason")
        else:
            ml_pred, ml_conf, ml_probs = self.ml.predict(features)
            ml_prediction_source = "wrapped_classifier_unknown"
            ml_degraded_reason = None
        metrics_registry.record_layer_latency("L2", (time.perf_counter() - t_l2) * 1000.0)

        # --- Layer 3: Anomaly Detection ---
        t_l3 = time.perf_counter()
        anom_score, is_anom, anom_reasons = self.anomaly.score(features)
        metrics_registry.record_layer_latency("L3", (time.perf_counter() - t_l3) * 1000.0)

        # --- Layer 4: Replay Detection ---
        t_l4 = time.perf_counter()
        mouse_events = session_data.get("mouse_events", [])
        replay_sim, matched_id, is_replay = self.replay.check_replay(
            session_id, mouse_events, scope=replay_scope, db=db,
            exclude_session_ids=replay_exclude_session_ids,
        )
        if register_replay:
            self.replay.register_session(session_id, mouse_events, scope=replay_scope, db=db)
        metrics_registry.record_layer_latency("L4", (time.perf_counter() - t_l4) * 1000.0)

        # --- Layer 5: Contextual Validation ---
        t_l5 = time.perf_counter()
        task_actions = session_data.get("task_actions", [])
        click_events = session_data.get("click_events", [])
        ctx_valid, ctx_violations = self.context.validate(task, task_actions, click_events, features)
        metrics_registry.record_layer_latency("L5", (time.perf_counter() - t_l5) * 1000.0)
        if ctx_violations:
            l5_status = "violated"
        elif task in WORKFLOW_TASKS:
            l5_status = "valid"
        else:
            # No workflow rules for general/custom tasks: never report "valid".
            l5_status = "not_applicable"

        # --- Synthesize Risk Score (Behavioral signals first, environmental supporting) ---
        contributing_signals = []
        counter_signals = []
        risk = 0.0
        risk_components: List[Dict[str, Any]] = []

        def _add_risk(points: float, code: str, label: str) -> None:
            nonlocal risk
            risk += points
            risk_components.append({"code": code, "label": label, "points": float(points)})

        # ── BEHAVIORAL SIGNALS (primary — full weight) ────────────────────────

        # Mouse trajectory
        th = self.thresholds
        straightness = features.get("straightness_ratio", 0.7)
        key_cv = features.get("key_latency_cv", 0.0)
        key_count = features.get("key_event_count", 0)
        key_hold = features.get("key_mean_hold_time", 0.0)
        has_robotic_hold = (0.0 < key_hold < 18.0) or (0.0 < key_hold < 25.0 and key_cv < 0.10)
        is_uniform_keys = (key_count >= 10 and key_cv < th["key_cv_automation_max"]) or (key_count >= 4 and key_cv < 0.11)

        # Evasive bots injecting Gaussian coordinate noise:
        # Evasive bots add artificial jitter to simulate tremor, but they lack human neuromuscular
        # target deceleration (Fitts's law), have sparse micro-corrections (<30), and uniform typing cadence.
        target_decel = features.get("target_approach_deceleration_ratio", 1.0)
        autocorr = features.get("velocity_autocorrelation", 0.0)
        path_len = features.get("path_length", 0.0)
        is_artificial_jitter = (
            straightness < 0.80
            and features.get("micro_corrections", 0) < 30
            and target_decel > th["target_decel_human_max"]
            and (key_count >= 4 and (key_cv < 0.22 or has_robotic_hold))
        )
        if is_artificial_jitter:
            contributing_signals.append(
                f"Artificial coordinate jitter detected (target decel: {target_decel:.2f}, micro-corrections: {features.get('micro_corrections', 0)}) — evasive bot spoofing human tremor"
            )
            _add_risk(35.0, "artificial_jitter", "Artificial coordinate jitter")

        # Fitts's Law Target Approach Deceleration (human motor control confirmation)
        if target_decel < th["target_decel_human_max"] and straightness < 0.90 and not is_artificial_jitter:
            counter_signals.append("Fitts's law target deceleration verified (natural neuromuscular motor control)")
            _add_risk(-20.0, "fitts_deceleration", "Fitts-law target deceleration")

        if straightness > th["linear_straightness_high"] and features.get("micro_corrections", 0) <= 2 and path_len > 100:
            contributing_signals.append(
                f"Abnormally linear mouse trajectory (straightness: {straightness:.2f}) — consistent with scripted automation"
            )
            _add_risk(25.0, "linear_trajectory", "Abnormally linear mouse trajectory")
        elif (straightness < 0.90 or features.get("micro_corrections", 0) >= 3) and not is_artificial_jitter and (key_count < 4 or (key_cv >= 0.18 and not has_robotic_hold)):
            counter_signals.append(
                f"Natural human trajectory dynamics with {features.get('micro_corrections', 0)} micro-corrections"
            )
            _add_risk(-25.0, "natural_trajectory", "Natural trajectory dynamics")

        # Keystroke cadence
        if key_count >= 4 and (is_uniform_keys or has_robotic_hold):
            contributing_signals.append(
                f"Synthetic uniform typing cadence (CV: {key_cv:.3f}, hold: {key_hold:.0f}ms) — characteristic of automation"
            )
            _add_risk(30.0, "uniform_typing", "Synthetic uniform typing cadence")
        elif key_count >= 4 and key_cv >= 0.18 and not has_robotic_hold:
            counter_signals.append(f"Organic typing rhythm variation (CV: {key_cv:.2f}, hold: {key_hold:.0f}ms)")
            _add_risk(-15.0, "organic_typing", "Organic typing rhythm")

        # Keyboard-only / assistive navigation: natural typing rhythm without mouse movement
        is_keyboard_human = (path_len == 0 and key_count >= 4 and key_cv >= 0.20 and not has_robotic_hold)
        if is_keyboard_human:
            counter_signals.append(
                f"Organic keyboard-only interaction pattern (CV: {key_cv:.2f}) — assistive or keyboard-centric navigation"
            )
            _add_risk(-15.0, "keyboard_human", "Organic keyboard-only pattern")

        # Mobile / touch interaction: only when actual pointer_type is 'touch' (never touch_support alone)
        is_touch_human = (
            features.get("pointer_type") == "touch"
            and not features.get("webdriver_flag")
            and not is_artificial_jitter
        )
        if is_touch_human:
            counter_signals.append(
                "Mobile/touch pointer interaction detected — zero-mouse trajectory penalty suppressed"
            )
            _add_risk(-15.0, "touch_human", "Mobile/touch pointer interaction")

        # Agentic agency profile signals
        planning_pause_ratio = features.get("planning_pause_ratio", 0.0)
        llm_gap_ratio = features.get("llm_inference_gap_ratio", 0.0)
        action_burst = features.get("action_burstiness_score", 0.0)
        cursor_teleport = features.get("cursor_teleport_ratio", 0.0)
        nav_segments = features.get("nav_segment_count", 0)
        adaptation_score = features.get("adaptation_score", 0.0)
        action_interval_var = features.get("action_interval_variance", 0.0)
        action_interval_mean = features.get("action_interval_mean_ms", 0.0)
        interaction_diversity = features.get("interaction_diversity_score", 0.0)

        # Defer agentic contributing_signals emission until final_verdict is known
        # so human reading/thinking dwell never leaks agentic planning strings.
        pending_agentic_signals = []
        if planning_pause_ratio > th["planning_pause_min"] or llm_gap_ratio > 0.25:
            pending_agentic_signals.append(
                f"Goal-directed deliberation pauses ({planning_pause_ratio:.0%} of session time, LLM gap ratio: {llm_gap_ratio:.0%}) — agentic planning signature"
            )
            _add_risk(15.0, "planning_pauses", "Goal-directed deliberation pauses")  # Shifts toward AGENTIC_AI

        if nav_segments >= 3:
            pending_agentic_signals.append(
                f"Segmented cursor navigation ({nav_segments} distinct path segments) — autonomous task navigation"
            )
            _add_risk(10.0, "segmented_navigation", "Segmented cursor navigation")

        if adaptation_score > 0.4:
            pending_agentic_signals.append(
                f"Action adaptation pattern detected (score: {adaptation_score:.2f}) — context-sensitive decision making"
            )

        # Replay signal
        if is_replay:
            contributing_signals.append(
                f"High-confidence trajectory replay match ({replay_sim * 100:.1f}% DTW similarity to session {matched_id})"
            )
            _add_risk(50.0, "trajectory_replay", "Trajectory replay match")

        # Context violations
        if not ctx_valid:
            for v in ctx_violations:
                contributing_signals.append(f"Task workflow violation: {v}")
            _add_risk(35.0, "context_violations", "Task workflow violations")

        # Anomaly signal
        if is_anom:
            for r in anom_reasons:
                contributing_signals.append(f"Behavioral anomaly: {r}")
            _add_risk(15.0, "behavioral_anomaly", "Behavioral anomaly")

        # Dwell time — human positive signal
        if features.get("duration_ms", 0) > 3000 and features.get("pause_count", 0) >= 1:
            counter_signals.append("Normal human cognitive dwell time and pause distribution")
            _add_risk(-10.0, "human_dwell", "Human cognitive dwell time")

        # ── ENVIRONMENTAL SIGNALS (supporting — reduced weight 0.25x) ─────────
        # webdriver_flag contributes at 25% of its rule_score weight
        env_contribution = rule_score * 0.25
        risk_components.append({
            "code": "rule_score_quarter_weight",
            "label": "Layer-1 rule score at 0.25 weight (includes rule mitigations and clamp)",
            "points": round(float(env_contribution), 2),
        })
        pre_clamp_risk = risk + env_contribution
        risk_score = round(max(0.0, min(100.0, pre_clamp_risk)), 1)
        pre_floor_risk_score = risk_score

        # Note: env signals are summarized in rule_flags but NOT used as primary classifier

        # ── ACTOR CLASSIFICATION LOGIC (Evidence-Based Multi-Layer Fusion) ──────

        final_verdict = "UNCERTAIN"
        confidence = 50.0
        fallback_used = False
        override_reason: Optional[str] = None

        # Organic human kinematics protection: humans naturally have micro-corrections (hand tremor)
        # and curved Bézier paths. An organic human pausing to read must not be called AGENTIC_AI.
        # But if artificial jitter is detected (high jerk, negative autocorrelation), it cannot be human!
        is_organic_human_kinematics = (
            path_len > 80
            and not is_artificial_jitter
            and (features.get("micro_corrections", 0) >= 4 or (features.get("micro_corrections", 0) >= 2 and straightness < 0.88))
            and not features.get("webdriver_flag")
            and (key_count < 4 or (not is_uniform_keys and not has_robotic_hold))
        )

        untrusted_ratio = features.get("untrusted_event_ratio", 0.0)
        prog_input_ratio = features.get("programmatic_input_ratio", 0.0)
        has_scripted_input = (
            (key_count >= 4 and (is_uniform_keys or has_robotic_hold))
            or is_artificial_jitter
        )

        # Diluted same-event synthetic injection (rules.py): one script-set
        # value among organic typing. Extension password-manager fills and
        # site prefill share this exact signature, so on its own it is
        # challenge evidence, not automation proof (see cap below).
        diluted_injection = "DILUTED_SYNTHETIC_INPUT_INJECTION" in rule_flags

        # Calibrated ML strength flags (tuned against dev/real conflicts rather than blind overrides)
        # Within the diluted band (ratios already <=0.30/<=0.50) a strong
        # HUMAN ML prediction rescues regardless of the tighter 0.15/0.25
        # caps, which otherwise made rescue impossible for exactly the
        # password-manager-shaped sessions it exists to protect.
        strong_human_ml = (
            ml_pred == "HUMAN"
            and ml_conf >= th["ml_human_override_conf"]
            and not features.get("webdriver_flag")
            and not is_artificial_jitter
            and not has_robotic_hold
            and ((untrusted_ratio <= 0.15 and prog_input_ratio <= 0.25) or diluted_injection)
        )
        strong_agentic_ml = (
            ml_pred == "AGENTIC_AI"
            and ml_conf >= th["ml_agentic_conf_med"]
        )

        # Programmatic DOM / untrusted events are produced by Playwright/Selenium scripts as well
        # as DOM agents, so only use them to corroborate LLM deliberation when hard scripted-bot
        # signatures are absent and automation rules are below the high threshold.
        has_agent_corroboration = (
            cursor_teleport > th["cursor_teleport_min"]
            or action_burst > th["action_burst_min"]
            or (
                (untrusted_ratio > 0.0 or prog_input_ratio > 0.0)
                and not has_scripted_input
                and ml_pred == "AGENTIC_AI"
            )
        )
        has_llm_deliberation = (
            llm_gap_ratio > th["llm_gap_min"]
            or (action_interval_mean >= 1200 and action_interval_var >= 400 and has_agent_corroboration)
            or (action_burst > th["action_burst_min"] and planning_pause_ratio > 0.15)
        ) and not (has_scripted_input and not strong_agentic_ml)

        has_agency_signal = (
            has_llm_deliberation or
            planning_pause_ratio > 0.15 or
            nav_segments >= 2 or
            adaptation_score > 0.35 or
            action_interval_var > 800
        )
        # Hard automation evidence that can override even strong_agentic_ml:
        hard_bot_blocker = (
            is_artificial_jitter
            or untrusted_ratio > 0.30
            or prog_input_ratio > 0.50
            or (features.get("duration_ms", 1000) < 500 and features.get("total_event_count", 0) >= 5)
            or (has_robotic_hold and planning_pause_ratio < 0.25)
            or (rule_score >= th["rule_automation_high"] and ml_pred == "TRADITIONAL_AUTOMATION")
        )
        strong_automation_evidence = (
            hard_bot_blocker
            or (has_scripted_input and not strong_agentic_ml)
        )
        # High-confidence HUMAN prediction should not be flipped to AGENTIC_AI on reading dwell alone
        human_safe_against_agentic = (
            strong_human_ml
            and not (llm_gap_ratio > 0.35 and (cursor_teleport > th["cursor_teleport_min"] or untrusted_ratio > 0.20 or action_burst > th["action_burst_min"]))
        )
        # Scripted automation (ML=TRADITIONAL_AUTOMATION) waiting on single DOM/page-load delay
        # without multi-segment trajectory navigation, cursor teleportation, or action burstiness
        # should not be re-branded as AGENTIC_AI merely due to one slow wait gap.
        single_wait_automation_guard = (
            ml_pred == "TRADITIONAL_AUTOMATION"
            and (features.get("webdriver_flag", 0.0) == 1.0 or is_replay)
            and nav_segments <= 1
            and action_burst <= th["action_burst_min"]
            and cursor_teleport <= th["cursor_teleport_min"]
        )
        is_agentic_profile = (
            has_agency_signal
            and not is_organic_human_kinematics
            and not strong_automation_evidence
            and not human_safe_against_agentic
            and not single_wait_automation_guard
            and not (is_touch_human and action_burst <= th["action_burst_min"])
            and not (is_keyboard_human and action_burst <= th["action_burst_min"] and untrusted_ratio == 0.0 and prog_input_ratio == 0.0)
            and (
                has_llm_deliberation or
                (planning_pause_ratio > th["planning_pause_min"] and nav_segments >= 3 and straightness > 0.80) or
                (adaptation_score > 0.45 and features.get("micro_corrections", 0) <= 2 and nav_segments >= 3) or
                (features.get("first_action_delay_ms", 0) > 500 and nav_segments >= 4 and straightness > 0.80) or
                (action_interval_var > 1200 and nav_segments >= 3 and straightness > 0.80) or
                (len(task_actions) >= 2 and action_interval_var > 800 and planning_pause_ratio > 0.20 and features.get("micro_corrections", 0) <= 2 and ml_pred != "TRADITIONAL_AUTOMATION") or
                (path_len < 50 and len(task_actions) >= 2 and (planning_pause_ratio > 0.20 or llm_gap_ratio > th["llm_gap_min"])) or
                (ml_pred == "AGENTIC_AI" and ml_conf >= th["ml_agentic_conf_med"] and rule_score < 60.0) or
                (ml_pred == "AGENTIC_AI" and ml_conf >= th["ml_agentic_conf_high"] and rule_score < 85.0)
            )
        )

        # Traditional automation profile: multi-layer corroboration & hard automation markers.
        # Protected when ML shows strong calibrated HUMAN without hard bot evidence.
        strong_organic_human = (
            (
                (features.get("micro_corrections", 0) >= 15 and target_decel < th["target_decel_human_max"])
                or (features.get("micro_corrections", 0) >= 10 and straightness < 0.88 and (key_count < 4 or key_cv >= 0.18))
            )
            and not is_artificial_jitter
            and not (key_count >= 4 and (is_uniform_keys or has_robotic_hold))
            and untrusted_ratio <= 0.15
            and prog_input_ratio <= 0.25
            and not features.get("webdriver_flag")
            and ml_pred == "HUMAN"
        )
        effective_replay = is_replay and (
            replay_sim >= 0.995
            or (not strong_organic_human and not strong_human_ml)
        )
        # Scripted task pacing (the ghost-cursor agency pattern without
        # the micro-correction bound): planning pauses, segmented
        # navigation, adaptation, late first action, smooth curved path.
        # Alone it only demotes to UNCERTAIN (ghost heuristic, flag-gated);
        # combined with a same-event synthetic value-set it corroborates
        # automation — that combination is the real stealth-humanizer
        # shape (dev traces st_mx1nnj40/st_mx4f09vk, ML HUMAN 71-73).
        scripted_agency_pattern = (
            planning_pause_ratio > 0.80
            and nav_segments >= 4
            and adaptation_score >= 0.6
            and features.get("first_action_delay_ms", 0) > 3000
            and straightness < 0.25
            and features.get("mouse_event_count", 0) >= 50
            and features.get("click_count", 0) >= 3
            and not is_touch_human
            and not is_keyboard_human
            and not features.get("webdriver_flag")
        )
        # A diluted flag with no independent corroboration must not reach
        # TRADITIONAL_AUTOMATION/risk>=50 on aggregation alone: extension
        # password-manager fill and site prefill are indistinguishable
        # from script-set input at the event level. Cap it at
        # UNCERTAIN/challenge (branch below) until real-human FP data
        # exists. Corroboration = any independent automation evidence.
        diluted_corroborated = (
            bool(features.get("webdriver_flag"))
            or is_artificial_jitter
            or has_scripted_input
            or effective_replay
            or scripted_agency_pattern
            or rule_score >= th["rule_automation_high"]
            or (path_len > 100 and straightness > th["linear_straightness_med"]
                and features.get("micro_corrections", 0) <= 1 and ml_pred != "HUMAN")
            or (ml_pred in ("TRADITIONAL_AUTOMATION", "AGENTIC_AI")
                and ml_conf >= th["ml_automation_conf"])
            or (features.get("duration_ms", 1000) < 500
                and features.get("total_event_count", 0) >= 5)
        )
        diluted_only_challenge = (
            diluted_injection and not diluted_corroborated and not strong_human_ml
        )
        rule_automation_trigger = (
            rule_score >= th["rule_automation_high"]
            or (rule_score >= th["rule_automation_med"]
                and not strong_human_ml and not diluted_only_challenge)
        )
        linear_script_trigger = (
            path_len > 100
            and straightness > th["linear_straightness_med"]
            and features.get("micro_corrections", 0) <= 1
            and not strong_human_ml
            and ml_pred != "HUMAN"
        )
        is_automation_profile = (
            (
                effective_replay or
                is_artificial_jitter or
                untrusted_ratio > 0.30 or
                prog_input_ratio > 0.50 or
                rule_automation_trigger or
                (key_count >= 4 and (is_uniform_keys or has_robotic_hold) and not strong_organic_human and not strong_human_ml) or
                linear_script_trigger or
                (features.get("duration_ms", 1000) < 500 and features.get("total_event_count", 0) >= 5) or
                (ml_pred == "TRADITIONAL_AUTOMATION" and ml_conf >= th["ml_automation_conf"] and not is_keyboard_human and not is_touch_human)
            )
            and not is_agentic_profile
            and not (has_llm_deliberation and not hard_bot_blocker and not single_wait_automation_guard)
            and not (is_touch_human and rule_score < 50.0 and not is_artificial_jitter)
        )

        # Ghost-cursor stealth pattern with no synthetic-input evidence:
        # the remaining real misses typed entirely with trusted events, so
        # there is no hard evidence to call them automation. What they do
        # share is scripted task pacing (planning_pause_ratio > 0.80,
        # >=4 mouse segments separated by >400ms pauses, adaptation
        # >= 0.6, first action after >3s) with a smooth curved cursor
        # (straightness < 0.25) but almost no hand tremor
        # (micro_corrections <= 6 over >=50 mouse events) — python-
        # ghost-cursor paths, not organic mouse control (synthetic
        # organic/copy-paste/fast-power humans have median 70-156
        # micro-corrections; no synthetic human in benchmarks/dev/test
        # matches this combination). A real human reading then acting
        # could in principle match, so this only demotes a confident
        # HUMAN to UNCERTAIN (challenge, never hard-blocked), and
        # touch / keyboard-only / strong-organic humans are exempt.
        suspicious_ghost_cursor_agency = (
            self.enable_ghost_cursor_heuristic
            and scripted_agency_pattern
            and features.get("micro_corrections", 0) <= 6
            and not strong_organic_human
        )

        # Extreme agentic pacing (live miss 17 Dec 2026, session
        # st_mxr540a9_zg3lthy): a real browser agent (CDP-driven Chrome)
        # produced organic-looking kinematics (curved path, many
        # micro-corrections, organic typing), so is_organic_human_kinematics
        # and strong_human_ml vetoed is_agentic_profile, counter-signals
        # cancelled the planning/segmented risk points, and it was
        # classified HUMAN at 97% confidence / risk 5 despite
        # planning_pause_ratio=1.0 with segmented, adaptive task actions.
        # The pacing combination itself is the evidence: >=85% of the
        # session in deliberation pauses, >=6 navigation segments, >=75%
        # of actions immediately after pauses, late first action, smooth
        # curved path. No synthetic HUMAN trace in dev/benchmarks matches
        # even the looser scripted_agency_pattern, but a real human
        # reading for a long time could in principle match, and the
        # real-human false-positive rate is still unmeasured -- so this
        # demotes a confident HUMAN to UNCERTAIN (challenge, risk floor
        # 35), never asserts AGENTIC_AI on pacing alone. Touch and
        # keyboard-only humans are already excluded by
        # scripted_agency_pattern; password-manager/autofill sessions do
        # not produce segmented mouse pacing and are unaffected.
        extreme_agentic_pacing = (
            scripted_agency_pattern
            and planning_pause_ratio >= 0.85
            and adaptation_score >= 0.75
            and nav_segments >= 6
        )

        # Corroborated agentic conflict (live miss 27 Dec 2026, session
        # st_my5c1s3n_wq9t29w): an explicit AI-agent visit across 7+
        # sections was classified HUMAN 75% / risk 5. Planning-pause and
        # inference-gap flags both fired but score 0 rule points by
        # design (rules.py), natural-mouse/dwell mitigations cancelled
        # the planning/segmented/anomaly risk points, ML said HUMAN at
        # only 65% (below the 75% strong-human threshold), and the
        # anomaly layer said OUTLIER. No single signal proves an agent --
        # a human reading with pauses can fire either flag alone -- but
        # when both agentic cadence flags, segmented navigation and an
        # anomaly outlier co-occur while ML itself is not confident, a
        # confident HUMAN verdict overstates the evidence. Demote to
        # UNCERTAIN (challenge, risk floor 35), never AGENTIC_AI on this
        # combination alone. Strong-ML / strong-organic / touch /
        # keyboard humans are exempt, so ordinary human-like sessions
        # with confident ML stay HUMAN; real-human false-positive rate
        # remains unmeasured.
        corroborated_agentic_conflict = (
            ml_pred == "HUMAN"
            and not strong_human_ml
            and not strong_organic_human
            and not is_touch_human
            and not is_keyboard_human
            and not features.get("webdriver_flag")
            and "PLANNING_PAUSE_DELIBERATION_PATTERN" in rule_flags
            and "LLM_TOKEN_INFERENCE_DELIBERATION_CADENCE" in rule_flags
            and nav_segments >= 3
            and is_anom
        )

        # Scroll-heavy agentic pacing (live misses 27 Dec 2026 on
        # FogRescue): agent sessions were HUMAN 96-97% / risk 0-5 with
        # planning_pause_ratio 0.93-0.98, both agentic cadence flags,
        # anomaly outlier and ML HUMAN 97-98%, but only 4-8
        # micro-corrections over 63-82 trajectory points and
        # scroll_to_click_ratio 56-63. They escaped both demotions
        # above: corroborated_agentic_conflict exempts strong ML, and
        # extreme_agentic_pacing inherits scripted_agency_pattern's
        # click_count >= 3 / mouse_event_count >= 50 gates, which a
        # scroll-heavy, sparse-click agent visit does not meet. This
        # narrower scroll-heavy combination therefore demotes even
        # strong-ML HUMAN to UNCERTAIN (challenge, risk floor 35),
        # never AGENTIC_AI. It requires every corroborator at once --
        # extreme planning ratio, both cadence flags, anomaly outlier,
        # segmented navigation, adaptation, very high scroll-to-click
        # ratio with many scrolls and at most 2 clicks, and sparse
        # micro-corrections -- so ordinary reading/scrolling (more
        # clicks, denser organic mouse, lower pause ratio) is not
        # flipped. Touch, keyboard-only, strong-organic and
        # organic-typing humans are exempt. A slow real reader who
        # barely clicks and barely moves the mouse could still match;
        # that is why this is UNCERTAIN/challenge only and the
        # real-human false-positive rate remains unmeasured.
        has_organic_typing = (
            key_count >= 4 and key_cv >= 0.18 and not has_robotic_hold
        )
        # Journey-merged evaluation: per-page caps must scale with the
        # number of page visits, otherwise one click / a few micro-
        # corrections per page dilutes the gate away (live 27 Dec 2026).
        try:
            journey_visit_count = max(1, int(session_data.get("journey_visit_count") or 1))
        except (TypeError, ValueError):
            journey_visit_count = 1
        scroll_heavy_agentic_pacing = (
            ml_pred == "HUMAN"
            and not strong_organic_human
            and not is_touch_human
            and not is_keyboard_human
            and not has_organic_typing
            and not features.get("webdriver_flag")
            and planning_pause_ratio >= 0.90
            and "PLANNING_PAUSE_DELIBERATION_PATTERN" in rule_flags
            and "LLM_TOKEN_INFERENCE_DELIBERATION_CADENCE" in rule_flags
            and is_anom
            and nav_segments >= 3
            and adaptation_score >= 0.60
            and features.get("scroll_to_click_ratio", 0.0) >= 25.0
            and features.get("scroll_event_count", 0) >= 40
            and features.get("click_count", 0) <= 2 * journey_visit_count
            and features.get("mouse_event_count", 0) >= 35
            and features.get("micro_corrections", 0) <= 8 * journey_visit_count
        )

        # Strong-ML agentic pacing (live retest 27 Dec 2026): journey
        # pages stayed HUMAN, so journey_prior_risk never started and
        # the floor never applied. Escapes were diluted below the
        # scroll-heavy gates (fewer than 40 scrolls, or >2 clicks/page)
        # while planning ratio stayed >=0.90. Strong ML is a veto only
        # when pacing evidence is ordinary; with extreme planning
        # pauses, segmented navigation, adaptation, anomaly outlier and
        # sparse micro-corrections together, confident HUMAN overstates
        # the evidence. Demote to UNCERTAIN/risk>=35 only -- that also
        # seeds journey_prior_risk for later pages -- never AGENTIC_AI
        # on pacing alone. Strong-organic/touch/keyboard/organic-typing
        # humans exempt; slow-reader guard profile (planning ~0.86)
        # stays HUMAN. Real-human FP rate remains unmeasured.
        strong_ml_agentic_pacing = (
            ml_pred == "HUMAN"
            and strong_human_ml
            and not strong_organic_human
            and not is_touch_human
            and not is_keyboard_human
            and not has_organic_typing
            and not features.get("webdriver_flag")
            and planning_pause_ratio >= 0.90
            and "PLANNING_PAUSE_DELIBERATION_PATTERN" in rule_flags
            and is_anom
            and nav_segments >= 3
            and adaptation_score >= 0.60
            and features.get("mouse_event_count", 0) >= 35
            and features.get("micro_corrections", 0) <= max(
                8 * journey_visit_count,
                0.15 * features.get("mouse_event_count", 0),
            )
        )

        # Short-page real-Chrome pacing (live miss 29 Dec 2026: 100
        # agent/bot/human journeys in a real Chrome profile, dashboard
        # 113 sessions = Human 72 / Bot 5 / AI Agent 2 / Uncertain 34).
        # Root cause: every pacing demotion above requires a long page
        # (planning_pause_ratio >= 0.90, >=35 mouse events, >=3 nav
        # segments, adaptation >= 0.60). A fresh-tab agent visit is a
        # SHORT page: 2-3 deliberation pauses, one segmented mouse
        # burst per pause, a few scrolls, <=2 clicks, no typing -- so
        # planning ratio lands ~0.35-0.70, mouse events ~12-30, and
        # organic-looking CDP mouse kinematics make ML say HUMAN.
        # The short-page combination below (deliberation pauses +
        # segmented navigation + sparse micro-corrections relative to
        # mouse events + almost no clicks/typing + anomaly or cadence
        # flag) demotes confident HUMAN to UNCERTAIN/risk>=35 only,
        # never AGENTIC_AI. Checked 29 Dec 2026: 0/120 dev humans,
        # 0/200 benchmark humans and 0/60 simulated human pages match;
        # real-human false-positive rate remains unmeasured, which is
        # why this is challenge-only. Touch/keyboard/organic-typing/
        # strong-organic humans are exempt.
        short_page_agentic_pacing = (
            ml_pred == "HUMAN"
            and not strong_organic_human
            and not is_touch_human
            and not is_keyboard_human
            and not has_organic_typing
            and not features.get("webdriver_flag")
            and planning_pause_ratio >= 0.35
            and nav_segments >= 2
            and 12 <= features.get("mouse_event_count", 0) <= 45
            and features.get("micro_corrections", 0) <= max(
                3, 0.12 * features.get("mouse_event_count", 0))
            and features.get("click_count", 0) <= 2
            and key_count < 4
            and (is_anom
                 or "PLANNING_PAUSE_DELIBERATION_PATTERN" in rule_flags)
        )

        # Fast direct-URL bot page (same live run): straight-line
        # mouse, one click, no scroll, no typing, whole page done in
        # <1.5s. Existing automation rules catch most; the remainder
        # were HUMAN because ML saw a trusted click in a real browser
        # and linear_script_trigger exempts ML HUMAN. A human can
        # occasionally click through this fast, so this only demotes
        # HUMAN to UNCERTAIN/risk>=35 (challenge + journey seed),
        # never asserts TRADITIONAL_AUTOMATION. 0/120 dev humans,
        # 0/200 benchmark humans, 0/60 simulated human pages match.
        fast_direct_bot_page = (
            ml_pred == "HUMAN"
            and not is_touch_human
            and not is_keyboard_human
            and not features.get("webdriver_flag")
            and features.get("duration_ms", 99999) < 1500
            and features.get("click_count", 0) >= 1
            and features.get("scroll_event_count", 0) == 0
            and key_count == 0
            and features.get("micro_corrections", 0) <= 1
            and straightness > 0.90
            and 3 <= features.get("mouse_event_count", 0) <= 12
        )

        # Calibrated confidence computation:
        # Harmonize Layer-2 calibrated posterior probability (65%) with multi-layer corroboration (35%)
        calibrated_conf = ml_conf
        if ml_probs and isinstance(ml_probs, dict):
            top_prob = ml_probs.get(ml_pred, 0.5)
            calibrated_conf = top_prob * 100.0 if top_prob <= 1.0 else top_prob

        if is_agentic_profile and not diluted_only_challenge:
            final_verdict = "AGENTIC_AI"
            c_target = ml_probs.get("AGENTIC_AI", calibrated_conf / 100.0) * 100.0 if ml_probs else calibrated_conf
            heuristic_conf = min(94.0, max(55.0, 38.0 + (risk_score * 0.93)))
            confidence = round(min(98.0, max(55.0, (c_target * 0.65) + (heuristic_conf * 0.35))), 1)
            risk_score = max(35.0, risk_score)
            contributing_signals.append(
                "Agentic behavior profile: autonomous goal-directed navigation, "
                "planning pause cadence, and context-dependent action selection"
            )
            if ml_pred != "AGENTIC_AI":
                override_reason = "agentic_deliberation_evidence"

        elif is_automation_profile:
            final_verdict = "TRADITIONAL_AUTOMATION"
            c_target = ml_probs.get("TRADITIONAL_AUTOMATION", calibrated_conf / 100.0) * 100.0 if ml_probs else calibrated_conf
            heuristic_conf = min(99.0, max(50.0, 42.0 + (risk_score * 0.95)))
            confidence = round(min(99.0, max(52.0, (c_target * 0.65) + (heuristic_conf * 0.35))), 1)
            risk_score = max(50.0, risk_score)
            contributing_signals.append("Deterministic scripted behavior signature: uniform timing, predictable sequence")
            if ml_pred != "TRADITIONAL_AUTOMATION":
                if effective_replay:
                    override_reason = "l4_trajectory_replay"
                elif is_artificial_jitter:
                    override_reason = "artificial_jitter_override"
                elif rule_score >= th["rule_automation_high"]:
                    override_reason = "high_rule_score_corroboration"
                else:
                    override_reason = "multi_layer_automation_evidence"

        # Webdriver detected but behavior is not clearly automation — could be unmasked agent
        elif features.get("webdriver_flag", 0.0) == 1.0:
            if ml_pred == "AGENTIC_AI" and ml_conf >= 65.0:
                final_verdict = "AGENTIC_AI"
                confidence = round(min(88.0, max(55.0, calibrated_conf)), 1)
                risk_score = max(40.0, risk_score)
                contributing_signals.append(
                    "Automated browser environment combined with agentic behavioral profile"
                )
            elif ml_pred == "TRADITIONAL_AUTOMATION":
                final_verdict = "TRADITIONAL_AUTOMATION"
                _target = (ml_probs.get("TRADITIONAL_AUTOMATION", 0.0) * 100.0) if ml_probs else calibrated_conf
                confidence = round(min(92.0, max(52.0, _target)), 1)
                risk_score = max(50.0, risk_score)
                if ml_pred != "TRADITIONAL_AUTOMATION":
                    override_reason = "webdriver_with_ambiguous_behavior"
            else:
                final_verdict = "UNCERTAIN"
                confidence = 48.0
                fallback_used = True
                if ml_pred != "UNCERTAIN":
                    override_reason = "webdriver_low_ml_confidence"

        elif diluted_only_challenge:
            # Same-event synthetic value-set with no independent
            # corroboration: flagged and challenged, never automation.
            # Extension password-manager fill / site prefill share this
            # signature; real-human FP rate is unmeasured.
            final_verdict = "UNCERTAIN"
            confidence = 55.0
            risk_score = max(35.0, risk_score)
            fallback_used = True
            override_reason = "diluted_synthetic_injection_uncorroborated"
            contributing_signals.append(
                "Diluted synthetic input injection without corroborating "
                "automation evidence — indistinguishable from extension "
                "password-manager fill or site prefill, so challenged "
                "rather than classified as automation"
            )

        elif suspicious_ghost_cursor_agency and ml_pred == "HUMAN":
            # See definition above: demote confident HUMAN to UNCERTAIN
            # rather than asserting automation without hard evidence.
            final_verdict = "UNCERTAIN"
            confidence = 55.0
            risk_score = max(35.0, risk_score)
            fallback_used = True
            override_reason = "ghost_cursor_agency_pattern"
            contributing_signals.append(
                "Scripted task pacing with smooth ghost-cursor trajectory "
                f"(planning pauses {planning_pause_ratio:.0%}, {nav_segments} nav segments, "
                f"{features.get('micro_corrections', 0)} micro-corrections) — "
                "insufficient evidence for confident human classification"
            )

        elif extreme_agentic_pacing and ml_pred == "HUMAN":
            # See definition above: strong agentic pacing evidence must
            # not be ignored just because kinematics look organic.
            final_verdict = "UNCERTAIN"
            confidence = 55.0
            risk_score = max(35.0, risk_score)
            fallback_used = True
            override_reason = "extreme_agentic_pacing"
            contributing_signals.append(
                "Extreme agentic task pacing "
                f"(planning pauses {planning_pause_ratio:.0%}, {nav_segments} nav segments, "
                f"adaptation {adaptation_score:.2f}) with organic-looking kinematics — "
                "insufficient evidence for confident human classification"
            )

        elif scroll_heavy_agentic_pacing:
            # See definition above: scroll-heavy extreme pacing must
            # not be confident HUMAN just because ML is strong and
            # there were too few clicks for the scripted pattern.
            final_verdict = "UNCERTAIN"
            confidence = 55.0
            risk_score = max(35.0, risk_score)
            fallback_used = True
            override_reason = "scroll_heavy_agentic_pacing"
            contributing_signals.append(
                "Scroll-heavy agentic task pacing "
                f"(planning pauses {planning_pause_ratio:.0%}, "
                f"{nav_segments} nav segments, adaptation "
                f"{adaptation_score:.2f}, scroll-to-click ratio "
                f"{features.get('scroll_to_click_ratio', 0.0):.0f}, "
                f"{features.get('micro_corrections', 0)} "
                "micro-corrections, anomaly outlier) — insufficient "
                "evidence for confident human classification"
            )

        elif corroborated_agentic_conflict:
            # See definition above: corroborated agentic cadence plus an
            # anomaly outlier against unconfident HUMAN ML is mixed
            # evidence, not confident human.
            final_verdict = "UNCERTAIN"
            confidence = 55.0
            risk_score = max(35.0, risk_score)
            fallback_used = True
            override_reason = "corroborated_agentic_conflict"
            contributing_signals.append(
                "Corroborated agentic cadence conflict "
                f"(planning pauses {planning_pause_ratio:.0%}, LLM gap ratio "
                f"{llm_gap_ratio:.0%}, {nav_segments} nav segments, anomaly "
                f"outlier, ML HUMAN only {ml_conf:.0f}%) — insufficient "
                "evidence for confident human classification"
            )

        elif strong_ml_agentic_pacing:
            final_verdict = "UNCERTAIN"
            confidence = 55.0
            risk_score = max(35.0, risk_score)
            fallback_used = True
            override_reason = "strong_ml_agentic_pacing"
            contributing_signals.append(
                "Extreme agentic pacing despite strong HUMAN ML "
                f"(planning pauses {planning_pause_ratio:.0%}, "
                f"{nav_segments} nav segments, adaptation "
                f"{adaptation_score:.2f}, "
                f"{features.get('micro_corrections', 0)} "
                "micro-corrections, anomaly outlier) — insufficient "
                "evidence for confident human classification"
            )

        elif short_page_agentic_pacing:
            final_verdict = "UNCERTAIN"
            confidence = 55.0
            risk_score = max(35.0, risk_score)
            fallback_used = True
            override_reason = "short_page_agentic_pacing"
            contributing_signals.append(
                "Short-page agentic pacing "
                f"(planning pauses {planning_pause_ratio:.0%}, "
                f"{nav_segments} nav segments, "
                f"{features.get('micro_corrections', 0)} micro-corrections "
                f"over {features.get('mouse_event_count', 0)} mouse events, "
                f"{features.get('click_count', 0)} clicks, no typing) — "
                "insufficient evidence for confident human classification"
            )

        elif fast_direct_bot_page:
            final_verdict = "UNCERTAIN"
            confidence = 55.0
            risk_score = max(35.0, risk_score)
            fallback_used = True
            override_reason = "fast_direct_bot_page"
            contributing_signals.append(
                "Fast direct bot-like page "
                f"({features.get('duration_ms', 0):.0f}ms, straightness "
                f"{straightness:.2f}, {features.get('click_count', 0)} click, "
                "no scroll, no typing) — insufficient evidence for "
                "confident human classification"
            )

        elif (
            session_data.get("journey_prior_risk")
            and ml_pred == "HUMAN"
            and not strong_organic_human
            and not is_touch_human
            and not is_keyboard_human
            and not has_organic_typing
            and not features.get("webdriver_flag")
        ):
            # Journey verdict floor: an earlier page in this same tab
            # journey was AUTOMATION / AGENTIC / UNCERTAIN risk>=35.
            # A later short page must not reset that to confident HUMAN
            # (live 27 Dec 2026: Automation page -> Human pages).
            # Strong-organic / touch / keyboard / organic-typing humans
            # are exempt; this is UNCERTAIN/challenge only, never a
            # hard automation/agent assertion.
            final_verdict = "UNCERTAIN"
            confidence = 55.0
            risk_score = max(35.0, risk_score)
            fallback_used = True
            override_reason = "journey_prior_risk_floor"
            contributing_signals.append(
                "Earlier page in this tab journey was flagged "
                "automation/agent/uncertain-risk — later page cannot "
                "return confident HUMAN on short-page evidence alone"
            )

        elif (
            strong_human_ml
            or (risk_score <= th["human_max_risk_score"] and rule_score < th["human_max_rule_score"] and ml_pred == "HUMAN")
            or ((is_keyboard_human or is_touch_human)
                and not (ml_pred == "TRADITIONAL_AUTOMATION" and ml_conf >= 97.0))
        ):
            final_verdict = "HUMAN"
            c_target = ml_probs.get("HUMAN", calibrated_conf / 100.0) * 100.0 if ml_probs else calibrated_conf
            heuristic_conf = min(98.0, max(68.0, 100.0 - (risk_score * 1.1)))
            _floor = 68.0 if ml_pred == "HUMAN" else 55.0
            confidence = round(min(98.0, max(_floor, (c_target * 0.65) + (heuristic_conf * 0.35))), 1)
            if ml_pred != "HUMAN":
                override_reason = "touch_human_safeguard" if is_touch_human else "keyboard_human_safeguard"

        elif ml_conf >= th["ml_fallback_conf"]:
            final_verdict = ml_pred
            confidence = round(calibrated_conf, 1)
            if final_verdict in ("TRADITIONAL_AUTOMATION", "AGENTIC_AI"):
                risk_score = max(45.0, risk_score)

        else:
            final_verdict = "UNCERTAIN"
            confidence = round(max(40.0, min(65.0, 50.0 + (calibrated_conf - 50.0) * 0.5)), 1)
            fallback_used = True
            if ml_pred != "UNCERTAIN":
                override_reason = "low_confidence_fallback"

        # Gate agentic contributing_signals: only emit when AGENTIC_AI or secondary
        # burstiness/teleportation condition is met; otherwise classify as neutral reading dwell.
        has_secondary_burstiness = (
            action_burst > th["action_burst_min"]
            or (cursor_teleport > th["cursor_teleport_min"] and not is_keyboard_human and not is_touch_human)
        )
        if pending_agentic_signals:
            if final_verdict == "AGENTIC_AI" or has_secondary_burstiness or override_reason in ("extreme_agentic_pacing", "corroborated_agentic_conflict", "scroll_heavy_agentic_pacing", "strong_ml_agentic_pacing", "short_page_agentic_pacing"):
                contributing_signals.extend(pending_agentic_signals)
            else:
                counter_signals.append(
                    f"Neutral reading dwell and cognitive pauses ({planning_pause_ratio:.0%} pause ratio) without post-pause action burstiness"
                )

        # ── GENERATE HUMAN-READABLE EXPLANATION ───────────────────────────────

        disclaimer = (
            "Classification is an evidence-based behavioral estimate. "
            "It does not directly identify the software or model controlling the browser."
        )

        if final_verdict == "HUMAN":
            explanation_text = (
                f"Classified as Human ({confidence:.0f}% confidence, risk {risk_score:.0f}/100). "
                f"Demonstrated organic motor variability: {features.get('micro_corrections', 0)} micro-corrections, "
                f"natural trajectory curvature ({straightness:.2f} straightness), and realistic cognitive pacing. "
                f"{disclaimer}"
            )
        elif final_verdict == "TRADITIONAL_AUTOMATION":
            explanation_text = (
                f"Classified as Traditional Automation ({confidence:.0f}% confidence, risk {risk_score:.0f}/100). "
                f"Exhibits deterministic automation indicators: "
                f"{', '.join(contributing_signals[:2]) if contributing_signals else 'high rule score'}. "
                f"{disclaimer}"
            )
        elif final_verdict == "AGENTIC_AI":
            explanation_text = (
                f"Classified as Agentic AI ({confidence:.0f}% confidence, risk {risk_score:.0f}/100). "
                f"Exhibits autonomous agent behavioral profile: goal-directed multi-step navigation, "
                f"deliberate planning pauses, and context-sensitive action selection. "
                f"{disclaimer}"
            )
        else:
            explanation_text = (
                f"Classification is Uncertain ({confidence:.0f}% confidence). "
                f"Mixed signals observed — insufficient behavioral evidence for confident actor classification. "
                f"{disclaimer}"
            )

        layer_evidence, conflict_analysis = build_layer_evidence_and_conflict(
            ml_pred=ml_pred,
            ml_conf=ml_conf,
            ml_probs=ml_probs,
            rule_score=rule_score,
            rule_flags=rule_flags,
            rule_mitigations=rule_mitigations,
            anom_score=anom_score,
            is_anom=is_anom,
            anom_reasons=anom_reasons,
            replay_sim=replay_sim,
            is_replay=is_replay,
            matched_id=matched_id,
            l5_status=l5_status,
            ctx_valid=ctx_valid,
            ctx_violations=ctx_violations,
            final_verdict=final_verdict,
            thresholds=th,
            override_reason=override_reason,
            rule_detail=rule_detail,
            ml_prediction_source=ml_prediction_source,
            ml_degraded_reason=ml_degraded_reason,
        )
        # Confidence decomposition: record the actual blend/clamp used above.
        if final_verdict == "UNCERTAIN" and override_reason == "webdriver_low_ml_confidence":
            confidence_decomposition = {"method": "fixed_webdriver_low_ml_confidence", "ml_confidence": round(float(ml_conf), 2), "final_confidence": confidence}
        elif "c_target" in locals() and "heuristic_conf" in locals():
            confidence_decomposition = {
                "method": "ml_probability_65_heuristic_35",
                "ml_target_probability_pct": round(float(c_target), 2),
                "heuristic_confidence": round(float(heuristic_conf), 2),
                "ml_weight": 0.65, "heuristic_weight": 0.35,
                "final_confidence": confidence,
                "note": "Final confidence is bounded after blending; bounds are visible from final vs blended inputs.",
            }
        elif final_verdict == "UNCERTAIN":
            confidence_decomposition = {"method": "low_confidence_shrinkage_toward_50", "calibrated_ml_confidence": round(float(calibrated_conf), 2), "final_confidence": confidence}
        else:
            confidence_decomposition = {"method": "calibrated_ml_confidence_bounded", "calibrated_ml_confidence": round(float(calibrated_conf), 2), "final_confidence": confidence}
        # Never let a heuristic-fallback distribution read as calibrated
        # model output in the decomposition.
        confidence_decomposition["ml_prediction_source"] = ml_prediction_source
        confidence_decomposition["ml_heuristic_fallback"] = (
            ml_prediction_source == "heuristic_fallback"
        )
        if ml_degraded_reason:
            confidence_decomposition["ml_degraded_reason"] = ml_degraded_reason
        risk_adjustments = []
        clamp_points = round(pre_floor_risk_score - pre_clamp_risk, 2)
        if clamp_points:
            risk_adjustments.append({"code": "risk_clamp_0_100", "label": "Risk clamped to 0-100", "points": clamp_points})
        floor_points = round(risk_score - pre_floor_risk_score, 2)
        if floor_points:
            risk_adjustments.append({"code": "verdict_risk_floor", "label": f"Minimum risk floor for {final_verdict}", "points": floor_points})
        component_total = sum(item["points"] for item in risk_components)
        structured_explanation = build_explanation(
            final_verdict=final_verdict, confidence=confidence, risk_score=risk_score,
            summary=explanation_text, layer_evidence=layer_evidence,
            conflict_analysis=conflict_analysis,
            contributing_signals=contributing_signals, counter_signals=counter_signals,
            risk_components=risk_components,
            risk_adjustment_points=round(risk_score - component_total, 2),
            risk_adjustments=risk_adjustments,
            confidence_decomposition=confidence_decomposition,
            ml_explanation=self._ml_explanation(
                features,
                ml_pred,
                prediction_source=ml_prediction_source,
                prediction_degraded_reason=ml_degraded_reason,
            ),
            model_provenance=self._model_provenance(),
            uncertainty_reason=(override_reason or "insufficient_or_mixed_evidence") if final_verdict == "UNCERTAIN" else None,
            is_synthetic=is_synthetic, data_source=session_data.get("data_source"),
        )
        if conflict_analysis["ml_overridden"]:
            self.conflict_log.append({
                "session_id": session_id,
                **conflict_analysis,
            })
            if len(self.conflict_log) > 500:
                self.conflict_log.pop(0)
            logger.info(
                "layer_conflict session_id=%s %s reason=%s",
                session_id,
                conflict_analysis["formatted"],
                override_reason or "-",
            )

        metrics_registry.record_detection_latency((time.perf_counter() - t_eval_start) * 1000.0)
        return {
            "l1_rule_score": rule_score,
            "l1_flags": rule_flags,
            "l2_ml_pred": ml_pred,
            "l2_ml_confidence": ml_conf,
            "l2_ml_probabilities": ml_probs,
            "l3_anomaly_score": anom_score,
            "l3_is_anomaly": is_anom,
            "l4_replay_similarity": replay_sim,
            "l4_matched_session_id": matched_id,
            "l4_is_replay": is_replay,
            "l5_context_valid": ctx_valid,
            "l5_context_violations": ctx_violations,
            "l5_status": l5_status,
            "final_verdict": final_verdict,
            "decision_status": final_verdict,
            "confidence": confidence,
            "risk_score": risk_score,
            "contributing_signals": contributing_signals,
            "counter_signals": counter_signals,
            "human_explanation": explanation_text,
            "layer_evidence": layer_evidence,
            "conflict_analysis": conflict_analysis,
            "explanation": structured_explanation,
            "rule_mitigations": rule_mitigations,
            "anomaly_reasons": anom_reasons,
            "fallback_used": fallback_used,
            "ml_prediction_source": ml_prediction_source,
            "ml_heuristic_fallback": ml_prediction_source == "heuristic_fallback",
            "ml_degraded_reason": ml_degraded_reason,
            "model_version": MODEL_VERSION
        }

    def get_conflict_summary(self) -> Dict[str, Any]:
        """Returns aggregate summary of Layer-2 ML vs final decision overrides logged on this engine."""
        total = len(self.conflict_log)
        by_transition: Dict[str, int] = {}
        by_reason: Dict[str, int] = {}
        for entry in self.conflict_log:
            trans = f"{entry.get('ml_prediction')}->{entry.get('final_prediction')}"
            by_transition[trans] = by_transition.get(trans, 0) + 1
            reason = entry.get("override_reason") or "unknown"
            by_reason[reason] = by_reason.get(reason, 0) + 1
        return {
            "total_overrides": total,
            "by_transition": by_transition,
            "by_reason": by_reason,
            "recent": self.conflict_log[-20:],
        }

