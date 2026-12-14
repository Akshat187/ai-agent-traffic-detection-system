"""
Dependency Injection Providers for FastAPI Routes.
"""

import logging
from pathlib import Path

from apps.api.config import resolve_bool_setting, settings
from apps.api.distributed import shared_replay_store, shared_runtime_config
from packages.database.db import get_db
from packages.detection.engine import DecisionEngine

# Global singleton DecisionEngine instance with shared multi-worker replay store
detection_engine = DecisionEngine(
    enable_ghost_cursor_heuristic=settings.ENABLE_GHOST_CURSOR_HEURISTIC
)
detection_engine.replay.attach_store(shared_replay_store)


logger = logging.getLogger("websense.dependencies")
_BASE_DIR = Path(__file__).resolve().parent.parent.parent


def _sync_model_artifact(engine: DecisionEngine) -> None:
    """Hot-reload a promoted artifact published by a sibling worker.

    The retraining worker publishes the artifact SHA-256 through the shared
    runtime-config store; every other worker compares it with the digest it
    loaded and, on mismatch, verifies + loads the artifact from the shared
    model path. Requires workers to share the model filesystem (single
    container / shared volume); a digest that cannot be verified locally is
    surfaced as degraded engine health instead of silently serving stale.
    """
    try:
        published = shared_runtime_config.load_model_artifact()
    except Exception:
        return
    if not published:
        return
    digest = str(published.get("sha256") or "").strip().lower()
    if not digest or getattr(engine, "_loaded_model_digest", None) == digest:
        return
    model_path = (Path(settings.MODEL_PATH) if settings.MODEL_PATH
                  else _BASE_DIR / "models" / "behavioral_v1.2.joblib")
    try:
        from packages.detection.ml_classifier import BehavioralClassifier
        from packages.detection.model_artifact import (
            load_artifact, sha256_of_file, verify_artifact)

        if not model_path.exists() or sha256_of_file(model_path) != digest:
            raise RuntimeError(
                "published model artifact is not present/identical on "
                "this worker's filesystem")
        verification = verify_artifact(model_path)
        artifact = load_artifact(model_path)
        new_clf = artifact["classifier"] if isinstance(artifact, dict) else artifact
        if not isinstance(new_clf, BehavioralClassifier) or not getattr(new_clf, "is_trained", False):
            raise TypeError("published artifact classifier is not a trained BehavioralClassifier")
        engine.ml = new_clf
        engine._loaded_model_digest = digest
        if hasattr(engine, "record_model_loaded"):
            engine.record_model_loaded(verification)
    except Exception as exc:
        # Record once per digest to avoid log/health churn every request.
        if getattr(engine, "_failed_model_digest", None) != digest:
            engine._failed_model_digest = digest
            logger.warning("model_artifact_sync_failed err=%s", type(exc).__name__)
            if hasattr(engine, "record_model_load_failure"):
                engine.record_model_load_failure(
                    f"Cross-worker model reload failed: {type(exc).__name__}: {exc}")


def sync_detection_engine_config(engine: DecisionEngine) -> None:
    """Applies persisted multi-worker threshold overrides to the local DecisionEngine."""
    engine.enable_ghost_cursor_heuristic = resolve_bool_setting(
        "ENABLE_GHOST_CURSOR_HEURISTIC",
        bool(settings.ENABLE_GHOST_CURSOR_HEURISTIC),
    )
    _sync_model_artifact(engine)
    overrides = shared_runtime_config.load_thresholds()
    if not overrides:
        return
    if "straightness_threshold" in overrides:
        val = float(overrides["straightness_threshold"])
        settings.STRAIGHTNESS_AUTOMATION_THRESHOLD = val
        engine.thresholds["linear_straightness_high"] = val
        engine.thresholds["linear_straightness_med"] = round(max(0.80, val - 0.03), 4)
    if "replay_similarity_threshold" in overrides:
        val = float(overrides["replay_similarity_threshold"])
        settings.REPLAY_SIMILARITY_THRESHOLD = val
        engine.replay.similarity_threshold = val
    if "key_cv_threshold" in overrides:
        val = float(overrides["key_cv_threshold"])
        settings.KEY_CV_UNIFORMITY_THRESHOLD = val
        engine.thresholds["key_cv_automation_max"] = val


def get_detection_engine() -> DecisionEngine:
    """Provides the singleton instance of the 5-layer detection engine."""
    sync_detection_engine_config(detection_engine)
    return detection_engine
