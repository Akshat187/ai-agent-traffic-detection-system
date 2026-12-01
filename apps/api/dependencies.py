"""
Dependency Injection Providers for FastAPI Routes.
"""

from apps.api.config import settings
from apps.api.distributed import shared_replay_store, shared_runtime_config
from packages.database.db import get_db
from packages.detection.engine import DecisionEngine

# Global singleton DecisionEngine instance with shared multi-worker replay store
detection_engine = DecisionEngine()
detection_engine.replay.attach_store(shared_replay_store)


def sync_detection_engine_config(engine: DecisionEngine) -> None:
    """Applies persisted multi-worker threshold overrides to the local DecisionEngine."""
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
