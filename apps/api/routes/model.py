"""
Active-Learning Model Retrain, Threshold Configuration & Hot-Reload Endpoint for SentinelTrace.
"""

import pickle
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from apps.api.config import settings
from apps.api.dependencies import get_detection_engine
from packages.detection.engine import DecisionEngine
from packages.detection.ml_classifier import BehavioralClassifier
from packages.version import MODEL_VERSION

router = APIRouter(prefix="/api/v1/model", tags=["Model"])
BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent


class ThresholdConfigRequest(BaseModel):
    straightness_threshold: Optional[float] = Field(default=None, ge=0.80, le=0.99)
    replay_similarity_threshold: Optional[float] = Field(default=None, ge=0.85, le=0.99)
    key_cv_threshold: Optional[float] = Field(default=None, ge=0.02, le=0.25)


def _apply_thresholds(engine: DecisionEngine, cfg: ThresholdConfigRequest) -> None:
    if cfg.straightness_threshold is not None:
        val = float(cfg.straightness_threshold)
        settings.STRAIGHTNESS_AUTOMATION_THRESHOLD = val
        engine.thresholds["linear_straightness_high"] = val
        engine.thresholds["linear_straightness_med"] = round(max(0.80, val - 0.03), 4)
    if cfg.replay_similarity_threshold is not None:
        val = float(cfg.replay_similarity_threshold)
        settings.REPLAY_SIMILARITY_THRESHOLD = val
        engine.replay.similarity_threshold = val
    if cfg.key_cv_threshold is not None:
        val = float(cfg.key_cv_threshold)
        settings.KEY_CV_UNIFORMITY_THRESHOLD = val
        engine.thresholds["key_cv_automation_max"] = val


def _current_config(engine: DecisionEngine) -> dict:
    return {
        "straightness_threshold": float(
            engine.thresholds.get("linear_straightness_high", settings.STRAIGHTNESS_AUTOMATION_THRESHOLD)
        ),
        "replay_similarity_threshold": float(
            getattr(engine.replay, "similarity_threshold", settings.REPLAY_SIMILARITY_THRESHOLD)
        ),
        "key_cv_threshold": float(settings.KEY_CV_UNIFORMITY_THRESHOLD),
        "model_version": MODEL_VERSION,
        "is_trained": bool(getattr(engine.ml, "is_trained", False)),
        "replay_cache_count": len(getattr(engine.replay, "session_cache", []) or []),
        "replay_cache_capacity": int(getattr(engine.replay, "max_history_size", 25)),
    }


@router.get("/config")
def get_model_config(engine: DecisionEngine = Depends(get_detection_engine)):
    """Returns active threshold parameters and runtime model configuration."""
    return _current_config(engine)


@router.post("/config")
def update_model_config(
    payload: ThresholdConfigRequest,
    engine: DecisionEngine = Depends(get_detection_engine),
):
    """Updates live detection thresholds on the running DecisionEngine."""
    _apply_thresholds(engine, payload)
    return {"status": "updated", **_current_config(engine)}


@router.post("/retrain")
def trigger_model_retrain(
    payload: Optional[ThresholdConfigRequest] = None,
    engine: DecisionEngine = Depends(get_detection_engine),
):
    """
    Optionally updates detection thresholds, runs scripts/retrain_model.py
    regression-gated training on the dev set, and hot-reloads the updated
    classifier into the running DecisionEngine without restarting Uvicorn.
    """
    if payload is not None:
        _apply_thresholds(engine, payload)

    from scripts.retrain_model import retrain_with_regression_gate

    model_path = Path(settings.MODEL_PATH) if settings.MODEL_PATH else (BASE_DIR / "models" / "behavioral_v1.2.joblib")
    result = retrain_with_regression_gate(model_path, return_details=True)
    promoted = bool(result.get("promoted")) if isinstance(result, dict) else bool(result)

    if promoted and model_path.exists():
        try:
            try:
                import joblib
                artifact = joblib.load(model_path)
            except ImportError:
                with open(model_path, "rb") as fp:
                    artifact = pickle.load(fp)
            new_clf = artifact["classifier"] if isinstance(artifact, dict) else artifact
            if isinstance(new_clf, BehavioralClassifier):
                engine.ml = new_clf
        except Exception:
            pass

    response_payload = {
        **(result if isinstance(result, dict) else {"promoted": promoted}),
        "model_version": MODEL_VERSION,
        "hot_reloaded": promoted,
        "config": _current_config(engine),
    }
    return response_payload
