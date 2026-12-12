"""
Active-Learning Model Retrain, Threshold Configuration & Hot-Reload Endpoint for SentinelTrace.
"""

import pickle
import threading
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from apps.api.auth import AdminPrincipal, extract_client_ip, record_audit_log, require_permission
from apps.api.config import settings
from apps.api.dependencies import get_detection_engine, sync_detection_engine_config
from apps.api.distributed import shared_runtime_config
from packages.database.db import get_db
from packages.detection.engine import DecisionEngine
from packages.detection.ml_classifier import BehavioralClassifier
from packages.version import MODEL_VERSION

router = APIRouter(prefix="/api/v1/model", tags=["Model"])
# One retrain at a time per process: concurrent retrains race writing the
# same model artifact and hot-reloading the engine.
_retrain_lock = threading.Lock()
BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent


class ThresholdConfigRequest(BaseModel):
    straightness_threshold: Optional[float] = Field(default=None, ge=0.80, le=0.99)
    replay_similarity_threshold: Optional[float] = Field(default=None, ge=0.85, le=0.99)
    key_cv_threshold: Optional[float] = Field(default=None, ge=0.02, le=0.25)


def _apply_thresholds(engine: DecisionEngine, cfg: ThresholdConfigRequest, *, persist: bool = True) -> None:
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
    if persist:
        shared_runtime_config.save_thresholds({
            "straightness_threshold": float(
                engine.thresholds.get("linear_straightness_high", settings.STRAIGHTNESS_AUTOMATION_THRESHOLD)
            ),
            "replay_similarity_threshold": float(
                getattr(engine.replay, "similarity_threshold", settings.REPLAY_SIMILARITY_THRESHOLD)
            ),
            "key_cv_threshold": float(settings.KEY_CV_UNIFORMITY_THRESHOLD),
        })


def _current_config(engine: DecisionEngine) -> dict:
    sync_detection_engine_config(engine)
    replay_count = (
        engine.replay.get_cache_count()
        if hasattr(engine.replay, "get_cache_count")
        else len(getattr(engine.replay, "session_cache", []) or [])
    )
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
        "replay_cache_count": replay_count,
        "replay_cache_capacity": int(getattr(engine.replay, "max_history_size", 25)),
        "replay_backend": getattr(engine.replay, "backend_name", "memory"),
    }


@router.get("/config")
def get_model_config(
    _admin: AdminPrincipal = Depends(require_permission("model.configure")),
    engine: DecisionEngine = Depends(get_detection_engine),
):
    """Returns active threshold parameters and runtime model configuration."""
    return _current_config(engine)


@router.post("/config")
def update_model_config(
    payload: ThresholdConfigRequest,
    request: Request,
    admin: AdminPrincipal = Depends(require_permission("model.configure")),
    db: Session = Depends(get_db),
    engine: DecisionEngine = Depends(get_detection_engine),
):
    """Updates live detection thresholds on the running DecisionEngine."""
    _apply_thresholds(engine, payload)
    cfg = _current_config(engine)
    record_audit_log(
        db,
        actor=admin.username,
        actor_user_id=admin.user_id,
        auth_method=admin.auth_method,
        action="model.config.update",
        target_type="model",
        target_id=MODEL_VERSION,
        details={
            "straightness_threshold": cfg["straightness_threshold"],
            "replay_similarity_threshold": cfg["replay_similarity_threshold"],
            "key_cv_threshold": cfg["key_cv_threshold"],
        },
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        commit=True,
    )
    return {"status": "updated", **cfg}


@router.post("/retrain")
def trigger_model_retrain(
    request: Request,
    payload: Optional[ThresholdConfigRequest] = None,
    admin: AdminPrincipal = Depends(require_permission("model.retrain")),
    db: Session = Depends(get_db),
    engine: DecisionEngine = Depends(get_detection_engine),
):
    """
    Optionally updates detection thresholds, runs scripts/retrain_model.py
    regression-gated training on the dev set, and hot-reloads the updated
    classifier into the running DecisionEngine without restarting Uvicorn.
    """
    if not _retrain_lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="A model retrain is already in progress.")
    try:
        return _retrain_locked(request, payload, admin, db, engine)
    finally:
        _retrain_lock.release()


def _retrain_locked(request, payload, admin, db, engine):
    if payload is not None:
        _apply_thresholds(engine, payload)

    from scripts.retrain_model import retrain_with_regression_gate

    model_path = Path(settings.MODEL_PATH) if settings.MODEL_PATH else (BASE_DIR / "models" / "behavioral_v1.2.joblib")
    result = retrain_with_regression_gate(model_path, return_details=True)
    promoted = bool(result.get("promoted")) if isinstance(result, dict) else bool(result)

    hot_reloaded = False
    if promoted and model_path.exists():
        try:
            try:
                import joblib
                artifact = joblib.load(model_path)
            except ImportError:
                with open(model_path, "rb") as fp:
                    artifact = pickle.load(fp)
            new_clf = artifact["classifier"] if isinstance(artifact, dict) else artifact
            if isinstance(new_clf, BehavioralClassifier) and getattr(new_clf, "is_trained", False):
                engine.ml = new_clf
                hot_reloaded = True
        except Exception:
            hot_reloaded = False

    response_payload = {
        **(result if isinstance(result, dict) else {"promoted": promoted}),
        "model_version": MODEL_VERSION,
        "hot_reloaded": hot_reloaded,
        "config": _current_config(engine),
    }
    record_audit_log(
        db,
        actor=admin.username,
        auth_method=admin.auth_method,
        action="model.retrain",
        target_type="model",
        target_id=MODEL_VERSION,
        details={
            "promoted": promoted,
            "hot_reloaded": hot_reloaded,
            "candidate_f1": response_payload.get("candidate_f1"),
        },
        client_ip=extract_client_ip(request),
        commit=True,
    )
    return response_payload
