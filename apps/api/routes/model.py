"""
Active-Learning Model Retrain, Threshold Configuration & Hot-Reload Endpoint for SentinelTrace.
"""

import os
import pickle
import threading
import time
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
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
        # Honest ML health: an integrity failure / refused artifact /
        # unverified-allowance load is degraded even when a procedural
        # fallback classifier is trained and serving.
        **_ml_status_fields(engine),
        "replay_cache_count": replay_count,
        "replay_cache_capacity": int(getattr(engine.replay, "max_history_size", 25)),
        "replay_backend": getattr(engine.replay, "backend_name", "memory"),
    }



def _ml_status_fields(engine: DecisionEngine) -> dict:
    health = (
        engine.ml_health_status()
        if hasattr(engine, "ml_health_status")
        else {
            "status": "healthy" if getattr(engine.ml, "is_trained", False) else "degraded",
            "ml_init_status": getattr(engine, "ml_init_status", "unknown"),
            "ml_init_error": getattr(engine, "ml_init_error", None),
            "ml_init_warning": getattr(engine, "ml_init_warning", None),
            "integrity_failure": getattr(engine, "ml_integrity_failure", False),
            "artifact_verification": getattr(engine, "ml_artifact_verification", None),
        }
    )
    return {
        "ml_status": health["status"],
        "ml_init_status": health["ml_init_status"],
        "ml_init_error": health["ml_init_error"],
        "ml_init_warning": health["ml_init_warning"],
        "ml_integrity_failure": bool(health["integrity_failure"]),
        "ml_artifact_verification": health["artifact_verification"],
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
    lock_path = BASE_DIR / "models" / ".retrain.lock"
    fd = None
    try:
        # Cross-worker guard on the shared model filesystem: sibling
        # workers must not retrain/write the same artifact concurrently.
        try:
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            if lock_path.exists() and time.time() - lock_path.stat().st_mtime > 3600:
                lock_path.unlink()
            fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, str(os.getpid()).encode("ascii"))
        except FileExistsError:
            raise HTTPException(
                status_code=409,
                detail="A model retrain is already in progress on another worker.")
        except OSError:
            fd = None  # read-only FS: process lock above still applies
        return _retrain_locked(request, payload, admin, db, engine)
    finally:
        if fd is not None:
            os.close(fd)
            try:
                lock_path.unlink()
            except OSError:
                pass
        _retrain_lock.release()


def _retrain_locked(request, payload, admin, db, engine):
    if payload is not None:
        _apply_thresholds(engine, payload)

    from scripts.retrain_model import retrain_with_regression_gate

    model_path = Path(settings.MODEL_PATH) if settings.MODEL_PATH else (BASE_DIR / "models" / "behavioral_v1.2.joblib")
    try:
        result = retrain_with_regression_gate(model_path, return_details=True)
    except Exception as retrain_exc:
        # E.g. the gate refuses to load a tampered current artifact.
        # Surface it (API + audit) instead of an unhandled 500 with no
        # audit trail, and never claim a promotion/reload happened.
        from packages.detection.model_artifact import ModelArtifactIntegrityError

        error = f"{type(retrain_exc).__name__}: {retrain_exc}"
        if hasattr(engine, "record_model_load_failure"):
            engine.record_model_load_failure(
                f"Retrain failed: {error}",
                integrity_failure=isinstance(
                    retrain_exc, ModelArtifactIntegrityError
                ),
            )
        response_payload = {
            "promoted": False,
            "model_version": MODEL_VERSION,
            "hot_reloaded": False,
            "hot_reload_error": None,
            "retrain_error": error,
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
                "promoted": False,
                "hot_reloaded": False,
                "hot_reload_error": None,
                "retrain_error": error,
                "candidate_f1": None,
            },
            client_ip=extract_client_ip(request),
            commit=True,
        )
        return JSONResponse(status_code=500, content=response_payload)

    promoted = bool(result.get("promoted")) if isinstance(result, dict) else bool(result)

    # hot_reloaded is True only if the promoted artifact actually verified,
    # loaded, and replaced the serving classifier. A pin that still points
    # at the old artifact refuses the new one: that refusal is surfaced in
    # the response, the audit log, and engine health (degraded), and the
    # old classifier keeps serving.
    hot_reloaded = False
    hot_reload_error = None
    if promoted:
        if not model_path.exists():
            hot_reload_error = f"Promoted artifact missing at {model_path}"
            if hasattr(engine, "record_model_load_failure"):
                engine.record_model_load_failure(hot_reload_error)
        else:
            try:
                from packages.detection.model_artifact import (
                    load_artifact,
                    verify_artifact,
                )

                verification = verify_artifact(model_path)
                artifact = load_artifact(model_path)
                new_clf = artifact["classifier"] if isinstance(artifact, dict) else artifact
                if not isinstance(new_clf, BehavioralClassifier):
                    raise TypeError(
                        "Promoted artifact classifier is not a "
                        f"BehavioralClassifier (got {type(new_clf).__name__})"
                    )
                if not getattr(new_clf, "is_trained", False):
                    raise TypeError("Promoted artifact classifier is untrained")
                engine.ml = new_clf
                hot_reloaded = True
                try:
                    from packages.detection.model_artifact import sha256_of_file

                    digest = sha256_of_file(model_path)
                    engine._loaded_model_digest = digest
                    shared_runtime_config.save_model_artifact(
                        {"sha256": digest, "model_version": MODEL_VERSION})
                except Exception:
                    # Local reload succeeded; sibling workers will keep the
                    # old model until restart if publishing fails.
                    pass
                if hasattr(engine, "record_model_loaded"):
                    engine.record_model_loaded(verification)
            except Exception as load_exc:
                from packages.detection.model_artifact import (
                    ModelArtifactIntegrityError,
                )

                hot_reload_error = f"{type(load_exc).__name__}: {load_exc}"
                if hasattr(engine, "record_model_load_failure"):
                    engine.record_model_load_failure(
                        f"Hot reload failed: {hot_reload_error}",
                        integrity_failure=isinstance(
                            load_exc, ModelArtifactIntegrityError
                        ),
                    )

    response_payload = {
        **(result if isinstance(result, dict) else {"promoted": promoted}),
        "model_version": MODEL_VERSION,
        "hot_reloaded": hot_reloaded,
        "hot_reload_error": hot_reload_error,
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
            "hot_reload_error": hot_reload_error,
            "candidate_f1": response_payload.get("candidate_f1"),
        },
        client_ip=extract_client_ip(request),
        commit=True,
    )
    return response_payload
