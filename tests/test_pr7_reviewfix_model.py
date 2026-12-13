"""PR #7 review blockers 3+4: model-artifact integrity must fail closed
(missing/empty/whitespace/directory sidecar) and tamper must be surfaced
honestly (degraded status, truthful hot_reloaded), never masked.
"""

import hashlib
import pickle
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture(autouse=True)
def _clean_model_env(monkeypatch):
    for name in (
        "MODEL_ARTIFACT_SHA256",
        "ALLOW_UNVERIFIED_MODEL_ARTIFACT",
        "MODEL_PATH",
    ):
        monkeypatch.delenv(name, raising=False)
    yield


def _touch(path):
    Path(path).write_text("executed", encoding="utf-8")
    return {"executed": True}


class _Evil:
    def __init__(self, marker):
        self.marker = str(marker)

    def __reduce__(self):
        return (_touch, (self.marker,))


def _write_evil(tmp_path):
    marker = tmp_path / "marker.txt"
    artifact = tmp_path / "model.joblib"
    artifact.write_bytes(pickle.dumps(_Evil(marker)))
    return artifact, marker


def _sidecar(artifact):
    return Path(str(artifact) + ".sha256")


# --- Blocker 3: sidecar deletion must not bypass integrity -----------------

@pytest.mark.parametrize("sidecar_state", ["missing", "empty", "whitespace", "directory"])
def test_unusable_sidecar_fails_closed_without_executing(tmp_path, sidecar_state):
    from packages.detection.model_artifact import (
        ModelArtifactIntegrityError,
        load_artifact,
    )

    artifact, marker = _write_evil(tmp_path)
    if sidecar_state == "empty":
        _sidecar(artifact).write_text("", encoding="utf-8")
    elif sidecar_state == "whitespace":
        _sidecar(artifact).write_text("  \n\t\n", encoding="utf-8")
    elif sidecar_state == "directory":
        _sidecar(artifact).mkdir()

    with pytest.raises(ModelArtifactIntegrityError):
        load_artifact(artifact)
    assert not marker.exists(), "unverified pickle must never be unpickled"


@pytest.mark.parametrize("value", ["", "false", "0", "no", "off", "banana"])
def test_allowance_env_defaults_secure(tmp_path, monkeypatch, value):
    from packages.detection.model_artifact import (
        ModelArtifactIntegrityError,
        verify_artifact,
    )

    artifact, _ = _write_evil(tmp_path)
    monkeypatch.setenv("ALLOW_UNVERIFIED_MODEL_ARTIFACT", value)
    with pytest.raises(ModelArtifactIntegrityError):
        verify_artifact(artifact)


def test_explicit_dev_allowance_loads_unverified_and_reports_status(tmp_path, monkeypatch):
    from packages.detection.model_artifact import load_artifact, verify_artifact

    artifact = tmp_path / "model.joblib"
    artifact.write_bytes(pickle.dumps({"classifier": "dev-only"}))
    monkeypatch.setenv("ALLOW_UNVERIFIED_MODEL_ARTIFACT", "true")
    assert verify_artifact(artifact) == "unverified_allowed"
    assert load_artifact(artifact) == {"classifier": "dev-only"}


def test_allowance_does_not_waive_mismatch_or_malformed_sidecar(tmp_path, monkeypatch):
    from packages.detection.model_artifact import (
        ModelArtifactIntegrityError,
        verify_artifact,
    )

    artifact, marker = _write_evil(tmp_path)
    monkeypatch.setenv("ALLOW_UNVERIFIED_MODEL_ARTIFACT", "true")
    _sidecar(artifact).write_text("0" * 64 + "\n", encoding="utf-8")
    with pytest.raises(ModelArtifactIntegrityError):
        verify_artifact(artifact)
    _sidecar(artifact).write_text("not-a-digest\n", encoding="utf-8")
    with pytest.raises(ModelArtifactIntegrityError):
        verify_artifact(artifact)
    assert not marker.exists()


def test_pin_precedence_over_missing_or_wrong_sidecar(tmp_path, monkeypatch):
    from packages.detection.model_artifact import load_artifact, verify_artifact

    artifact = tmp_path / "model.joblib"
    artifact.write_bytes(pickle.dumps({"ok": True}))
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    monkeypatch.setenv("MODEL_ARTIFACT_SHA256", "  " + digest.upper() + " ")
    # Missing sidecar: pin alone suffices.
    assert verify_artifact(artifact) == "pinned"
    # Wrong / directory sidecar: pin still wins.
    _sidecar(artifact).write_text("0" * 64 + "\n", encoding="utf-8")
    assert load_artifact(artifact) == {"ok": True}
    _sidecar(artifact).unlink()
    _sidecar(artifact).mkdir()
    assert load_artifact(artifact) == {"ok": True}


def test_wrong_or_malformed_pin_refused_despite_correct_sidecar(tmp_path, monkeypatch):
    from packages.detection.model_artifact import (
        ModelArtifactIntegrityError,
        verify_artifact,
        write_sidecar,
    )

    artifact = tmp_path / "model.joblib"
    artifact.write_bytes(pickle.dumps({"ok": True}))
    write_sidecar(artifact)
    verify_artifact(artifact)  # correct sidecar passes, reports source below
    assert verify_artifact(artifact) == "sidecar"

    monkeypatch.setenv("MODEL_ARTIFACT_SHA256", "0" * 64)
    with pytest.raises(ModelArtifactIntegrityError):
        verify_artifact(artifact)

    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    for malformed in (digest[:63], digest + "  model.joblib", "zz" * 32):
        monkeypatch.setenv("MODEL_ARTIFACT_SHA256", malformed)
        with pytest.raises(ModelArtifactIntegrityError) as excinfo:
            verify_artifact(artifact)
        assert "MODEL_ARTIFACT_SHA256" in str(excinfo.value)


def test_write_sidecar_is_atomic_and_current(tmp_path):
    from packages.detection.model_artifact import verify_artifact, write_sidecar

    artifact = tmp_path / "model.joblib"
    artifact.write_bytes(b"v1")
    write_sidecar(artifact)
    artifact.write_bytes(b"v2-longer")
    digest = write_sidecar(artifact)
    assert digest == hashlib.sha256(b"v2-longer").hexdigest()
    assert verify_artifact(artifact) == "sidecar"
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "model.joblib",
        "model.joblib.sha256",
    ], "no temp files left behind"


def test_save_artifact_writes_consistent_pair_atomically(tmp_path):
    from packages.detection.model_artifact import load_artifact, save_artifact

    artifact = tmp_path / "sub" / "model.joblib"
    digest = save_artifact(artifact, {"v": 1})
    assert load_artifact(artifact) == {"v": 1}
    assert digest == hashlib.sha256(artifact.read_bytes()).hexdigest()
    # Overwrite an existing pair: artifact and sidecar move together.
    save_artifact(artifact, {"v": 2})
    assert load_artifact(artifact) == {"v": 2}
    assert sorted(p.name for p in artifact.parent.iterdir()) == [
        "model.joblib",
        "model.joblib.sha256",
    ]


def test_training_save_paths_use_atomic_pair_writer():
    from scripts.train_model import _save_artifact
    from packages.detection.model_artifact import load_artifact

    import tempfile

    with tempfile.TemporaryDirectory() as td:
        artifact = Path(td) / "model.joblib"
        _save_artifact({"v": 3}, artifact)
        assert load_artifact(artifact) == {"v": 3}
        assert sorted(p.name for p in Path(td).iterdir()) == [
            "model.joblib",
            "model.joblib.sha256",
        ]

    # download_and_train.py chdirs/imports at module level; assert wiring
    # textually instead of importing it.
    src = (
        Path(__file__).resolve().parent.parent / "scripts" / "download_and_train.py"
    ).read_text(encoding="utf-8")
    assert "save_artifact(model_out, artifact)" in src
    assert "joblib.dump(artifact, model_out)" not in src


# --- Blocker 4: tamper must surface as degraded, not healthy ---------------

def _trained_clf():
    from packages.detection.ml_classifier import BehavioralClassifier

    clf = BehavioralClassifier()
    clf.is_trained = True
    return clf


def test_engine_integrity_failure_is_degraded_with_error(tmp_path, monkeypatch):
    from packages.detection.engine import DecisionEngine

    artifact, marker = _write_evil(tmp_path)  # no sidecar, no pin
    monkeypatch.setenv("MODEL_PATH", str(artifact))
    engine = DecisionEngine()
    assert not marker.exists()
    assert engine.ml_init_status == "degraded_procedural_fallback"
    assert engine.ml_integrity_failure is True
    assert engine.ml_init_error and "integrity" in engine.ml_init_error.lower()
    status = engine.ml_health_status()
    assert status["status"] == "degraded"
    assert status["ml_init_error"] == engine.ml_init_error
    assert status["integrity_failure"] is True
    # Procedural fallback still serves, but must not read as healthy.
    assert status["model_trained"] is True


def test_engine_explicit_model_path_missing_is_degraded(tmp_path, monkeypatch):
    from packages.detection.engine import DecisionEngine

    monkeypatch.setenv("MODEL_PATH", str(tmp_path / "gone.joblib"))
    engine = DecisionEngine()
    assert engine.ml_init_status == "degraded_procedural_fallback"
    assert engine.ml_init_error
    assert engine.ml_health_status()["status"] == "degraded"


def test_engine_honours_model_path_and_verified_artifact_is_healthy(tmp_path, monkeypatch):
    from packages.detection.engine import DecisionEngine
    from packages.detection.model_artifact import save_artifact

    artifact = tmp_path / "custom.joblib"
    clf = _trained_clf()
    save_artifact(artifact, {"classifier": clf})
    monkeypatch.setenv("MODEL_PATH", str(artifact))
    engine = DecisionEngine()
    assert engine.ml_init_status == "loaded_artifact"
    assert engine.ml_init_error is None
    assert engine.ml_integrity_failure is False
    assert engine.ml_health_status()["status"] == "healthy"


def test_engine_unverified_allowance_load_is_degraded(tmp_path, monkeypatch):
    from packages.detection.engine import DecisionEngine

    artifact = tmp_path / "custom.joblib"
    artifact.write_bytes(pickle.dumps({"classifier": _trained_clf()}))
    monkeypatch.setenv("MODEL_PATH", str(artifact))
    monkeypatch.setenv("ALLOW_UNVERIFIED_MODEL_ARTIFACT", "true")
    engine = DecisionEngine()
    assert engine.ml_init_status == "loaded_artifact_unverified"
    status = engine.ml_health_status()
    assert status["status"] == "degraded"
    assert status["integrity_failure"] is False
    assert status["ml_init_warning"]


def test_model_config_exposes_degraded_ml_status():
    from apps.api.routes.model import _current_config
    from packages.detection.engine import DecisionEngine

    engine = DecisionEngine(skip_bootstrap=True)
    engine.ml = _trained_clf()
    engine.ml_init_status = "degraded_procedural_fallback"
    engine.ml_init_error = "Artifact load failed: ModelArtifactIntegrityError: x"
    engine.ml_integrity_failure = True
    cfg = _current_config(engine)
    assert cfg["ml_status"] == "degraded"
    assert cfg["ml_init_status"] == "degraded_procedural_fallback"
    assert cfg["ml_init_error"] == engine.ml_init_error
    assert cfg["ml_integrity_failure"] is True


# --- Blocker 4: retrain hot-reload must be truthful ------------------------

def _call_retrain(monkeypatch, tmp_path, *, promoted_artifact):
    """Drive trigger_model_retrain with a stubbed regression gate.

    promoted_artifact: object to persist (with valid sidecar) when the
    stub gate 'promotes', or None for a non-promotion.
    Returns (response_payload, audit_details, engine, old_clf).
    """
    import scripts.retrain_model as retrain_module
    from apps.api.config import settings
    from apps.api.routes import model as model_route
    from packages.detection.engine import DecisionEngine
    from packages.detection.model_artifact import save_artifact

    model_path = tmp_path / "behavioral_v1.2.joblib"
    monkeypatch.setattr(settings, "MODEL_PATH", str(model_path))

    def fake_gate(path, return_details=False):
        if promoted_artifact is not None:
            save_artifact(path, promoted_artifact)
            return {"promoted": True, "candidate_f1": 0.9, "gate_mode": "dev_only"}
        return {"promoted": False, "candidate_f1": 0.1, "gate_mode": "dev_only"}

    monkeypatch.setattr(retrain_module, "retrain_with_regression_gate", fake_gate)
    audits = []
    monkeypatch.setattr(
        model_route, "record_audit_log", lambda db, **kw: audits.append(kw)
    )
    monkeypatch.setattr(model_route, "extract_client_ip", lambda request: "127.0.0.1")

    engine = DecisionEngine(skip_bootstrap=True)
    old_clf = _trained_clf()
    engine.ml = old_clf
    engine.ml_init_status = "loaded_artifact"
    request = SimpleNamespace(headers={})
    admin = SimpleNamespace(username="admin", user_id=None, auth_method="api_key")
    payload = model_route.trigger_model_retrain(
        request, payload=None, admin=admin, db=object(), engine=engine
    )
    assert len(audits) == 1
    return payload, audits[0]["details"], engine, old_clf


def test_retrain_pin_refusal_reports_hot_reloaded_false(tmp_path, monkeypatch):
    # Operator pin still points at the old artifact: the promoted artifact
    # (valid sidecar) must be refused by the pin, and that refusal must be
    # surfaced -- not reported as a successful hot reload.
    monkeypatch.setenv("MODEL_ARTIFACT_SHA256", "0" * 64)
    payload, audit, engine, old_clf = _call_retrain(
        monkeypatch, tmp_path, promoted_artifact={"classifier": _trained_clf()}
    )
    assert payload["promoted"] is True
    assert payload["hot_reloaded"] is False
    assert payload["hot_reload_error"]
    assert "integrity" in payload["hot_reload_error"].lower()
    assert audit["hot_reloaded"] is False
    assert audit["hot_reload_error"] == payload["hot_reload_error"]
    assert engine.ml is old_clf, "refused artifact must not replace serving model"
    assert engine.ml_integrity_failure is True
    assert engine.ml_health_status()["status"] == "degraded"
    assert payload["config"]["ml_status"] == "degraded"


def test_retrain_successful_hot_reload_swaps_and_clears_error(tmp_path, monkeypatch):
    new_clf = _trained_clf()
    payload, audit, engine, old_clf = _call_retrain(
        monkeypatch, tmp_path, promoted_artifact={"classifier": new_clf}
    )
    assert payload["promoted"] is True
    assert payload["hot_reloaded"] is True
    assert payload["hot_reload_error"] is None
    assert audit["hot_reloaded"] is True
    assert engine.ml is not old_clf
    assert engine.ml_init_status == "loaded_artifact"
    assert engine.ml_init_error is None
    assert engine.ml_health_status()["status"] == "healthy"


def test_retrain_invalid_classifier_artifact_not_hot_reloaded(tmp_path, monkeypatch):
    payload, audit, engine, old_clf = _call_retrain(
        monkeypatch, tmp_path, promoted_artifact={"classifier": "not-a-classifier"}
    )
    assert payload["promoted"] is True
    assert payload["hot_reloaded"] is False
    assert payload["hot_reload_error"]
    assert audit["hot_reloaded"] is False
    assert engine.ml is old_clf


def test_retrain_not_promoted_hot_reloaded_false_no_error(tmp_path, monkeypatch):
    payload, audit, engine, old_clf = _call_retrain(
        monkeypatch, tmp_path, promoted_artifact=None
    )
    assert payload["promoted"] is False
    assert payload["hot_reloaded"] is False
    assert payload["hot_reload_error"] is None
    assert audit["hot_reloaded"] is False
    assert engine.ml is old_clf


def test_retrain_gate_integrity_refusal_surfaced_and_audited(tmp_path, monkeypatch):
    # The regression gate loads the current artifact; a tampered current
    # artifact must surface as a structured error + audit, not a bare 500.
    import json as _json

    import scripts.retrain_model as retrain_module
    from apps.api.config import settings
    from apps.api.routes import model as model_route
    from packages.detection.engine import DecisionEngine
    from packages.detection.model_artifact import ModelArtifactIntegrityError

    monkeypatch.setattr(settings, "MODEL_PATH", str(tmp_path / "m.joblib"))

    def fake_gate(path, return_details=False):
        raise ModelArtifactIntegrityError("integrity check failed: sidecar missing")

    monkeypatch.setattr(retrain_module, "retrain_with_regression_gate", fake_gate)
    audits = []
    monkeypatch.setattr(
        model_route, "record_audit_log", lambda db, **kw: audits.append(kw)
    )
    monkeypatch.setattr(model_route, "extract_client_ip", lambda request: "127.0.0.1")
    engine = DecisionEngine(skip_bootstrap=True)
    engine.ml = _trained_clf()
    engine.ml_init_status = "loaded_artifact"
    admin = SimpleNamespace(username="admin", user_id=None, auth_method="api_key")
    response = model_route.trigger_model_retrain(
        SimpleNamespace(headers={}), payload=None, admin=admin,
        db=object(), engine=engine,
    )
    assert response.status_code == 500
    payload = _json.loads(response.body)
    assert payload["promoted"] is False
    assert payload["hot_reloaded"] is False
    assert "integrity" in payload["retrain_error"].lower()
    assert audits[0]["details"]["retrain_error"] == payload["retrain_error"]
    assert audits[0]["details"]["hot_reloaded"] is False
    assert engine.ml_integrity_failure is True
    assert engine.ml_health_status()["status"] == "degraded"


def test_readyz_and_summary_surface_ml_integrity_degradation(client, monkeypatch):
    from apps.api.dependencies import detection_engine
    from tests.conftest import TEST_ADMIN_HEADERS

    monkeypatch.setattr(detection_engine, "ml_integrity_failure", True)
    monkeypatch.setattr(
        detection_engine, "ml_init_status", "degraded_procedural_fallback"
    )
    monkeypatch.setattr(
        detection_engine, "ml_init_error", "integrity check failed: sidecar missing"
    )
    ready = client.get("/readyz", headers=TEST_ADMIN_HEADERS)
    assert ready.status_code == 200
    body = ready.json()
    assert body["components"]["ml_engine"]["status"] == "degraded"
    assert body["components"]["ml_engine"]["integrity_failure"] is True
    assert body["ml_integrity_failure"] is True
    assert "sidecar" in body["ml_init_error"]
    summary = client.get(
        "/api/v1/observability/summary", headers=TEST_ADMIN_HEADERS
    )
    assert summary.status_code == 200
    ml = summary.json()["components"]["ml_engine"]
    assert ml["status"] == "degraded"
    assert ml["integrity_failure"] is True
