"""Phase 4 API security hardening regression tests (11 Dec 2026)."""

import uuid

import pytest
from pydantic import ValidationError

from apps.api.auth import ADMIN_COOKIE_NAME, verify_pbkdf2_password
from apps.api.main import _safe_next_path
from apps.api.security import origin_matches_policy
from packages.database.models import SiteRecord
from packages.database.schemas import IngestSessionRequest
from packages.generators.seed_data import generate_synthetic_session
from tests.conftest import TEST_ADMIN_HEADERS


def _payload(**overrides):
    payload = generate_synthetic_session(label="HUMAN", task="shopping", index=424242)
    payload["session_id"] = f"p4_{uuid.uuid4().hex[:12]}"
    payload.update(overrides)
    return payload


def test_anonymous_ingest_rejected_by_default(client, monkeypatch):
    monkeypatch.setenv("ALLOW_ANONYMOUS_INGEST", "false")
    res = client.post("/api/v1/sessions", json=_payload())
    assert res.status_code == 401


def test_empty_allowed_origins_fails_closed(client, db_session, monkeypatch):
    monkeypatch.setenv("ALLOW_ANONYMOUS_INGEST", "false")
    site_id = f"site_p4_empty_{uuid.uuid4().hex[:8]}"
    db_session.add(SiteRecord(site_id=site_id, name="Empty Origins", allowed_origins="", is_active=True))
    db_session.commit()
    try:
        res = client.post(
            "/api/v1/sessions",
            json=_payload(site_id=site_id),
            headers={"Origin": "https://anything.example"},
        )
        assert res.status_code == 403
    finally:
        db_session.query(SiteRecord).filter_by(site_id=site_id).delete()
        db_session.commit()


def test_wildcard_subdomain_origin_is_https_only():
    assert origin_matches_policy("https://shop.example.com", "*.example.com")
    assert not origin_matches_policy("http://shop.example.com", "*.example.com")
    assert not origin_matches_policy("chrome-extension://shop.example.com", "*.example.com")


def test_body_size_limit_rejects_oversized(client):
    res = client.post(
        "/api/v1/auth/login",
        content=b'{"username":"' + b"a" * (5 * 1024 * 1024) + b'","password":"x"}',
        headers={"Content-Type": "application/json"},
    )
    assert res.status_code == 413


def test_csrf_cookie_mutation_cross_origin_rejected(client):
    res = client.post(
        "/api/v1/model/config",
        json={},
        headers={"Origin": "https://evil.example"},
        cookies={ADMIN_COOKIE_NAME: "whatever"},
    )
    assert res.status_code == 403
    assert "Cross-origin" in res.text


def test_experiments_get_does_not_run(client):
    res = client.get("/api/v1/experiments/run", headers=TEST_ADMIN_HEADERS)
    assert res.status_code == 405


def test_safe_next_path_rejects_backslash_and_controls():
    assert _safe_next_path("/\\evil.example") == "/dashboard"
    assert _safe_next_path("/\t/evil.example") == "/dashboard"
    assert _safe_next_path("//evil.example") == "/dashboard"
    assert _safe_next_path("/dashboard?tab=sites") == "/dashboard?tab=sites"


def test_model_artifact_integrity(tmp_path, monkeypatch):
    from packages.detection.model_artifact import (
        ModelArtifactIntegrityError,
        verify_artifact,
        write_sidecar,
    )

    artifact = tmp_path / "model.joblib"
    artifact.write_bytes(b"not-a-real-model")
    write_sidecar(artifact)
    verify_artifact(artifact)  # matching sidecar passes
    artifact.write_bytes(b"tampered")
    with pytest.raises(ModelArtifactIntegrityError):
        verify_artifact(artifact)
    # Operator-pinned digest takes priority and also fails closed.
    monkeypatch.setenv("MODEL_ARTIFACT_SHA256", "0" * 64)
    with pytest.raises(ModelArtifactIntegrityError):
        verify_artifact(artifact)


def test_ingest_schema_bounds_untrusted_strings_and_details():
    payload = _payload()
    payload["browser_signals"] = {"user_agent": "x" * 5000}
    with pytest.raises(ValidationError):
        IngestSessionRequest(**payload)

    payload = _payload()
    payload["task_actions"] = [{"action": "click", "t": 1.0, "details": {"blob": "x" * 20000}}]
    with pytest.raises(ValidationError):
        IngestSessionRequest(**payload)


def test_pbkdf2_iteration_cap(monkeypatch):
    # Absurd iteration counts in a stored hash must not DoS login: the
    # expensive KDF must not even be invoked.
    import hashlib

    called = []
    monkeypatch.setattr(
        hashlib, "pbkdf2_hmac", lambda *a, **k: called.append(1) or b"\x00" * 32
    )
    assert verify_pbkdf2_password("pw", "pbkdf2_sha256$999999999$00$00") is False
    assert called == []


def test_study_consent_requires_visitor_id(client, db_session):
    from packages.database.models import SessionRecord
    from apps.api.config import settings

    sid = f"p4study_{uuid.uuid4().hex[:10]}"
    db_session.add(
        SessionRecord(
            session_id=sid,
            site_id=settings.STUDY_SITE_ID,
            visitor_id="vis_p4_owner",
            task="general",
            start_time=0,
            end_time=1,
            duration_ms=1,
            predicted_label="HUMAN",
            confidence=90.0,
            risk_score=1.0,
            is_synthetic=False,
            data_source="realtime_sdk",
        )
    )
    db_session.commit()
    try:
        res = client.post(
            f"/api/v1/sessions/{sid}/study-consent",
            json={"consent_granted": True},
        )
        assert res.status_code == 403
    finally:
        db_session.query(SessionRecord).filter_by(session_id=sid).delete()
        db_session.commit()
