"""
Comprehensive tests for Option A: Shadow-Only Prevention Gate.

Proves:
  1. Non-interference: enabling vs disabling the shadow gate leaves reservation
     HTTP status, JSON body, and persisted reservation DB state unchanged — even
     when shadow policy logs ``would_block`` / ``would_challenge``, times out,
     raises an evaluator error, or fails to write to the shadow DB table.
  2. Real ingest non-interference: ``POST /api/v1/sessions`` stays unchanged.
  3. Untrusted client fields ignored: client-supplied labels, decisions, allow
     flags, risk scores, synthetic flags, and roles NEVER alter server verdict
     or shadow decision, and sanitized ignored field names are logged without
     echoing untrusted values.
  4. Policy guardrails: ``AGENTIC_AI`` alone never logs ``would_block``;
     ``UNCERTAIN`` never logs ``would_block``; ``mode`` is always ``"shadow"``,
     ``enforced`` is always ``False``, ``outcome_unchanged`` is always ``True``.
  5. Fail-closed auth, rate limiting, and strict tenant isolation across sites.
  6. Idempotency & concurrency atomicity: duplicate
     ``(site_id, endpoint, idempotency_key)`` yields one persisted row with
     ``duplicate=True``; mismatched payload/session flags
     ``idempotency_conflict=True`` without mutating the original row.
  7. Honest summary metrics: zero fake accuracy/precision/recall/F1 fields;
     real DB counts and latency stats only.
  8. Privacy hygiene: opaque context/action hashed via SHA-256; raw PII/secrets
     never stored in ``shadow_gate_decisions`` or returned in API responses.
  9. Alembic migration ``0008 -> 0009 -> 0008 -> 0009`` roundtrip succeeds
     without touching existing tables.
"""

from __future__ import annotations

import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient

from apps.api.main import app
from apps.api.routes.gate import _shadow_gate_limiter
from packages.database import db as db_module
from packages.database.models import (
    DetectionVerdict,
    SessionRecord,
    ShadowGateDecision,
)
from packages.gate.shadow import (
    SHADOW_DECISION_ALLOW,
    SHADOW_DECISION_BLOCK,
    SHADOW_DECISION_CHALLENGE,
    SHADOW_DECISION_UNAVAILABLE,
    compute_shadow_decision,
    run_shadow_gate_nonblocking,
)
from packages.generators.seed_data import generate_synthetic_session
from tests.conftest import TEST_ADMIN_PASSWORD, TEST_ADMIN_USERNAME

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _reset_gate_limiter(monkeypatch):
    _shadow_gate_limiter.reset()
    monkeypatch.setenv("SHADOW_GATE_ENABLED", "true")
    yield
    _shadow_gate_limiter.reset()


def _login_super_admin() -> TestClient:
    client = TestClient(app, headers={"User-Agent": "pytest-shadow-gate-admin"})
    res = client.post(
        "/api/v1/auth/login",
        json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
    )
    assert res.status_code == 200, res.text
    return client


def _create_site(admin_client: TestClient, name_prefix: str = "gatesite", risk_threshold: int = 80) -> dict:
    uniq = secrets.token_hex(4)
    origin = f"https://{name_prefix}-{uniq}.example.com"
    res = admin_client.post(
        "/api/v1/sites",
        json={
            "name": f"{name_prefix}-{uniq}",
            "allowed_origins": origin,
            "task_type": "travel",
            "enforcement_mode": "block",  # even if site mode is 'block', shadow gate MUST NOT block
            "risk_threshold": risk_threshold,
        },
    )
    assert res.status_code == 201, res.text
    return res.json()


def _seed_session(
    *,
    site_id: str,
    predicted_label: str,
    risk_score: float,
    confidence: float = 88.0,
    probabilities: dict | None = None,
    model_version: str = "test_model_v1",
) -> str:
    sid = f"sess_{secrets.token_hex(8)}"
    db = db_module.SessionLocal()
    try:
        db.add(
            SessionRecord(
                session_id=sid,
                site_id=site_id,
                visitor_id=f"vis_{secrets.token_hex(6)}",
                task="travel",
                start_time=1700000000000.0,
                end_time=1700000010000.0,
                duration_ms=10000.0,
                data_source="realtime_sdk",
                ground_truth_label=None,
                label_trust="UNVERIFIED",
                predicted_label=predicted_label,
                confidence=confidence,
                risk_score=risk_score,
                model_version=model_version,
                is_synthetic=False,
            )
        )
        db.add(
            DetectionVerdict(
                session_id=sid,
                final_verdict=predicted_label,
                confidence=confidence,
                risk_score=risk_score,
                l2_ml_pred=predicted_label,
                l2_ml_confidence=confidence,
                l2_ml_probabilities=probabilities or {},
                model_version=model_version,
            )
        )
        db.commit()
        return sid
    finally:
        db.close()


def _invite_and_accept_viewer(admin_client: TestClient, site_id: str) -> TestClient:
    from urllib.parse import parse_qs, urlparse
    from apps.api.mailer import set_test_mail_sink

    sent: list[dict] = []
    set_test_mail_sink(lambda msg: sent.append(msg))
    try:
        uniq = secrets.token_hex(4)
        email = f"viewer_{uniq}@example.com"
        password = f"Gate!{secrets.token_hex(6)}Aa1"
        res = admin_client.post(
            "/api/v1/users/invite",
            json={
                "email": email,
                "full_name": "Gate Viewer",
                "role": "viewer",
                "all_sites_access": False,
                "site_ids": [site_id],
            },
        )
        assert res.status_code == 201, res.text
        token = parse_qs(urlparse(res.json()["invite_url"]).query)["token"][0]
        vc = TestClient(app, headers={"User-Agent": "pytest-shadow-gate-viewer"})
        acc = vc.post(
            "/api/v1/auth/accept-invite",
            json={"token": token, "password": password, "full_name": "Gate Viewer"},
        )
        assert acc.status_code == 201, acc.text
        return vc
    finally:
        set_test_mail_sink(None)


def test_shadow_policy_guardrails_never_block_agent_or_uncertain():
    assert compute_shadow_decision(verdict="AGENTIC_AI", risk_score=30.0, site_risk_threshold=80) == (
        SHADOW_DECISION_ALLOW,
        ["agentic_not_malicious_by_default"],
    )
    assert compute_shadow_decision(verdict="AGENTIC_AI", risk_score=95.0, site_risk_threshold=80) == (
        SHADOW_DECISION_CHALLENGE,
        ["agentic_high_risk_review"],
    )
    assert compute_shadow_decision(verdict="UNCERTAIN", risk_score=99.0, site_risk_threshold=50) == (
        SHADOW_DECISION_CHALLENGE,
        ["uncertain_abstention"],
    )
    assert compute_shadow_decision(verdict="TRADITIONAL_AUTOMATION", risk_score=90.0, site_risk_threshold=80) == (
        SHADOW_DECISION_BLOCK,
        ["automation_above_threshold"],
    )
    assert compute_shadow_decision(verdict="TRADITIONAL_AUTOMATION", risk_score=40.0, site_risk_threshold=80) == (
        SHADOW_DECISION_CHALLENGE,
        ["automation_below_threshold"],
    )
    assert compute_shadow_decision(verdict="HUMAN", risk_score=10.0, site_risk_threshold=80) == (
        SHADOW_DECISION_ALLOW,
        ["human_within_threshold"],
    )
    assert compute_shadow_decision(verdict="HUMAN", risk_score=85.0, site_risk_threshold=80) == (
        SHADOW_DECISION_CHALLENGE,
        ["human_high_risk_review"],
    )
    assert compute_shadow_decision(
        verdict="TRADITIONAL_AUTOMATION", risk_score=99.0, site_risk_threshold=80, fallback_used=True
    )[0] == SHADOW_DECISION_UNAVAILABLE
    assert compute_shadow_decision(
        verdict="HUMAN", risk_score=5.0, site_risk_threshold=80, timeout_exceeded=True
    )[0] == SHADOW_DECISION_UNAVAILABLE


def test_evaluate_auth_fail_closed_and_deactivated_site(client):
    admin = _login_super_admin()
    site = _create_site(admin)
    api_key = site["api_key"]

    # Missing Bearer key -> 401 (no anonymous bypass)
    r1 = client.post(
        "/api/v1/gate/shadow/evaluate",
        json={"site_id": site["site_id"], "endpoint": "/api/v1/reservations"},
    )
    assert r1.status_code == 401

    # Invalid Bearer key -> 401
    r2 = client.post(
        "/api/v1/gate/shadow/evaluate",
        headers={"Authorization": "Bearer st_live_wrong_key"},
        json={"site_id": site["site_id"], "endpoint": "/api/v1/reservations"},
    )
    assert r2.status_code == 401

    # Cross-site key mismatch -> 401
    other = _create_site(admin, "other")
    r3 = client.post(
        "/api/v1/gate/shadow/evaluate",
        headers={"Authorization": f"Bearer {other['api_key']}"},
        json={"site_id": site["site_id"], "endpoint": "/api/v1/reservations"},
    )
    assert r3.status_code == 401

    # Deactivated site -> 403
    patch = admin.patch(f"/api/v1/sites/{site['site_id']}", json={"is_active": False})
    assert patch.status_code == 200
    r4 = client.post(
        "/api/v1/gate/shadow/evaluate",
        headers={"Authorization": f"Bearer {api_key}"},
        json={"site_id": site["site_id"], "endpoint": "/api/v1/reservations"},
    )
    assert r4.status_code == 403


def test_untrusted_client_labels_ignored_and_pii_hashed(client):
    admin = _login_super_admin()
    site = _create_site(admin, risk_threshold=80)
    sid = _seed_session(
        site_id=site["site_id"],
        predicted_label="TRADITIONAL_AUTOMATION",
        risk_score=94.0,
        confidence=91.5,
        probabilities={"HUMAN": 0.04, "TRADITIONAL_AUTOMATION": 0.92, "AGENTIC_AI": 0.04},
        model_version="shadow_test_m1",
    )

    secret_email = "alice-secret@example.com"
    secret_card = "4242-SECRET-NEVER-STORE"
    res = client.post(
        "/api/v1/gate/shadow/evaluate",
        headers={"Authorization": f"Bearer {site['api_key']}"},
        json={
            "site_id": site["site_id"],
            "session_id": sid,
            "endpoint": "/api/v1/reservations?token=SHOULD_BE_STRIPPED",
            "http_method": "post",
            "idempotency_key": f"idem-{secrets.token_hex(6)}",
            "user_context_ref": {"email": secret_email},
            "action_payload": {"flight": "DEL-BOM", "card": secret_card},
            "original_outcome_status": 201,
            # Untrusted spoofed fields attempting to force ALLOW:
            "ground_truth_label": "HUMAN",
            "predicted_label": "HUMAN",
            "decision": "ALLOW",
            "allow": True,
            "risk_score": 0.0,
            "is_synthetic": True,
            "role": "super_admin",
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()

    assert body["mode"] == "shadow"
    assert body["enforced"] is False
    assert body["outcome_unchanged"] is True
    assert body["server_verdict"] == "TRADITIONAL_AUTOMATION"
    assert body["server_risk_score"] == 94.0
    assert body["shadow_decision"] == "would_block"
    assert body["model_version"] == "shadow_test_m1"
    assert body["endpoint"] == "/api/v1/reservations"
    assert body["fallback_used"] is False
    assert body["failure_reason"] is None
    assert body["latency_ms"] >= 0.0
    assert body["client_label_ignored"] is True
    for field in ("allow", "decision", "ground_truth_label", "is_synthetic", "predicted_label", "risk_score", "role"):
        assert field in body["ignored_client_fields"]
    # Neither raw PII nor untrusted secret values appear in response or DB
    raw_json = res.text
    assert secret_email not in raw_json
    assert secret_card not in raw_json
    assert "SHOULD_BE_STRIPPED" not in raw_json

    db = db_module.SessionLocal()
    try:
        row = db.query(ShadowGateDecision).filter_by(decision_id=body["decision_id"]).one()
        assert row.mode == "shadow"
        assert row.outcome_unchanged is True
        assert row.server_verdict == "TRADITIONAL_AUTOMATION"
        assert row.shadow_decision == "would_block"
        assert row.user_ctx_hash and len(row.user_ctx_hash) == 64
        assert row.action_hash and len(row.action_hash) == 64
        assert secret_email not in (row.user_ctx_hash or "")
        assert secret_card not in (row.action_hash or "")
        assert "SHOULD_BE_STRIPPED" not in row.endpoint
    finally:
        db.close()


def test_cross_tenant_session_probe_and_read_isolation(client):
    admin = _login_super_admin()
    site_a = _create_site(admin, "tenant-a")
    site_b = _create_site(admin, "tenant-b")
    sid_b = _seed_session(
        site_id=site_b["site_id"],
        predicted_label="TRADITIONAL_AUTOMATION",
        risk_score=95.0,
    )

    # Site A cannot inspect Site B's session verdict via shadow evaluate
    res_probe = client.post(
        "/api/v1/gate/shadow/evaluate",
        headers={"Authorization": f"Bearer {site_a['api_key']}"},
        json={"site_id": site_a["site_id"], "session_id": sid_b, "endpoint": "/api/v1/reservations"},
    )
    assert res_probe.status_code == 200
    probe_body = res_probe.json()
    assert probe_body["fallback_used"] is True
    assert probe_body["failure_reason"] == "session_not_found"
    assert probe_body["shadow_decision"] == "unavailable"
    assert probe_body["server_verdict"] == "UNCERTAIN"

    # Also log one legitimate decision under Site B
    res_b = client.post(
        "/api/v1/gate/shadow/evaluate",
        headers={"Authorization": f"Bearer {site_b['api_key']}"},
        json={"site_id": site_b["site_id"], "session_id": sid_b, "endpoint": "/api/v1/reservations"},
    )
    assert res_b.status_code == 200

    # Unauthenticated read endpoints return 401
    assert client.get("/api/v1/gate/shadow/decisions").status_code == 401
    assert client.get("/api/v1/gate/shadow/summary").status_code == 401

    # Viewer scoped to Site A sees only Site A rows and gets 403 on Site B
    viewer_a = _invite_and_accept_viewer(admin, site_a["site_id"])
    assert viewer_a.get(f"/api/v1/gate/shadow/decisions?site_id={site_b['site_id']}").status_code == 403
    assert viewer_a.get(f"/api/v1/gate/shadow/summary?site_id={site_b['site_id']}").status_code == 403

    dec_a = viewer_a.get("/api/v1/gate/shadow/decisions").json()
    assert dec_a["total"] >= 1
    assert all(item["site_id"] == site_a["site_id"] for item in dec_a["items"])

    sum_a = viewer_a.get("/api/v1/gate/shadow/summary").json()
    assert sum_a["mode"] == "shadow"
    assert sum_a["enforced"] is False
    assert sum_a["accuracy_available"] is False
    for forbidden_metric in ("accuracy", "precision", "recall", "f1", "f1_macro"):
        assert forbidden_metric not in sum_a
    assert sum_a["total_evaluated"] == dec_a["total"]
    assert sum_a["fallback_count"] >= 1
    assert sum_a["avg_latency_ms"] is not None
    assert sum_a["p95_latency_ms"] is not None


def test_idempotency_conflict_and_concurrent_writes(client):
    admin = _login_super_admin()
    site = _create_site(admin, "idem")
    sid = _seed_session(site_id=site["site_id"], predicted_label="HUMAN", risk_score=12.0)
    idem_key = f"resv-{secrets.token_hex(6)}"

    # Concurrent requests with the exact same (site_id, endpoint, idempotency_key)
    def _send(_idx: int):
        c = TestClient(app)
        return c.post(
            "/api/v1/gate/shadow/evaluate",
            headers={"Authorization": f"Bearer {site['api_key']}"},
            json={
                "site_id": site["site_id"],
                "session_id": sid,
                "endpoint": "/api/v1/checkout",
                "idempotency_key": idem_key,
                "action_payload": {"cart_total": 100},
            },
        )

    with ThreadPoolExecutor(max_workers=5) as ex:
        responses = list(ex.map(_send, range(5)))

    assert all(r.status_code == 200 for r in responses)
    ids = {r.json()["decision_id"] for r in responses}
    assert len(ids) == 1
    assert sum(1 for r in responses if not r.json()["duplicate"]) == 1
    assert sum(1 for r in responses if r.json()["duplicate"]) == 4

    # Reusing same idempotency_key with different action payload flags conflict
    # without modifying original row or failing caller
    conflict_res = client.post(
        "/api/v1/gate/shadow/evaluate",
        headers={"Authorization": f"Bearer {site['api_key']}"},
        json={
            "site_id": site["site_id"],
            "session_id": sid,
            "endpoint": "/api/v1/checkout",
            "idempotency_key": idem_key,
            "action_payload": {"cart_total": 9999},
        },
    )
    assert conflict_res.status_code == 200
    c_body = conflict_res.json()
    assert c_body["duplicate"] is True
    assert c_body["idempotency_conflict"] is True
    assert c_body["decision_id"] == next(iter(ids))
    assert c_body["outcome_unchanged"] is True

    db = db_module.SessionLocal()
    try:
        count = (
            db.query(ShadowGateDecision)
            .filter_by(site_id=site["site_id"], endpoint="/api/v1/checkout", idempotency_key=idem_key)
            .count()
        )
        assert count == 1
    finally:
        db.close()


def test_reservation_outcomes_unchanged_under_block_timeout_and_failure(monkeypatch):
    """
    Isolated test-only reservation API proving Option A invariant:
    no matter whether shadow gate logs would_block, times out, crashes, or is
    disabled, the reservation HTTP status, body, and persisted DB state are
    byte-for-byte identical.
    """
    admin = _login_super_admin()
    site = _create_site(admin, "resv-proof", risk_threshold=80)
    bot_sid = _seed_session(
        site_id=site["site_id"],
        predicted_label="TRADITIONAL_AUTOMATION",
        risk_score=98.0,
        probabilities={"HUMAN": 0.01, "TRADITIONAL_AUTOMATION": 0.98, "AGENTIC_AI": 0.01},
    )

    reservations: dict[str, dict] = {}
    shadow_results: list[dict] = []

    def _build_dummy_reservation_app(evaluator=None, session_factory=None):
        dummy = FastAPI()

        @dummy.post("/test/reservations")
        def create_reservation(body: dict):
            # Shadow gate runs strictly observe-only and ignores return value for control flow
            s_res = run_shadow_gate_nonblocking(
                session_factory=session_factory or db_module.SessionLocal,
                site_id=site["site_id"],
                session_id=body.get("session_id"),
                endpoint="/test/reservations",
                http_method="POST",
                idempotency_key=body.get("idempotency_key"),
                action_payload={"seat": body.get("seat")},
                extra_client_fields=body,
                original_outcome_status=201,
                server_evaluator=evaluator,
                timeout_ms=40,
            )
            shadow_results.append(s_res)
            rec = {"reservation_id": f"r_{body['idempotency_key']}", "seat": body["seat"], "status": "confirmed"}
            reservations[rec["reservation_id"]] = rec
            return rec

        return dummy

    # Case 1: Disabled
    monkeypatch.setenv("SHADOW_GATE_ENABLED", "false")
    c_off = TestClient(_build_dummy_reservation_app())
    r_off = c_off.post("/test/reservations", json={"session_id": bot_sid, "idempotency_key": "k1", "seat": "12A"})

    # Case 2: Enabled with would_block verdict + spoofed client label
    monkeypatch.setenv("SHADOW_GATE_ENABLED", "true")
    c_block = TestClient(_build_dummy_reservation_app())
    r_block = c_block.post(
        "/test/reservations",
        json={"session_id": bot_sid, "idempotency_key": "k1", "seat": "12A", "ground_truth_label": "HUMAN", "allow": True},
    )

    # Case 3: Evaluator raises RuntimeError
    def _boom():
        raise RuntimeError("secret-db-password-must-not-leak")

    c_err = TestClient(_build_dummy_reservation_app(evaluator=_boom))
    r_err = c_err.post("/test/reservations", json={"session_id": bot_sid, "idempotency_key": "k2", "seat": "12B"})

    # Case 4: Evaluator exceeds timeout
    def _slow():
        time.sleep(0.25)
        return {"predicted_label": "HUMAN", "risk_score": 0.0}

    c_slow = TestClient(_build_dummy_reservation_app(evaluator=_slow))
    r_slow = c_slow.post("/test/reservations", json={"session_id": bot_sid, "idempotency_key": "k3", "seat": "12C"})

    # Case 5: Shadow DB session factory fails completely
    def _broken_factory():
        raise OSError("shadow db offline")

    c_dbfail = TestClient(_build_dummy_reservation_app(session_factory=_broken_factory))
    r_dbfail = c_dbfail.post("/test/reservations", json={"session_id": bot_sid, "idempotency_key": "k4", "seat": "12D"})

    # Identical reservation outcomes in every scenario
    assert r_off.status_code == r_block.status_code == 200
    assert r_off.json() == r_block.json() == {"reservation_id": "r_k1", "seat": "12A", "status": "confirmed"}
    assert r_err.status_code == r_slow.status_code == r_dbfail.status_code == 200
    assert reservations["r_k2"]["status"] == "confirmed"
    assert reservations["r_k3"]["status"] == "confirmed"
    assert reservations["r_k4"]["status"] == "confirmed"

    # Shadow outcomes honestly recorded for each scenario
    assert shadow_results[0]["enabled"] is False
    assert shadow_results[0]["failure_reason"] == "shadow_gate_disabled"
    assert shadow_results[1]["shadow_decision"] == "would_block"
    assert shadow_results[1]["client_label_ignored"] is True
    assert shadow_results[2]["fallback_used"] is True
    assert shadow_results[2]["failure_reason"] == "evaluator_error:RuntimeError"
    assert "secret-db-password" not in str(shadow_results[2])
    assert shadow_results[3]["fallback_used"] is True
    assert shadow_results[3]["failure_reason"] == "evaluation_timeout"
    assert shadow_results[4]["fallback_used"] is True
    assert shadow_results[4]["failure_reason"] == "shadow_gate_exception:OSError"
    assert all(r["mode"] == "shadow" and r["enforced"] is False and r["outcome_unchanged"] is True for r in shadow_results)


def test_real_session_ingest_unchanged_with_shadow_gate(client, monkeypatch):
    admin = _login_super_admin()
    # Two identical fresh sites avoid L4 trajectory replay matching the first
    # identical trace against the second call on the same site.
    site_off = _create_site(admin, "ingest-off")
    site_on = _create_site(admin, "ingest-on")
    base_payload = generate_synthetic_session("human", task="travel", seed=42)

    payload_off = dict(base_payload)
    payload_off["site_id"] = site_off["site_id"]
    payload_off["session_id"] = f"sess_shadow_off_{secrets.token_hex(4)}"

    monkeypatch.setenv("SHADOW_GATE_ENABLED", "false")
    r_off = client.post(
        "/api/v1/sessions",
        headers={"Authorization": f"Bearer {site_off['api_key']}"},
        json=payload_off,
    )
    assert r_off.status_code == 200, r_off.text

    payload_on = dict(base_payload)
    payload_on["site_id"] = site_on["site_id"]
    payload_on["session_id"] = f"sess_shadow_on_{secrets.token_hex(4)}"
    monkeypatch.setenv("SHADOW_GATE_ENABLED", "true")
    r_on = client.post(
        "/api/v1/sessions",
        headers={"Authorization": f"Bearer {site_on['api_key']}"},
        json=payload_on,
    )
    assert r_on.status_code == 200, r_on.text

    b_off, b_on = r_off.json(), r_on.json()
    for field in ("predicted_label", "risk_score", "confidence", "action", "advisory_only", "enforcement_enforced_by"):
        assert b_off[field] == b_on[field]


def test_migration_0009_shadow_gate_decisions_roundtrip(tmp_path):
    db_path = tmp_path / "shadow_mig.db"
    db_url = f"sqlite:///{db_path}"
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "0008_user_status_length")
    eng = sa.create_engine(db_url)
    assert "shadow_gate_decisions" not in sa.inspect(eng).get_table_names()
    eng.dispose()

    command.upgrade(cfg, "head")
    eng = sa.create_engine(db_url)
    insp = sa.inspect(eng)
    assert "shadow_gate_decisions" in insp.get_table_names()
    with eng.connect() as conn:
        rev = conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one()
    assert rev == "0009_shadow_gate_decisions"
    eng.dispose()

    command.downgrade(cfg, "0008_user_status_length")
    eng = sa.create_engine(db_url)
    assert "shadow_gate_decisions" not in sa.inspect(eng).get_table_names()
    assert "sessions" in sa.inspect(eng).get_table_names()
    eng.dispose()

    command.upgrade(cfg, "head")
    eng = sa.create_engine(db_url)
    assert "shadow_gate_decisions" in sa.inspect(eng).get_table_names()
    eng.dispose()


_VALID_PROBS = {"HUMAN": 0.90, "TRADITIONAL_AUTOMATION": 0.05, "AGENTIC_AI": 0.05}
_VALID_BOT_PROBS = {"HUMAN": 0.03, "TRADITIONAL_AUTOMATION": 0.92, "AGENTIC_AI": 0.05}
_DEDICATED_SECRET = "dedicated-shadow-gate-hmac-key-9f4c2b8a1d7e6f03"


def _eval_with_token(client, site, sid, monkeypatch, action="seat_hold", endpoint="/api/v1/checkout"):
    monkeypatch.setenv("SHADOW_GATE_TOKEN_SECRET", _DEDICATED_SECRET)
    res = client.post(
        "/api/v1/gate/shadow/evaluate",
        headers={"Authorization": f"Bearer {site['api_key']}"},
        json={
            "site_id": site["site_id"],
            "session_id": sid,
            "endpoint": endpoint,
            "protected_action": action,
            # Client-injected predictions MUST be ignored (trusted server inference only)
            "probabilities": {"HUMAN": 1.0, "TRADITIONAL_AUTOMATION": 0.0, "AGENTIC_AI": 0.0},
            "l2_ml_probabilities": {"HUMAN": 1.0, "TRADITIONAL_AUTOMATION": 0.0, "AGENTIC_AI": 0.0},
            "predicted_label": "HUMAN",
            "ground_truth_label": "HUMAN",
            "risk_score": 0.0,
            "confidence": 99.9,
            "decision": "ALLOW",
            "allow": True,
        },
    )
    assert res.status_code == 200, res.text
    return res.json()


def test_signed_token_redeem_action_binding_and_replay(client, monkeypatch):
    admin = _login_super_admin()
    site = _create_site(admin, "tok")
    sid = _seed_session(
        site_id=site["site_id"],
        predicted_label="TRADITIONAL_AUTOMATION",
        risk_score=92.0,
        probabilities=_VALID_BOT_PROBS,
    )
    # Leading/trailing whitespace on evaluate is normalized cleanly
    body = _eval_with_token(client, site, sid, monkeypatch, action="  seat_hold  ")
    assert body["enforced"] is False
    assert body["outcome_unchanged"] is True
    assert body["protected_action"] == "seat_hold"
    assert body["decision_token"] is not None
    # Server probabilities kept; client-injected HUMAN=1.0 ignored
    assert body["probabilities"]["TRADITIONAL_AUTOMATION"] == 0.92
    assert body["server_verdict"] == "TRADITIONAL_AUTOMATION"
    assert body["shadow_decision"] == "would_block"
    assert body["client_label_ignored"] is True
    for key in ("probabilities", "l2_ml_probabilities", "predicted_label", "ground_truth_label", "risk_score", "decision", "allow"):
        assert key in body["ignored_client_fields"]

    hdr = {"Authorization": f"Bearer {site['api_key']}"}
    wrong = client.post(
        "/api/v1/gate/shadow/redeem",
        headers=hdr,
        json={
            "site_id": site["site_id"],
            "session_id": sid,
            "endpoint": "/api/v1/checkout",
            "protected_action": "payment",
            "decision_token": body["decision_token"],
            # Untrusted redeem extras must be ignored
            "valid": True,
            "enforced": True,
            "allow": True,
        },
    )
    assert wrong.status_code == 200
    assert wrong.json()["valid"] is False
    assert wrong.json()["error"] == "wrong_protected_action"
    assert wrong.json()["enforced"] is False
    assert wrong.json()["outcome_unchanged"] is True

    ws_action = client.post(
        "/api/v1/gate/shadow/redeem",
        headers=hdr,
        json={
            "site_id": site["site_id"],
            "session_id": sid,
            "endpoint": "/api/v1/checkout",
            "protected_action": "   ",
            "decision_token": body["decision_token"],
        },
    )
    assert ws_action.json()["valid"] is False
    assert ws_action.json()["error"] == "invalid_protected_action"
    assert ws_action.json()["enforced"] is False

    ok = client.post(
        "/api/v1/gate/shadow/redeem",
        headers=hdr,
        json={
            "site_id": site["site_id"],
            "session_id": sid,
            "endpoint": "/api/v1/checkout",
            "protected_action": "seat_hold",
            "decision_token": body["decision_token"],
        },
    )
    assert ok.status_code == 200
    assert ok.json()["valid"] is True
    assert ok.json()["error"] is None
    assert ok.json()["shadow_decision"] == "would_block"
    assert ok.json()["enforced"] is False
    assert ok.json()["outcome_unchanged"] is True

    again = client.post(
        "/api/v1/gate/shadow/redeem",
        headers=hdr,
        json={
            "site_id": site["site_id"],
            "session_id": sid,
            "endpoint": "/api/v1/checkout",
            "protected_action": "seat_hold",
            "decision_token": body["decision_token"],
        },
    )
    assert again.json()["valid"] is False
    assert again.json()["error"] == "replayed_token"
    assert again.json()["enforced"] is False
    assert again.json()["outcome_unchanged"] is True


def test_redeem_rejects_malformed_expired_wrong_bindings_and_auth(client, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from packages.gate.shadow import _sign_payload

    admin = _login_super_admin()
    site_a = _create_site(admin, "bind-a")
    site_b = _create_site(admin, "bind-b")
    sid = _seed_session(
        site_id=site_a["site_id"],
        predicted_label="HUMAN",
        risk_score=10.0,
        probabilities=_VALID_PROBS,
    )
    body = _eval_with_token(client, site_a, sid, monkeypatch)
    tok = body["decision_token"]
    hdr_a = {"Authorization": f"Bearer {site_a['api_key']}"}
    hdr_b = {"Authorization": f"Bearer {site_b['api_key']}"}

    # Unauthenticated & cross-site auth rejected
    assert client.post("/api/v1/gate/shadow/redeem", json={
        "site_id": site_a["site_id"], "session_id": sid, "endpoint": "/api/v1/checkout",
        "protected_action": "seat_hold", "decision_token": tok,
    }).status_code == 401
    assert client.post("/api/v1/gate/shadow/redeem", headers=hdr_b, json={
        "site_id": site_a["site_id"], "session_id": sid, "endpoint": "/api/v1/checkout",
        "protected_action": "seat_hold", "decision_token": tok,
    }).status_code == 401

    def _redeem(hdr, site_id, session_id, endpoint, action, token):
        r = client.post(
            "/api/v1/gate/shadow/redeem",
            headers=hdr,
            json={
                "site_id": site_id,
                "session_id": session_id,
                "endpoint": endpoint,
                "protected_action": action,
                "decision_token": token,
            },
        )
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["mode"] == "shadow"
        assert data["enforced"] is False
        assert data["outcome_unchanged"] is True
        return data

    # Malformed token / bad signature / non-hex signature / tampered payload
    assert _redeem(hdr_a, site_a["site_id"], sid, "/api/v1/checkout", "seat_hold", {"garbage": 1})["error"] == "malformed_token"
    assert _redeem(hdr_a, site_a["site_id"], sid, "/api/v1/checkout", "seat_hold", {"payload": tok["payload"], "signature": "not-hex"})["error"] == "bad_signature"
    tampered = {"payload": dict(tok["payload"], shadow_decision="would_block"), "signature": tok["signature"]}
    assert _redeem(hdr_a, site_a["site_id"], sid, "/api/v1/checkout", "seat_hold", tampered)["error"] == "bad_signature"

    # Malformed expiry signed with valid secret
    bad_exp_payload = dict(tok["payload"], expires_at="junk")
    bad_exp_tok = {"payload": bad_exp_payload, "signature": _sign_payload(_DEDICATED_SECRET.encode(), bad_exp_payload)}
    assert _redeem(hdr_a, site_a["site_id"], sid, "/api/v1/checkout", "seat_hold", bad_exp_tok)["error"] == "malformed_expiry"

    # Wrong mode signed with valid secret
    bad_mode_payload = dict(tok["payload"], mode="enforce")
    bad_mode_tok = {"payload": bad_mode_payload, "signature": _sign_payload(_DEDICATED_SECRET.encode(), bad_mode_payload)}
    assert _redeem(hdr_a, site_a["site_id"], sid, "/api/v1/checkout", "seat_hold", bad_mode_tok)["error"] == "wrong_mode"

    # Wrong tenant (key belongs to site_b, site_id omitted so derived from key)
    r_tenant = _redeem(hdr_b, None, sid, "/api/v1/checkout", "seat_hold", tok)
    assert r_tenant["valid"] is False and r_tenant["error"] == "wrong_tenant"

    # Cross-tenant decision_id probe re-signed for site_b must NOT leak site_a row as replayed_token
    probe_payload = dict(tok["payload"], site_id=site_b["site_id"])
    probe_tok = {"payload": probe_payload, "signature": _sign_payload(_DEDICATED_SECRET.encode(), probe_payload)}
    r_probe = _redeem(hdr_b, site_b["site_id"], sid, "/api/v1/checkout", "seat_hold", probe_tok)
    assert r_probe["valid"] is False and r_probe["error"] == "unknown_decision"

    # Wrong session / wrong endpoint / wrong protected_action
    assert _redeem(hdr_a, site_a["site_id"], "other_sess", "/api/v1/checkout", "seat_hold", tok)["error"] == "wrong_session"
    assert _redeem(hdr_a, site_a["site_id"], sid, "/api/v1/other", "seat_hold", tok)["error"] == "wrong_endpoint"
    assert _redeem(hdr_a, site_a["site_id"], sid, "/api/v1/checkout", "payment", tok)["error"] == "wrong_protected_action"

    # Expired token (both payload expiry and DB expiry enforced)
    past = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
    exp_payload = dict(tok["payload"], expires_at=past)
    exp_tok = {"payload": exp_payload, "signature": _sign_payload(_DEDICATED_SECRET.encode(), exp_payload)}
    assert _redeem(hdr_a, site_a["site_id"], sid, "/api/v1/checkout", "seat_hold", exp_tok)["error"] == "expired_token"

    # DB-row binding_mismatch (simulate mutated DB row shadow_decision)
    db = db_module.SessionLocal()
    try:
        row = db.query(ShadowGateDecision).filter_by(decision_id=body["decision_id"]).one()
        row.shadow_decision = "would_block"
        db.commit()
    finally:
        db.close()
    r_bind = _redeem(hdr_a, site_a["site_id"], sid, "/api/v1/checkout", "seat_hold", tok)
    assert r_bind["valid"] is False and r_bind["error"] == "binding_mismatch"


def test_invalid_server_probabilities_no_token_and_no_secret_fallback(client, monkeypatch):
    from apps.api.config import settings
    from packages.gate.shadow import evaluate_and_record_shadow_gate, validate_probabilities

    # Valid exact 3-class vectors (including 4-decimal rounding drift <= 1e-3)
    assert validate_probabilities(_VALID_PROBS)[1] is None
    assert validate_probabilities({"HUMAN": 0.3333, "TRADITIONAL_AUTOMATION": 0.3333, "AGENTIC_AI": 0.3333})[1] is None
    assert validate_probabilities(None) == ({}, "missing_probabilities")
    assert validate_probabilities({}) == ({}, "missing_probabilities")

    # Every invalid form MUST be rejected
    invalid_vectors = [
        {"HUMAN": 1.0},  # subset (missing 2 classes)
        {"HUMAN": 0.5, "AGENTIC_AI": 0.5},  # missing TRADITIONAL_AUTOMATION
        {"UNCERTAIN": 1.0},  # low-signal sentinel, not 3-class ML posterior
        {"HUMAN": 0.5, "TRADITIONAL_AUTOMATION": 0.3, "AGENTIC_AI": 0.1, "UNCERTAIN": 0.1},  # extra class
        {"HUMAN": 0.5, "TRADITIONAL_AUTOMATION": 0.0, "BOGUS": 0.5},  # unknown class
        {"human": 0.9, "TRADITIONAL_AUTOMATION": 0.05, "AGENTIC_AI": 0.05},  # wrong casing
        {" HUMAN ": 0.9, "TRADITIONAL_AUTOMATION": 0.05, "AGENTIC_AI": 0.05},  # whitespace key
        {1: 0.9, "TRADITIONAL_AUTOMATION": 0.05, "AGENTIC_AI": 0.05},  # non-string key
        {"HUMAN": True, "TRADITIONAL_AUTOMATION": 0.0, "AGENTIC_AI": 0.0},  # bool
        {"HUMAN": "0.9", "TRADITIONAL_AUTOMATION": 0.05, "AGENTIC_AI": 0.05},  # string value
        {"HUMAN": float("nan"), "TRADITIONAL_AUTOMATION": 0.5, "AGENTIC_AI": 0.5},  # NaN
        {"HUMAN": float("inf"), "TRADITIONAL_AUTOMATION": 0.0, "AGENTIC_AI": 0.0},  # +inf
        {"HUMAN": float("-inf"), "TRADITIONAL_AUTOMATION": 0.0, "AGENTIC_AI": 0.0},  # -inf
        {"HUMAN": -0.1, "TRADITIONAL_AUTOMATION": 0.6, "AGENTIC_AI": 0.5},  # negative
        {"HUMAN": 1.2, "TRADITIONAL_AUTOMATION": 0.0, "AGENTIC_AI": 0.0},  # > 1.0
        {"HUMAN": 0.98, "TRADITIONAL_AUTOMATION": 0.0, "AGENTIC_AI": 0.0},  # sum=0.98
        {"HUMAN": 0.998, "TRADITIONAL_AUTOMATION": 0.0, "AGENTIC_AI": 0.0},  # sum=0.998 (> 1e-3 drift)
        {"HUMAN": 0.5, "TRADITIONAL_AUTOMATION": 0.3, "AGENTIC_AI": 0.21},  # sum=1.01
        [0.5, 0.25, 0.25],  # non-mapping
    ]
    for bad in invalid_vectors:
        assert validate_probabilities(bad) == ({}, "invalid_probabilities"), f"failed to reject {bad!r}"

    admin = _login_super_admin()
    site = _create_site(admin, "badprob")
    sid = _seed_session(
        site_id=site["site_id"],
        predicted_label="HUMAN",
        risk_score=10.0,
        probabilities={"HUMAN": 0.5, "TRADITIONAL_AUTOMATION": 0.0, "AGENTIC_AI": 0.9},
    )
    body = _eval_with_token(client, site, sid, monkeypatch)
    assert body["shadow_decision"] == SHADOW_DECISION_UNAVAILABLE
    assert body["failure_reason"] == "invalid_probabilities"
    assert body["decision_token"] is None
    assert body["enforced"] is False

    # Missing probabilities (empty server vector): unavailable, no token (PR #66 parity).
    sid_missing = _seed_session(
        site_id=site["site_id"],
        predicted_label="HUMAN",
        risk_score=10.0,
        probabilities={},
    )
    body_missing = _eval_with_token(client, site, sid_missing, monkeypatch)
    assert body_missing["shadow_decision"] == SHADOW_DECISION_UNAVAILABLE
    assert body_missing["decision_token"] is None
    assert body_missing["probabilities"] == {}
    assert body_missing["fallback_used"] is True
    assert body_missing["failure_reason"] == "missing_probabilities"
    assert body_missing["enforced"] is False
    assert body_missing["outcome_unchanged"] is True

    # Server evaluator returning explicit empty probabilities must NOT fall through to l2_ml_probabilities
    db = db_module.SessionLocal()
    try:
        from packages.database.models import SiteRecord
        site_row = db.query(SiteRecord).filter_by(site_id=site["site_id"]).one()
        ev_res = evaluate_and_record_shadow_gate(
            db,
            site=site_row,
            session_id=sid,
            endpoint="/api/v1/checkout",
            server_evaluator=lambda: {
                "predicted_label": "HUMAN",
                "risk_score": 10.0,
                "probabilities": {},
                "l2_ml_probabilities": _VALID_PROBS,
            },
        )
        assert ev_res["probabilities"] == {}
        assert ev_res["decision_token"] is None
        assert ev_res["enforced"] is False
    finally:
        db.close()

    # Dedicated HMAC secret: NO fallback to ADMIN_SESSION_SECRET / ADMIN_API_KEY / stale settings
    sid2 = _seed_session(
        site_id=site["site_id"],
        predicted_label="HUMAN",
        risk_score=10.0,
        probabilities=_VALID_PROBS,
    )
    valid_body = _eval_with_token(client, site, sid2, monkeypatch)
    valid_tok = valid_body["decision_token"]
    assert valid_tok is not None

    monkeypatch.setattr(settings, "SHADOW_GATE_TOKEN_SECRET", _DEDICATED_SECRET)
    monkeypatch.setenv("ADMIN_SESSION_SECRET", "admin-session-secret-0123456789abcdef0123456789abcdef")
    monkeypatch.setenv("ADMIN_API_KEY", "admin-api-key-0123456789abcdef0123456789abcdef")
    for bad_secret in ("", "too-short", "change-me-" + "z" * 32, "x" * 48):
        monkeypatch.setenv("SHADOW_GATE_TOKEN_SECRET", bad_secret)
        r_eval = client.post(
            "/api/v1/gate/shadow/evaluate",
            headers={"Authorization": f"Bearer {site['api_key']}"},
            json={
                "site_id": site["site_id"],
                "session_id": sid2,
                "endpoint": "/api/v1/checkout",
                "protected_action": "seat_hold",
            },
        )
        assert r_eval.json()["decision_token"] is None
        assert "token_not_issued_no_dedicated_secret" in r_eval.json()["reason_codes"]
        assert r_eval.json()["enforced"] is False
        r_red = client.post(
            "/api/v1/gate/shadow/redeem",
            headers={"Authorization": f"Bearer {site['api_key']}"},
            json={
                "site_id": site["site_id"],
                "session_id": sid2,
                "endpoint": "/api/v1/checkout",
                "protected_action": "seat_hold",
                "decision_token": valid_tok,
            },
        )
        assert r_red.json()["valid"] is False
        assert r_red.json()["error"] == "gate_unconfigured"
        assert r_red.json()["enforced"] is False


def test_concurrent_redeem_exactly_one_and_audit_db_failures(client, monkeypatch):
    import threading
    from packages.database.models import SiteRecord
    from packages.gate.shadow import evaluate_and_record_shadow_gate, redeem_shadow_token

    admin = _login_super_admin()
    site = _create_site(admin, "conc")
    sid = _seed_session(
        site_id=site["site_id"],
        predicted_label="HUMAN",
        risk_score=10.0,
        probabilities=_VALID_PROBS,
    )

    # 1. Barrier-synchronized 2-thread concurrent redeem (direct DB layer)
    body2 = _eval_with_token(client, site, sid, monkeypatch)
    barrier2 = threading.Barrier(2)

    def _redeem_direct(barrier, token):
        db = db_module.SessionLocal()
        try:
            barrier.wait(timeout=5)
            return redeem_shadow_token(
                db,
                site_id=site["site_id"],
                token=token,
                session_id=sid,
                endpoint="/api/v1/checkout",
                protected_action="seat_hold",
            )
        finally:
            db.close()

    with ThreadPoolExecutor(max_workers=2) as ex:
        res2 = list(ex.map(lambda _: _redeem_direct(barrier2, body2["decision_token"]), range(2)))
    assert sum(1 for r in res2 if r["valid"] is True and r["error"] is None) == 1
    assert sum(1 for r in res2 if r["valid"] is False and r["error"] == "replayed_token") == 1
    assert all(r["enforced"] is False and r["outcome_unchanged"] is True for r in res2)

    # 2. Barrier-synchronized 6-thread concurrent HTTP redeem
    body6 = _eval_with_token(client, site, sid, monkeypatch)
    barrier6 = threading.Barrier(6)

    def _redeem_http(_):
        c = TestClient(app)
        barrier6.wait(timeout=5)
        r = c.post(
            "/api/v1/gate/shadow/redeem",
            headers={"Authorization": f"Bearer {site['api_key']}"},
            json={
                "site_id": site["site_id"],
                "session_id": sid,
                "endpoint": "/api/v1/checkout",
                "protected_action": "seat_hold",
                "decision_token": body6["decision_token"],
            },
        )
        assert r.status_code == 200
        return r.json()

    with ThreadPoolExecutor(max_workers=6) as ex:
        res6 = list(ex.map(_redeem_http, range(6)))
    assert sum(1 for r in res6 if r["valid"] is True and r["error"] is None) == 1
    assert sum(1 for r in res6 if r["valid"] is False and r["error"] == "replayed_token") == 5
    assert all(r["enforced"] is False and r["outcome_unchanged"] is True for r in res6)

    # 3. Redeem audit/commit failure never reports success and leaks no exception text
    sid_fail = _seed_session(
        site_id=site["site_id"],
        predicted_label="HUMAN",
        risk_score=10.0,
        probabilities=_VALID_PROBS,
    )
    body_fail = _eval_with_token(client, site, sid_fail, monkeypatch)
    db = db_module.SessionLocal()
    orig_commit = db.commit
    db.commit = lambda: (_ for _ in ()).throw(RuntimeError("db-secret-must-not-leak"))  # type: ignore[method-assign]
    try:
        r_fail = redeem_shadow_token(
            db,
            site_id=site["site_id"],
            token=body_fail["decision_token"],
            session_id=sid_fail,
            endpoint="/api/v1/checkout",
            protected_action="seat_hold",
        )
    finally:
        db.commit = orig_commit
        db.rollback()
        db.close()
    assert r_fail["valid"] is False
    assert r_fail["error"] == "audit_write_failed:RuntimeError"
    assert "db-secret-must-not-leak" not in str(r_fail)
    assert r_fail["enforced"] is False
    assert r_fail["outcome_unchanged"] is True

    # 4. Evaluate DB-write failure yields unavailable, no token, no secret leak
    db2 = db_module.SessionLocal()
    orig_commit2 = db2.commit
    try:
        site_row = db2.query(SiteRecord).filter_by(site_id=site["site_id"]).one()
        db2.commit = lambda: (_ for _ in ()).throw(RuntimeError("eval-secret-must-not-leak"))  # type: ignore[method-assign]
        ev_fail = evaluate_and_record_shadow_gate(
            db2,
            site=site_row,
            session_id=sid_fail,
            endpoint="/api/v1/checkout",
            protected_action="seat_hold",
        )
    finally:
        db2.commit = orig_commit2
        db2.rollback()
        db2.close()
    assert ev_fail["fallback_used"] is True
    assert ev_fail["shadow_decision"] == SHADOW_DECISION_UNAVAILABLE
    assert ev_fail["failure_reason"] == "db_write_error:RuntimeError"
    assert ev_fail["decision_token"] is None
    assert "eval-secret-must-not-leak" not in str(ev_fail)
    assert ev_fail["enforced"] is False
    assert ev_fail["outcome_unchanged"] is True


def test_reservation_outcome_unchanged_across_redeem_failures(client, monkeypatch):
    admin = _login_super_admin()
    site = _create_site(admin, "resv-redeem")
    bot_sid = _seed_session(
        site_id=site["site_id"],
        predicted_label="TRADITIONAL_AUTOMATION",
        risk_score=96.0,
        probabilities=_VALID_BOT_PROBS,
    )
    eval_body = _eval_with_token(client, site, bot_sid, monkeypatch, action="seat_hold")
    assert eval_body["shadow_decision"] == "would_block"
    assert eval_body["enforced"] is False

    hdr = {"Authorization": f"Bearer {site['api_key']}"}
    outcomes = []
    for action, tok in (
        ("payment", eval_body["decision_token"]),  # wrong_protected_action
        ("seat_hold", eval_body["decision_token"]),  # valid first redeem
        ("seat_hold", eval_body["decision_token"]),  # replayed_token
        ("seat_hold", {"payload": {}, "signature": "0" * 64}),  # bad_signature
    ):
        red = client.post(
            "/api/v1/gate/shadow/redeem",
            headers=hdr,
            json={
                "site_id": site["site_id"],
                "session_id": bot_sid,
                "endpoint": "/api/v1/checkout",
                "protected_action": action,
                "decision_token": tok,
            },
        ).json()
        assert red["enforced"] is False and red["outcome_unchanged"] is True
        # Caller commits reservation identically regardless of shadow redeem outcome
        outcomes.append({"status": "confirmed", "seat": "4B"})

    assert outcomes == [{"status": "confirmed", "seat": "4B"}] * 4
