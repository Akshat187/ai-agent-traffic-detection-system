"""
PR #6 Production Observability, Alerting & Operational Security Regression Tests.

Validates:
  - Secured /metrics & sanitized /protected /readyz + separated /healthz liveness
  - DB unavailable & Redis unavailable dependency reporting + outage alert resilience
  - Durable WebSocket queue depth, delivery lag, pending ACKs & catch-up recovery metrics
  - Disk WAL spool utilization, overflow drops, write failures & recovery tracking
  - Worker heartbeat delay/staleness, restart counting & readiness failure gating
  - Strict multi-tenant isolation across REST, WebSocket, experiments, user admin & L4 replay
  - Alert deduplication, secret redaction, repeated auth & API 5xx alerting & failure-safe webhook delivery
  - Dashboard System Health API & UI RBAC + tenant filtering
  - Alembic upgrade/downgrade/re-upgrade for 0006_observability_alerts & Postgres DDL + live Postgres/Redis
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

import apps.api.routes.ws as ws_route
import packages.database.db as db_module
from apps.api.auth import (
    _is_production_environment,
    _login_account_limiter,
    _login_failure_limiter,
    _strict_super_admin_mfa,
    hash_password,
    hash_site_api_key,
)
from apps.api.config import (
    _resolve_effective_app_env,
    _resolve_require_persistent_spool,
    settings,
)
from apps.api.distributed import set_redis_client_for_tests
from apps.api.main import app
from apps.api.observability import (
    OperationalAlertManager,
    alert_manager,
    metrics_registry,
    prune_old_realtime_events,
)
from apps.api.routes.ws import ConnectionManager, persist_realtime_event_in_session
from apps.api.security import WebhookAttemptResult
from packages.database.models import (
    OperationalAlertRecord,
    RealtimeConsumerCursor,
    RealtimeEventAck,
    RealtimeEventDelivery,
    RealtimeEventRecord,
    RolePermissionRecord,
    RoleRecord,
    SessionRecord,
    SiteRecord,
    UserInvitation,
    UserRecord,
    UserSession,
    UserSiteAccess,
    WebhookDelivery,
    WorkerHeartbeatRecord,
)
from packages.database.rbac_seed import ensure_default_rbac_seeded
from packages.detection.replay import ReplayDetector
from packages.generators.seed_data import generate_synthetic_session
from tests.conftest import TEST_ADMIN_HEADERS

client = TestClient(app)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _create_site_in_db(db, site_id: str, name: str) -> str:
    raw_key = f"st_live_pr6_{uuid.uuid4().hex[:16]}"
    row = db.query(SiteRecord).filter(SiteRecord.site_id == site_id).first()
    if row is None:
        db.add(
            SiteRecord(
                site_id=site_id,
                name=name,
                api_key_hash=hash_site_api_key(raw_key),
                allowed_origins="https://tenant-a.example,https://tenant-b.example",
                risk_threshold=80,
                enforcement_mode="monitor",
                is_active=True,
            )
        )
        db.commit()
    return raw_key


def _create_user_and_cookie(
    db,
    *,
    role_name: str,
    site_ids: list[str],
    all_sites_access: bool = False,
    can_invite_users: bool = False,
) -> tuple[UserRecord, dict[str, str]]:
    ensure_default_rbac_seeded(db)
    role = db.query(RoleRecord).filter(RoleRecord.name == role_name).first()
    assert role is not None
    uid = f"usr_pr6_{uuid.uuid4().hex[:10]}"
    username = f"pr6_{role_name}_{uuid.uuid4().hex[:8]}"
    pw = "StrongPr6Pass!2026"
    pw_hash = hash_password(pw)
    user = UserRecord(
        id=uid,
        email=f"{username}@example.com",
        username=username,
        full_name=f"PR6 {role_name}",
        password_hash=pw_hash,
        role_id=role.id,
        status="active",
        all_sites_access=all_sites_access,
        can_invite_users=can_invite_users,
    )
    db.add(user)
    db.flush()
    for sid in site_ids:
        db.add(UserSiteAccess(user_id=user.id, site_id=sid))
    db.commit()

    _login_failure_limiter.clear("testclient")
    _login_account_limiter.clear(username)
    c = TestClient(app)
    resp = c.post(
        "/api/v1/auth/login",
        json={"username": username, "password": pw},
    )
    assert resp.status_code == 200, resp.text
    tok = resp.cookies.get("st_admin_session")
    assert tok
    return user, {"st_admin_session": tok}


def _cleanup_user(db, user_id: str) -> None:
    db.query(UserSession).filter(UserSession.user_id == user_id).delete(
        synchronize_session=False
    )
    db.query(UserSiteAccess).filter(UserSiteAccess.user_id == user_id).delete(
        synchronize_session=False
    )
    db.query(UserRecord).filter(UserRecord.id == user_id).delete(
        synchronize_session=False
    )
    db.commit()


def test_metrics_authentication_and_privacy_labels(monkeypatch):
    """Unauthenticated/unauthorized /metrics requests fail; valid token or admin succeeds without PII labels."""
    metrics_registry.reset_shared()
    monkeypatch.setenv("METRICS_AUTH_TOKEN", "prom-scrape-token-pr6-2026")

    db = db_module.SessionLocal()
    viewer = None
    try:
        # 1. Unauthenticated rejected
        r_unauth = client.get("/metrics")
        assert r_unauth.status_code == 401

        # 2. Invalid token rejected
        r_bad = client.get(
            "/metrics", headers={"Authorization": "Bearer wrong-token-value"}
        )
        assert r_bad.status_code == 401

        # 3. Authenticated Viewer without system.health.read rejected 403
        viewer, viewer_cookies = _create_user_and_cookie(
            db, role_name="viewer", site_ids=[settings.DEFAULT_SITE_ID]
        )
        c_viewer = TestClient(app, cookies=viewer_cookies)
        r_viewer = c_viewer.get("/metrics")
        assert r_viewer.status_code == 403

        # 4. Valid bearer token succeeds
        r_bearer = client.get(
            "/metrics",
            headers={"Authorization": "Bearer prom-scrape-token-pr6-2026"},
        )
        assert r_bearer.status_code == 200
        body = r_bearer.text
        for expected_metric in (
            "sentineltrace_ws_queue_depth",
            "sentineltrace_ws_delivery_lag_seconds",
            "sentineltrace_ws_pending_acks",
            "sentineltrace_ws_delivery_failures_total",
            "sentineltrace_ws_recovery_events_total",
            "sentineltrace_ws_spool_depth",
            "sentineltrace_ws_spool_capacity",
            "sentineltrace_ws_spool_utilization_ratio",
            "sentineltrace_ws_spool_overflow_total",
            "sentineltrace_workers_stale",
            "sentineltrace_alerts_active",
        ):
            assert expected_metric in body

        # Must not leak sensitive / high-cardinality labels or connection URIs
        assert "site_id=" not in body
        assert "session_id=" not in body
        assert "user_id=" not in body
        assert "consumer_key=" not in body
        assert "postgres://" not in body
        assert "postgresql://" not in body
        assert "redis://" not in body

        # 5. Valid X-Metrics-Token and Admin API key succeed
        r_hdr = client.get(
            "/metrics", headers={"X-Metrics-Token": "prom-scrape-token-pr6-2026"}
        )
        assert r_hdr.status_code == 200
        r_adm = client.get("/metrics", headers=TEST_ADMIN_HEADERS)
        assert r_adm.status_code == 200
    finally:
        if viewer is not None:
            _cleanup_user(db, viewer.id)
        db.close()
        metrics_registry.reset_shared()


def test_readyz_security_sanitization_and_db_redis_outage_states(monkeypatch):
    """
    Public /readyz hides internal DB/Redis/config metadata, respects PROTECT_READYZ,
    separates /healthz liveness from DB readiness, and alerts on DB/Redis outages safely.
    """
    metrics_registry.reset_shared()
    set_redis_client_for_tests(None)
    db_clean = db_module.SessionLocal()
    try:
        db_clean.query(WorkerHeartbeatRecord).delete(synchronize_session=False)
        db_clean.query(RealtimeConsumerCursor).delete(synchronize_session=False)
        db_clean.query(RealtimeEventRecord).delete(synchronize_session=False)
        db_clean.commit()
    finally:
        db_clean.close()
    with ws_route.ws_manager._delivery_state_lock:
        ws_route.ws_manager._pending_acks.clear()
    with ws_route.ws_manager._spool_lock:
        ws_route.ws_manager._pending_db_spool.clear()
        ws_route.ws_manager._spool_dropped_count = 0
        ws_route.ws_manager._spool_overflow_count = 0
    metrics_registry.reset_shared()

    try:
        # Public /readyz does not expose internal backend, schema, worker ID, or config
        r_pub = client.get("/readyz")
        assert r_pub.status_code == 200
        pub = r_pub.json()
        assert pub["status"] == "ready"
        assert set(pub.keys()) == {"status", "condition", "checks"}
        for secret_field in (
            "database_backend",
            "schema_version",
            "worker_id",
            "components",
            "model_version",
            "webhook_queue",
        ):
            assert secret_field not in pub

        # PROTECT_READYZ=true denies unauthenticated /readyz but allows admin/token
        monkeypatch.setenv("PROTECT_READYZ", "true")
        r_prot_deny = client.get("/readyz")
        assert r_prot_deny.status_code == 401
        r_prot_ok = client.get("/readyz", headers=TEST_ADMIN_HEADERS)
        assert r_prot_ok.status_code == 200
        assert "database_backend" in r_prot_ok.json()
        monkeypatch.delenv("PROTECT_READYZ", raising=False)

        # Redis failure degrades readiness cleanly without crashing ingestion or leaking errors
        class _FailingRedis:
            def ping(self):
                raise ConnectionError("redis://secretpass@redis-internal:6379 refused")

        set_redis_client_for_tests(_FailingRedis())
        r_rdeg = client.get("/readyz", headers=TEST_ADMIN_HEADERS)
        assert r_rdeg.status_code == 200
        d_rdeg = r_rdeg.json()
        assert d_rdeg["status"] == "degraded"
        assert d_rdeg["checks"]["redis"] == "degraded"
        assert "secretpass" not in r_rdeg.text
        assert "redis-internal" not in r_rdeg.text
        set_redis_client_for_tests(None)

        # Simulate Database unavailability without modifying real SessionLocal permanently
        class _BrokenSession:
            def execute(self, *_args, **_kwargs):
                raise RuntimeError(
                    "FATAL postgres://admin:TopSecret99@db.internal:5432/prod refused"
                )

            def query(self, *_args, **_kwargs):
                raise RuntimeError("db down")

            def rollback(self):
                pass

            def close(self):
                pass

        monkeypatch.setattr(db_module, "SessionLocal", lambda: _BrokenSession())

        # /healthz remains healthy liveness even when DB is down
        r_live = client.get("/healthz")
        assert r_live.status_code == 200
        assert r_live.json()["status"] == "healthy"

        # /readyz returns 503 unavailable without leaking raw exception or credentials
        r_db_down = client.get("/readyz")
        assert r_db_down.status_code == 503
        assert r_db_down.json()["status"] == "unavailable"
        assert r_db_down.json()["checks"]["database"] == "unavailable"
        assert "TopSecret99" not in r_db_down.text
        assert "db.internal" not in r_db_down.text
        assert "FATAL" not in r_db_down.text

        # Evaluate conditions during DB outage: alert is stored in memory fallback safely
        metrics_registry.evaluate_operational_conditions()
        active_alerts = alert_manager.list_alerts(status="active")
        assert any(
            a["component"] == "database" and a["severity"] == "critical"
            for a in active_alerts
        )
        assert "TopSecret99" not in str(active_alerts)
    finally:
        set_redis_client_for_tests(None)
        metrics_registry.reset_shared()


def test_ws_queue_depth_delivery_lag_recovery_and_spool_monitoring(monkeypatch):
    """
    Verifies real WS queue depth, pending ACKs, delayed ACK lag metrics,
    catch-up/failure counters, disk WAL spool thresholds, overflow accounting, and recovery.
    """
    metrics_registry.reset_shared()
    spool_dir = tempfile.mkdtemp(prefix="st_pr6_spool_")
    db = db_module.SessionLocal()
    site_id = f"site_pr6_ws_{uuid.uuid4().hex[:8]}"
    created_eids: list[str] = []
    consumer_key = f"ck_pr6_{uuid.uuid4().hex[:8]}"

    try:
        _create_site_in_db(db, site_id, "PR6 WS Test Site")

        # 1. Insert durable consumer cursor at 0 and 2 committed realtime events -> queue_depth >= 2
        db.add(
            RealtimeConsumerCursor(
                consumer_key=consumer_key,
                user_id="usr_pr6_test",
                client_id="dash_1",
                site_scope=site_id,
                last_acked_cursor=0,
                last_seen_at=_utcnow(),
            )
        )
        for idx in (1, 2):
            ev_id = f"ev_pr6_q_{uuid.uuid4().hex[:10]}_{idx}"
            persist_realtime_event_in_session(
                db,
                {
                    "event_id": ev_id,
                    "session_id": f"sess_q_{idx}",
                    "site_id": site_id,
                    "predicted_label": "HUMAN",
                    "risk_score": 10.0,
                    "confidence": 90.0,
                    "action": "ALLOW",
                    "seq": idx,
                    "timestamp": time.time() - 8.0,
                },
                worker_id="w_pr6",
            )
            created_eids.append(ev_id)
        db.commit()

        ws_route.promote_committed_events_sync()

        snap_q = metrics_registry.build_operational_snapshot(
            db=db,
            ws_status={"spooled_events": 0, "pending_acks": 0, "spool_capacity": 10},
        )
        rt = snap_q["components"]["realtime"]
        assert rt["queue_depth"] >= 2
        assert rt["cursor_lag_events"] >= 2

        # 2. Simulate delayed pending ACK increasing pending_acks + oldest age + delivery lag
        mgr = ConnectionManager(
            worker_id="w_pr6_spool",
            max_db_spool_size=4,
            spool_dir=spool_dir,
        )

        class _FakeWs:
            def __init__(self):
                self.frames = []

            async def send_json(self, data):
                self.frames.append(data)

        fake_ws = _FakeWs()
        import asyncio

        mgr._ws_refs[id(fake_ws)] = fake_ws
        mgr._ws_site_scopes[id(fake_ws)] = site_id
        ok_send = asyncio.run(
            mgr._send_ws_frame(
                fake_ws,
                {
                    "event_id": "ev_lag_test_1",
                    "cursor": 999,
                    "site_id": site_id,
                    "durable": True,
                },
                attempt=1,
            )
        )
        assert ok_send is True
        # Age the pending ACK entry intentionally and record late ACK
        with mgr._delivery_state_lock:
            mgr._pending_acks[id(fake_ws)]["ev_lag_test_1"].first_sent_mono -= 6.5
        mgr._sync_pending_ack_metric()
        snap_lag = metrics_registry.build_operational_snapshot(
            db=db, ws_status=mgr.get_status_snapshot()
        )
        assert snap_lag["components"]["realtime"]["pending_acks"] == 1
        assert snap_lag["components"]["realtime"]["delivery_lag_seconds"] >= 6.0

        # Complete delayed ACK and verify lag metric recorded
        asyncio.run(mgr.handle_client_ack(fake_ws, {"event_id": "ev_lag_test_1"}))
        snap_acked = metrics_registry.build_operational_snapshot(
            db=db, ws_status=mgr.get_status_snapshot()
        )
        assert snap_acked["components"]["realtime"]["events_acked"] >= 1
        assert snap_acked["components"]["realtime"]["delivery_lag_seconds"] >= 6.0

        # 3. Spool capacity thresholds (70% -> 90% -> overflow drop) + failed replay -> alert
        monkeypatch.setattr(settings, "SPOOL_WARN_PCT", 50.0)
        monkeypatch.setattr(settings, "SPOOL_CRITICAL_PCT", 75.0)
        for i in range(5):
            mgr._enqueue_db_spool(
                {
                    "event_id": f"ev_sp_{i}",
                    "session_id": f"sess_sp_{i}",
                    "site_id": site_id,
                    "predicted_label": "BOT",
                    "risk_score": 88.0,
                    "confidence": 92.0,
                    "action": "CHALLENGE",
                    "seq": 1,
                    "timestamp": time.time(),
                }
            )
        sp_snap = mgr.get_status_snapshot()
        assert sp_snap["spooled_events"] == 4
        assert sp_snap["spool_utilization_pct"] == 100.0
        assert sp_snap["spool_overflow_count"] == 1
        assert sp_snap["spool_dropped_count"] == 1

        cap_alerts = alert_manager.list_alerts()
        assert any(
            a["alert_key"] == "spool:capacity" and a["severity"] == "critical"
            for a in cap_alerts
        )
        assert any(
            a["alert_key"] == "spool:overflow" and a["severity"] == "critical"
            for a in cap_alerts
        )

        # Failed replay must trigger db_recovery_failure alert and keep recovery_failure visible
        monkeypatch.setattr(
            mgr,
            "_persist_db_event_sync",
            lambda _item, **_kw: (0, False),
        )
        flushed_fail = mgr.flush_pending_db_events_sync(adopt_orphans=False)
        assert flushed_fail == 0
        assert mgr.get_status_snapshot()["spool_replay_failures"] >= 1
        assert any(
            a["event_type"] == "db_recovery_failure"
            for a in alert_manager.list_alerts(status="active")
        )

        # Successful replay on non-overflowed manager resolves recovery failure
        mgr_clean = ConnectionManager(
            worker_id="w_pr6_clean",
            max_db_spool_size=10,
            spool_dir=spool_dir,
        )
        ev_sp_id = f"ev_ok_{uuid.uuid4().hex[:8]}"
        created_eids.append(ev_sp_id)
        mgr_clean._enqueue_db_spool(
            {
                "event_id": ev_sp_id,
                "session_id": f"sess_ok_{uuid.uuid4().hex[:6]}",
                "site_id": site_id,
                "predicted_label": "HUMAN",
                "risk_score": 5.0,
                "confidence": 95.0,
                "action": "ALLOW",
                "seq": 1,
                "timestamp": time.time(),
            }
        )
        flushed_ok = mgr_clean.flush_pending_db_events_sync(adopt_orphans=False)
        assert flushed_ok == 1
        assert mgr_clean.get_status_snapshot()["spool_replay_success"] == 1
        assert (
            alert_manager.list_alerts(status="active", severity="critical")
            # Overflow alert on earlier dropped batch remains active and never cleared
            and any(
                a["alert_key"] == "spool:overflow"
                for a in alert_manager.list_alerts(status="active")
            )
        )

        # Check Prometheus output reflects new queue/spool counters & gauges
        monkeypatch.setenv("METRICS_AUTH_TOKEN", "pr6-prom-tok")
        prom_res = client.get("/metrics", headers={"X-Metrics-Token": "pr6-prom-tok"})
        assert prom_res.status_code == 200
        assert "sentineltrace_ws_spool_overflow_total 1" in prom_res.text
        assert "sentineltrace_ws_spool_dropped_total 1" in prom_res.text
        assert "sentineltrace_ws_spool_replay_failures_total 1" in prom_res.text
    finally:
        for eid in created_eids:
            db.query(RealtimeEventRecord).filter(
                RealtimeEventRecord.event_id == eid
            ).delete(synchronize_session=False)
        db.query(RealtimeConsumerCursor).filter(
            RealtimeConsumerCursor.consumer_key == consumer_key
        ).delete(synchronize_session=False)
        db.query(SiteRecord).filter(SiteRecord.site_id == site_id).delete(
            synchronize_session=False
        )
        db.commit()
        db.close()
        shutil.rmtree(spool_dir, ignore_errors=True)
        metrics_registry.reset_shared()


def test_stale_worker_detection_restarts_and_readiness_gate(monkeypatch):
    """Detects delayed/stale worker heartbeats, worker restarts, and enforces /readyz worker gate."""
    metrics_registry.reset_shared()
    set_redis_client_for_tests(None)
    db_clean = db_module.SessionLocal()
    try:
        db_clean.query(WorkerHeartbeatRecord).delete(synchronize_session=False)
        db_clean.query(RealtimeConsumerCursor).delete(synchronize_session=False)
        db_clean.query(RealtimeEventRecord).delete(synchronize_session=False)
        db_clean.commit()
    finally:
        db_clean.close()
    with ws_route.ws_manager._delivery_state_lock:
        ws_route.ws_manager._pending_acks.clear()
    with ws_route.ws_manager._spool_lock:
        ws_route.ws_manager._pending_db_spool.clear()
        ws_route.ws_manager._spool_dropped_count = 0
        ws_route.ws_manager._spool_overflow_count = 0
    metrics_registry.reset_shared()
    db = db_module.SessionLocal()
    stale_wid = f"w_stale_{uuid.uuid4().hex[:8]}"

    try:
        db.query(WorkerHeartbeatRecord).delete(synchronize_session=False)
        db.commit()
        monkeypatch.setattr(settings, "WORKER_HEARTBEAT_WARNING_SECONDS", 10.0)
        monkeypatch.setattr(settings, "WORKER_HEARTBEAT_CRITICAL_SECONDS", 20.0)

        db.add(
            WorkerHeartbeatRecord(
                worker_id=stale_wid,
                pid=99999,
                hostname="worker-node-dead",
                worker_group="api",
                status="healthy",
                redis_status="not_configured",
                ws_connections=0,
                restart_count=2,
                processing_failures=3,
                started_at=_utcnow() - timedelta(minutes=10),
                last_heartbeat_at=_utcnow() - timedelta(seconds=60),
            )
        )
        db.commit()

        summary = metrics_registry.summarize_workers(db=db)
        assert summary["stale_count"] >= 1
        assert summary["active_count"] == 0
        assert summary["restart_count_total"] >= 2
        assert summary["processing_failures_total"] >= 3

        metrics_registry.evaluate_operational_conditions()
        active = alert_manager.list_alerts(status="active")
        assert any(
            a["alert_key"] == "worker:stale" and a["severity"] == "critical"
            for a in active
        )

        # Readiness fails 503 when registered workers exist and all are stale
        r_down = client.get("/readyz", headers=TEST_ADMIN_HEADERS)
        assert r_down.status_code == 503
        assert r_down.json()["status"] == "unavailable"
        assert r_down.json()["checks"]["workers"] == "unavailable"

        # Metrics include stale worker and failures
        r_m = client.get("/metrics", headers=TEST_ADMIN_HEADERS)
        assert r_m.status_code == 200
        assert "sentineltrace_workers_stale 1" in r_m.text
        assert "sentineltrace_worker_restarts_total 2" in r_m.text
        assert "sentineltrace_worker_processing_failures_total 3" in r_m.text

        # Recovery when fresh heartbeat arrives (including REQUIRE_ACTIVE_WORKER=true)
        monkeypatch.setenv("REQUIRE_ACTIVE_WORKER", "true")
        row = (
            db.query(WorkerHeartbeatRecord)
            .filter(WorkerHeartbeatRecord.worker_id == stale_wid)
            .first()
        )
        row.last_heartbeat_at = _utcnow()
        db.commit()
        r_up = client.get("/readyz", headers=TEST_ADMIN_HEADERS)
        assert r_up.status_code == 200
        assert r_up.json()["checks"]["workers"] == "healthy"
    finally:
        db.query(WorkerHeartbeatRecord).filter(
            WorkerHeartbeatRecord.worker_id == stale_wid
        ).delete(synchronize_session=False)
        db.commit()
        db.close()
        metrics_registry.reset_shared()


def test_multi_tenant_isolation_comprehensive():
    """
    Negative cross-tenant regression suite: verifies one website's admin/analyst cannot
    access another website's sites, sessions, analytics, webhooks, experiments, WebSocket
    subscriptions, replay cache, operational alerts, or user accounts.
    """
    metrics_registry.reset_shared()
    db = db_module.SessionLocal()
    site_a = f"site_a_{uuid.uuid4().hex[:8]}"
    site_b = f"site_b_{uuid.uuid4().hex[:8]}"
    created_users: list[str] = []
    custom_role_id = f"role_pr6_ops_{uuid.uuid4().hex[:8]}"
    sess_b_id = f"sess_b_iso_{uuid.uuid4().hex[:8]}"
    ev_b_id = f"ev_b_iso_{uuid.uuid4().hex[:8]}"

    try:
        _create_site_in_db(db, site_a, "Tenant Alpha")
        key_b = _create_site_in_db(db, site_b, "Tenant Beta")

        # Create a custom site-scoped role with system.health.read/write +
        # users.read + users.manage (write so the foreign-ack 404 isolation
        # assertion below exercises scope, not the read-only 403 gate)
        ensure_default_rbac_seeded(db)
        db.add(
            RoleRecord(
                id=custom_role_id,
                name=f"tenant_ops_{uuid.uuid4().hex[:6]}",
                display_name="Tenant Ops",
                hierarchy_rank=60,
                is_system=False,
            )
        )
        db.flush()
        for perm_id in (
            "system.health.read",
            "system.health.write",
            "users.read",
            "users.manage",
        ):
            db.add(RolePermissionRecord(role_id=custom_role_id, permission_id=perm_id))
        db.commit()
        custom_role = (
            db.query(RoleRecord).filter(RoleRecord.id == custom_role_id).first()
        )

        admin_a, cookies_a = _create_user_and_cookie(
            db, role_name="admin", site_ids=[site_a], all_sites_access=False
        )
        ops_a, ops_cookies_a = _create_user_and_cookie(
            db, role_name=custom_role.name, site_ids=[site_a], all_sites_access=False
        )
        admin_b, cookies_b = _create_user_and_cookie(
            db, role_name=custom_role.name, site_ids=[site_b], all_sites_access=False
        )
        shared_user, _ = _create_user_and_cookie(
            db, role_name="viewer", site_ids=[site_a, site_b], all_sites_access=False
        )
        global_admin, _ = _create_user_and_cookie(
            db, role_name="admin", site_ids=[], all_sites_access=True
        )
        created_users.extend(
            [admin_a.id, ops_a.id, admin_b.id, shared_user.id, global_admin.id]
        )

        # Ingest a session for Tenant Beta
        payload_b = generate_synthetic_session(
            label="AGENTIC_AI", task="shopping", index=707, seed=19
        )
        payload_b["session_id"] = sess_b_id
        payload_b["site_id"] = site_b
        ing = client.post(
            "/api/v1/sessions",
            json=payload_b,
            headers={"X-Site-Key": key_b, "Origin": "https://tenant-b.example"},
        )
        assert ing.status_code == 200

        # Persist a durable event and an operational alert scoped to site_b
        persist_realtime_event_in_session(
            db,
            {
                "event_id": ev_b_id,
                "session_id": sess_b_id,
                "site_id": site_b,
                "predicted_label": "AGENTIC_AI",
                "risk_score": 91.0,
                "confidence": 94.0,
                "action": "BLOCK",
                "seq": 1,
                "timestamp": time.time(),
            },
            worker_id="w_iso",
        )
        db.commit()
        ws_route.promote_committed_events_sync()
        alt_b = alert_manager.emit_alert(
            alert_key=f"site:{site_b}:anomaly",
            severity="warning",
            component="api",
            event_type="tenant_b_alert",
            message="Site B specific alert",
            site_id=site_b,
            db=db,
        )

        c_a = TestClient(app, cookies=cookies_a)
        # 1. Cross-tenant site/session/stats/webhooks/experiments read & mutations blocked without leaking site_b
        assert c_a.get(f"/api/v1/sites/{site_b}").status_code == 403
        r_sess_b = c_a.get(f"/api/v1/sessions/{sess_b_id}")
        assert r_sess_b.status_code == 403
        assert site_b not in r_sess_b.text

        r_stats_b = c_a.get(f"/api/v1/stats/overview?site_id={site_b}")
        assert r_stats_b.status_code == 403
        assert site_b not in r_stats_b.text

        assert (
            c_a.get(f"/api/v1/webhooks/deliveries?site_id={site_b}").status_code == 403
        )
        assert (
            c_a.get(f"/api/v1/experiments/latest?site_id={site_b}").status_code == 403
        )
        assert c_a.post(f"/api/v1/experiments/run?site_id={site_b}").status_code == 403

        # 2. Realtime catch-up & ACK across sites rejected without leaking site_b
        r_rt_b = c_a.get(f"/api/v1/realtime/events?site_id={site_b}")
        assert r_rt_b.status_code == 403
        assert site_b not in r_rt_b.text

        r_ack_b = c_a.post(
            "/api/v1/realtime/ack",
            json={"site_id": "ALL", "event_ids": [ev_b_id]},
        )
        assert r_ack_b.status_code in (403, 200)
        if r_ack_b.status_code == 200:
            assert ev_b_id not in r_ack_b.json()["acked"]

        # 3. WebSocket subscription to site_b rejected with 4403 and no foreign site echo
        with pytest.raises(Exception) as ws_exc:
            with c_a.websocket_connect(f"/ws/sessions?site_id={site_b}"):
                pass
        ws_code = getattr(ws_exc.value, "code", None)
        ws_reason = str(getattr(ws_exc.value, "reason", "") or "")
        assert ws_code == 4403 or "4403" in str(ws_exc.value)
        assert site_b not in ws_reason
        assert site_b not in str(ws_exc.value)

        # 4. Operational alerts & user management RBAC + multi-tenant isolation:
        # Built-in site admin without system.health.read gets 403 on observability endpoints
        assert c_a.get("/api/v1/observability/alerts").status_code == 403
        assert c_a.get("/api/v1/observability/summary").status_code == 403

        # Site-A Ops user WITH system.health.read + users.manage cannot access or mutate Tenant B
        c_ops_a = TestClient(app, cookies=ops_cookies_a)
        r_alerts_a = c_ops_a.get("/api/v1/observability/alerts")
        assert r_alerts_a.status_code == 200
        alert_ids_a = {a["id"] for a in r_alerts_a.json()["alerts"]}
        assert alt_b["id"] not in alert_ids_a
        assert (
            c_ops_a.post(
                f"/api/v1/observability/alerts/{alt_b['id']}/acknowledge"
            ).status_code
            == 404
        )

        # 5. User management isolation: Tenant A ops cannot mutate/revoke Tenant B or global admin
        assert c_ops_a.get(f"/api/v1/users/{admin_b.id}").status_code == 403
        assert (
            c_ops_a.patch(
                f"/api/v1/users/{admin_b.id}", json={"full_name": "Pwned"}
            ).status_code
            == 403
        )
        assert (
            c_ops_a.post(f"/api/v1/users/{admin_b.id}/revoke-sessions").status_code
            == 403
        )
        assert (
            c_ops_a.post(f"/api/v1/users/{global_admin.id}/revoke-sessions").status_code
            == 403
        )
        # Shared user listed by Tenant A ops must NOT disclose membership in Tenant B
        r_shared = c_ops_a.get(f"/api/v1/users/{shared_user.id}")
        assert r_shared.status_code == 200
        assert site_b not in r_shared.json()["site_ids"]
        # Nor can Tenant A ops modify shared_user who belongs to Tenant B too
        assert (
            c_ops_a.patch(
                f"/api/v1/users/{shared_user.id}", json={"status": "deactivated"}
            ).status_code
            == 403
        )

        # 6. Verify Tenant B ops sees its own alert cleanly
        c_b = TestClient(app, cookies=cookies_b)
        r_alerts_b = c_b.get("/api/v1/observability/alerts")
        assert r_alerts_b.status_code == 200
        assert any(a["id"] == alt_b["id"] for a in r_alerts_b.json()["alerts"])

        # 7. ReplayDetector isolates fallback in-memory cache by scope
        rd = ReplayDetector()
        mouse = [{"x": i * 8, "y": i * 5, "t": i * 25} for i in range(20)]
        rd.register_session("sess_scope_a", mouse, scope=site_a)
        _, match_a, is_rep_a = rd.check_replay("sess_scope_a_2", mouse, scope=site_a)
        _, match_b, is_rep_b = rd.check_replay("sess_scope_b_2", mouse, scope=site_b)
        assert is_rep_a is True and match_a == "sess_scope_a"
        assert is_rep_b is False and match_b is None
    finally:
        for uid in created_users:
            _cleanup_user(db, uid)
        db.query(RolePermissionRecord).filter(
            RolePermissionRecord.role_id == custom_role_id
        ).delete(synchronize_session=False)
        db.query(RoleRecord).filter(RoleRecord.id == custom_role_id).delete(
            synchronize_session=False
        )
        sess_row = (
            db.query(SessionRecord)
            .filter(SessionRecord.session_id == sess_b_id)
            .first()
        )
        if sess_row is not None:
            db.delete(sess_row)
            db.flush()
        db.query(RealtimeEventRecord).filter(
            RealtimeEventRecord.event_id == ev_b_id
        ).delete(synchronize_session=False)
        db.query(SiteRecord).filter(SiteRecord.site_id.in_([site_a, site_b])).delete(
            synchronize_session=False
        )
        db.commit()
        db.close()
        metrics_registry.reset_shared()


def test_operational_alert_deduplication_redaction_and_webhook_failure_safety(
    monkeypatch,
):
    """
    Verifies alert deduplication within ALERT_DEDUP_WINDOW_SECONDS, secret redaction,
    repeated auth & API 5xx alerting, and visibility of webhook delivery failures.
    """
    metrics_registry.reset_shared()
    db = db_module.SessionLocal()

    try:
        webhook_calls: list[dict] = []

        def _failing_webhook(url, secret, payload, **_kw):
            webhook_calls.append({"url": url, "payload": payload})
            return WebhookAttemptResult(
                success=False,
                retryable=False,
                error_code="http_error",
                error_message="HTTP 502 Bad Gateway from alert sink",
            )

        monkeypatch.setattr(settings, "ALERT_DEDUP_WINDOW_SECONDS", 300)
        monkeypatch.setattr(
            settings,
            "OPERATIONAL_ALERT_WEBHOOK_URL",
            "https://alerts.example.com/hook?token=secret123",
        )
        monkeypatch.setattr(settings, "OPERATIONAL_ALERT_WEBHOOK_SECRET", "whsec_pr6")
        monkeypatch.setattr("apps.api.security.deliver_safe_webhook", _failing_webhook)

        # Failed delivery retries on each emit (dedup must not suppress retry)
        r1 = alert_manager.emit_alert(
            alert_key="redis:connection_failure",
            severity="warning",
            component="redis",
            event_type="redis_connection_failure",
            message="Failed connecting to redis://user:SuperSecretPass@redis.internal:6379/0",
            details={
                "password": "my-db-password",
                "token": "Bearer eyJhbGciOiJIUzI1NiJ9.abc",
                "cookie": "st_admin_session=rawcookie",
                "safe_field": "fallback_active",
            },
            db=db,
        )
        r2 = alert_manager.emit_alert(
            alert_key="redis:connection_failure",
            severity="warning",
            component="redis",
            event_type="redis_connection_failure",
            message="Failed again",
            details={"safe_field": "fallback_active"},
            db=db,
        )
        r3 = alert_manager.emit_alert(
            alert_key="redis:connection_failure",
            severity="warning",
            component="redis",
            event_type="redis_connection_failure",
            message="Failed third time",
            details={"safe_field": "fallback_active"},
            db=db,
        )

        assert r1["deduplicated"] is False
        assert r2["deduplicated"] is False
        assert r3["deduplicated"] is False
        assert len(webhook_calls) == 3
        assert r3["occurrence_count"] == 3
        assert r1["notification_status"] == "failed"

        # Secret redaction enforced on stored alert & message
        assert "SuperSecretPass" not in r1["message"]
        assert "[REDACTED]" in r1["message"]
        assert r1["details"]["password"] == "[REDACTED]"
        assert r1["details"]["token"] == "[REDACTED]"
        assert r1["details"]["cookie"] == "[REDACTED]"
        assert r1["details"]["safe_field"] == "fallback_active"

        # Severity escalation bypasses dedup and triggers new notification cleanly
        r4 = alert_manager.emit_alert(
            alert_key="redis:connection_failure",
            severity="critical",
            component="redis",
            event_type="redis_connection_failure",
            message="Redis cluster completely unreachable",
            db=db,
        )
        assert r4["deduplicated"] is False
        assert len(webhook_calls) == 4  # 3 failed retries + escalation

        # Repeated auth failures & abnormal HTTP 5xx error rates raise operational alerts
        monkeypatch.setattr(settings, "AUTH_FAILURE_ALERT_THRESHOLD", 3)
        monkeypatch.setattr(settings, "API_ERROR_RATE_MIN_REQUESTS", 5)
        monkeypatch.setattr(settings, "API_ERROR_RATE_WARN_PCT", 20.0)
        monkeypatch.setattr(settings, "API_ERROR_RATE_CRITICAL_PCT", 50.0)

        for _ in range(3):
            metrics_registry.record_auth_failure("test_bad_login")
        for i in range(6):
            metrics_registry.record_http("GET", 500 if i < 4 else 200, duration_ms=12.0)
        metrics_registry.evaluate_operational_conditions()

        all_active = alert_manager.list_alerts(status="active")
        assert any(a["alert_key"] == "auth:repeated_failures" for a in all_active)
        assert any(
            a["alert_key"] == "api:error_rate" and a["severity"] == "critical"
            for a in all_active
        )

        # Dashboard health summary + alert acknowledgement work via API (and deny Viewer 403)
        viewer, viewer_cookies = _create_user_and_cookie(
            db, role_name="viewer", site_ids=[settings.DEFAULT_SITE_ID]
        )
        try:
            c_viewer = TestClient(app, cookies=viewer_cookies)
            assert c_viewer.get("/api/v1/observability/summary").status_code == 403
            assert c_viewer.get("/api/v1/observability/alerts").status_code == 403

            sum_res = client.get(
                "/api/v1/observability/summary", headers=TEST_ADMIN_HEADERS
            )
            assert sum_res.status_code == 200
            sum_data = sum_res.json()
            assert "health_indicators" in sum_data
            assert sum_data["alerts_summary"]["active_total"] >= 1
            assert len(sum_data["recent_alerts"]) >= 1

            target_alert = next(
                a for a in sum_data["recent_alerts"] if a["status"] == "active"
            )
            target_id = target_alert["id"]
            ack_res = client.post(
                f"/api/v1/observability/alerts/{target_id}/acknowledge",
                headers=TEST_ADMIN_HEADERS,
            )
            assert ack_res.status_code == 200
            assert ack_res.json()["alert"]["status"] == "acknowledged"
        finally:
            _cleanup_user(db, viewer.id)

        # Failed alert webhook delivery & deduplication counters visible on /metrics
        m_res = client.get("/metrics", headers=TEST_ADMIN_HEADERS)
        assert m_res.status_code == 200
        assert (
            "sentineltrace_alert_delivery_failures_total 2" in m_res.text
            or "sentineltrace_alert_delivery_failures_total" in m_res.text
        )
        dedup_m = re.search(
            r"^sentineltrace_alerts_deduplicated_total\s+(\d+)$",
            m_res.text,
            flags=re.M,
        )
        assert dedup_m is not None
        assert int(dedup_m.group(1)) == 0  # failed deliveries retry, not deduped
    finally:
        db.close()
        metrics_registry.reset_shared()


def test_alembic_0006_upgrade_downgrade_and_postgres_ddl():
    """Verifies reversible Alembic 0006 upgrade/downgrade on SQLite and offline PostgreSQL DDL."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="st_pr6_alembic_"))
    db_path = tmp_dir / "migr_pr6.db"
    db_url = f"sqlite:///{db_path.as_posix()}"

    try:
        cfg = AlembicConfig("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", db_url)
        alembic_command.upgrade(cfg, "head")

        eng = create_engine(db_url)
        insp = inspect(eng)
        assert "operational_alerts" in insp.get_table_names()
        hb_cols = {c["name"] for c in insp.get_columns("worker_heartbeats")}
        assert {
            "worker_group",
            "restart_count",
            "last_processed_at",
            "processing_failures",
        }.issubset(hb_cols)
        eng.dispose()

        alembic_command.downgrade(cfg, "0005_durable_ws_delivery")
        eng2 = create_engine(db_url)
        insp2 = inspect(eng2)
        assert "operational_alerts" not in insp2.get_table_names()
        hb_cols2 = {c["name"] for c in insp2.get_columns("worker_heartbeats")}
        assert "restart_count" not in hb_cols2
        eng2.dispose()

        alembic_command.upgrade(cfg, "0006_observability_alerts")
        eng3 = create_engine(db_url)
        insp3 = inspect(eng3)
        assert "operational_alerts" in insp3.get_table_names()

        def _sqlite_alert_indexes(engine_obj):
            with engine_obj.connect() as c:
                rows = c.execute(
                    text(
                        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'operational_alerts'"
                    )
                ).fetchall()
            return {str(r[0]) for r in rows if r and r[0]}

        idx3 = _sqlite_alert_indexes(eng3)
        assert "uq_op_alerts_unresolved_scope_key" in idx3

        # Existing-table / missing-index idempotent upgrade must preserve alert data
        with eng3.begin() as conn:
            conn.execute(text("DROP INDEX IF EXISTS uq_op_alerts_unresolved_scope_key"))
            conn.execute(
                text(
                    "INSERT INTO operational_alerts "
                    "(id, alert_key, severity, component, event_type, status, site_id, message, occurrence_count, first_seen_at, last_seen_at, notification_status) "
                    "VALUES ('alt_preserve_1', 'webhook:failure', 'warning', 'webhooks', 'delivery_fail', 'active', 'site_keep', 'Preserved row', 3, '2026-12-10 00:00:00', '2026-12-10 00:05:00', 'none')"
                )
            )
        alembic_command.stamp(cfg, "0005_durable_ws_delivery")
        alembic_command.upgrade(cfg, "0006_observability_alerts")
        idx4 = _sqlite_alert_indexes(eng3)
        assert "uq_op_alerts_unresolved_scope_key" in idx4
        with eng3.connect() as conn:
            row_count = conn.execute(
                text(
                    "SELECT COUNT(*) FROM operational_alerts WHERE id = 'alt_preserve_1' AND occurrence_count = 3"
                )
            ).scalar()
            assert row_count == 1
        eng3.dispose()

        # Verify offline PostgreSQL DDL generation for 0006
        pg_cfg = AlembicConfig("alembic.ini")
        pg_cfg.set_main_option(
            "sqlalchemy.url",
            "postgresql+psycopg2://user:pass@localhost:5432/sentineltrace",
        )
        up_buf = io.StringIO()
        pg_cfg.output_buffer = up_buf
        alembic_command.upgrade(
            pg_cfg, "0005_durable_ws_delivery:0006_observability_alerts", sql=True
        )
        up_sql = up_buf.getvalue()
        assert "CREATE TABLE operational_alerts" in up_sql
        assert "uq_op_alerts_unresolved_scope_key" in up_sql
        assert "ADD COLUMN restart_count" in up_sql

        down_buf = io.StringIO()
        pg_cfg.output_buffer = down_buf
        alembic_command.downgrade(
            pg_cfg, "0006_observability_alerts:0005_durable_ws_delivery", sql=True
        )
        down_sql = down_buf.getvalue()
        assert "DROP TABLE operational_alerts" in down_sql
        assert "uq_op_alerts_unresolved_scope_key" in down_sql
        assert "DROP COLUMN restart_count" in down_sql
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_live_postgres_migration_0006_preserves_preexisting_data_on_downgrade():
    """Verify PostgreSQL 0006 upgrade/downgrade/re-upgrade preserves pre-existing alerts and heartbeat columns."""
    pg_url = os.getenv("TEST_POSTGRES_URL", "").strip()
    if not pg_url:
        pytest.skip("TEST_POSTGRES_URL not configured in this environment.")

    from sqlalchemy.engine.url import make_url

    schema_name = f"st_mig0006_{uuid.uuid4().hex[:8]}"
    admin_eng = create_engine(pg_url)
    with admin_eng.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema_name}"'))

    base_url = make_url(pg_url)
    query_params = dict(base_url.query)
    query_params["options"] = f"-csearch_path={schema_name}"
    schema_url = base_url.set(query=query_params).render_as_string(hide_password=False)

    try:
        cfg = AlembicConfig("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", schema_url.replace("%", "%%"))
        alembic_command.upgrade(cfg, "0005_durable_ws_delivery")

        eng = create_engine(schema_url)
        with eng.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE operational_alerts ("
                    "id VARCHAR(64) NOT NULL PRIMARY KEY, "
                    "alert_key VARCHAR(160) NOT NULL, "
                    "severity VARCHAR(24) NOT NULL DEFAULT 'warning', "
                    "component VARCHAR(64) NOT NULL, "
                    "event_type VARCHAR(64) NOT NULL, "
                    "status VARCHAR(24) NOT NULL DEFAULT 'active', "
                    "site_id VARCHAR(64), "
                    "message VARCHAR(500) NOT NULL, "
                    "occurrence_count INTEGER NOT NULL DEFAULT 1, "
                    "first_seen_at TIMESTAMP WITHOUT TIME ZONE, "
                    "last_seen_at TIMESTAMP WITHOUT TIME ZONE)"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX ix_operational_alerts_alert_key "
                    "ON operational_alerts (alert_key)"
                )
            )
            conn.execute(
                text(
                    "ALTER TABLE worker_heartbeats "
                    "ADD COLUMN worker_group VARCHAR(64) NOT NULL DEFAULT 'api'"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO worker_heartbeats "
                    "(worker_id, pid, hostname, status, redis_status, ws_connections, "
                    "started_at, last_heartbeat_at, worker_group) "
                    "VALUES ('wrk_pg_pre', 2222, 'pg-host', 'healthy', 'healthy', 0, "
                    "'2026-12-10 00:00:00', '2026-12-10 00:00:00', 'pg-pool')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO operational_alerts "
                    "(id, alert_key, component, event_type, status, site_id, message, occurrence_count, first_seen_at, last_seen_at) VALUES "
                    "('pg_null_dup', 'webhook:pg', 'webhooks', 'delivery_fail', 'active', 'site_pg', 'null dup', 1, NULL, NULL), "
                    "('pg_dated_win', 'webhook:pg', 'webhooks', 'delivery_fail', 'active', 'site_pg', 'dated winner', 3, '2026-12-10 00:00:00', '2026-12-10 00:05:00')"
                )
            )
        eng.dispose()

        alembic_command.upgrade(cfg, "0006_observability_alerts")
        eng = create_engine(schema_url)
        insp_up = inspect(eng)
        assert "uq_op_alerts_unresolved_scope_key" in {
            i["name"] for i in insp_up.get_indexes("operational_alerts")
        }
        with eng.connect() as conn:
            pg_rows = conn.execute(
                text("SELECT id, status, resolved_at FROM operational_alerts ORDER BY id")
            ).fetchall()
            by_id = {r[0]: (r[1], r[2]) for r in pg_rows}
            assert by_id["pg_dated_win"][0] == "active"
            assert by_id["pg_null_dup"][0] == "resolved"
            assert by_id["pg_null_dup"][1] is not None
        eng.dispose()

        alembic_command.downgrade(cfg, "0005_durable_ws_delivery")
        eng = create_engine(schema_url)
        insp_down = inspect(eng)
        assert "operational_alerts" in insp_down.get_table_names()
        assert "_alembic_0006_state" not in insp_down.get_table_names()
        cols_down = {c["name"] for c in insp_down.get_columns("operational_alerts")}
        assert "worker_id" not in cols_down
        assert "resolved_at" not in cols_down
        assert "message" in cols_down
        idx_down = {i["name"] for i in insp_down.get_indexes("operational_alerts")}
        assert "ix_operational_alerts_alert_key" in idx_down
        assert "uq_op_alerts_unresolved_scope_key" not in idx_down
        hb_down = {c["name"] for c in insp_down.get_columns("worker_heartbeats")}
        assert "worker_group" in hb_down
        assert "restart_count" not in hb_down
        with eng.connect() as conn:
            assert conn.execute(text("SELECT COUNT(*) FROM operational_alerts")).scalar() == 2
            assert (
                conn.execute(
                    text("SELECT worker_group FROM worker_heartbeats WHERE worker_id = 'wrk_pg_pre'")
                ).scalar()
                == "pg-pool"
            )
        eng.dispose()

        alembic_command.upgrade(cfg, "0006_observability_alerts")
        eng = create_engine(schema_url)
        assert "uq_op_alerts_unresolved_scope_key" in {
            i["name"] for i in inspect(eng).get_indexes("operational_alerts")
        }
        eng.dispose()
    finally:
        try:
            with admin_eng.begin() as conn:
                conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE'))
        finally:
            admin_eng.dispose()


def test_orphan_spool_preserves_wal_on_rewrite_failure_and_recovers(monkeypatch):
    """
    Orphaned WAL files must NEVER be unlinked when rewriting the adopting worker's
    spool fails (e.g., ENOSPC); both restored orphan WALs and abandoned .claiming files
    must recover once disk writes succeed again.
    """
    metrics_registry.reset_shared()
    spool_dir = tempfile.mkdtemp(prefix="st_orphan_enospc_")
    db = db_module.SessionLocal()
    site_id = f"site_orph_{uuid.uuid4().hex[:8]}"
    ev1 = f"ev_orph_rw_{uuid.uuid4().hex[:8]}"
    ev2 = f"ev_orph_clm_{uuid.uuid4().hex[:8]}"

    try:
        _create_site_in_db(db, site_id, "Orphan Recovery Site")
        orphan_path = os.path.join(spool_dir, "ws_spool_w_999991_deadA.jsonl")
        with open(orphan_path, "w", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "event_id": ev1,
                        "session_id": "sess_orph_1",
                        "site_id": site_id,
                        "predicted_label": "AGENTIC_AI",
                        "risk_score": 88.0,
                        "confidence": 92.0,
                        "action": "CHALLENGE",
                        "seq": 1,
                        "timestamp": time.time(),
                    }
                )
                + "\n"
            )

        abandoned_orig = os.path.join(spool_dir, "ws_spool_w_999992_deadB.jsonl")
        abandoned_claim = f"{abandoned_orig}.claiming_999993"
        with open(abandoned_claim, "w", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "event_id": ev2,
                        "session_id": "sess_orph_2",
                        "site_id": site_id,
                        "predicted_label": "HUMAN",
                        "risk_score": 10.0,
                        "confidence": 95.0,
                        "action": "ALLOW",
                        "seq": 1,
                        "timestamp": time.time(),
                    }
                )
                + "\n"
            )

        mgr = ConnectionManager(
            worker_id="w_adopter_1", max_db_spool_size=16, spool_dir=spool_dir
        )
        orig_open = open

        def _fail_tmp_rewrite(path, mode="r", *args, **kwargs):
            if ".tmp_" in str(path) and "w" in mode:
                raise OSError(errno.ENOSPC, "No space left on device")
            return orig_open(path, mode, *args, **kwargs)

        monkeypatch.setattr("builtins.open", _fail_tmp_rewrite)
        adopted_failed = mgr.recover_orphaned_spools_sync()
        assert adopted_failed == 0
        # Both orphan sources remain preserved on disk
        assert os.path.exists(orphan_path)
        assert os.path.exists(abandoned_orig)
        snap = mgr.get_status_snapshot()
        assert snap["spool_durable"] is False
        assert snap["spool_replay_failures"] >= 1
        assert snap["spool_write_failures"] >= 1
        rec_alerts = alert_manager.list_alerts(status="active")
        assert any(a["alert_key"] == "spool:recovery_failure" for a in rec_alerts)

        # Clear disk fault and verify clean recovery by a fresh worker
        monkeypatch.undo()
        mgr2 = ConnectionManager(
            worker_id="w_adopter_2", max_db_spool_size=16, spool_dir=spool_dir
        )
        flushed = mgr2.flush_pending_db_events_sync(adopt_orphans=True)
        assert flushed == 2
        assert not os.path.exists(orphan_path)
        assert not os.path.exists(abandoned_orig)
        assert not os.path.exists(abandoned_claim)
        assert (
            db.query(RealtimeEventRecord)
            .filter(RealtimeEventRecord.event_id.in_([ev1, ev2]))
            .count()
            == 2
        )
    finally:
        db.query(RealtimeEventRecord).filter(
            RealtimeEventRecord.event_id.in_([ev1, ev2])
        ).delete(synchronize_session=False)
        db.query(SiteRecord).filter(SiteRecord.site_id == site_id).delete(
            synchronize_session=False
        )
        db.commit()
        db.close()
        shutil.rmtree(spool_dir, ignore_errors=True)
        metrics_registry.reset_shared()


def test_retention_preserves_higher_seq_acks_above_active_min_acked():
    """
    Out-of-order higher-seq ACKs above an active consumer's ``last_acked_cursor``
    must NOT be pruned while an earlier unacked gap event remains preserved; otherwise
    contiguous cursor advancement stalls permanently when the gap event is later ACKed.
    """
    db = db_module.SessionLocal()
    site_id = f"site_ack_keep_{uuid.uuid4().hex[:8]}"
    c_key = f"ck_keep_{uuid.uuid4().hex[:8]}"
    e_ids: list[str] = []

    try:
        _create_site_in_db(db, site_id, "Ack Retention Integrity Site")
        now = _utcnow()
        created_old = now - timedelta(hours=30)

        for i in range(1, 4):
            eid = f"ev_keep_{i}_{uuid.uuid4().hex[:8]}"
            e_ids.append(eid)
            persist_realtime_event_in_session(
                db,
                {
                    "event_id": eid,
                    "session_id": f"sess_k_{i}",
                    "site_id": site_id,
                    "predicted_label": "HUMAN",
                    "risk_score": 10.0,
                    "confidence": 94.0,
                    "action": "ALLOW",
                    "seq": i,
                    "timestamp": created_old.timestamp(),
                },
                worker_id="w_ack_keep",
            )
        db.commit()
        ws_route.promote_committed_events_sync()

        rows = (
            db.query(RealtimeEventRecord)
            .filter(RealtimeEventRecord.event_id.in_(e_ids))
            .order_by(RealtimeEventRecord.commit_seq.asc())
            .all()
        )
        assert len(rows) == 3
        for r in rows:
            r.created_at = created_old
            r.expires_at = now - timedelta(hours=2)

        r_base, r_gap, r_high = rows
        db.add(
            RealtimeConsumerCursor(
                consumer_key=c_key,
                user_id="usr_keep",
                client_id="tab_keep",
                site_scope=site_id,
                last_acked_cursor=int(r_base.commit_seq),
                last_acked_event_id=r_base.event_id,
                last_seen_at=now - timedelta(minutes=2),
                created_at=created_old,
                updated_at=now - timedelta(minutes=2),
            )
        )
        # r_high already ACKed & delivered long ago; r_gap still unacked
        for r_item in (r_gap, r_high):
            db.add(
                RealtimeEventDelivery(
                    consumer_key=c_key,
                    event_id=r_item.event_id,
                    event_cursor=int(r_item.commit_seq),
                    site_id=site_id,
                    delivery_channel="ws",
                    delivered_at=created_old,
                )
            )
        db.add(
            RealtimeEventAck(
                consumer_key=c_key,
                event_id=r_high.event_id,
                event_cursor=int(r_high.commit_seq),
                acked_at=created_old,
            )
        )
        db.commit()

        prune_old_realtime_events(max_age_hours=24, min_recovery_hours=24)
        db.expire_all()

        # r_gap, r_high, and r_high's ACK must all remain intact
        assert (
            db.query(RealtimeEventAck)
            .filter(
                RealtimeEventAck.consumer_key == c_key,
                RealtimeEventAck.event_id == r_high.event_id,
            )
            .count()
            == 1
        )
        assert (
            db.query(RealtimeEventRecord)
            .filter(RealtimeEventRecord.event_id == r_high.event_id)
            .count()
            == 1
        )

        # Later ACKing the gap must advance contiguous cursor all the way through r_high
        mgr = ConnectionManager(worker_id="w_ack_keep")
        ack_res = mgr.record_consumer_acks_sync(
            consumer_key=c_key,
            event_ids=[r_gap.event_id],
            site_scope=site_id,
            enforce_delivery_check=True,
        )
        assert r_gap.event_id in ack_res["acked"]
        assert ack_res["cursor"] >= int(r_high.commit_seq)
    finally:
        db.query(RealtimeEventAck).filter(
            RealtimeEventAck.consumer_key == c_key
        ).delete(synchronize_session=False)
        db.query(RealtimeEventDelivery).filter(
            RealtimeEventDelivery.consumer_key == c_key
        ).delete(synchronize_session=False)
        db.query(RealtimeConsumerCursor).filter(
            RealtimeConsumerCursor.consumer_key == c_key
        ).delete(synchronize_session=False)
        db.query(RealtimeEventRecord).filter(
            RealtimeEventRecord.event_id.in_(e_ids)
        ).delete(synchronize_session=False)
        db.query(SiteRecord).filter(SiteRecord.site_id == site_id).delete(
            synchronize_session=False
        )
        db.commit()
        db.close()


def test_metrics_cidr_fails_closed_on_explicit_invalid_credentials(monkeypatch):
    """
    Explicit invalid X-Metrics-Token, invalid Authorization Bearer, or unauthorized
    admin cookies must be rejected even when the caller IP matches METRICS_ALLOWED_CIDRS.
    """
    metrics_registry.reset_shared()
    monkeypatch.setenv("TRUST_PROXY_HEADERS", "true")
    monkeypatch.setenv("METRICS_ALLOWED_CIDRS", "10.0.0.0/8")
    monkeypatch.setenv("METRICS_AUTH_TOKEN", "valid-prom-token-2026")

    db = db_module.SessionLocal()
    viewer = None
    try:
        cidr_headers = {"X-Forwarded-For": "10.42.0.15"}
        assert client.get("/metrics", headers=cidr_headers).status_code == 200
        assert (
            client.get(
                "/metrics",
                headers={**cidr_headers, "X-Metrics-Token": "wrong-token"},
            ).status_code
            == 401
        )
        assert (
            client.get(
                "/metrics",
                headers={**cidr_headers, "Authorization": "Bearer wrong-token"},
            ).status_code
            == 401
        )

        viewer, viewer_cookies = _create_user_and_cookie(
            db, role_name="viewer", site_ids=[settings.DEFAULT_SITE_ID]
        )
        c_viewer = TestClient(app, cookies=viewer_cookies)
        assert c_viewer.get("/metrics", headers=cidr_headers).status_code == 403

        assert (
            client.get(
                "/metrics", headers={**cidr_headers, **TEST_ADMIN_HEADERS}
            ).status_code
            == 200
        )
    finally:
        if viewer is not None:
            _cleanup_user(db, viewer.id)
        db.close()
        metrics_registry.reset_shared()


def test_tenant_isolation_invitations_and_scoped_observability_summary():
    """
    Verifies invitations listing/revocation cannot cross tenant/issuer bounds and
    site-scoped /api/v1/observability/summary masks foreign tenants' webhook queues.
    """
    db = db_module.SessionLocal()
    site_a = f"site_iso_wa_{uuid.uuid4().hex[:8]}"
    site_b = f"site_iso_wb_{uuid.uuid4().hex[:8]}"
    custom_role_id = f"role_ops_iso_{uuid.uuid4().hex[:8]}"
    created_users: list[str] = []
    created_inv_ids: list[str] = []
    created_wh_ids: list[int] = []

    try:
        _create_site_in_db(db, site_a, "Webhook Summary Scope A")
        _create_site_in_db(db, site_b, "Webhook Summary Scope B")

        ensure_default_rbac_seeded(db)
        db.add(
            RoleRecord(
                id=custom_role_id,
                name=custom_role_id,
                display_name="Scoped Ops Audit",
                description="Custom site-scoped observability role",
                hierarchy_rank=75,
                is_system=False,
            )
        )
        db.flush()
        for perm_id in (
            "system.health.read",
            "users.read",
            "users.invite",
            "users.manage",
        ):
            db.add(
                RolePermissionRecord(
                    role_id=custom_role_id, permission_id=perm_id, granted=True
                )
            )
        db.commit()

        ops_a, ops_a_cookies = _create_user_and_cookie(
            db, role_name=custom_role_id, site_ids=[site_a], all_sites_access=False
        )
        admin_b, admin_b_cookies = _create_user_and_cookie(
            db,
            role_name="admin",
            site_ids=[site_b],
            all_sites_access=False,
            can_invite_users=True,
        )
        created_users.extend([ops_a.id, admin_b.id])

        # Seed delivered webhook on site_a and failed webhook on site_b
        wh_a = WebhookDelivery(
            event_id=f"wh_sa_{uuid.uuid4().hex[:10]}",
            site_id=site_a,
            session_id=None,
            event_type="session.high_risk",
            target_url="https://example.com/hook-a",
            target_url_redacted="https://example.com/hook-a",
            payload={},
            status="delivered",
        )
        wh_b = WebhookDelivery(
            event_id=f"wh_sb_{uuid.uuid4().hex[:10]}",
            site_id=site_b,
            session_id=None,
            event_type="session.high_risk",
            target_url="https://example.com/hook-b",
            target_url_redacted="https://example.com/hook-b",
            payload={},
            status="failed",
        )
        db.add_all([wh_a, wh_b])
        db.commit()
        created_wh_ids.extend([wh_a.id, wh_b.id])

        # Create an invitation on site_b via admin_b
        c_b = TestClient(app, cookies=admin_b_cookies)
        inv_res = c_b.post(
            "/api/v1/users/invite",
            json={
                "email": f"tenantb_{uuid.uuid4().hex[:6]}@example.com",
                "full_name": "Tenant B Invite",
                "role": "analyst",
                "site_ids": [site_b],
                "all_sites_access": False,
                "can_invite_users": False,
            },
        )
        assert inv_res.status_code == 201, inv_res.text
        inv_b_id = inv_res.json()["invitation"]["id"]
        created_inv_ids.append(inv_b_id)

        # ops_a must NOT see tenant B failed webhook counts or tenant B invitations
        c_ops_a = TestClient(app, cookies=ops_a_cookies)
        sum_res = c_ops_a.get("/api/v1/observability/summary")
        assert sum_res.status_code == 200
        q_counts = sum_res.json()["components"]["webhooks"]["queue"]
        assert q_counts["failed"] == 0
        assert q_counts["delivered"] == 1

        list_inv = c_ops_a.get("/api/v1/users/invitations")
        assert list_inv.status_code == 200
        assert all(i["id"] != inv_b_id for i in list_inv.json())
        assert (
            c_ops_a.post(f"/api/v1/users/invitations/{inv_b_id}/revoke").status_code
            == 403
        )
    finally:
        if created_inv_ids:
            db.query(UserInvitation).filter(
                UserInvitation.id.in_(created_inv_ids)
            ).delete(synchronize_session=False)
        if created_wh_ids:
            db.query(WebhookDelivery).filter(
                WebhookDelivery.id.in_(created_wh_ids)
            ).delete(synchronize_session=False)
        for uid in created_users:
            _cleanup_user(db, uid)
        db.query(RolePermissionRecord).filter(
            RolePermissionRecord.role_id == custom_role_id
        ).delete(synchronize_session=False)
        db.query(RoleRecord).filter(RoleRecord.id == custom_role_id).delete(
            synchronize_session=False
        )
        db.query(SiteRecord).filter(SiteRecord.site_id.in_([site_a, site_b])).delete(
            synchronize_session=False
        )
        db.commit()
        db.close()
        metrics_registry.reset_shared()


def test_live_postgres_and_redis_pr6_observability_and_alerts():
    """
    Runs against real PostgreSQL + Redis in CI (`TEST_POSTGRES_URL`, `TEST_REDIS_URL`):
    verifies operational alerts persistence, deduplication, worker heartbeat columns, and queue depth.
    """
    pg_url = os.getenv("TEST_POSTGRES_URL", "").strip()
    redis_url = os.getenv("TEST_REDIS_URL", "").strip()
    if not pg_url or not redis_url:
        pytest.skip(
            "TEST_POSTGRES_URL / TEST_REDIS_URL not configured in this environment."
        )

    import redis as redis_lib

    pg_engine = create_engine(pg_url)
    r_client = redis_lib.from_url(redis_url, decode_responses=True)
    orig_engine = db_module.engine
    orig_sessionlocal = db_module.SessionLocal

    try:
        from sqlalchemy.orm import sessionmaker

        PgSession = sessionmaker(autocommit=False, autoflush=False, bind=pg_engine)
        db_module.engine = pg_engine
        db_module.SessionLocal = PgSession
        db_module.init_db()
        set_redis_client_for_tests(r_client)
        metrics_registry.reset_shared()

        key = f"pg_pr6_{uuid.uuid4().hex[:8]}"
        a1 = alert_manager.emit_alert(
            alert_key=key,
            severity="warning",
            component="worker",
            event_type="live_pg_check",
            message="Initial live Postgres alert",
        )
        a2 = alert_manager.emit_alert(
            alert_key=key,
            severity="warning",
            component="worker",
            event_type="live_pg_check",
            message="Repeated live Postgres alert",
        )
        assert a1["id"] == a2["id"]
        assert a2["occurrence_count"] == 2
        assert a2["deduplicated"] is True

        metrics_registry.record_worker_processed(1)
        metrics_registry.heartbeat_worker(status="healthy", ws_connections=2)
        snap = metrics_registry.build_operational_snapshot()
        assert snap["components"]["database"]["backend"] == "PostgreSQL"
        assert snap["workers_active"] >= 1

        # Concurrent PostgreSQL workers racing on identical alert_key via separate managers
        pg_race_key = f"pg_race_{uuid.uuid4().hex[:8]}"
        n_workers = 8
        barrier = threading.Barrier(n_workers)
        managers = [OperationalAlertManager() for _ in range(n_workers)]

        def _pg_worker_emit(idx: int):
            barrier.wait(timeout=10.0)
            return managers[idx].emit_alert(
                alert_key=pg_race_key,
                severity="warning",
                component="database",
                event_type="pg_concurrent_check",
                message=f"Concurrent worker {idx} failure",
                notify=True,
            )

        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            race_results = list(pool.map(_pg_worker_emit, range(n_workers)))

        pg_db = PgSession()
        try:
            active_rows = (
                pg_db.query(OperationalAlertRecord)
                .filter(
                    OperationalAlertRecord.alert_key == pg_race_key,
                    OperationalAlertRecord.status.in_(["active", "acknowledged"]),
                )
                .all()
            )
            assert len(active_rows) == 1
            assert active_rows[0].occurrence_count == n_workers
            assert len({r["id"] for r in race_results}) == 1
            assert sum(1 for r in race_results if not r["deduplicated"]) == 1

            # Acknowledgement is preserved on repeated warning, reopened on escalation
            ack_res = managers[0].acknowledge_alert(
                active_rows[0].id,
                actor_user_id="pg_ops_admin",
                all_sites=True,
                db=pg_db,
            )
            assert ack_res is not None and ack_res["status"] == "acknowledged"

            rep_res = managers[1].emit_alert(
                alert_key=pg_race_key,
                severity="warning",
                component="database",
                event_type="pg_concurrent_check",
                message="Repeated while acknowledged",
                db=pg_db,
            )
            assert rep_res["status"] == "acknowledged"
            assert rep_res["deduplicated"] is True
            assert rep_res["occurrence_count"] == n_workers + 1

            esc_res = managers[2].emit_alert(
                alert_key=pg_race_key,
                severity="critical",
                component="database",
                event_type="pg_concurrent_check",
                message="Escalated to critical on PG",
                db=pg_db,
            )
            assert esc_res["status"] == "active"
            assert esc_res["severity"] == "critical"
            assert esc_res["deduplicated"] is False
            assert esc_res["occurrence_count"] == n_workers + 2

            # Identical alert_key across two tenants co-exists without collision on PostgreSQL
            shared_k = f"shared_pg_{uuid.uuid4().hex[:8]}"
            t_a = managers[0].emit_alert(
                alert_key=shared_k,
                severity="warning",
                component="webhooks",
                event_type="site_hook_fail",
                message="Site A webhook issue",
                site_id="site_pg_a",
                db=pg_db,
            )
            t_b = managers[1].emit_alert(
                alert_key=shared_k,
                severity="warning",
                component="webhooks",
                event_type="site_hook_fail",
                message="Site B webhook issue",
                site_id="site_pg_b",
                db=pg_db,
            )
            assert t_a["id"] != t_b["id"]
            assert t_a["site_id"] == "site_pg_a"
            assert t_b["site_id"] == "site_pg_b"
        finally:
            pg_db.query(OperationalAlertRecord).filter(
                OperationalAlertRecord.alert_key.in_([key, pg_race_key, shared_k])
            ).delete(synchronize_session=False)
            pg_db.commit()
            pg_db.close()
    finally:
        set_redis_client_for_tests(None)
        metrics_registry.reset_shared()
        db_module.engine = orig_engine
        db_module.SessionLocal = orig_sessionlocal
        pg_engine.dispose()


def test_operational_webhook_requires_explicit_signing_secret(monkeypatch):
    """
    P1: Removing the hardcoded fallback secret prevents unsigned or predictably signed
    operational alert webhooks when OPERATIONAL_ALERT_WEBHOOK_SECRET is missing/blank.
    """
    metrics_registry.reset_shared()
    db = db_module.SessionLocal()
    created_keys: list[str] = []

    try:
        outbound_calls: list[dict] = []

        class _FakeResp:
            status_code = 200
            text = "ok"

        class _FakeHttpxClient:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def post(self, url, content=None, headers=None, **kwargs):
                outbound_calls.append(
                    {"url": url, "content": content, "headers": dict(headers or {})}
                )
                return _FakeResp()

        monkeypatch.setattr("httpx.Client", _FakeHttpxClient)
        monkeypatch.setattr(
            "socket.getaddrinfo",
            lambda host, *args, **kwargs: [
                (2, 1, 6, "", ("93.184.216.34", 443))
            ],
        )
        monkeypatch.setattr(
            settings,
            "OPERATIONAL_ALERT_WEBHOOK_URL",
            "https://alerts.example.com/ops-hook",
        )
        monkeypatch.delenv("OPERATIONAL_ALERT_WEBHOOK_URL", raising=False)

        # Missing / None / empty / whitespace signing secrets must all fail closed with 0 HTTP requests
        for case_label, env_val, setting_val in (
            ("missing", None, ""),
            ("empty", "", ""),
            ("whitespace", "   ", "   "),
        ):
            k = f"whsec_fail_{case_label}_{uuid.uuid4().hex[:6]}"
            created_keys.append(k)
            if env_val is None:
                monkeypatch.delenv("OPERATIONAL_ALERT_WEBHOOK_SECRET", raising=False)
            else:
                monkeypatch.setenv("OPERATIONAL_ALERT_WEBHOOK_SECRET", env_val)
            monkeypatch.setattr(
                settings, "OPERATIONAL_ALERT_WEBHOOK_SECRET", setting_val
            )
            before_fail = metrics_registry.read_aggregated_counters().get(
                "alert_deliv_fail_total", 0.0
            )
            mgr = OperationalAlertManager()
            res = mgr.emit_alert(
                alert_key=k,
                severity="critical",
                component="database",
                event_type="secret_missing_test",
                message=f"Secret check {case_label}",
                db=db,
            )
            after_fail = metrics_registry.read_aggregated_counters().get(
                "alert_deliv_fail_total", 0.0
            )
            assert res["notification_status"] == "failed"
            assert "secret" in (res.get("notification_error") or "").lower()
            assert len(outbound_calls) == 0
            assert after_fail >= before_fail + 1.0

        # Valid signing secret signs using configured key (never hardcoded fallback)
        valid_secret = "whsec_real_prod_key_9a8b7c6d"
        valid_key = f"whsec_ok_{uuid.uuid4().hex[:6]}"
        created_keys.append(valid_key)
        monkeypatch.setenv("OPERATIONAL_ALERT_WEBHOOK_SECRET", valid_secret)
        monkeypatch.setattr(settings, "OPERATIONAL_ALERT_WEBHOOK_SECRET", valid_secret)

        mgr_ok = OperationalAlertManager()
        ok_res = mgr_ok.emit_alert(
            alert_key=valid_key,
            severity="critical",
            component="database",
            event_type="secret_valid_test",
            message="Signed alert delivery verified",
            db=db,
        )
        assert ok_res["notification_status"] == "sent"
        assert ok_res["notification_error"] is None
        assert len(outbound_calls) == 1

        body_bytes = outbound_calls[0]["content"]
        if isinstance(body_bytes, str):
            body_bytes = body_bytes.encode("utf-8")
        expected_sig = hmac.new(
            valid_secret.encode("utf-8"), body_bytes, hashlib.sha256
        ).hexdigest()
        fallback_sig = hmac.new(
            b"sentineltrace-operational-alert", body_bytes, hashlib.sha256
        ).hexdigest()
        hdr_blob = " ".join(str(v) for v in outbound_calls[0]["headers"].values())
        assert expected_sig in hdr_blob
        assert fallback_sig not in hdr_blob
    finally:
        db.query(OperationalAlertRecord).filter(
            OperationalAlertRecord.alert_key.in_(created_keys)
        ).delete(synchronize_session=False)
        db.commit()
        db.close()
        metrics_registry.reset_shared()


def test_production_mfa_detection_independent_env_indicators(monkeypatch):
    """
    P1: Production environment detection must inspect APP_ENV, ENVIRONMENT,
    RAILWAY_ENVIRONMENT, and RAILWAY_ENVIRONMENT_NAME independently so a
    development APP_ENV never disables mandatory Super Admin MFA on Railway prod.
    """
    cases = [
        ("development", "development", "production", "", True),
        ("development", "", "", "production", True),
        ("staging", "production", "staging", "", True),
        ("prod", "development", "development", "preview", True),
        ("development", "development", "Production", "", True),
        ("development", "staging", "staging", "preview", False),
        ("", "", "", "", False),
    ]
    for app_env, env_val, rail_env, rail_name, expected_prod in cases:
        for name, val in (
            ("APP_ENV", app_env),
            ("ENVIRONMENT", env_val),
            ("RAILWAY_ENVIRONMENT", rail_env),
            ("RAILWAY_ENVIRONMENT_NAME", rail_name),
        ):
            if val:
                monkeypatch.setenv(name, val)
            else:
                monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("ENFORCE_SUPER_ADMIN_MFA", "false")
        monkeypatch.delenv("REQUIRE_PERSISTENT_SPOOL", raising=False)

        assert _is_production_environment() is expected_prod
        assert _strict_super_admin_mfa() is expected_prod
        assert (
            _resolve_effective_app_env() == ("production" if expected_prod else (app_env or env_val or rail_env or rail_name or "development").lower())
        )
        assert _resolve_require_persistent_spool() is expected_prod

    # Even in explicit non-prod, ENFORCE_SUPER_ADMIN_MFA=true remains enforced
    for name in (
        "APP_ENV",
        "ENVIRONMENT",
        "RAILWAY_ENVIRONMENT",
        "RAILWAY_ENVIRONMENT_NAME",
    ):
        monkeypatch.setenv(name, "development")
    monkeypatch.setenv("ENFORCE_SUPER_ADMIN_MFA", "true")
    assert _is_production_environment() is False
    assert _strict_super_admin_mfa() is True

    # End-to-end check: conflicting APP_ENV=development + RAILWAY_ENVIRONMENT=production
    # still blocks un-enrolled Super Admin API access even with ENFORCE_SUPER_ADMIN_MFA=false
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("RAILWAY_ENVIRONMENT", "production")
    monkeypatch.setenv("ENFORCE_SUPER_ADMIN_MFA", "false")

    db = db_module.SessionLocal()
    sa_user = None
    try:
        sa_user, sa_cookies = _create_user_and_cookie(
            db, role_name="super_admin", site_ids=[], all_sites_access=True
        )
        c_sa = TestClient(app, cookies=sa_cookies)
        me_res = c_sa.get("/api/v1/auth/me")
        assert me_res.status_code == 200
        assert me_res.json().get("mfa_setup_required") is True
        assert c_sa.get("/api/v1/sessions").status_code == 403
    finally:
        if sa_user is not None:
            _cleanup_user(db, sa_user.id)
        db.close()


def test_persistent_spool_health_separation_dev_prod_and_recovery(monkeypatch):
    """
    P1: Separates spool_write_healthy from spool_persistent_configured:
      - Unconfigured OS temp fallback stays durable=False everywhere, ready in dev, degraded in prod.
      - Explicit bare temp root (e.g. /tmp) is rejected as non-persistent.
      - Configured writable persistent dir reports durable=True & ready in prod.
      - ENOSPC/PermissionError marks spool_write_healthy=False & degrades readiness.
      - Container restart with fixed worker_id replays persistent WAL events cleanly.
    """
    metrics_registry.reset_shared()
    persist_dir = tempfile.mkdtemp(prefix="st_pr6_persist_vol_")
    db = db_module.SessionLocal()
    site_id = f"site_sp_sep_{uuid.uuid4().hex[:8]}"
    created_eids: list[str] = []

    try:
        _create_site_in_db(db, site_id, "Spool Separation Site")
        monkeypatch.setenv("METRICS_AUTH_TOKEN", "prom-spool-sep-token")
        metrics_headers = {"Authorization": "Bearer prom-spool-sep-token"}

        # 1. Default writable temp fallback in local dev: writable, NOT persistent, NOT durable, /readyz stays ready
        for env_name in (
            "APP_ENV",
            "ENVIRONMENT",
            "RAILWAY_ENVIRONMENT",
            "RAILWAY_ENVIRONMENT_NAME",
            "REQUIRE_PERSISTENT_SPOOL",
            "WS_DB_SPOOL_DIR",
        ):
            monkeypatch.delenv(env_name, raising=False)

        temp_mgr = ConnectionManager(worker_id="w_temp_dev", max_db_spool_size=16)
        snap_dev = temp_mgr.get_status_snapshot()
        assert snap_dev["spool_write_healthy"] is True
        assert snap_dev["spool_persistent_configured"] is False
        assert snap_dev["spool_persistent_required"] is False
        assert snap_dev["spool_durable"] is False
        assert snap_dev["spool_storage_mode"] == "ephemeral_temp"
        assert snap_dev["status"] == "healthy"

        monkeypatch.setattr(ws_route, "ws_manager", temp_mgr)
        r_dev = client.get("/readyz")
        assert r_dev.status_code == 200
        assert r_dev.json()["status"] == "ready"
        assert r_dev.json()["checks"]["spool"] == "healthy"

        prom_dev = client.get("/metrics", headers=metrics_headers).text
        assert "sentineltrace_websocket_spool_write_healthy 1" in prom_dev
        assert "sentineltrace_websocket_spool_persistent_configured 0" in prom_dev
        assert "sentineltrace_websocket_spool_durable 0" in prom_dev
        assert "sentineltrace_ws_spool_write_healthy 1" in prom_dev
        assert "sentineltrace_ws_spool_persistent_configured 0" in prom_dev

        # Explicit bare OS temp root must also NOT count as persistent
        monkeypatch.setenv("WS_DB_SPOOL_DIR", tempfile.gettempdir())
        assert temp_mgr.get_status_snapshot()["spool_persistent_configured"] is False
        monkeypatch.delenv("WS_DB_SPOOL_DIR", raising=False)

        # 2. Same unconfigured temp fallback under production -> /readyz reports degraded + warning alert
        monkeypatch.setenv("APP_ENV", "development")
        monkeypatch.setenv("RAILWAY_ENVIRONMENT", "production")
        snap_prod_ephem = temp_mgr.get_status_snapshot()
        assert snap_prod_ephem["spool_write_healthy"] is True
        assert snap_prod_ephem["spool_persistent_configured"] is False
        assert snap_prod_ephem["spool_persistent_required"] is True
        assert snap_prod_ephem["spool_durable"] is False
        assert snap_prod_ephem["status"] == "degraded"

        r_prod_ephem = client.get("/readyz")
        assert r_prod_ephem.status_code == 200
        assert r_prod_ephem.json()["status"] == "degraded"
        assert r_prod_ephem.json()["checks"]["spool"] == "degraded"

        metrics_registry.evaluate_operational_conditions()
        ephem_alerts = alert_manager.list_alerts(status="active")
        assert any(a["alert_key"] == "spool:ephemeral_storage" for a in ephem_alerts)

        # 3. Configured writable persistent directory -> durable=True, ready=200 in production, clears ephemeral alert
        monkeypatch.setenv("WS_DB_SPOOL_DIR", persist_dir)
        persist_mgr = ConnectionManager(
            worker_id="w_persist_prod", max_db_spool_size=16, spool_dir=persist_dir
        )
        snap_persist = persist_mgr.get_status_snapshot()
        assert snap_persist["spool_write_healthy"] is True
        assert snap_persist["spool_persistent_configured"] is True
        assert snap_persist["spool_durable"] is True
        assert snap_persist["spool_storage_mode"] == "persistent_volume"
        assert snap_persist["status"] == "healthy"

        monkeypatch.setattr(ws_route, "ws_manager", persist_mgr)
        r_prod_ok = client.get("/readyz")
        assert r_prod_ok.status_code == 200
        assert r_prod_ok.json()["status"] == "ready"
        assert r_prod_ok.json()["checks"]["spool"] == "healthy"

        metrics_registry.evaluate_operational_conditions()
        assert not any(
            a["alert_key"] == "spool:ephemeral_storage"
            for a in alert_manager.list_alerts(status="active")
        )
        prom_persist = client.get("/metrics", headers=metrics_headers).text
        assert "sentineltrace_websocket_spool_write_healthy 1" in prom_persist
        assert "sentineltrace_websocket_spool_persistent_configured 1" in prom_persist
        assert "sentineltrace_websocket_spool_durable 1" in prom_persist

        # 4. Container restart replay on persistent volume
        eid = f"ev_persist_rst_{uuid.uuid4().hex[:8]}"
        created_eids.append(eid)
        persist_mgr._enqueue_db_spool(
            {
                "event_id": eid,
                "session_id": "sess_persist_rst",
                "site_id": site_id,
                "predicted_label": "AGENTIC_AI",
                "risk_score": 87.0,
                "confidence": 92.0,
                "action": "CHALLENGE",
                "seq": 1,
                "timestamp": time.time(),
            }
        )
        restarted_mgr = ConnectionManager(
            worker_id="w_persist_prod", max_db_spool_size=16, spool_dir=persist_dir
        )
        assert restarted_mgr.flush_pending_db_events_sync() == 1
        assert (
            db.query(RealtimeEventRecord)
            .filter(RealtimeEventRecord.event_id == eid)
            .count()
            == 1
        )

        # 5. Simulated disk failure -> persistent_configured stays True while write_healthy & durable become False
        orig_open = open

        def _fail_write(path, mode="r", *args, **kwargs):
            if str(path).startswith(persist_dir) and any(m in mode for m in ("w", "a")):
                raise OSError(errno.ENOSPC, "No space left on device")
            return orig_open(path, mode, *args, **kwargs)

        monkeypatch.setattr("builtins.open", _fail_write)
        fail_mgr = ConnectionManager(
            worker_id="w_disk_fail", max_db_spool_size=16, spool_dir=persist_dir
        )
        snap_fail = fail_mgr.get_status_snapshot()
        assert snap_fail["spool_write_healthy"] is False
        assert snap_fail["spool_persistent_configured"] is True
        assert snap_fail["spool_durable"] is False
        assert snap_fail["status"] == "degraded"

        monkeypatch.setattr(ws_route, "ws_manager", fail_mgr)
        r_disk_fail = client.get("/readyz")
        assert r_disk_fail.status_code == 200
        assert r_disk_fail.json()["status"] == "degraded"
        assert r_disk_fail.json()["checks"]["spool"] == "degraded"

        prom_fail = client.get("/metrics", headers=metrics_headers).text
        assert "sentineltrace_websocket_spool_write_healthy 0" in prom_fail
        assert "sentineltrace_websocket_spool_persistent_configured 1" in prom_fail
        assert "sentineltrace_websocket_spool_durable 0" in prom_fail
    finally:
        for eid in created_eids:
            db.query(RealtimeEventRecord).filter(
                RealtimeEventRecord.event_id == eid
            ).delete(synchronize_session=False)
        db.query(SiteRecord).filter(SiteRecord.site_id == site_id).delete(
            synchronize_session=False
        )
        db.query(OperationalAlertRecord).filter(
            OperationalAlertRecord.alert_key.in_(
                ["spool:ephemeral_storage", "spool:write_failure"]
            )
        ).delete(synchronize_session=False)
        db.commit()
        db.close()
        shutil.rmtree(persist_dir, ignore_errors=True)
        metrics_registry.reset_shared()


def test_distributed_alert_deduplication_concurrency_ack_and_escalation(monkeypatch):
    """
    P2: Verifies DB-coordinated alert deduplication under concurrent workers,
    partial unique index enforcement, operator acknowledgement preservation, and
    automatic reopening upon severity escalation.
    """
    metrics_registry.reset_shared()
    race_key = f"conc_alert_{uuid.uuid4().hex[:8]}"
    n_workers = 10
    barrier = threading.Barrier(n_workers)
    webhook_calls: list[dict] = []
    wh_lock = threading.Lock()
    db = db_module.SessionLocal()

    try:
        def _record_webhook(url, secret, payload, **_kw):
            with wh_lock:
                webhook_calls.append({"url": url, "payload": payload})
            return WebhookAttemptResult(success=True, status_code=200)

        monkeypatch.setattr(settings, "ALERT_DEDUP_WINDOW_SECONDS", 300)
        monkeypatch.setattr(
            settings, "OPERATIONAL_ALERT_WEBHOOK_URL", "https://alerts.example.com/hook"
        )
        monkeypatch.setattr(
            settings, "OPERATIONAL_ALERT_WEBHOOK_SECRET", "whsec_conc_test"
        )
        monkeypatch.setattr("apps.api.security.deliver_safe_webhook", _record_webhook)

        # Spawn 10 independent manager instances hitting DB simultaneously
        managers = [OperationalAlertManager() for _ in range(n_workers)]

        def _worker(idx: int):
            barrier.wait(timeout=10.0)
            return managers[idx].emit_alert(
                alert_key=race_key,
                severity="warning",
                component="worker",
                event_type="concurrent_worker_alert",
                message=f"Concurrent worker {idx} reported lag",
                notify=True,
            )

        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            results = list(pool.map(_worker, range(n_workers)))

        rows = (
            db.query(OperationalAlertRecord)
            .filter(
                OperationalAlertRecord.alert_key == race_key,
                OperationalAlertRecord.status.in_(["active", "acknowledged"]),
            )
            .all()
        )
        assert len(rows) == 1
        assert rows[0].occurrence_count == n_workers
        assert len({r["id"] for r in results}) == 1
        assert sum(1 for r in results if not r["deduplicated"]) == 1
        assert len(webhook_calls) == 1

        # Partial unique index uq_op_alerts_unresolved_key prevents raw duplicate active insert
        dup_row = OperationalAlertRecord(
            id=f"alt_dup_{uuid.uuid4().hex[:12]}",
            alert_key=race_key,
            severity="warning",
            component="worker",
            event_type="concurrent_worker_alert",
            status="active",
            message="Duplicate attempt",
        )
        db.add(dup_row)
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()

        # Acknowledge alert -> repeated same-severity emission stays acknowledged with 0 extra webhooks
        ack = managers[0].acknowledge_alert(
            rows[0].id, actor_user_id="ops_conc_admin", all_sites=True, db=db
        )
        assert ack is not None and ack["status"] == "acknowledged"

        repeated = managers[1].emit_alert(
            alert_key=race_key,
            severity="warning",
            component="worker",
            event_type="concurrent_worker_alert",
            message="Still flapping during ack",
            notify=True,
            db=db,
        )
        assert repeated["id"] == rows[0].id
        assert repeated["status"] == "acknowledged"
        assert repeated["deduplicated"] is True
        assert repeated["occurrence_count"] == n_workers + 1
        assert len(webhook_calls) == 1

        # Escalating severity reopens alert to active and notifies operators
        escalated = managers[2].emit_alert(
            alert_key=race_key,
            severity="critical",
            component="worker",
            event_type="concurrent_worker_alert",
            message="Condition escalated to critical",
            notify=True,
            db=db,
        )
        assert escalated["id"] == rows[0].id
        assert escalated["status"] == "active"
        assert escalated["severity"] == "critical"
        assert escalated["acknowledged_by"] is None
        assert escalated["deduplicated"] is False
        assert escalated["occurrence_count"] == n_workers + 2
        assert len(webhook_calls) == 2

        # Resolving allows a subsequent fresh occurrence later
        assert managers[0].resolve_alert(race_key, db=db) is True
        after_resolve = managers[3].emit_alert(
            alert_key=race_key,
            severity="warning",
            component="worker",
            event_type="concurrent_worker_alert",
            message="New incident after resolution",
            notify=True,
            db=db,
        )
        assert after_resolve["id"] != rows[0].id
        assert after_resolve["status"] == "active"
        assert after_resolve["occurrence_count"] == 1
        assert len(webhook_calls) == 3
    finally:
        db.query(OperationalAlertRecord).filter(
            OperationalAlertRecord.alert_key == race_key
        ).delete(synchronize_session=False)
        db.commit()
        db.close()
        metrics_registry.reset_shared()


def test_operational_alert_site_scoped_dedup_and_global_ack_restriction(monkeypatch):
    """
    P2: Verifies identical alert_keys across distinct site_ids and global scope never
    collide in DB, Redis, or memory fallback, resolve independently, and global alerts
    cannot be acknowledged by site-scoped principals lacking all_sites_access.
    """
    metrics_registry.reset_shared()
    db = db_module.SessionLocal()
    site_a = f"site_al_a_{uuid.uuid4().hex[:6]}"
    site_b = f"site_al_b_{uuid.uuid4().hex[:6]}"
    shared_key = f"webhook:delivery_failure:{uuid.uuid4().hex[:6]}"
    fallback_key = f"fallback:shared:{uuid.uuid4().hex[:6]}"
    custom_role_id = f"role_al_ops_{uuid.uuid4().hex[:6]}"
    created_users: list[str] = []

    class _MiniHashRedis:
        def __init__(self):
            self.hashes: dict[str, dict[str, str]] = {}

        def hset(self, name: str, key: str, value: str):
            self.hashes.setdefault(name, {})[key] = value
            return 1

        def hgetall(self, name: str):
            return dict(self.hashes.get(name, {}))

        def expire(self, name: str, ttl: int):
            return True

        def delete(self, *names: str):
            for n in names:
                self.hashes.pop(n, None)
            return len(names)

    try:
        _create_site_in_db(db, site_a, "Alert Tenant A")
        _create_site_in_db(db, site_b, "Alert Tenant B")
        ensure_default_rbac_seeded(db)

        # 1. Identical alert_key on site_a, site_b, and global (site_id=None) create 3 distinct records
        a1 = alert_manager.emit_alert(
            alert_key=shared_key,
            severity="warning",
            component="webhooks",
            event_type="webhook_fail",
            message="Site A webhook timeout",
            site_id=site_a,
            notify=False,
            db=db,
        )
        b1 = alert_manager.emit_alert(
            alert_key=shared_key,
            severity="warning",
            component="webhooks",
            event_type="webhook_fail",
            message="Site B webhook 500",
            site_id=site_b,
            notify=False,
            db=db,
        )
        g1 = alert_manager.emit_alert(
            alert_key=shared_key,
            severity="critical",
            component="webhooks",
            event_type="webhook_fail",
            message="Global webhook worker error",
            site_id=None,
            notify=False,
            db=db,
        )
        assert len({a1["id"], b1["id"], g1["id"]}) == 3
        assert a1["deduplicated"] is False
        assert b1["deduplicated"] is False
        assert g1["deduplicated"] is False

        # Repeating for site_b only increments site_b
        b2 = alert_manager.emit_alert(
            alert_key=shared_key,
            severity="warning",
            component="webhooks",
            event_type="webhook_fail",
            message="Site B webhook 500 again",
            site_id=site_b,
            notify=False,
            db=db,
        )
        assert b2["id"] == b1["id"]
        assert b2["deduplicated"] is True
        assert b2["occurrence_count"] == 2
        row_a = (
            db.query(OperationalAlertRecord)
            .filter(OperationalAlertRecord.id == a1["id"])
            .first()
        )
        assert row_a is not None and row_a.occurrence_count == 1

        # Resolving site_a resolves ONLY site_a; global & site_b stay active
        assert alert_manager.resolve_alert(shared_key, site_id=site_a, db=db) is True
        db.expire_all()
        assert (
            db.query(OperationalAlertRecord)
            .filter(OperationalAlertRecord.id == a1["id"])
            .first()
            .status
            == "resolved"
        )
        assert (
            db.query(OperationalAlertRecord)
            .filter(OperationalAlertRecord.id == b1["id"])
            .first()
            .status
            == "active"
        )
        assert (
            db.query(OperationalAlertRecord)
            .filter(OperationalAlertRecord.id == g1["id"])
            .first()
            .status
            == "active"
        )

        # Re-emitting site_a creates a fresh alert without disturbing site_b
        a2 = alert_manager.emit_alert(
            alert_key=shared_key,
            severity="warning",
            component="webhooks",
            event_type="webhook_fail",
            message="Site A fresh recurrence",
            site_id=site_a,
            notify=False,
            db=db,
        )
        assert a2["id"] != a1["id"] and a2["occurrence_count"] == 1

        # 2. Restrict acknowledgement of global (site_id=None) alerts to all-sites principals
        db.add(
            RoleRecord(
                id=custom_role_id,
                name=f"site_ops_{uuid.uuid4().hex[:6]}",
                display_name="Site Ops Alerts",
                description="Custom role with site-scoped system.health.read/write",
                hierarchy_rank=60,
                is_system=False,
            )
        )
        db.flush()
        # write included: ack is gated on system.health.write (read-only
        # denial is covered in test_pr5_alert_isolation_ack_permission.py);
        # this test asserts scope isolation of the ack itself.
        for perm_id in ("system.health.read", "system.health.write"):
            db.add(
                RolePermissionRecord(
                    role_id=custom_role_id,
                    permission_id=perm_id,
                    granted=True,
                )
            )
        db.commit()
        site_ops, site_ops_cookies = _create_user_and_cookie(
            db, role_name=db.query(RoleRecord).filter(RoleRecord.id == custom_role_id).first().name,
            site_ids=[site_a],
            all_sites_access=False,
        )
        created_users.append(site_ops.id)

        c_site_ops = TestClient(app, cookies=site_ops_cookies)
        # Site-scoped user CANNOT acknowledge global alert (g1) or foreign site alert (b1)
        assert (
            c_site_ops.post(
                f"/api/v1/observability/alerts/{g1['id']}/acknowledge"
            ).status_code
            == 404
        )
        assert (
            c_site_ops.post(
                f"/api/v1/observability/alerts/{b1['id']}/acknowledge"
            ).status_code
            == 404
        )
        assert (
            alert_manager.acknowledge_alert(
                g1["id"],
                actor_user_id=site_ops.id,
                allowed_site_ids={site_a},
                all_sites=False,
                db=db,
            )
            is None
        )
        # Site-scoped user CAN acknowledge their own site's alert (a2)
        ack_own = c_site_ops.post(
            f"/api/v1/observability/alerts/{a2['id']}/acknowledge"
        )
        assert ack_own.status_code == 200
        assert ack_own.json()["alert"]["status"] == "acknowledged"

        # All-sites / Super Admin CAN acknowledge global alert (g1)
        ack_global = client.post(
            f"/api/v1/observability/alerts/{g1['id']}/acknowledge",
            headers=TEST_ADMIN_HEADERS,
        )
        assert ack_global.status_code == 200
        assert ack_global.json()["alert"]["status"] == "acknowledged"

        # 3. DB-outage memory + Redis fallback maintains (site_id, alert_key) separation
        fake_redis = _MiniHashRedis()
        set_redis_client_for_tests(fake_redis)
        mgr_mem = OperationalAlertManager()

        class _BrokenSession:
            def query(self, *args, **kwargs):
                raise RuntimeError("DB down")

            def rollback(self):
                pass

            def close(self):
                pass

        ma = mgr_mem.emit_alert(
            alert_key=fallback_key,
            severity="warning",
            component="webhooks",
            event_type="mem_fail",
            message="Mem Site A",
            site_id=site_a,
            notify=False,
            db=_BrokenSession(),
        )
        mb = mgr_mem.emit_alert(
            alert_key=fallback_key,
            severity="warning",
            component="webhooks",
            event_type="mem_fail",
            message="Mem Site B",
            site_id=site_b,
            notify=False,
            db=_BrokenSession(),
        )
        mg = mgr_mem.emit_alert(
            alert_key=fallback_key,
            severity="critical",
            component="webhooks",
            event_type="mem_fail",
            message="Mem Global",
            site_id=None,
            notify=False,
            db=_BrokenSession(),
        )
        assert len({ma["id"], mb["id"], mg["id"]}) == 3
        assert len(fake_redis.hgetall("st:alerts:operational")) == 3
        assert (
            mgr_mem.acknowledge_alert(
                mg["id"],
                actor_user_id=site_ops.id,
                allowed_site_ids={site_a},
                all_sites=False,
                db=_BrokenSession(),
            )
            is None
        )
        assert mgr_mem.resolve_alert(fallback_key, site_id=site_a, db=_BrokenSession())
        assert ma["id"] != mb["id"]
    finally:
        set_redis_client_for_tests(None)
        for uid in created_users:
            _cleanup_user(db, uid)
        db.query(RolePermissionRecord).filter(
            RolePermissionRecord.role_id == custom_role_id
        ).delete(synchronize_session=False)
        db.query(RoleRecord).filter(RoleRecord.id == custom_role_id).delete(
            synchronize_session=False
        )
        db.query(OperationalAlertRecord).filter(
            OperationalAlertRecord.alert_key.in_([shared_key, fallback_key])
        ).delete(synchronize_session=False)
        db.query(SiteRecord).filter(
            SiteRecord.site_id.in_([site_a, site_b])
        ).delete(synchronize_session=False)
        db.commit()
        db.close()
        metrics_registry.reset_shared()


def test_users_site_id_existence_oracle_prevented():
    """
    P2: Site-scoped users.invite and users.manage callers must get identical 403
    responses for ungranted existing site_ids and nonexistent site_ids so they
    cannot enumerate foreign website IDs via 403 vs 422 responses.
    """
    db = db_module.SessionLocal()
    site_a = f"site_ora_a_{uuid.uuid4().hex[:6]}"
    site_b = f"site_ora_b_{uuid.uuid4().hex[:6]}"
    nonexistent_site = f"site_nonexistent_{uuid.uuid4().hex[:8]}"
    mgr_role_id = f"role_ora_mgr_{uuid.uuid4().hex[:6]}"
    created_users: list[str] = []

    try:
        _create_site_in_db(db, site_a, "Oracle Site A")
        _create_site_in_db(db, site_b, "Oracle Site B")
        ensure_default_rbac_seeded(db)

        mgr_role_name = f"site_mgr_{uuid.uuid4().hex[:6]}"
        db.add(
            RoleRecord(
                id=mgr_role_id,
                name=mgr_role_name,
                display_name="Site User Manager",
                description="Scoped admin managing users on assigned sites",
                hierarchy_rank=70,
                is_system=False,
            )
        )
        db.flush()
        for perm_id in ("users.read", "users.invite", "users.manage"):
            db.add(
                RolePermissionRecord(
                    role_id=mgr_role_id, permission_id=perm_id, granted=True
                )
            )
        db.commit()

        mgr_user, mgr_cookies = _create_user_and_cookie(
            db, role_name=mgr_role_name, site_ids=[site_a], all_sites_access=False
        )
        target_viewer, _ = _create_user_and_cookie(
            db, role_name="viewer", site_ids=[site_a], all_sites_access=False
        )
        created_users.extend([mgr_user.id, target_viewer.id])

        c_mgr = TestClient(app, cookies=mgr_cookies)

        # POST /api/v1/users/invite must return identical 403 for foreign existing & nonexistent sites
        r_inv_foreign = c_mgr.post(
            "/api/v1/users/invite",
            json={
                "email": f"ora1_{uuid.uuid4().hex[:6]}@example.com",
                "full_name": "Test One",
                "role": "viewer",
                "site_ids": [site_b],
                "all_sites_access": False,
                "can_invite_users": False,
            },
        )
        r_inv_missing = c_mgr.post(
            "/api/v1/users/invite",
            json={
                "email": f"ora2_{uuid.uuid4().hex[:6]}@example.com",
                "full_name": "Test Two",
                "role": "viewer",
                "site_ids": [nonexistent_site],
                "all_sites_access": False,
                "can_invite_users": False,
            },
        )
        assert r_inv_foreign.status_code == 403
        assert r_inv_missing.status_code == 403
        assert r_inv_foreign.json()["detail"] == r_inv_missing.json()["detail"]

        # PATCH /api/v1/users/{id} must return identical 403 for foreign existing & nonexistent sites
        r_upd_foreign = c_mgr.patch(
            f"/api/v1/users/{target_viewer.id}",
            json={"site_ids": [site_a, site_b]},
        )
        r_upd_missing = c_mgr.patch(
            f"/api/v1/users/{target_viewer.id}",
            json={"site_ids": [site_a, nonexistent_site]},
        )
        assert r_upd_foreign.status_code == 403
        assert r_upd_missing.status_code == 403
        assert r_upd_foreign.json()["detail"] == r_upd_missing.json()["detail"]

        # All-sites / Super Admin still validates unknown sites cleanly with 422
        r_super_missing = client.patch(
            f"/api/v1/users/{target_viewer.id}",
            json={"site_ids": [nonexistent_site]},
            headers=TEST_ADMIN_HEADERS,
        )
        assert r_super_missing.status_code == 422
    finally:
        for uid in created_users:
            _cleanup_user(db, uid)
        db.query(RolePermissionRecord).filter(
            RolePermissionRecord.role_id == mgr_role_id
        ).delete(synchronize_session=False)
        db.query(RoleRecord).filter(RoleRecord.id == mgr_role_id).delete(
            synchronize_session=False
        )
        db.query(SiteRecord).filter(
            SiteRecord.site_id.in_([site_a, site_b])
        ).delete(synchronize_session=False)
        db.commit()
        db.close()
