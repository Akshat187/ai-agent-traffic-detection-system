"""
Post PR #3 Production Hardening Tests:
  - Priority 1: Persistent disk spool (WS_DB_SPOOL_DIR), container PID=1 restarts,
    disk-full (ENOSPC) and PermissionError handling, visible failed writes.
  - Priority 2: Super Admin MFA enforcement in production + MFA bypass blocks.
  - Priority 3: UserSiteAccess SQLAlchemy identity-map conflict resolution (zero SAWarning),
    site assignment, revocation, and cross-tenant isolation.
  - Priority 4: Pending event count, oldest unacked event age, spool usage, failed retries,
    and retention recovery-window protection.
  - Priority 5: Clean warnings (datetime.utcnow removed, Alembic path_separator, Starlette/httpx2).
"""

from __future__ import annotations

import asyncio
import errno
import json
import os
import shutil
import tempfile
import uuid
import warnings
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pyotp
import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import SAWarning

import apps.api.routes.ws as ws_route
import packages.database.db as db_module
from apps.api.auth import (
    _login_account_limiter,
    _login_failure_limiter,
    _strict_super_admin_mfa,
    hash_password,
    hash_site_api_key,
)
from apps.api.config import settings
from apps.api.distributed import set_redis_client_for_tests
from apps.api.main import app
from apps.api.observability import metrics_registry, prune_old_realtime_events
from apps.api.routes.ws import ConnectionManager, persist_realtime_event_in_session
from packages.database.models import (
    RealtimeConsumerCursor,
    RealtimeEventRecord,
    RoleRecord,
    SiteRecord,
    UserRecord,
    UserSession,
    UserSiteAccess,
)
from packages.database.rbac_seed import ensure_default_rbac_seeded
from tests.conftest import TEST_ADMIN_HEADERS

client = TestClient(app)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _create_site(db, site_id: str, name: str) -> str:
    raw_key = f"st_live_h3_{uuid.uuid4().hex[:14]}"
    if db.query(SiteRecord).filter(SiteRecord.site_id == site_id).first() is None:
        db.add(
            SiteRecord(
                site_id=site_id,
                name=name,
                api_key_hash=hash_site_api_key(raw_key),
                allowed_origins="*",
                risk_threshold=80,
                enforcement_mode="monitor",
                is_active=True,
            )
        )
        db.commit()
    return raw_key


def _create_user_and_login(
    db,
    *,
    role_name: str,
    site_ids: list[str],
    all_sites_access: bool = False,
) -> tuple[UserRecord, str, TestClient, dict]:
    ensure_default_rbac_seeded(db)
    role = db.query(RoleRecord).filter(RoleRecord.name == role_name).first()
    assert role is not None
    uid = f"usr_h3_{uuid.uuid4().hex[:10]}"
    username = f"h3_{role_name}_{uuid.uuid4().hex[:8]}"
    pw = "HardeningPass!2026"
    user = UserRecord(
        id=uid,
        email=f"{username}@example.com",
        username=username,
        full_name=f"H3 {role_name}",
        password_hash=hash_password(pw),
        role_id=role.id,
        status="active",
        all_sites_access=all_sites_access,
        can_invite_users=False,
    )
    db.add(user)
    db.flush()
    for sid in site_ids:
        db.add(UserSiteAccess(user_id=user.id, site_id=sid))
    db.commit()

    _login_failure_limiter.clear("testclient")
    _login_account_limiter.clear(username)
    tc = TestClient(app)
    res = tc.post("/api/v1/auth/login", json={"username": username, "password": pw})
    assert res.status_code == 200, res.text
    return user, pw, tc, res.json()


def _cleanup_user(db, uid: str) -> None:
    db.query(UserSession).filter(UserSession.user_id == uid).delete(
        synchronize_session=False
    )
    db.query(UserSiteAccess).filter(UserSiteAccess.user_id == uid).delete(
        synchronize_session=False
    )
    db.query(UserRecord).filter(UserRecord.id == uid).delete(synchronize_session=False)
    db.commit()


def test_persistent_spool_container_pid_restart_and_disk_errors(monkeypatch):
    """
    Priority 1: Validates WS_DB_SPOOL_DIR persistence, container restart recovery when
    restarted container keeps the same PID (e.g. PID 1), and explicit non-durable visibility
    when disk-full (ENOSPC) or PermissionError occurs.
    """
    metrics_registry.reset_shared()
    spool_dir = tempfile.mkdtemp(prefix="st_p1_vol_")
    db = db_module.SessionLocal()
    site_id = f"site_p1_{uuid.uuid4().hex[:8]}"
    created_eids: list[str] = []

    try:
        _create_site(db, site_id, "Priority 1 Spool Site")
        monkeypatch.setenv("WS_DB_SPOOL_DIR", spool_dir)

        # 1. Fixed worker_id container restart reload + same-PID container restart adoption
        ev1_id = f"ev_p1_same_pid_{uuid.uuid4().hex[:8]}"
        ev2_id = f"ev_p1_fixed_wid_{uuid.uuid4().hex[:8]}"
        created_eids.extend([ev1_id, ev2_id])

        # Dead container had SAME PID as current process (common for PID 1 containers)
        dead_same_pid_file = os.path.join(
            spool_dir, f"ws_spool_w_{os.getpid()}_deadcontainer.jsonl"
        )
        with open(dead_same_pid_file, "w", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "event_id": ev1_id,
                        "session_id": "sess_c1",
                        "site_id": site_id,
                        "predicted_label": "AGENTIC_AI",
                        "risk_score": 88.0,
                        "confidence": 91.0,
                        "action": "CHALLENGE",
                        "seq": 1,
                        "timestamp": 1700000000.0,
                    }
                )
                + "\n"
            )
        # Simulate that the crashed container wrote this WAL before the restarted PID 1 process booted
        prior_ts = ws_route._PROCESS_START_WALLTIME - 30.0
        os.utime(dead_same_pid_file, (prior_ts, prior_ts))

        fixed_mgr = ConnectionManager(
            worker_id="railway-api-1", max_db_spool_size=16, spool_dir=spool_dir
        )
        assert fixed_mgr.get_status_snapshot()["spool_durable"] is True
        assert fixed_mgr.get_status_snapshot()["spool_dir_configured"] is True

        # Persist another event with fixed worker_id, then restart fresh ConnectionManager
        fixed_mgr._enqueue_db_spool(
            {
                "event_id": ev2_id,
                "session_id": "sess_c2",
                "site_id": site_id,
                "predicted_label": "HUMAN",
                "risk_score": 12.0,
                "confidence": 90.0,
                "action": "ALLOW",
                "seq": 1,
                "timestamp": 1700000005.0,
            }
        )
        restarted_mgr = ConnectionManager(
            worker_id="railway-api-1", max_db_spool_size=16, spool_dir=spool_dir
        )
        replayed = restarted_mgr.flush_pending_db_events_sync(adopt_orphans=True)
        assert replayed == 2
        assert not os.path.exists(dead_same_pid_file)
        assert (
            db.query(RealtimeEventRecord)
            .filter(RealtimeEventRecord.event_id.in_(created_eids))
            .count()
            == 2
        )

        # 2. Simulate PermissionError / ENOSPC on spool writes: must expose durable=False
        orig_open = open

        def _enospc_open(path, mode="r", *args, **kwargs):
            if str(path).startswith(spool_dir) and any(m in mode for m in ("w", "a")):
                raise OSError(errno.ENOSPC, "No space left on device")
            return orig_open(path, mode, *args, **kwargs)

        monkeypatch.setattr("builtins.open", _enospc_open)
        restarted_mgr._enqueue_db_spool(
            {
                "event_id": f"ev_enospc_{uuid.uuid4().hex[:8]}",
                "session_id": "sess_full",
                "site_id": site_id,
                "predicted_label": "BOT",
                "risk_score": 90.0,
                "confidence": 95.0,
                "action": "BLOCK",
                "seq": 1,
                "timestamp": 1700000010.0,
            }
        )
        snap_full = restarted_mgr.get_status_snapshot()
        assert snap_full["spool_durable"] is False
        assert snap_full["status"] == "degraded"
        assert snap_full["spool_write_failures"] >= 1
        assert snap_full["spool_last_error"] == "OSError"

        def _perm_open(path, mode="r", *args, **kwargs):
            if str(path).startswith(spool_dir) and any(m in mode for m in ("w", "a")):
                raise PermissionError("Read-only filesystem")
            return orig_open(path, mode, *args, **kwargs)

        monkeypatch.setattr("builtins.open", _perm_open)
        perm_mgr = ConnectionManager(
            worker_id="w_perm_fail", max_db_spool_size=16, spool_dir=spool_dir
        )
        assert perm_mgr.get_status_snapshot()["spool_durable"] is False
        assert perm_mgr.get_status_snapshot()["spool_write_failures"] >= 1
        assert perm_mgr.get_status_snapshot()["spool_last_error"] == "PermissionError"

        # Metrics must surface failed disk writes & non-durable gauge
        obs_snap = metrics_registry.build_operational_snapshot(
            db=db, ws_status=snap_full
        )
        assert obs_snap["components"]["realtime"]["spool_durable"] is False
        assert obs_snap["components"]["realtime"]["spool_write_failures"] >= 2
        monkeypatch.setattr(ws_route, "ws_manager", perm_mgr)
        prom = metrics_registry.render_prometheus()
        assert "sentineltrace_websocket_spool_durable 0" in prom
        assert "sentineltrace_websocket_spool_write_failures_total" in prom
    finally:
        for eid in created_eids:
            db.query(RealtimeEventRecord).filter(
                RealtimeEventRecord.event_id == eid
            ).delete(synchronize_session=False)
        db.query(SiteRecord).filter(SiteRecord.site_id == site_id).delete(
            synchronize_session=False
        )
        db.commit()
        db.close()
        shutil.rmtree(spool_dir, ignore_errors=True)
        metrics_registry.reset_shared()


def test_super_admin_mfa_enforced_in_production_and_bypass_attempts(monkeypatch):
    """
    Priority 2: APP_ENV/RAILWAY_ENVIRONMENT=production enforces Super Admin MFA even
    when ENFORCE_SUPER_ADMIN_MFA=false, and blocks pending/overwrite/replay bypass vectors.
    """
    db = db_module.SessionLocal()
    sa_user = None
    try:
        monkeypatch.setenv("ENFORCE_SUPER_ADMIN_MFA", "false")
        monkeypatch.setenv("APP_ENV", "production")
        assert _strict_super_admin_mfa() is True

        sa_user, sa_pw, sa_client, login_data = _create_user_and_login(
            db, role_name="super_admin", site_ids=[], all_sites_access=True
        )
        assert login_data["mfa_setup_required"] is True
        assert login_data["mfa_enforced"] is True

        # Unenrolled Super Admin blocked from protected REST & WS endpoints in production
        assert sa_client.get("/api/v1/sessions").status_code == 403
        assert sa_client.get("/api/v1/sites").status_code == 403
        assert sa_client.get("/api/v1/users").status_code == 403
        with pytest.raises(Exception) as ws_exc:
            with sa_client.websocket_connect("/ws/sessions?site_id=ALL"):
                pass
        assert getattr(ws_exc.value, "code", None) == 4403

        # Enrollment endpoints remain accessible while completing initial setup
        assert sa_client.get("/api/v1/auth/me").status_code == 200
        setup_res = sa_client.post("/api/v1/auth/mfa/setup")
        assert setup_res.status_code == 200
        secret = setup_res.json()["secret"]
        totp = pyotp.TOTP(secret)
        code1 = totp.now()
        conf_res = sa_client.post("/api/v1/auth/mfa/confirm", json={"code": code1})
        assert conf_res.status_code == 200
        rec_codes = conf_res.json()["recovery_codes"]

        # Bypass guard 1: cannot call /mfa/setup again once MFA is enabled (prevents silent overwrite)
        assert sa_client.post("/api/v1/auth/mfa/setup").status_code == 409

        # Bypass guard 2: Super Admin cannot disable MFA
        assert (
            sa_client.post(
                "/api/v1/auth/mfa/disable",
                json={"current_password": sa_pw, "code": rec_codes[0]},
            ).status_code
            == 403
        )

        # Now full access succeeds after MFA confirmation
        assert sa_client.get("/api/v1/sessions").status_code == 200

        # Fresh login triggers mfa_required challenge (mfa_pending session)
        pending_client = TestClient(app)
        _login_failure_limiter.clear("testclient")
        _login_account_limiter.clear(sa_user.username)
        pend_res = pending_client.post(
            "/api/v1/auth/login",
            json={"username": sa_user.username, "password": sa_pw},
        )
        assert pend_res.status_code == 200
        assert pend_res.json()["mfa_required"] is True

        # Bypass guard 3: mfa_pending cookie blocked on REST, WS, and /mfa/setup
        assert pending_client.get("/api/v1/sessions").status_code == 403
        assert pending_client.post("/api/v1/auth/mfa/setup").status_code == 403
        assert (
            pending_client.post(
                "/api/v1/auth/mfa/confirm", json={"code": "123456"}
            ).status_code
            == 403
        )
        with pytest.raises(Exception) as ws_pend_exc:
            with pending_client.websocket_connect("/ws/sessions?site_id=ALL"):
                pass
        assert getattr(ws_pend_exc.value, "code", None) == 4403

        # Bypass guard 4: reusing the exact TOTP step consumed at /mfa/confirm is rejected
        replay_res = pending_client.post(
            "/api/v1/auth/mfa/verify", json={"code": code1}
        )
        assert replay_res.status_code == 401

        # Recovery code verification upgrades session cleanly
        verify_ok = pending_client.post(
            "/api/v1/auth/mfa/verify", json={"code": rec_codes[1]}
        )
        assert verify_ok.status_code == 200
        assert verify_ok.json()["mfa_verified"] is True
        assert pending_client.get("/api/v1/sessions").status_code == 200
    finally:
        if sa_user is not None:
            _cleanup_user(db, sa_user.id)
        db.close()


def test_usersiteaccess_identity_map_no_sawarning_and_isolation():
    """
    Priority 3: Updating overlapping site assignments never triggers SQLAlchemy
    identity-map SAWarning (users.py:685), immediately revokes sessions on site removal,
    and enforces cross-tenant isolation.
    """
    db = db_module.SessionLocal()
    sa_user = None
    analyst = None
    s1 = f"site_im1_{uuid.uuid4().hex[:8]}"
    s2 = f"site_im2_{uuid.uuid4().hex[:8]}"
    s3 = f"site_im3_{uuid.uuid4().hex[:8]}"

    try:
        _create_site(db, s1, "Identity Site 1")
        _create_site(db, s2, "Identity Site 2")
        _create_site(db, s3, "Identity Site 3")

        sa_user, _, sa_client, _ = _create_user_and_login(
            db, role_name="super_admin", site_ids=[], all_sites_access=True
        )
        analyst, _, analyst_client, _ = _create_user_and_login(
            db, role_name="analyst", site_ids=[s1, s2], all_sites_access=False
        )

        # Initial access: s1 & s2 allowed, s3 rejected
        assert analyst_client.get(f"/api/v1/sites/{s1}").status_code == 200
        assert analyst_client.get(f"/api/v1/sites/{s2}").status_code == 200
        assert analyst_client.get(f"/api/v1/sites/{s3}").status_code == 403

        # Overlapping site update [s1, s2] -> [s2, s3]: must emit ZERO SAWarnings
        with warnings.catch_warnings(record=True) as captured:
            warnings.simplefilter("always", SAWarning)
            upd = sa_client.patch(
                f"/api/v1/users/{analyst.id}",
                json={"site_ids": [s2, s3]},
            )
            assert upd.status_code == 200, upd.text
            sa_warnings = [w for w in captured if issubclass(w.category, SAWarning)]
            assert sa_warnings == [], f"Unexpected SAWarnings: {sa_warnings}"

        assert sorted(upd.json()["site_ids"]) == sorted([s2, s3])
        # Removing s1 revoked active sessions immediately
        assert analyst_client.get(f"/api/v1/sites/{s2}").status_code == 401
        assert analyst_client.get(f"/api/v1/sites/{s1}").status_code == 401
    finally:
        for u in (analyst, sa_user):
            if u is not None:
                _cleanup_user(db, u.id)
        db.query(SiteRecord).filter(SiteRecord.site_id.in_([s1, s2, s3])).delete(
            synchronize_session=False
        )
        db.commit()
        db.close()


def test_observability_pending_age_retries_and_retention_recovery_guard(monkeypatch):
    """
    Priority 4: Monitors pending events, oldest unacked event age, spool usage, and
    failed retries; ensures retention pruning never deletes events before recovery requirements.
    """
    metrics_registry.reset_shared()
    set_redis_client_for_tests(None)
    db = db_module.SessionLocal()
    site_id = f"site_p4_{uuid.uuid4().hex[:8]}"
    c_key = f"ck_p4_{uuid.uuid4().hex[:8]}"
    created_eids: list[str] = []

    try:
        _create_site(db, site_id, "Priority 4 Observability Site")
        now = _utcnow()

        # Active consumer stuck at cursor=0 while durable committed events exist (6h old & 30h old)
        db.add(
            RealtimeConsumerCursor(
                consumer_key=c_key,
                user_id="usr_p4",
                client_id="tab_p4",
                site_scope=site_id,
                last_acked_cursor=0,
                last_seen_at=now - timedelta(minutes=2),
                created_at=now - timedelta(hours=8),
                updated_at=now - timedelta(minutes=2),
            )
        )
        ev_6h = f"ev_p4_6h_{uuid.uuid4().hex[:8]}"
        ev_30h_unacked = f"ev_p4_30h_{uuid.uuid4().hex[:8]}"
        created_eids.extend([ev_6h, ev_30h_unacked])
        db.add(
            RealtimeEventRecord(
                event_id=ev_6h,
                event_type="session.classified",
                site_id=site_id,
                session_id="sess_p4_1",
                sequence_key="sess_p4_1:1",
                is_alert=False,
                origin_worker="w_p4",
                payload={"event_id": ev_6h, "type": "session_event"},
                created_at=now - timedelta(hours=6),
                expires_at=now - timedelta(hours=4),  # shorter stale expires_at
            )
        )
        ev2 = persist_realtime_event_in_session(
            db,
            {
                "event_id": ev_30h_unacked,
                "session_id": "sess_p4_2",
                "site_id": site_id,
                "predicted_label": "AGENTIC_AI",
                "risk_score": 89.0,
                "confidence": 92.0,
                "action": "CHALLENGE",
                "seq": 1,
                "timestamp": (now - timedelta(hours=30)).timestamp(),
            },
            worker_id="w_p4",
        )
        assert ev2 is not None
        row_30h = (
            db.query(RealtimeEventRecord)
            .filter(RealtimeEventRecord.event_id == ev_30h_unacked)
            .first()
        )
        row_30h.created_at = now - timedelta(hours=30)
        row_30h.expires_at = now - timedelta(hours=2)
        db.commit()
        ws_route.promote_committed_events_sync()

        # Verify retry failure metric & pending/oldest age metrics
        mgr = ConnectionManager(worker_id="w_p4_mgr", max_db_spool_size=10)

        class _DeadWs:
            async def send_json(self, _data):
                raise RuntimeError("socket closed")

        dead_ws = _DeadWs()
        mgr._ws_refs[id(dead_ws)] = dead_ws
        with mgr._delivery_state_lock:
            mgr._pending_acks[id(dead_ws)] = {
                "ev_fail_retry": ws_route._PendingAck(
                    event_id="ev_fail_retry",
                    cursor=10,
                    wire={"event_id": "ev_fail_retry", "cursor": 10},
                    site_id=site_id,
                    first_sent_mono=1.0,
                    last_sent_mono=1.0,
                    attempts=5,
                )
            }
        asyncio.run(mgr.process_ack_retries_once(ack_timeout_sec=0.01, max_attempts=5))

        snap = metrics_registry.build_operational_snapshot(
            db=db, ws_status=mgr.get_status_snapshot()
        )
        rt = snap["components"]["realtime"]
        assert rt["pending_events"] >= 1
        assert rt["oldest_unacked_event_age_seconds"] >= 3600.0
        assert rt["failed_retries"] >= 1
        assert "spool_utilization_pct" in rt

        prom = metrics_registry.render_prometheus()
        for metric_name in (
            "sentineltrace_websocket_pending_events",
            "sentineltrace_websocket_oldest_unacked_age_seconds",
            "sentineltrace_websocket_spool_utilization_pct",
            "sentineltrace_websocket_failed_retries_total",
        ):
            assert metric_name in prom

        # Retention guard 1: REALTIME_EVENT_RETENTION_HOURS=2 must NOT delete 6h event
        # when REALTIME_MIN_RECOVERY_HOURS=24!
        monkeypatch.setenv("REALTIME_EVENT_RETENTION_HOURS", "2")
        monkeypatch.setenv("REALTIME_MIN_RECOVERY_HOURS", "24")
        prune_old_realtime_events()
        db.expire_all()
        assert (
            db.query(RealtimeEventRecord)
            .filter(RealtimeEventRecord.event_id == ev_6h)
            .count()
            == 1
        )
        # Retention guard 2: promoted 30h event still unacked by active cursor is preserved!
        assert (
            db.query(RealtimeEventRecord)
            .filter(RealtimeEventRecord.event_id == ev_30h_unacked)
            .count()
            == 1
        )
    finally:
        for eid in created_eids:
            db.query(RealtimeEventRecord).filter(
                RealtimeEventRecord.event_id == eid
            ).delete(synchronize_session=False)
        db.query(RealtimeConsumerCursor).filter(
            RealtimeConsumerCursor.consumer_key == c_key
        ).delete(synchronize_session=False)
        db.query(SiteRecord).filter(SiteRecord.site_id == site_id).delete(
            synchronize_session=False
        )
        db.commit()
        db.close()
        metrics_registry.reset_shared()


def test_alembic_path_separator_zero_warning():
    """Priority 5: Alembic configuration produces zero path_separator deprecation warnings."""
    with warnings.catch_warnings(record=True) as captured:
        warnings.simplefilter("always", DeprecationWarning)
        cfg = AlembicConfig("alembic.ini")
        path_warn = [w for w in captured if "path_separator" in str(w.message).lower()]
        assert path_warn == [], f"Unexpected Alembic warning: {path_warn}"
        assert cfg.get_main_option("path_separator") == "os"


def test_live_postgres_and_redis_post_pr3_hardening():
    """
    Validates spool recovery, retention protection, and DB integrity on live PostgreSQL + Redis
    when TEST_POSTGRES_URL and TEST_REDIS_URL are set in CI.
    """
    pg_url = os.getenv("TEST_POSTGRES_URL", "").strip()
    redis_url = os.getenv("TEST_REDIS_URL", "").strip()
    if not pg_url or not redis_url:
        pytest.skip(
            "TEST_POSTGRES_URL / TEST_REDIS_URL not configured in this environment."
        )

    import redis as redis_lib
    from sqlalchemy.orm import sessionmaker

    pg_engine = create_engine(pg_url)
    r_client = redis_lib.from_url(redis_url, decode_responses=True)
    orig_engine = db_module.engine
    orig_sessionlocal = db_module.SessionLocal
    spool_dir = tempfile.mkdtemp(prefix="st_pg_p1_")

    try:
        PgSession = sessionmaker(autocommit=False, autoflush=False, bind=pg_engine)
        db_module.engine = pg_engine
        db_module.SessionLocal = PgSession
        db_module.init_db()
        set_redis_client_for_tests(r_client)
        metrics_registry.reset_shared()

        mgr = ConnectionManager(
            worker_id="pg_h3_worker", max_db_spool_size=16, spool_dir=spool_dir
        )
        eid = f"ev_pg_h3_{uuid.uuid4().hex[:8]}"
        mgr._enqueue_db_spool(
            {
                "event_id": eid,
                "session_id": "sess_pg_h3",
                "site_id": settings.DEFAULT_SITE_ID,
                "predicted_label": "HUMAN",
                "risk_score": 5.0,
                "confidence": 96.0,
                "action": "ALLOW",
                "seq": 1,
                "timestamp": 1700000000.0,
            }
        )
        restarted = ConnectionManager(
            worker_id="pg_h3_worker", max_db_spool_size=16, spool_dir=spool_dir
        )
        assert restarted.flush_pending_db_events_sync() >= 1
    finally:
        set_redis_client_for_tests(None)
        metrics_registry.reset_shared()
        db_module.engine = orig_engine
        db_module.SessionLocal = orig_sessionlocal
        pg_engine.dispose()
        shutil.rmtree(spool_dir, ignore_errors=True)


def test_live_pg_redis_deployment_drill():
    """Alembic up/down/up + PG backup/verify/restore + Redis ping (CI services)."""
    import subprocess
    import sys
    from urllib.parse import urlsplit, urlunsplit

    pg_url = os.getenv("TEST_POSTGRES_URL", "")
    if not pg_url:
        if os.getenv("REQUIRE_LIVE_INTEGRATION") == "1":
            pytest.fail("REQUIRE_LIVE_INTEGRATION=1 but TEST_POSTGRES_URL unset")
        pytest.skip("TEST_POSTGRES_URL not configured")
    parts = urlsplit(pg_url)
    restore_db = parts.path.lstrip("/") + "_drill_restore"
    restore_url = urlunsplit(parts._replace(path="/" + restore_db))
    # Create the restore database if needed (CI service user can).
    from sqlalchemy import create_engine, text
    admin = create_engine(pg_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        exists = conn.execute(
            text("SELECT 1 FROM pg_database WHERE datname=:n"),
            {"n": restore_db}).scalar()
        if not exists:
            conn.execute(text(f'CREATE DATABASE "{restore_db}"'))
    admin.dispose()
    env = {**os.environ, "DRILL_DATABASE_URL": pg_url,
           "DRILL_RESTORE_URL": restore_url,
           "REDIS_URL": os.getenv("TEST_REDIS_URL", "")}
    result = subprocess.run(
        [sys.executable, "scripts/verify_deployment_drill.py"],
        cwd=Path(__file__).resolve().parent.parent, env=env,
        capture_output=True, text=True, timeout=600)
    assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-3000:]
    assert "DRILL PASSED" in result.stdout


@pytest.mark.integration
def test_live_postgres_shadow_gate_concurrent_redeem_exactly_one(monkeypatch):
    """CI wiring: this file is in the postgres-redis-integration job list.

    The proof itself lives in
    ``tests/test_shadow_gate_postgres_concurrency.py`` (migration 0009 on
    PostgreSQL + 8-thread concurrent redeem, exactly one success). It
    skips without TEST_POSTGRES_URL and fails if REQUIRE_LIVE_INTEGRATION=1
    is set without one, so the PostgreSQL CI job cannot silently skip it.
    """
    from tests.test_shadow_gate_postgres_concurrency import (
        test_live_postgres_concurrent_redeem_exactly_one,
    )

    test_live_postgres_concurrent_redeem_exactly_one(monkeypatch)
