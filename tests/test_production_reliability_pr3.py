"""
Production Reliability Tests (PR #2 Follow-Up Hardening):
  1. Atomic database rate limiter under heavy concurrency (SQLite WAL & PostgreSQL)
  2. Consistent Redis/DB replay dual-write, Redis outage fallback, and cold recovery hydration
  3. Consistent Redis <-> DB rate-limit failover reconciliation + security login mirror
  4. Per-attempt webhook delivery audit records and detail/attempt API endpoints
  5. Explicit Alembic versioned migrations (0001 -> 0002 -> rollback -> upgrade) +
     verified online backup, integrity validation, corruption rejection, and restore
  6. Real OS multi-process Uvicorn worker test sharing rate limits, nonces, and replay state
  7. Live PostgreSQL 16 + Redis 7 integration suite (executed in CI and locally when URLs set)
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

import packages.database.db as db_module
from apps.api.distributed import (
    SharedReplayStore,
    SharedSlidingWindowLimiter,
    mark_redis_failover_recovery_for_tests,
    set_redis_client_for_tests,
    shared_replay_store,
)
from apps.api.webhooks import enqueue_webhook_delivery, process_due_webhook_deliveries
from packages.core.features import extract_all_features
from packages.database.models import SiteRecord, WebhookDeliveryAttempt
from packages.detection.engine import DecisionEngine
from packages.detection.replay import ReplayDetector
from packages.generators.seed_data import generate_synthetic_session
from scripts.db_ops import backup_database, collect_db_inventory, restore_database, verify_backup
from tests.conftest import TEST_ADMIN_HEADERS
from tests.test_distributed_reliability_pr2 import _MiniFakeRedis

BASE_DIR = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_atomic_db_rate_limiter_under_concurrency():
    """
    Concurrent threads hitting the same bucket on DB fallback cannot race past the configured limit.
    """
    set_redis_client_for_tests(None)
    ns = f"concurrent_{uuid.uuid4().hex[:8]}"
    limiter = SharedSlidingWindowLimiter(namespace=ns, limit=5, window_sec=60.0)
    try:
        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(lambda _i: limiter.hit("shared_hot_bucket"), range(20)))
        assert results.count(True) == 5
        assert results.count(False) == 15
    finally:
        limiter.reset_all()


def test_redis_failover_and_reconciliation_consistency():
    """
    Validates:
      - Dual-write replay preservation across sudden Redis outage and cold Redis restart
      - DB rate-limit hits during Redis outage reconcile back into Redis upon recovery
      - Security-critical login failure limiter mirrors to DB across Redis outage
    """
    human = generate_synthetic_session(label="HUMAN", task="shopping", index=502, seed=101)
    clone = dict(human)
    clone["session_id"] = f"clone_failover_{uuid.uuid4().hex[:8]}"
    feats = extract_all_features(human)
    scope = f"failover_{uuid.uuid4().hex[:8]}"

    fake_redis = _MiniFakeRedis()
    set_redis_client_for_tests(fake_redis)
    rl_ns = f"rl_failover_{uuid.uuid4().hex[:8]}"
    login_ns = f"login_failover_{uuid.uuid4().hex[:8]}"
    rl = SharedSlidingWindowLimiter(namespace=rl_ns, limit=4, window_sec=60.0)
    login_rl = SharedSlidingWindowLimiter(namespace=login_ns, window_sec=300.0, mirror_to_db=True)

    try:
        # 1. Healthy Redis: save trajectory A (dual-written to DB + Redis) and record 2 hits
        e1 = DecisionEngine()
        e1.replay = ReplayDetector(store=SharedReplayStore())
        e1.evaluate_session(human["session_id"], "shopping", human, feats, register_replay=True, replay_scope=scope)
        assert rl.hit("k1") is True
        assert rl.hit("k1") is True
        login_rl.record_failure("attacker_ip")
        login_rl.record_failure("attacker_ip")

        # 2. Sudden Redis outage: replay detection still catches A from DB, login stays limited,
        # and new trajectory + 3rd rate-limit hit persist cleanly to DB.
        fake_redis.fail_commands = True
        e2 = DecisionEngine()
        e2.replay = ReplayDetector(store=SharedReplayStore())
        v_outage = e2.evaluate_session(clone["session_id"], "shopping", clone, feats, register_replay=False, replay_scope=scope)
        assert v_outage["l4_is_replay"] is True
        assert v_outage["l4_matched_session_id"] == human["session_id"]
        assert login_rl.is_limited("attacker_ip", max_attempts=2) is True
        assert rl.hit("k1") is True  # 3rd hit overall (1st in DB during outage)

        # 3. Cold Redis restart (previous Redis keys wiped, Redis comes back healthy)
        fake_redis.kv.clear()
        fake_redis.zsets.clear()
        fake_redis.hashes.clear()
        fake_redis.fail_commands = False
        mark_redis_failover_recovery_for_tests()

        # DB rehydrates Redis replay ring seamlessly
        e3 = DecisionEngine()
        e3.replay = ReplayDetector(store=SharedReplayStore())
        v_recovered = e3.evaluate_session(
            f"clone_rec_{uuid.uuid4().hex[:8]}",
            "shopping",
            clone,
            feats,
            register_replay=False,
            replay_scope=scope,
        )
        assert v_recovered["l4_is_replay"] is True
        assert f"st:replay:warm:{scope}" in fake_redis.kv

        # DB rate-limit hits from outage reconcile back into Redis cleanly
        assert rl.hit("k1") is True
        # Ensure reconciled + post-recovery hits never silently disappear from Redis
        assert rl.backend_name == "redis"
        assert fake_redis.zcard(f"st:rl:{rl_ns}:k1") >= 2
    finally:
        rl.reset_all()
        login_rl.reset_all()
        shared_replay_store.clear(scope)
        set_redis_client_for_tests(None)


def test_per_attempt_webhook_audit_records_and_endpoints(client, db_session, monkeypatch):
    """
    Every webhook attempt (success or failure) persists a separate WebhookDeliveryAttempt
    row, preserved across automatic retries and manual admin replays.
    """
    monkeypatch.setattr(
        "apps.api.security.socket.getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    outcomes = [
        SimpleNamespace(status_code=503, text="service busy"),
        httpx.ConnectTimeout("dial tcp timeout"),
        SimpleNamespace(status_code=502, text="bad gateway"),
        SimpleNamespace(status_code=200, text="delivered ok"),
    ]
    orig_post = httpx.Client.post

    def fake_post(self, url, **kwargs):
        if "93.184.216.34" not in str(url):
            return orig_post(self, url, **kwargs)
        nxt = outcomes.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    monkeypatch.setattr(httpx.Client, "post", fake_post)

    reg = client.post(
        "/api/v1/sites",
        json={
            "name": "Attempt History Site",
            "allowed_origins": "https://attempts.example.com",
            "risk_threshold": 50,
            "enforcement_mode": "monitor",
            "webhook_url": "https://hooks.example.com/attempts?api_key=hide_me",
        },
        headers=TEST_ADMIN_HEADERS,
    )
    assert reg.status_code == 201
    site_id = reg.json()["site_id"]

    eid = f"wh_attempts_{uuid.uuid4().hex[:10]}"
    row, _ = enqueue_webhook_delivery(
        db_session,
        site_id=site_id,
        session_id=None,
        webhook_url="https://hooks.example.com/attempts?api_key=hide_me",
        payload={"check": "attempt_history"},
        event_id=eid,
        event_type="webhook.test",
        max_attempts=3,
    )
    db_session.commit()

    t0 = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(seconds=1)
    assert process_due_webhook_deliveries(now=t0, recover_stale=False) == 1
    assert process_due_webhook_deliveries(now=t0 + timedelta(seconds=15), recover_stale=False) == 1
    assert process_due_webhook_deliveries(now=t0 + timedelta(seconds=60), recover_stale=False) == 1

    db_session.expire_all()
    attempts = (
        db_session.query(WebhookDeliveryAttempt)
        .filter(WebhookDeliveryAttempt.delivery_id == row.id)
        .order_by(WebhookDeliveryAttempt.attempt_number.asc())
        .all()
    )
    assert len(attempts) == 3
    assert [a.attempt_number for a in attempts] == [1, 2, 3]
    assert [a.http_status for a in attempts] == [503, None, 502]
    assert [a.error_code for a in attempts] == ["http_error", "ConnectTimeout", "http_error"]

    # Manual admin retry preserves prior 3 attempts and appends attempt #4
    retry_resp = client.post(f"/api/v1/webhooks/deliveries/{row.id}/retry", headers=TEST_ADMIN_HEADERS)
    assert retry_resp.status_code == 200
    assert retry_resp.json()["status"] == "delivered"
    assert [a["attempt_number"] for a in retry_resp.json()["delivery"]["attempts"]] == [1, 2, 3, 4]
    assert retry_resp.json()["delivery"]["attempts"][-1]["http_status"] == 200

    # Detail & attempts endpoints enforce admin auth and return full redacted trail
    assert client.get(f"/api/v1/webhooks/deliveries/{row.id}").status_code == 401
    assert client.get(f"/api/v1/webhooks/deliveries/{row.id}/attempts").status_code == 401
    detail = client.get(f"/api/v1/webhooks/deliveries/{row.id}", headers=TEST_ADMIN_HEADERS)
    assert detail.status_code == 200
    assert "hide_me" not in detail.json()["target_url"]
    assert len(detail.json()["attempts"]) == 4

    att_list = client.get(f"/api/v1/webhooks/deliveries/{row.id}/attempts", headers=TEST_ADMIN_HEADERS)
    assert att_list.status_code == 200
    assert len(att_list.json()["attempts"]) == 4


def test_alembic_migrations_rollback_and_backup_restore_end_to_end():
    """
    Tests real Alembic versioned upgrade (0001 -> 0002), downgrade rollback (0002 -> 0001),
    re-upgrade to head, plus WAL-safe backup, checksum verify, tamper rejection, and restore.
    """
    tmp_dir = Path(tempfile.mkdtemp(prefix="st_mig_bak_"))
    try:
        db_path = tmp_dir / "lifecycle.db"
        bak_path = tmp_dir / "snapshot.db"
        db_url = f"sqlite:///{db_path.as_posix()}"

        cfg = Config(str(BASE_DIR / "alembic.ini"))
        cfg.set_main_option("sqlalchemy.url", db_url)

        # 1. Upgrade to baseline 0001 only
        command.upgrade(cfg, "0001_initial_schema")
        eng = create_engine(db_url)
        try:
            tables_0001 = set(inspect(eng).get_table_names())
            assert {"sites", "sessions", "consent_records", "admin_audit_logs"}.issubset(tables_0001)
            assert "webhook_deliveries" not in tables_0001
            assert "rate_limit_buckets" not in tables_0001
        finally:
            eng.dispose()

        # Insert a site in 0001 state so we prove upgrade & rollback preserve customer data
        from sqlalchemy.orm import sessionmaker

        eng = create_engine(db_url)
        SessionTmp = sessionmaker(bind=eng)
        with SessionTmp() as s:
            s.add(
                SiteRecord(
                    site_id="site_mig_test",
                    name="Migration Site",
                    allowed_origins="https://mig.example.com",
                    api_key_hash="abc123",
                    api_key_prefix="ws_live_test",
                )
            )
            s.commit()
        eng.dispose()

        # 2. Upgrade to 0002, 0003, then head (0004_multi_user_rbac)
        command.upgrade(cfg, "0002_distributed_reliability")
        assert collect_db_inventory(db_url)["schema_revision"] == "0002_distributed_reliability"

        command.upgrade(cfg, "head")
        inv_head = collect_db_inventory(db_url)
        assert inv_head["schema_revision"] == "0005_durable_ws_delivery"
        assert "webhook_delivery_attempts" in inv_head["table_counts"]
        assert "rate_limit_buckets" in inv_head["table_counts"]
        assert "realtime_events" in inv_head["table_counts"]
        assert "realtime_consumer_cursors" in inv_head["table_counts"]
        assert "realtime_event_acks" in inv_head["table_counts"]
        assert "metric_aggregates" in inv_head["table_counts"]
        assert "worker_heartbeats" in inv_head["table_counts"]
        assert "users" in inv_head["table_counts"]
        assert "roles" in inv_head["table_counts"]
        assert "user_sessions" in inv_head["table_counts"]
        assert inv_head["table_counts"]["roles"] == 4
        assert inv_head["table_counts"]["sites"] == 1

        # 3. Verified online backup -> verify -> mutate target DB -> restore -> confirm recovery
        manifest = backup_database(db_url, bak_path)
        assert manifest["table_counts"]["sites"] == 1
        assert verify_backup(bak_path)["verified"] is True

        # Tamper a copy to verify checksum protection rejects corrupted backups
        bad_bak = tmp_dir / "corrupted.db"
        shutil.copy2(bak_path, bad_bak)
        shutil.copy2(f"{bak_path}.manifest.json", f"{bad_bak}.manifest.json")
        with bad_bak.open("r+b") as fp:
            fp.seek(0)
            b0 = fp.read(1)
            fp.seek(0)
            fp.write(bytes([b0[0] ^ 0xFF]))
        with pytest.raises(ValueError, match="checksum mismatch"):
            verify_backup(bad_bak)

        # Simulate accidental deletion in target DB, then restore cleanly from verified snapshot
        eng = create_engine(db_url)
        with eng.begin() as conn:
            conn.exec_driver_sql("DELETE FROM sites WHERE site_id = 'site_mig_test'")
        eng.dispose()
        assert collect_db_inventory(db_url)["table_counts"]["sites"] == 0

        restore_res = restore_database(bak_path, db_url)
        assert restore_res["restored"] is True
        assert restore_res["table_counts"]["sites"] == 1

        # 4. Rollback 0002 -> 0001 preserves existing baseline data & removes 0002 tables
        command.downgrade(cfg, "0001_initial_schema")
        inv_rolled = collect_db_inventory(db_url)
        assert inv_rolled["schema_revision"] == "0001_initial_schema"
        assert "webhook_deliveries" not in inv_rolled["table_counts"]
        assert inv_rolled["table_counts"]["sites"] == 1

        # 5. Re-upgrade back to head cleanly
        command.upgrade(cfg, "head")
        assert collect_db_inventory(db_url)["schema_revision"] == "0005_durable_ws_delivery"
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_real_multiprocess_uvicorn_workers_share_state():
    """
    Launches two independent Uvicorn worker processes sharing the same database and
    verifies rate limiting, logout cookie nonce revocation, and L4 trajectory replay
    synchronization across OS process boundaries.
    """
    tmp_dir = Path(tempfile.mkdtemp(prefix="st_mw_"))
    p1 = p2 = None
    try:
        db_file = tmp_dir / "shared_workers.db"
        model_file = tmp_dir / "tmp_model.joblib"
        port1, port2 = _free_port(), _free_port()
        url1 = f"http://127.0.0.1:{port1}"
        url2 = f"http://127.0.0.1:{port2}"

        env = os.environ.copy()
        env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
        env["MODEL_PATH"] = str(model_file)
        env["ENABLE_DEMO_SEED"] = "false"
        env["DEMO_MODE"] = "false"
        env["ALLOW_PRIVATE_WEBHOOKS"] = "false"
        env["ADMIN_USERNAME"] = "mwadmin"
        env["ADMIN_PASSWORD"] = "MultiWorkerPass!2026"
        env["ADMIN_API_KEY"] = "mw_admin_key_secret_2026"
        env["ADMIN_SESSION_SECRET"] = "mw_cookie_secret_2026"
        env["CORS_ORIGINS"] = f"{url1},{url2}"
        env["PUBLIC_BASE_URL"] = url1
        env["DEFAULT_SITE_ALLOWED_ORIGINS"] = f"{url1},{url2}"
        env["INGEST_MAX_CHUNKS_PER_SESSION_PER_MIN"] = "2"

        cmd1 = [sys.executable, "-m", "uvicorn", "apps.api.main:app", "--host", "127.0.0.1", "--port", str(port1), "--log-level", "warning"]
        cmd2 = [sys.executable, "-m", "uvicorn", "apps.api.main:app", "--host", "127.0.0.1", "--port", str(port2), "--log-level", "warning"]
        p1 = subprocess.Popen(cmd1, cwd=str(BASE_DIR), env=env)
        p2 = subprocess.Popen(cmd2, cwd=str(BASE_DIR), env=env)

        with httpx.Client(timeout=5.0) as hc:
            deadline = time.time() + 30.0
            ready1 = ready2 = False
            while time.time() < deadline and not (ready1 and ready2):
                for base, flag in ((url1, "r1"), (url2, "r2")):
                    try:
                        r = hc.get(f"{base}/healthz")
                        if r.status_code == 200:
                            if flag == "r1":
                                ready1 = True
                            else:
                                ready2 = True
                    except Exception:
                        pass
                if not (ready1 and ready2):
                    time.sleep(0.25)
            assert ready1 and ready2, "Multi-worker Uvicorn processes did not become healthy in time"

            # 1. Shared login cookie revocation across workers
            login_res = hc.post(f"{url1}/api/v1/auth/login", json={"username": "mwadmin", "password": "MultiWorkerPass!2026"})
            assert login_res.status_code == 200
            cookie_val = hc.cookies.get("st_admin_session")
            assert cookie_val

            assert hc.get(f"{url2}/api/v1/sites", cookies={"st_admin_session": cookie_val}).status_code == 200
            assert hc.post(f"{url1}/api/v1/auth/logout", cookies={"st_admin_session": cookie_val}).status_code == 200
            assert hc.get(f"{url2}/api/v1/sites", cookies={"st_admin_session": cookie_val}).status_code == 401

            # 2. Shared ingest session rate limiting across Worker 1 and Worker 2 (limit=2)
            admin_hdr = {"X-Admin-Key": "mw_admin_key_secret_2026"}
            site_res = hc.post(
                f"{url1}/api/v1/sites",
                json={"name": "MW Site", "allowed_origins": f"{url1}, {url2}"},
                headers=admin_hdr,
            )
            assert site_res.status_code == 201
            site_id = site_res.json()["site_id"]

            sess = generate_synthetic_session(label="HUMAN", task="shopping", index=701, seed=55)
            sess["site_id"] = site_id
            sess["seq"] = 1
            r_w1 = hc.post(f"{url1}/api/v1/sessions", json=sess, headers={"Origin": url1})
            assert r_w1.status_code == 200

            sess_chunk2 = dict(sess, seq=2)
            r_w2 = hc.post(f"{url2}/api/v1/sessions", json=sess_chunk2, headers={"Origin": url2})
            assert r_w2.status_code == 200

            sess_chunk3 = dict(sess, seq=3)
            r_w2_over = hc.post(f"{url2}/api/v1/sessions", json=sess_chunk3, headers={"Origin": url2})
            assert r_w2_over.status_code == 429

            # 3. Shared Layer-4 trajectory replay across Worker 1 -> Worker 2
            clone = dict(sess)
            clone["session_id"] = f"mw_clone_{uuid.uuid4().hex[:8]}"
            clone["seq"] = 1
            r_rep = hc.post(f"{url2}/api/v1/sessions", json=clone, headers={"Origin": url2})
            assert r_rep.status_code == 200
            assert r_rep.json()["l4_is_replay"] is True
    finally:
        for proc in (p1, p2):
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_live_postgres_and_redis_integration():
    """
    Runs real multi-worker rate limit, replay dual-write/recovery, and webhook queue tests
    against actual PostgreSQL + Redis instances when TEST_POSTGRES_URL & TEST_REDIS_URL are set.
    """
    pg_url = os.getenv("TEST_POSTGRES_URL", "").strip()
    redis_url = os.getenv("TEST_REDIS_URL", "").strip()
    if not pg_url or not redis_url:
        if os.getenv("REQUIRE_LIVE_INTEGRATION") == "1":
            pytest.fail(
                "REQUIRE_LIVE_INTEGRATION=1 but TEST_POSTGRES_URL / "
                "TEST_REDIS_URL are not configured; refusing to silently "
                "skip live PostgreSQL/Redis verification."
            )
        pytest.skip("TEST_POSTGRES_URL / TEST_REDIS_URL not configured in this environment.")

    import redis as redis_lib
    from sqlalchemy.orm import sessionmaker

    pg_engine = create_engine(pg_url, echo=False)
    PGSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=pg_engine)
    r_client = redis_lib.Redis.from_url(redis_url, decode_responses=True)
    r_client.ping()

    orig_engine = db_module.engine
    orig_sessionlocal = db_module.SessionLocal
    orig_redis_url = os.environ.get("REDIS_URL")
    try:
        db_module.engine = pg_engine
        db_module.SessionLocal = PGSessionLocal
        db_module.init_db()

        ns = f"pg_concurrent_{uuid.uuid4().hex[:8]}"
        set_redis_client_for_tests(None)
        os.environ["REDIS_URL"] = ""

        # 1. PostgreSQL SELECT ... FOR UPDATE atomic concurrent rate limiting
        pg_limiter = SharedSlidingWindowLimiter(namespace=ns, limit=5, window_sec=60.0)
        pg_limiter.reset_all()
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(lambda _i: pg_limiter.hit("pg_bucket"), range(16)))
        assert outcomes.count(True) == 5
        assert outcomes.count(False) == 11
        pg_limiter.reset_all()

        # 2. Real Redis 7 Lua rate limit + failover to PostgreSQL + recovery reconciliation
        os.environ["REDIS_URL"] = redis_url
        set_redis_client_for_tests(r_client)
        r_ns = f"real_redis_{uuid.uuid4().hex[:8]}"
        real_limiter = SharedSlidingWindowLimiter(namespace=r_ns, limit=4, window_sec=60.0)
        real_limiter.reset_all()
        assert real_limiter.backend_name == "redis"
        assert real_limiter.hit("u1") is True
        assert real_limiter.hit("u1") is True

        # Simulate Redis disconnect -> fallback writes hit #3 to PostgreSQL -> reconnect reconciles to Redis
        class _DeadRedis:
            def __getattr__(self, _name):
                raise ConnectionError("real redis simulated drop")

        set_redis_client_for_tests(_DeadRedis())
        assert real_limiter.hit("u1") is True  # hit #3 recorded atomically in PostgreSQL
        set_redis_client_for_tests(r_client)
        mark_redis_failover_recovery_for_tests()
        assert real_limiter.hit("u1") is True  # reconciles #3 + records #4
        assert real_limiter.hit("u1") is False  # limit=4 strictly enforced across recovery!

        # Replay dual-write against real Redis + PostgreSQL + cold Redis flush hydration
        scope = f"pg_rep_{uuid.uuid4().hex[:8]}"
        human = generate_synthetic_session(label="HUMAN", task="shopping", index=603, seed=123)
        clone = dict(human, session_id=f"pg_clone_{uuid.uuid4().hex[:8]}")
        feats = extract_all_features(human)
        e1 = DecisionEngine()
        e1.replay = ReplayDetector(store=SharedReplayStore())
        e1.evaluate_session(human["session_id"], "shopping", human, feats, register_replay=True, replay_scope=scope)

        # Wipe real Redis replay keys to simulate Redis restart, ensure PostgreSQL rehydrates Redis
        keys = list(r_client.scan_iter(match=f"st:replay:*:{scope}"))
        if keys:
            r_client.delete(*keys)
        e2 = DecisionEngine()
        e2.replay = ReplayDetector(store=SharedReplayStore())
        verdict = e2.evaluate_session(clone["session_id"], "shopping", clone, feats, register_replay=False, replay_scope=scope)
        assert verdict["l4_is_replay"] is True
        shared_replay_store.clear(scope)
        real_limiter.reset_all()
    finally:
        set_redis_client_for_tests(None)
        if orig_redis_url is None:
            os.environ.pop("REDIS_URL", None)
        else:
            os.environ["REDIS_URL"] = orig_redis_url
        db_module.engine = orig_engine
        db_module.SessionLocal = orig_sessionlocal
        pg_engine.dispose()
