"""
Distributed Realtime & Observability Integration Tests (PR #4).

Covers:
  1. Cross-worker WebSocket Pub/Sub fan-out (Worker 1 -> Redis Pub/Sub -> Worker 2)
  2. Tenant isolation (`site_id` scoping) and telemetry payload sanitization
  3. Event deduplication across local + Pub/Sub + DB fallback + reconnect catch-up
  4. Redis outage graceful degradation to DB outbox/polling and automatic reconnect recovery
  5. Multi-worker aggregated Prometheus/summary metrics & restart-resilient counters
  6. Healthy / Degraded / Unavailable health probe semantics & admin auth enforcement
  7. Broken WebSocket connection cleanup and high-volume burst stability
  8. Real OS 2-process Uvicorn cross-worker WebSocket delivery & metrics aggregation
  9. Real PostgreSQL 16 + Redis 7 live Pub/Sub and metrics integration (in CI & when configured)
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest
import websockets
from sqlalchemy import create_engine

import packages.database.db as db_module
from apps.api.distributed import (
    mark_redis_failover_recovery_for_tests,
    set_redis_client_for_tests,
)
from apps.api.observability import MetricsRegistry, metrics_registry
from apps.api.routes.ws import ConnectionManager
from packages.database.models import RealtimeEventRecord
from packages.generators.seed_data import generate_synthetic_session
from tests.conftest import TEST_ADMIN_HEADERS
from tests.subprocess_helpers import (
    popen_group_kwargs,
    stop_subprocess,
    subprocess_env_without_proxies,
)
from tests.test_distributed_reliability_pr2 import _MiniFakeRedis
from tests.timing_helpers import (
    async_wait_until,
    start_logged_process,
    wait_for_servers_ready,
)

BASE_DIR = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _FakeWebSocket:
    """Minimal async WebSocket test double recording delivered frames or failing cleanly."""

    def __init__(self, *, fail_send: bool = False) -> None:
        self.accepted = False
        self.fail_send = fail_send
        self.sent: List[Dict[str, Any]] = []

    async def accept(self) -> None:
        self.accepted = True

    async def send_json(self, data: Dict[str, Any]) -> None:
        if self.fail_send:
            raise ConnectionResetError("Simulated broken client socket")
        self.sent.append(dict(data))

    def session_events(self) -> List[Dict[str, Any]]:
        return [m for m in self.sent if m.get("type") == "session_event"]

    def status_frames(self) -> List[Dict[str, Any]]:
        return [m for m in self.sent if m.get("type") == "ws_status"]


def test_cross_worker_websocket_pubsub_tenant_isolation_and_sanitization():
    """
    Worker 1 publishes a sanitized session event over Redis Pub/Sub; Worker 2 delivers it
    ONLY to subscribers matching `site_id` or `ALL`, stripping raw behavioral/PII fields.
    """
    fake_redis = _MiniFakeRedis()
    set_redis_client_for_tests(fake_redis)

    async def _scenario():
        w1 = ConnectionManager(worker_id="worker_alpha")
        w2 = ConnectionManager(worker_id="worker_beta")
        await w1.start()
        await w2.start()
        try:
            ws_site_a = _FakeWebSocket()
            ws_site_b = _FakeWebSocket()
            ws_all = _FakeWebSocket()
            await w2.connect(ws_site_a, site_id="site_alpha")
            await w2.connect(ws_site_b, site_id="site_beta")
            await w2.connect(ws_all, site_id="ALL")

            await async_wait_until(
                lambda: w2._pubsub_status == "connected",
                timeout=10.0,
                description="worker 2 subscriber loop attach",
            )

            raw_event = {
                "event_id": f"ev_{uuid.uuid4().hex[:12]}",
                "session_id": "ses_pubsub_001",
                "site_id": "site_alpha",
                "predicted_label": "AGENTIC_AI",
                "risk_score": 88.5,
                "confidence": 91.0,
                "action": "CHALLENGE",
                "seq": 2,
                # Sensitive fields that MUST be stripped before Pub/Sub / WebSocket send:
                "mouse_events": [{"x": 10, "y": 20, "t": 100}],
                "keyboard_events": [{"t": 200, "interval": 50}],
                "user_agent": "SecretUA/1.0",
                "api_key": "ws_live_secret_token",
                "client_ip": "192.0.2.55",
            }
            await w1.broadcast(raw_event)

            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and not ws_site_a.session_events():
                await asyncio.sleep(0.05)

            assert len(ws_site_a.session_events()) == 1
            assert len(ws_all.session_events()) == 1
            assert len(ws_site_b.session_events()) == 0  # strict site isolation

            received = ws_site_a.session_events()[0]
            assert received["session_id"] == "ses_pubsub_001"
            assert received["predicted_label"] == "AGENTIC_AI"
            assert received["is_alert"] is True
            for forbidden in ("mouse_events", "keyboard_events", "user_agent", "api_key", "client_ip"):
                assert forbidden not in received

            # Re-broadcasting exact same event_id must be deduplicated cleanly
            await w1.broadcast(raw_event)
            await w2.deliver_local(raw_event, deduplicate=True)
            await asyncio.sleep(0.15)
            assert len(ws_site_a.session_events()) == 1
            assert len(ws_all.session_events()) == 1
        finally:
            await w1.stop()
            await w2.stop()

    try:
        asyncio.run(_scenario())
    finally:
        set_redis_client_for_tests(None)


def test_websocket_redis_outage_fallback_durable_alerts_and_reconnect():
    """
    During Redis outage:
      - Events seamlessly degrade to DB outbox/polling without crashing ingestion
      - Dashboards receive degraded `ws_status` updates and keep receiving live alerts
      - Reconnecting Redis catches up and switches back to healthy Redis Pub/Sub cleanly
      - Reconnecting WebSocket client with `since_ts` recovers missed durable alerts
    """
    fake_redis = _MiniFakeRedis()
    set_redis_client_for_tests(fake_redis)

    async def _scenario():
        w1 = ConnectionManager(worker_id="w_outage_1")
        w2 = ConnectionManager(worker_id="w_outage_2")
        await w1.start()
        await w2.start()
        try:
            ws2 = _FakeWebSocket()
            await w2.connect(ws2, site_id="ALL")
            await async_wait_until(
                lambda: any(s["status"] == "healthy" for s in ws2.status_frames()),
                timeout=10.0,
                description="healthy ws_status frame",
            )

            # 1. Simulate sudden Redis outage
            fake_redis.fail_commands = True
            await asyncio.sleep(0.2)

            ev_during_outage = {
                "event_id": f"ev_out_{uuid.uuid4().hex[:10]}",
                "session_id": "ses_during_outage",
                "site_id": "site_meridian_prod",
                "predicted_label": "TRADITIONAL_AUTOMATION",
                "risk_score": 92.0,
                "confidence": 94.0,
                "action": "BLOCK",
                "seq": 1,
                "timestamp": time.time(),
            }
            await w1.broadcast(ev_during_outage)

            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and not any(
                e.get("session_id") == "ses_during_outage" for e in ws2.session_events()
            ):
                await asyncio.sleep(0.05)

            assert any(e.get("session_id") == "ses_during_outage" for e in ws2.session_events())
            assert any(s.get("status") == "degraded" for s in ws2.status_frames())

            # 2. Recover Redis & verify Pub/Sub resumes healthy state cleanly
            fake_redis.fail_commands = False
            mark_redis_failover_recovery_for_tests()
            await async_wait_until(
                lambda: w2._pubsub_status == "connected",
                timeout=10.0,
                description="redis pubsub reconnect after recovery",
            )

            ev_recovered = {
                "event_id": f"ev_rec_{uuid.uuid4().hex[:10]}",
                "session_id": "ses_after_recovery",
                "site_id": "site_meridian_prod",
                "predicted_label": "HUMAN",
                "risk_score": 8.0,
                "confidence": 95.0,
                "action": "ALLOW",
                "seq": 1,
                "timestamp": time.time(),
            }
            await w1.broadcast(ev_recovered)

            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and not any(
                e.get("session_id") == "ses_after_recovery" for e in ws2.session_events()
            ):
                await asyncio.sleep(0.05)

            assert any(e.get("session_id") == "ses_after_recovery" for e in ws2.session_events())
            assert ws2.status_frames()[-1]["status"] == "healthy"
            assert ws2.status_frames()[-1]["realtime_backend"] == "redis"

            # 3. Verify late/reconnecting client recovers missed durable alerts via since_ts
            ws_late = _FakeWebSocket()
            await w2.connect(
                ws_late,
                site_id="site_meridian_prod",
                since_ts=time.time() - 60.0,
            )
            assert any(e.get("session_id") == "ses_during_outage" for e in ws_late.session_events())
        finally:
            await w1.stop()
            await w2.stop()

    try:
        asyncio.run(_scenario())
    finally:
        db = db_module.SessionLocal()
        try:
            db.query(RealtimeEventRecord).filter(
                RealtimeEventRecord.session_id.in_(["ses_during_outage", "ses_after_recovery"])
            ).delete(synchronize_session=False)
            db.commit()
        finally:
            db.close()
        set_redis_client_for_tests(None)


def test_multiworker_metrics_aggregation_and_restart_resilience():
    """
    Two worker registries aggregate HTTP, latency, detection, and webhook metrics into
    shared storage; wiping local state (simulating worker restart) or flushing cold Redis
    preserves exact cumulative metrics cleanly.
    """
    fake_redis = _MiniFakeRedis()
    set_redis_client_for_tests(fake_redis)
    metrics_registry.reset_shared()
    try:
        w1 = MetricsRegistry()
        w2 = MetricsRegistry()

        w1.record_http("POST", 200, duration_ms=12.5)
        w1.record_classification("HUMAN", duration_ms=4.2)
        w1.record_layer_latency("L1", 1.1)
        w1.record_webhook_delivery("retrying", duration_ms=45.0, retried=False)

        w2.record_http("POST", 500, duration_ms=33.0)
        w2.record_classification("AGENTIC_AI", duration_ms=8.8)
        w2.record_layer_latency("L2", 2.9)
        w2.record_webhook_delivery("failed", duration_ms=60.0, retried=True)

        w1.flush()
        w2.flush()

        # Simulate Worker 1 restarting cleanly with empty in-memory state + cold Redis wipe
        fake_redis.hashes.clear()
        fake_redis.kv.clear()
        fake_redis.lists.clear()
        w1_restarted = MetricsRegistry()
        w1_restarted.record_http("GET", 200, duration_ms=5.0)
        w1_restarted.flush()

        snap = w2.build_operational_snapshot()
        assert snap["http"]["requests_total"] == 3
        assert snap["http"]["errors_total"] == 1
        assert snap["detection"]["total_classified"] == 2
        assert snap["detection"]["classifications"]["HUMAN"] == 1
        assert snap["detection"]["classifications"]["AGENTIC_AI"] == 1
        assert snap["components"]["webhooks"]["retries_total"] == 1
        assert snap["components"]["webhooks"]["failures_total"] == 1

        prom = w2.render_prometheus()
        assert "sentineltrace_http_request_duration_ms_sum" in prom
        assert "sentineltrace_detection_duration_ms_sum" in prom
        assert "sentineltrace_webhook_retries_total 1.0" in prom or "sentineltrace_webhook_retries_total 1" in prom
        assert "sentineltrace_workers_active" in prom
    finally:
        metrics_registry.reset_shared()
        set_redis_client_for_tests(None)


def test_health_endpoints_distinguish_healthy_degraded_unavailable(client):
    """
    Verify /readyz reports Healthy when unconfigured or connected cleanly, Degraded (200)
    when Redis fails so DB fallback serves telemetry, and /api/v1/observability/summary
    requires admin authentication.
    """
    set_redis_client_for_tests(None)
    r_ok = client.get("/readyz", headers=TEST_ADMIN_HEADERS)
    assert r_ok.status_code == 200
    d_ok = r_ok.json()
    assert d_ok["status"] == "ready"
    assert d_ok["condition"] == "healthy"
    assert d_ok["components"]["database"]["status"] == "healthy"
    assert d_ok["components"]["redis"]["status"] == "not_configured"

    # Healthy Redis -> condition=healthy, redis.status=healthy
    fake_redis = _MiniFakeRedis()
    set_redis_client_for_tests(fake_redis)
    try:
        r_redis = client.get("/readyz", headers=TEST_ADMIN_HEADERS)
        assert r_redis.status_code == 200
        d_redis = r_redis.json()
        assert d_redis["status"] == "ready"
        assert d_redis["condition"] == "healthy"
        assert d_redis["components"]["redis"]["status"] == "healthy"

        # Redis failure -> condition=degraded, status=degraded, telemetry ingestion still works!
        fake_redis.fail_commands = True
        r_deg = client.get("/readyz", headers=TEST_ADMIN_HEADERS)
        assert r_deg.status_code == 200
        d_deg = r_deg.json()
        assert d_deg["status"] == "degraded"
        assert d_deg["condition"] == "degraded"
        assert d_deg["components"]["redis"]["status"] == "unavailable"
        assert d_deg["components"]["realtime"]["status"] == "degraded"

        # Ingest endpoint must continue succeeding during Redis outage
        payload = generate_synthetic_session(label="HUMAN", task="shopping", index=41901, seed=77)
        res_ingest = client.post("/api/v1/sessions", json=payload)
        assert res_ingest.status_code == 200
    finally:
        set_redis_client_for_tests(None)

    # Observability summary requires admin auth
    assert client.get("/api/v1/observability/summary").status_code == 401
    obs = client.get("/api/v1/observability/summary", headers=TEST_ADMIN_HEADERS)
    assert obs.status_code == 200
    obs_data = obs.json()
    assert obs_data["condition"] in ("healthy", "degraded")
    assert "http" in obs_data and "detection" in obs_data and "components" in obs_data


def test_websocket_connection_cleanup_and_high_volume_load():
    """
    Validates dead WebSocket pruning and bounded deduplication under a concurrent
    120-event broadcast burst across healthy & broken sockets.
    """
    fake_redis = _MiniFakeRedis()
    set_redis_client_for_tests(fake_redis)

    async def _scenario():
        mgr = ConnectionManager(worker_id="w_load")
        healthy_sockets = [_FakeWebSocket(fail_send=False) for _ in range(10)]
        broken_sockets = [_FakeWebSocket(fail_send=True) for _ in range(10)]

        for ws in healthy_sockets + broken_sockets:
            await mgr.connect(ws, site_id="ALL")
        assert mgr.connection_count() == 20

        t0 = time.perf_counter()
        tasks = [
            mgr.broadcast(
                {
                    "event_id": f"ev_burst_{i}",
                    "session_id": f"ses_burst_{i}",
                    "site_id": "site_meridian_prod",
                    "predicted_label": "HUMAN",
                    "risk_score": 12.0,
                    "confidence": 88.0,
                    "action": "ALLOW",
                    "seq": 1,
                }
            )
            for i in range(120)
        ]
        await asyncio.gather(*tasks)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        # Broken sockets were cleaned up automatically; only 10 healthy sockets remain
        assert mgr.connection_count() == 10
        for ws in healthy_sockets:
            assert len(ws.session_events()) == 120
        assert elapsed_ms < 5000.0

    try:
        asyncio.run(_scenario())
    finally:
        set_redis_client_for_tests(None)


def test_real_multiprocess_uvicorn_workers_ws_and_metrics():
    """
    Launches two independent OS Uvicorn workers sharing SQLite WAL:
      - Admin WebSocket connects to Worker 2
      - Telemetry session is ingested on Worker 1
      - Worker 2's WebSocket receives the classified session event
      - Worker 2's /metrics and /api/v1/observability/summary reflect Worker 1's counts + 2 active workers
    """
    tmp_dir = Path(tempfile.mkdtemp(prefix="st_pr4_mw_"))
    p1 = p2 = None
    try:
        db_file = tmp_dir / "shared_pr4.db"
        model_file = tmp_dir / "tmp_model.joblib"
        port1, port2 = _free_port(), _free_port()
        url1 = f"http://127.0.0.1:{port1}"
        url2 = f"http://127.0.0.1:{port2}"
        ws_url2 = f"ws://127.0.0.1:{port2}/ws/sessions?site_id=ALL"

        env = subprocess_env_without_proxies()
        env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
        env["REDIS_URL"] = ""
        env["MODEL_PATH"] = str(model_file)
        env["ENABLE_DEMO_SEED"] = "false"
        env["DEMO_MODE"] = "false"
        env["ADMIN_USERNAME"] = "mwadmin"
        env["ADMIN_PASSWORD"] = "MultiWorkerPass!2026"
        env["ADMIN_API_KEY"] = "mw_admin_key_secret_2026"
        env["ADMIN_SESSION_SECRET"] = "mw_cookie_secret_2026"
        env["CORS_ORIGINS"] = f"{url1},{url2}"
        env["PUBLIC_BASE_URL"] = url1
        env["DEFAULT_SITE_ALLOWED_ORIGINS"] = f"{url1},{url2}"

        cmd1 = [sys.executable, "-m", "uvicorn", "apps.api.main:app", "--host", "127.0.0.1", "--port", str(port1), "--log-level", "warning"]
        cmd2 = [sys.executable, "-m", "uvicorn", "apps.api.main:app", "--host", "127.0.0.1", "--port", str(port2), "--log-level", "warning"]
        p1 = start_logged_process(cmd1, cwd=str(BASE_DIR), env=env, log_path=tmp_dir / "worker1.log")
        p2 = start_logged_process(cmd2, cwd=str(BASE_DIR), env=env, log_path=tmp_dir / "worker2.log")

        with httpx.Client(timeout=5.0, trust_env=False) as hc:
            wait_for_servers_ready(
                hc,
                [
                    (url1, p1, tmp_dir / "worker1.log"),
                    (url2, p2, tmp_dir / "worker2.log"),
                ],
                timeout=90.0,
            )

            login_res = hc.post(f"{url1}/api/v1/auth/login", json={"username": "mwadmin", "password": "MultiWorkerPass!2026"})
            assert login_res.status_code == 200
            cookie_val = hc.cookies.get("st_admin_session")
            assert cookie_val

            async def _cross_worker_ws_check():
                async with websockets.connect(
                    ws_url2,
                    additional_headers={"Cookie": f"st_admin_session={cookie_val}"},
                    proxy=None,
                ) as sock:
                    status_raw = await asyncio.wait_for(sock.recv(), timeout=15.0)
                    status_msg = json.loads(status_raw)
                    assert status_msg["type"] == "ws_status"

                    sess = generate_synthetic_session(label="AGENTIC_AI", task="shopping", index=801, seed=42)
                    sess["site_id"] = "site_meridian_prod"
                    sess["seq"] = 1
                    post_res = hc.post(f"{url1}/api/v1/sessions", json=sess, headers={"Origin": url1})
                    assert post_res.status_code == 200

                    received_event = None
                    end_wait = time.monotonic() + 20.0
                    while time.monotonic() < end_wait:
                        raw = await asyncio.wait_for(sock.recv(), timeout=15.0)
                        frame = json.loads(raw)
                        if frame.get("type") == "session_event" and frame.get("session_id") == sess["session_id"]:
                            received_event = frame
                            break
                    assert received_event is not None, "Worker 2 WS did not receive Worker 1 ingest event"
                    assert received_event["site_id"] == "site_meridian_prod"
                    assert "mouse_events" not in received_event

            asyncio.run(_cross_worker_ws_check())

            # Worker 2 aggregated summary & /metrics include Worker 1 traffic + 2 active workers
            # Wait briefly for Worker 1's 1s background metrics flush loop to persist counts
            obs_data = {}
            obs_deadline = time.monotonic() + 20.0
            while time.monotonic() < obs_deadline:
                obs2 = hc.get(
                    f"{url2}/api/v1/observability/summary",
                    headers={"X-Admin-Key": "mw_admin_key_secret_2026"},
                )
                assert obs2.status_code == 200
                obs_data = obs2.json()
                if (
                    obs_data.get("workers_active", 0) >= 2
                    and obs_data.get("detection", {}).get("total_classified", 0) >= 1
                ):
                    break
                time.sleep(0.25)
            assert obs_data["workers_active"] >= 2
            assert obs_data["detection"]["total_classified"] >= 1

            prom2 = hc.get(
                f"{url2}/metrics",
                headers={"X-Admin-Key": "mw_admin_key_secret_2026"},
            )
            assert prom2.status_code == 200
            assert "sentineltrace_workers_active" in prom2.text
            assert "sentineltrace_http_request_duration_ms_sum" in prom2.text
    finally:
        for proc in (p1, p2):
            stop_subprocess(proc)
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_live_postgres_and_redis_realtime_and_metrics():
    """
    Runs against real PostgreSQL 16 + Redis 7 services (CI service containers or local env)
    to validate real Redis Pub/Sub cross-worker fan-out, reconnect recovery, and metrics aggregation.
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
        os.environ["REDIS_URL"] = redis_url
        set_redis_client_for_tests(None)

        async def _live_redis_scenario():
            w1 = ConnectionManager(worker_id=f"pg_w1_{uuid.uuid4().hex[:6]}")
            w2 = ConnectionManager(worker_id=f"pg_w2_{uuid.uuid4().hex[:6]}")
            await w1.start()
            await w2.start()
            try:
                ws2 = _FakeWebSocket()
                await w2.connect(ws2, site_id="ALL")

                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline and w2._pubsub_status != "connected":
                    await asyncio.sleep(0.05)
                assert w2._pubsub_status == "connected"

                sid = f"pg_rt_{uuid.uuid4().hex[:10]}"
                await w1.broadcast(
                    {
                        "event_id": f"ev_{sid}_1",
                        "session_id": sid,
                        "site_id": "site_meridian_prod",
                        "predicted_label": "AGENTIC_AI",
                        "risk_score": 89.0,
                        "confidence": 92.0,
                        "action": "CHALLENGE",
                        "seq": 1,
                    }
                )

                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline and not any(
                    e.get("session_id") == sid for e in ws2.session_events()
                ):
                    await asyncio.sleep(0.05)
                assert any(e.get("session_id") == sid for e in ws2.session_events())
            finally:
                await w1.stop()
                await w2.stop()

        asyncio.run(_live_redis_scenario())

        # Metrics survive cold Redis wipe and rehydrate accurately from PostgreSQL
        metrics_registry.reset_shared()
        reg_a = MetricsRegistry()
        reg_b = MetricsRegistry()
        reg_a.record_http("POST", 200, duration_ms=10.0)
        reg_b.record_classification("AGENTIC_AI", duration_ms=5.0)
        reg_a.flush()
        reg_b.flush()

        r_client.delete("st:metrics:agg", "st:metrics:warm", "st:metrics:lat_ms")
        snap = reg_a.build_operational_snapshot()
        assert snap["http"]["requests_total"] == 1
        assert snap["detection"]["classifications"]["AGENTIC_AI"] == 1
        metrics_registry.reset_shared()
    finally:
        set_redis_client_for_tests(None)
        if orig_redis_url is None:
            os.environ.pop("REDIS_URL", None)
        else:
            os.environ["REDIS_URL"] = orig_redis_url
        db_module.engine = orig_engine
        db_module.SessionLocal = orig_sessionlocal
        pg_engine.dispose()
