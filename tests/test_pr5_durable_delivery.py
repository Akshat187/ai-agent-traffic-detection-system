"""
Durable Real-Time WebSocket Event Delivery Tests (PR #5).

Covers:
  1. Durable DB persistence of BOTH ordinary (non-alert) and alert events with monotonic cursors.
  2. Redis healthy + subscriber disconnected recovery via DB cursor sweep without missed/duplicate events.
  3. Redis unavailable + subsequently restored continuity and status transitions.
  4. Worker crash before WebSocket/Redis delivery and worker crash after persistence before client ACK.
  5. Multi-worker concurrent handling of identical events without duplicate DB rows or duplicate deliveries.
  6. Cursor-based pagination across >50 events (e.g. 135 mixed events) on both WS reconnect and REST API.
  7. Database outage in-memory bounded spooling and recovery flush back to `realtime_events`.
  8. Client acknowledgements (WS frame + REST endpoint), monotonic consumer cursors, duplicate ACKs, and retries.
  9. Strict RBAC, `sessions.read`, MFA, and per-website isolation across WS & REST replay/ACK endpoints.
 10. Configurable batched retention pruning + structured observability loop error logging and degraded recovery.
 11. High-volume delivery & end-to-end authenticated WebSocket reconnect benchmark.
"""

from __future__ import annotations

import asyncio
import io
import json
import logging
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

import httpx
import pyotp
import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

import apps.api.main as main_module
import apps.api.routes.sessions as sessions_route
import apps.api.routes.ws as ws_route
import packages.database.db as db_module
from apps.api.auth import (
    _invite_limiter,
    _login_account_limiter,
    _login_failure_limiter,
    _mfa_verify_limiter,
    _password_reset_limiter,
)
from apps.api.config import settings
from tests.subprocess_helpers import (
    popen_group_kwargs,
    stop_subprocess,
    subprocess_env_without_proxies,
)
from apps.api.distributed import (
    mark_redis_failover_recovery_for_tests,
    set_redis_client_for_tests,
)
from apps.api.main import _run_observability_loop, app
from apps.api.observability import (
    WORKER_ID,
    metrics_registry,
    prune_old_realtime_events,
)
from apps.api.routes.ws import (
    ConnectionManager,
    persist_realtime_event_in_session,
    promote_committed_events_sync,
)
from packages.database.models import (
    RealtimeConsumerCursor,
    RealtimeEventAck,
    RealtimeEventDelivery,
    RealtimeEventRecord,
    UserRecord,
    WorkerHeartbeatRecord,
)
from packages.generators.seed_data import generate_synthetic_session
from tests.conftest import TEST_ADMIN_HEADERS, TEST_ADMIN_PASSWORD, TEST_ADMIN_USERNAME
from tests.test_distributed_reliability_pr2 import _MiniFakeRedis
from tests.timing_helpers import (
    async_wait_until,
    receive_ack_ok,
    receive_distinct_session_events,
    receive_session_events,
    start_logged_process,
    wait_for_servers_ready,
)


class _FakeWebSocket:
    """Async WebSocket double capturing delivered JSON frames."""

    def __init__(self, *, fail_send: bool = False) -> None:
        self.accepted = False
        self.fail_send = fail_send
        self.sent: List[Dict[str, Any]] = []

    async def accept(self) -> None:
        self.accepted = True

    async def send_json(self, data: Dict[str, Any]) -> None:
        if self.fail_send:
            raise ConnectionResetError("Simulated broken socket")
        self.sent.append(dict(data))

    def session_events(self) -> List[Dict[str, Any]]:
        return [m for m in self.sent if m.get("type") == "session_event"]

    def status_frames(self) -> List[Dict[str, Any]]:
        return [m for m in self.sent if m.get("type") == "ws_status"]


class _DroppingSubPubSub:
    """Fake pubsub subscription that never delivers messages while Redis itself remains healthy."""

    def subscribe(self, _channel: str) -> None:
        return None

    def get_message(self, ignore_subscribe_messages: bool = True, timeout: float = 0.0):
        return None

    def close(self) -> None:
        return None


class _SubscriberDroppingFakeRedis(_MiniFakeRedis):
    """Healthy Redis server (`ping`/`publish` succeed) whose subscriber drops fan-out notifications."""

    def pubsub(self):
        return _DroppingSubPubSub()


class _FailingRedis:
    """Fake Redis client simulating full Redis outage."""

    def ping(self) -> bool:
        raise ConnectionError("Simulated Redis outage")

    def publish(self, _channel: str, _data: str) -> int:
        raise ConnectionError("Simulated Redis outage")

    def pubsub(self):
        raise ConnectionError("Simulated Redis outage")


@pytest.fixture(autouse=True)
def _reset_pr5_state():
    for lim in (
        _login_failure_limiter,
        _login_account_limiter,
        _password_reset_limiter,
        _invite_limiter,
        _mfa_verify_limiter,
    ):
        lim.reset_all()
    set_redis_client_for_tests(None)
    yield
    set_redis_client_for_tests(None)


def _fresh_client(user_agent: str = "pytest-pr5/1.0") -> TestClient:
    return TestClient(app, headers={"User-Agent": user_agent})


def _login_super_admin_cookie() -> TestClient:
    c = _fresh_client("pytest-pr5-superadmin")
    res = c.post(
        "/api/v1/auth/login",
        json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
    )
    assert res.status_code == 200, res.text
    return c


def _create_site(
    super_client: TestClient, *, name: str, origin: str = "https://shop.example"
) -> Dict[str, Any]:
    res = super_client.post(
        "/api/v1/sites",
        json={
            "name": name,
            "allowed_origins": origin,
            "task_type": "shopping",
            "enforcement_mode": "monitor",
            "risk_threshold": 80,
        },
    )
    assert res.status_code == 201, res.text
    return res.json()


def _invite_and_activate(
    inviter: TestClient,
    *,
    email: str,
    full_name: str,
    role: str,
    site_ids: List[str],
    all_sites_access: bool = False,
) -> tuple[TestClient, str, str]:
    pwd = f"Pr5!Pass_{secrets.token_hex(6)}Aa1!"
    inv = inviter.post(
        "/api/v1/users/invite",
        json={
            "email": email,
            "full_name": full_name,
            "role": role,
            "site_ids": site_ids,
            "all_sites_access": all_sites_access,
            "can_invite_users": False,
        },
    )
    assert inv.status_code == 201, inv.text
    invite_url = inv.json()["invite_url"]
    token = parse_qs(urlparse(invite_url).query)["token"][0]
    member_client = _fresh_client(f"pytest-pr5-{role}")
    acc = member_client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token, "full_name": full_name, "password": pwd},
    )
    assert acc.status_code == 201, acc.text
    return member_client, pwd, acc.json()["user_id"]


def _ingest_session(
    site_id: str,
    api_key: str,
    origin: str,
    *,
    label: str = "HUMAN",
    idx: int = 1,
) -> Dict[str, Any]:
    payload = generate_synthetic_session(label=label, task="shopping", index=idx)
    payload["site_id"] = site_id
    payload["is_synthetic"] = False
    payload["data_source"] = "realtime_sdk"
    res = _fresh_client().post(
        "/api/v1/sessions",
        json=payload,
        headers={"Origin": origin, "Authorization": f"Bearer {api_key}"},
    )
    assert res.status_code == 200, res.text
    return res.json()


def _make_event_payload(
    *,
    event_id: str,
    site_id: str,
    session_id: str,
    is_alert: bool = False,
    label: str = "HUMAN",
    seq: int = 1,
    ts_offset: float = 0.0,
) -> Dict[str, Any]:
    return {
        "event_id": event_id,
        "event_type": "session.classified",
        "site_id": site_id,
        "session_id": session_id,
        "seq": seq,
        "predicted_label": label,
        "confidence": 0.96 if is_alert else 0.91,
        "risk_score": 88.0 if is_alert else 12.0,
        "data_source": "realtime_sdk",
        "is_alert": is_alert,
        "timestamp": time.time() + ts_offset,
    }


def test_ordinary_and_alert_events_persisted_with_stable_cursors(client, db_session):
    """Both ordinary non-alert and high-risk alert events persist to `realtime_events` with monotonic cursors."""
    super_client = _login_super_admin_cookie()
    site = _create_site(
        super_client, name="PR5 Persist Store", origin="https://persist.example"
    )
    sid = site["site_id"]

    res_human = _ingest_session(
        sid, site["api_key"], "https://persist.example", label="HUMAN", idx=11
    )
    res_agent = _ingest_session(
        sid, site["api_key"], "https://persist.example", label="AGENTIC_AI", idx=12
    )

    db_session.expire_all()
    rows = (
        db_session.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.site_id == sid)
        .order_by(RealtimeEventRecord.id.asc())
        .all()
    )
    assert len(rows) >= 2
    by_sess = {r.session_id: r for r in rows}
    assert res_human["session_id"] in by_sess
    assert res_agent["session_id"] in by_sess
    assert by_sess[res_human["session_id"]].is_alert is False
    assert by_sess[res_agent["session_id"]].is_alert is True
    for r in rows:
        assert r.sequence_key
        assert r.commit_seq is not None
        assert r.expires_at is not None
        assert isinstance(r.payload, dict)
        assert r.payload.get("cursor") == int(r.commit_seq)
    assert rows[0].commit_seq < rows[1].commit_seq

    # Re-broadcasting an identical event_id does not insert a duplicate row
    dup_payload = dict(rows[0].payload)
    asyncio.run(ws_route.ws_manager.broadcast(dup_payload, pre_persisted=False))
    count_same = (
        db_session.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.event_id == rows[0].event_id)
        .count()
    )
    assert count_same == 1


def test_redis_healthy_subscriber_disconnected_recovers_via_db_cursor():
    """
    When Redis stays healthy (`ping`/`publish` succeed) but Worker 2's Pub/Sub subscriber drops
    notifications, Worker 2 recovers missed ordinary and alert events via DB cursor sweeps without dupes.
    """
    pub_redis = _MiniFakeRedis()
    sub_drop_redis = _SubscriberDroppingFakeRedis()
    site_id = f"site_subdrop_{secrets.token_hex(4)}"

    async def _scenario():
        w1 = ConnectionManager(worker_id="w1_healthy_pub")
        w2 = ConnectionManager(worker_id="w2_dropped_sub")

        set_redis_client_for_tests(pub_redis)
        await w1.start()
        set_redis_client_for_tests(sub_drop_redis)
        await w2.start()
        try:
            ws2 = _FakeWebSocket()
            await w2.connect(ws2, site_id=site_id)

            # Publish 3 ordinary + 2 alert events from Worker 1 while Worker 2's Pub/Sub drops frames
            set_redis_client_for_tests(pub_redis)
            expected_ids = []
            for idx in range(5):
                eid = f"ev_subdrop_{idx}_{secrets.token_hex(4)}"
                expected_ids.append(eid)
                await w1.broadcast(
                    _make_event_payload(
                        event_id=eid,
                        site_id=site_id,
                        session_id=f"sess_sd_{idx}",
                        is_alert=(idx >= 3),
                        label="AGENTIC_AI" if idx >= 3 else "HUMAN",
                        seq=idx + 1,
                    )
                )

            # Run Worker 2 DB cursor sweep to finish catching any remaining events missed by dropped Pub/Sub
            set_redis_client_for_tests(sub_drop_redis)
            await w2.poll_db_once()
            got_ids = [ev["event_id"] for ev in ws2.session_events()]
            assert got_ids == expected_ids

            # Even if delayed Pub/Sub notifications arrive afterwards, socket deduplicates cleanly
            for eid in expected_ids:
                await w2.deliver_local(
                    _make_event_payload(
                        event_id=eid,
                        site_id=site_id,
                        session_id="sess_dup",
                        is_alert=False,
                    ),
                    deduplicate=True,
                )
            assert [ev["event_id"] for ev in ws2.session_events()] == expected_ids
        finally:
            await w1.stop()
            await w2.stop()

    asyncio.run(_scenario())


def test_redis_outage_and_restoration_delivers_all_events():
    """Events emitted during Redis outage persist durably, deliver via DB poll, and transition smoothly when Redis returns."""
    site_id = f"site_redis_{secrets.token_hex(4)}"

    async def _scenario():
        w1 = ConnectionManager(worker_id="w1_outage")
        w2 = ConnectionManager(worker_id="w2_outage")
        set_redis_client_for_tests(_FailingRedis())
        await w1.start()
        await w2.start()
        try:
            ws2 = _FakeWebSocket()
            await w2.connect(ws2, site_id=site_id)

            outage_ids = []
            for idx in range(4):
                eid = f"ev_outage_{idx}_{secrets.token_hex(4)}"
                outage_ids.append(eid)
                await w1.broadcast(
                    _make_event_payload(
                        event_id=eid,
                        site_id=site_id,
                        session_id=f"sess_out_{idx}",
                        is_alert=(idx == 3),
                        label="MALICIOUS_AGENT" if idx == 3 else "HUMAN",
                    )
                )

            assert w1.get_status_snapshot()["redis_status"] != "healthy"
            await w2.poll_db_once()
            assert [ev["event_id"] for ev in ws2.session_events()] == outage_ids

            # Restore healthy Redis and publish a fresh event across workers
            healthy = _MiniFakeRedis()
            set_redis_client_for_tests(healthy)
            mark_redis_failover_recovery_for_tests()
            assert healthy.ping() is True
            await async_wait_until(
                lambda: w2._pubsub_status == "connected",
                timeout=10.0,
                description="redis pubsub reconnect after restore",
            )
            live_eid = f"ev_restored_{secrets.token_hex(4)}"
            await w1.broadcast(
                _make_event_payload(
                    event_id=live_eid,
                    site_id=site_id,
                    session_id="sess_restored",
                    is_alert=False,
                )
            )
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and live_eid not in [
                ev["event_id"] for ev in ws2.session_events()
            ]:
                await asyncio.sleep(0.05)
            got_ids = [ev["event_id"] for ev in ws2.session_events()]
            assert live_eid in got_ids
            assert len(got_ids) == 5
            assert len(set(got_ids)) == 5
        finally:
            await w1.stop()
            await w2.stop()

    asyncio.run(_scenario())


def test_worker_crash_before_delivery_and_after_persistence(
    client, monkeypatch, db_session
):
    """
    1. Worker crashes right after DB persistence before background WS/Redis broadcast:
       `realtime_events` already has the committed row so sibling/restarted worker delivers it.
    2. Worker crashes after persistence + delivery before client ACK:
       Client reconnecting to restarted worker with `since_id` receives the unacked event.
    """
    super_client = _login_super_admin_cookie()
    site = _create_site(
        super_client, name="PR5 Crash Recovery", origin="https://crash.example"
    )
    sid = site["site_id"]

    # Record live worker's DB high-water mark before the crashed ingest transaction
    pre_ingest_cursor = ConnectionManager("worker_sibling_probe")._init_db_cursor_sync()

    # Case 1: worker dies before background broadcast after ingest DB commit
    monkeypatch.setattr(
        sessions_route, "_publish_ws_and_flush_metrics", lambda *_a, **_kw: None
    )
    ingest_res = _ingest_session(
        sid, site["api_key"], "https://crash.example", label="HUMAN", idx=44
    )

    db_session.expire_all()
    persisted = (
        db_session.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.session_id == ingest_res["session_id"])
        .first()
    )
    assert persisted is not None
    assert persisted.is_alert is False

    async def _recover_workers():
        restarted_worker = ConnectionManager(worker_id="worker_restarted_1")
        restarted_worker._db_cursor = pre_ingest_cursor
        ws_live = _FakeWebSocket()
        await restarted_worker.connect(ws_live, site_id=sid)
        try:
            await restarted_worker.poll_db_once()
            assert persisted.event_id in [
                ev["event_id"] for ev in ws_live.session_events()
            ]

            # Case 2: crash after persistence & delivery before client ACK -> reconnect catches up
            pre_crash_cursor = int(persisted.id)
            unacked_eid = f"ev_unacked_{secrets.token_hex(4)}"
            await restarted_worker.broadcast(
                _make_event_payload(
                    event_id=unacked_eid,
                    site_id=sid,
                    session_id="sess_unacked_crash",
                    is_alert=True,
                    label="AGENTIC_AI",
                )
            )
            # Simulate client had only checkpointed up to `pre_crash_cursor` before Worker crashed
            worker_replacement = ConnectionManager(worker_id="worker_replacement_2")
            ws_reconnected = _FakeWebSocket()
            await worker_replacement.connect(
                ws_reconnected, site_id=sid, since_id=pre_crash_cursor
            )
            caught_up_ids = [ev["event_id"] for ev in ws_reconnected.session_events()]
            assert unacked_eid in caught_up_ids
        finally:
            await restarted_worker.stop()

    asyncio.run(_recover_workers())


def test_multiple_workers_same_event_no_duplicate_delivery(db_session):
    """Concurrent multi-worker processing of identical `event_id` creates 1 DB row and 1 delivery per client."""
    site_id = f"site_mw_{secrets.token_hex(4)}"
    shared_eid = f"ev_shared_{secrets.token_hex(6)}"
    set_redis_client_for_tests(_MiniFakeRedis())

    async def _scenario():
        w1 = ConnectionManager(worker_id="mw_1")
        w2 = ConnectionManager(worker_id="mw_2")
        await w1.start()
        await w2.start()
        try:
            ws1 = _FakeWebSocket()
            ws2 = _FakeWebSocket()
            await w1.connect(ws1, site_id=site_id)
            await w2.connect(ws2, site_id=site_id)

            payload_a = _make_event_payload(
                event_id=shared_eid,
                site_id=site_id,
                session_id="sess_mw_same",
                is_alert=True,
                label="AGENTIC_AI",
            )
            payload_b = dict(payload_a)

            # Both workers race to persist & broadcast the same event_id concurrently
            await asyncio.gather(w1.broadcast(payload_a), w2.broadcast(payload_b))
            await w1.poll_db_once()
            await w2.poll_db_once()
            await asyncio.sleep(0.15)

            assert [e["event_id"] for e in ws1.session_events()].count(shared_eid) == 1
            assert [e["event_id"] for e in ws2.session_events()].count(shared_eid) == 1
        finally:
            await w1.stop()
            await w2.stop()

    asyncio.run(_scenario())
    row_count = (
        db_session.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.event_id == shared_eid)
        .count()
    )
    assert row_count == 1


def test_reconnect_cursor_pagination_beyond_50_events():
    """
    Removes the old 50-alert catch-up ceiling: emitting 135 mixed events (ordinary + alert)
    delivers all missed events via cursor pagination on both WS reconnect and REST API.
    """
    super_client = _login_super_admin_cookie()
    site = _create_site(
        super_client, name="PR5 Pagination Site", origin="https://page.example"
    )
    sid = site["site_id"]

    total_events = 135
    created_ids: List[str] = []
    cursors: List[int] = []

    async def _emit_and_catchup():
        mgr = ConnectionManager(worker_id="w_page")
        for idx in range(total_events):
            eid = f"ev_pg_{idx:03d}_{secrets.token_hex(4)}"
            created_ids.append(eid)
            await mgr.broadcast(
                _make_event_payload(
                    event_id=eid,
                    site_id=sid,
                    session_id=f"sess_pg_{idx:03d}",
                    is_alert=(idx % 4 == 0),
                    label="AGENTIC_AI" if (idx % 4 == 0) else "HUMAN",
                    seq=idx + 1,
                )
            )
        # Look up cursor of the 10th event (index 9 -> 125 events remain)
        db = db_module.SessionLocal()
        try:
            rows = (
                db.query(RealtimeEventRecord)
                .filter(RealtimeEventRecord.site_id == sid)
                .order_by(RealtimeEventRecord.commit_seq.asc())
                .all()
            )
            cursors.extend(int(r.commit_seq) for r in rows)
        finally:
            db.close()

        ws_reconn = _FakeWebSocket()
        await mgr.connect(ws_reconn, site_id=sid, since_id=cursors[9], page_size=25)
        got = ws_reconn.session_events()
        assert len(got) == total_events - 10  # 125 > 50!
        assert [e["event_id"] for e in got] == created_ids[10:]
        assert [e["cursor"] for e in got] == cursors[10:]
        # Contains BOTH ordinary (is_alert=False) and alert (is_alert=True) events
        assert any(not e["is_alert"] for e in got)
        assert any(e["is_alert"] for e in got)

    asyncio.run(_emit_and_catchup())

    # Verify REST cursor pagination over small pages retrieves identical 125 events without skips/dupes
    collected_rest: List[Dict[str, Any]] = []
    cursor = cursors[9]
    pages = 0
    while True:
        res = super_client.get(
            f"/api/v1/realtime/events?site_id={sid}&cursor={cursor}&limit=25"
        )
        assert res.status_code == 200, res.text
        body = res.json()
        collected_rest.extend(body["items"])
        pages += 1
        if not body["has_more"]:
            break
        assert body["next_cursor"] > cursor
        cursor = body["next_cursor"]

    assert pages == 5  # 125 / 25 = 5 pages
    assert [e["event_id"] for e in collected_rest] == created_ids[10:]


def test_database_failure_spool_and_recovery(monkeypatch, db_session, tmp_path):
    """Simulates transient DB outage during broadcasts: events persist to durable disk spool and flush idempotently on recovery."""
    site_id = f"site_dbfail_{secrets.token_hex(4)}"
    mgr = ConnectionManager(worker_id="w_dbfail", spool_dir=str(tmp_path))
    live_ws = _FakeWebSocket()

    orig_session_local = db_module.SessionLocal

    def _failing_session_local(*_a, **_kw):
        raise RuntimeError("Simulated database outage")

    spooled_ids = [f"ev_spool_{i}_{secrets.token_hex(4)}" for i in range(6)]
    before_snap = metrics_registry.build_operational_snapshot()["components"][
        "realtime"
    ]

    async def _scenario():
        await mgr.connect(live_ws, site_id=site_id)
        monkeypatch.setattr(db_module, "SessionLocal", _failing_session_local)
        try:
            for i, eid in enumerate(spooled_ids):
                await mgr.broadcast(
                    _make_event_payload(
                        event_id=eid,
                        site_id=site_id,
                        session_id=f"sess_spool_{i}",
                        is_alert=(i == 0),
                    )
                )
        finally:
            monkeypatch.setattr(db_module, "SessionLocal", orig_session_local)

        live_events = live_ws.session_events()
        assert len(live_events) == 6
        assert all(
            ev.get("durable") is False and "cursor" not in ev for ev in live_events
        )

        assert len(mgr._pending_db_spool) == 6
        assert mgr.get_status_snapshot()["spooled_events"] == 6

        flushed = mgr.flush_pending_db_events_sync()
        assert flushed == 6
        assert len(mgr._pending_db_spool) == 0

        # New client reconnecting via DB catches up on every recovered durable event
        reconnect_ws = _FakeWebSocket()
        await mgr.connect(reconnect_ws, site_id=site_id, since_ts=time.time() - 60.0)
        reconn_evs = reconnect_ws.session_events()
        reconn_ids = {ev["event_id"] for ev in reconn_evs}
        assert set(spooled_ids).issubset(reconn_ids)
        assert all(
            ev.get("durable") is True and isinstance(ev.get("cursor"), int)
            for ev in reconn_evs
        )

    asyncio.run(_scenario())

    after_snap = metrics_registry.build_operational_snapshot()["components"]["realtime"]
    assert after_snap["persist_errors"] >= before_snap["persist_errors"] + 6
    assert after_snap["spooled_events"] >= before_snap["spooled_events"] + 6
    assert (
        db_session.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.site_id == site_id)
        .count()
        == 6
    )


def test_client_acks_duplicate_acks_and_timeout_retries(client, db_session):
    """Tests WS + HTTP ACKs, monotonic consumer checkpoints, duplicate ACK idempotency, and timeout retries."""
    super_client = _login_super_admin_cookie()
    site = _create_site(super_client, name="PR5 ACK Site", origin="https://ack.example")
    sid = site["site_id"]

    analyst_client, _pwd, analyst_uid = _invite_and_activate(
        super_client,
        email=f"ack_{secrets.token_hex(4)}@example.com",
        full_name="PR5 Analyst",
        role="analyst",
        site_ids=[sid],
    )

    mgr = ConnectionManager(worker_id="w_ack")
    consumer_key = f"{analyst_uid}:{sid}:tab_alpha"
    ws_sock = _FakeWebSocket()
    e1 = f"ev_ack_1_{secrets.token_hex(4)}"
    e2 = f"ev_ack_2_{secrets.token_hex(4)}"
    e3 = f"ev_ack_3_{secrets.token_hex(4)}"

    async def _scenario():
        await mgr.connect(
            ws_sock,
            site_id=sid,
            consumer_key=consumer_key,
            client_id="tab_alpha",
            user_id=analyst_uid,
        )
        ws_id = id(ws_sock)
        mgr._ws_site_scopes[ws_id] = sid
        for idx, eid in enumerate((e1, e2, e3), start=1):
            await mgr.broadcast(
                _make_event_payload(
                    event_id=eid,
                    site_id=sid,
                    session_id=f"sess_ack_{idx}",
                    is_alert=(idx == 3),
                )
            )

        delivered = ws_sock.session_events()
        assert [d["event_id"] for d in delivered] == [e1, e2, e3]
        c1, c2, c3 = [int(d["cursor"]) for d in delivered]
        assert c1 < c2 < c3

        # 1) Acknowledge event 1 over WS, then send duplicate ACK for event 1
        ack1 = await mgr.handle_client_ack(
            ws_sock, {"type": "ack", "event_id": e1, "cursor": c1}
        )
        assert ack1["acked"] == [e1]
        assert ack1["cursor"] == c1

        before_dup = metrics_registry.build_operational_snapshot()["components"][
            "realtime"
        ]["duplicate_acks"]
        dup1 = await mgr.handle_client_ack(
            ws_sock, {"type": "ack", "event_id": e1, "cursor": c1}
        )
        assert dup1["duplicate"] == [e1]
        assert dup1["acked"] == []
        after_dup = metrics_registry.build_operational_snapshot()["components"][
            "realtime"
        ]["duplicate_acks"]
        assert after_dup == before_dup + 1

        # Older cursor hint must never regress checkpoint
        await mgr.handle_client_ack(
            ws_sock, {"type": "ack", "event_id": e2, "cursor": c2}
        )
        # Make e3 look overdue for ACK retry
        pending_e3 = mgr._pending_acks[id(ws_sock)][e3]
        pending_e3.last_sent_mono = time.monotonic() - 25.0
        retried = await mgr.process_ack_retries_once(
            ack_timeout_sec=5.0, max_attempts=3
        )
        assert retried == 1
        resent = [
            m
            for m in ws_sock.session_events()
            if m["event_id"] == e3 and m.get("delivery_attempt") == 2
        ]
        assert len(resent) == 1

        # Exhaust retry ceiling safely if client stops ACKing
        pending_e3.last_sent_mono = time.monotonic() - 25.0
        assert (
            await mgr.process_ack_retries_once(ack_timeout_sec=5.0, max_attempts=3) == 1
        )
        pending_e3.last_sent_mono = time.monotonic() - 25.0
        assert (
            await mgr.process_ack_retries_once(ack_timeout_sec=5.0, max_attempts=3) == 0
        )  # attempts == 3 exhausted

    asyncio.run(_scenario())

    # Verify HTTP ACK endpoint & duplicate ACK idempotency via analyst HTTP cookie
    http_ack = analyst_client.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": sid,
            "client_id": "tab_alpha",
            "event_ids": [e3, e1],
            "cursor": 1,
        },  # e1 is duplicate, cursor=1 cannot regress!
    )
    assert http_ack.status_code == 200, http_ack.text
    ack_data = http_ack.json()
    assert e3 in ack_data["acked"]
    assert e1 in ack_data["duplicate"]

    db_session.expire_all()
    assert (
        db_session.query(RealtimeEventAck)
        .filter(
            RealtimeEventAck.consumer_key == consumer_key,
            RealtimeEventAck.event_id == e1,
        )
        .count()
        == 1
    )
    cur_row = (
        db_session.query(RealtimeConsumerCursor)
        .filter_by(consumer_key=consumer_key)
        .first()
    )
    assert cur_row is not None and int(cur_row.last_acked_cursor) >= int(
        ack_data["cursor"]
    )

    # Auto-resume using only client_id when another event arrives later
    e4 = f"ev_ack_4_{secrets.token_hex(4)}"
    asyncio.run(
        ws_route.ws_manager.broadcast(
            _make_event_payload(
                event_id=e4, site_id=sid, session_id="sess_ack_4", is_alert=False
            )
        )
    )
    resume_sock = _FakeWebSocket()
    asyncio.run(
        ws_route.ws_manager.connect(
            resume_sock,
            site_id=sid,
            consumer_key=consumer_key,
            client_id="tab_alpha",
            user_id=analyst_uid,
        )
    )
    resumed_ids = [m["event_id"] for m in resume_sock.session_events()]
    assert resumed_ids == [
        e4
    ]  # Skips e1..e3 because durable checkpoint was already persisted!


def test_rbac_site_isolation_and_unauthorized_subscriptions_preserved(
    client, db_session
):
    """
    Preserves RBAC (`sessions.read`), mandatory Super Admin MFA enforcement, and strict per-website
    isolation across WebSocket connections, REST cursor catch-up, and ACK submission.
    """
    from starlette.websockets import WebSocketDisconnect

    super_client = _login_super_admin_cookie()
    site_a = _create_site(super_client, name="PR5 Tenant A", origin="https://a.example")
    site_b = _create_site(super_client, name="PR5 Tenant B", origin="https://b.example")

    ev_a = f"ev_iso_a_{secrets.token_hex(4)}"
    ev_b = f"ev_iso_b_{secrets.token_hex(4)}"
    with db_module.SessionLocal() as s:
        p_a, _ = persist_realtime_event_in_session(
            s,
            _make_event_payload(
                event_id=ev_a,
                site_id=site_a["site_id"],
                session_id="sess_iso_a",
                is_alert=False,
            ),
            worker_id="w_iso",
        )
        p_b, _ = persist_realtime_event_in_session(
            s,
            _make_event_payload(
                event_id=ev_b,
                site_id=site_b["site_id"],
                session_id="sess_iso_b",
                is_alert=True,
            ),
            worker_id="w_iso",
        )
        s.commit()
    _, cursor_a = promote_committed_events_sync(target_event_id=ev_a)
    _, cursor_b = promote_committed_events_sync(target_event_id=ev_b)
    assert cursor_a is not None and cursor_b is not None

    analyst_a, pwd_a, _uid_a = _invite_and_activate(
        super_client,
        email=f"iso_a_{secrets.token_hex(4)}@example.com",
        full_name="Tenant A Analyst",
        role="analyst",
        site_ids=[site_a["site_id"]],
    )
    viewer_a, _pwd_v, _uid_v = _invite_and_activate(
        super_client,
        email=f"view_a_{secrets.token_hex(4)}@example.com",
        full_name="Tenant A Viewer",
        role="viewer",
        site_ids=[site_a["site_id"]],
    )

    # 1) Unauthenticated REST & WS rejected
    assert _fresh_client().get("/api/v1/realtime/events").status_code == 401
    with pytest.raises(WebSocketDisconnect) as unauth_exc:
        with _fresh_client().websocket_connect("/ws/sessions?site_id=ALL"):
            pass
    assert unauth_exc.value.code == 4401

    # 2) Site-B subscription & REST access blocked for Tenant-A Analyst + Viewer
    assert (
        analyst_a.get(
            f"/api/v1/realtime/events?site_id={site_b['site_id']}"
        ).status_code
        == 403
    )
    assert (
        viewer_a.get(f"/api/v1/realtime/events?site_id={site_b['site_id']}").status_code
        == 403
    )

    with pytest.raises(WebSocketDisconnect) as forb_exc:
        with analyst_a.websocket_connect(f"/ws/sessions?site_id={site_b['site_id']}"):
            pass
    assert forb_exc.value.code == 4403

    # 3) Site ALL catch-up returns ONLY site_a events, never site_b
    res_all = analyst_a.get("/api/v1/realtime/events?site_id=ALL&limit=200")
    assert res_all.status_code == 200
    all_ids = {item["event_id"] for item in res_all.json()["items"]}
    assert ev_a in all_ids
    assert ev_b not in all_ids

    qs = (
        f"since_id={cursor_a - 1}" if cursor_a > 1 else f"since_ts={time.time() - 60.0}"
    )
    with analyst_a.websocket_connect(f"/ws/sessions?site_id=ALL&{qs}") as ws:
        frames = [ws.receive_json(), ws.receive_json()]
        received_eids = {
            f.get("event_id") for f in frames if f.get("type") == "session_event"
        }
        assert ev_a in received_eids
        assert ev_b not in received_eids

    # 4) Cross-tenant ACK attempt rejected cleanly with 403
    bad_ack = analyst_a.post(
        "/api/v1/realtime/ack",
        json={"client_id": "bad_tab", "event_ids": [ev_b], "cursor": cursor_b},
    )
    assert bad_ack.status_code == 403

    # 5) Viewer toggling off `sessions.read` permission revokes REST & WS real-time access
    try:
        perm_res = super_client.patch(
            "/api/v1/roles/role_viewer/permissions",
            json={"permissions": {"sessions.read": False}},
        )
        assert perm_res.status_code == 200, perm_res.text
        assert (
            viewer_a.get(
                f"/api/v1/realtime/events?site_id={site_a['site_id']}"
            ).status_code
            == 403
        )
        with pytest.raises(WebSocketDisconnect) as no_perm_exc:
            with viewer_a.websocket_connect(
                f"/ws/sessions?site_id={site_a['site_id']}"
            ):
                pass
        assert no_perm_exc.value.code == 4403
    finally:
        super_client.patch(
            "/api/v1/roles/role_viewer/permissions",
            json={"permissions": {"sessions.read": True}},
        )

    # 6) Mandatory MFA pending/setup guard still blocks cookie session on `/api/v1/realtime/events`
    enroll = analyst_a.post("/api/v1/auth/mfa/setup").json()
    totp = pyotp.TOTP(enroll["secret"]).now()
    assert (
        analyst_a.post("/api/v1/auth/mfa/confirm", json={"code": totp}).status_code
        == 200
    )
    pending_client = _fresh_client("pytest-pr5-mfa-pending")
    with db_module.SessionLocal() as s:
        u = s.get(UserRecord, _uid_a)
        assert u is not None
        user_email = u.email
    login_mfa = pending_client.post(
        "/api/v1/auth/login",
        json={"username": user_email, "password": pwd_a},
    )
    assert login_mfa.status_code == 200
    assert login_mfa.json()["mfa_required"] is True
    assert (
        pending_client.get(
            f"/api/v1/realtime/events?site_id={site_a['site_id']}"
        ).status_code
        == 403
    )
    with pytest.raises(WebSocketDisconnect) as mfa_ws_exc:
        with pending_client.websocket_connect(
            f"/ws/sessions?site_id={site_a['site_id']}"
        ):
            pass
    assert mfa_ws_exc.value.code == 4403


def test_configurable_retention_prune_and_observability_loop_logging(
    db_session, caplog, monkeypatch
):
    """
    1. Configurable batched pruning deletes expired events, old ACKs, and stale cursors while keeping fresh rows.
    2. `_run_observability_loop` emits structured warning/error logs (never silent pass), increments
       `worker_loop_errors`, marks worker `degraded` at >=3 failures, and logs recovery cleanly.
    """
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    old_ts = now - timedelta(hours=10)
    fresh_ts = now - timedelta(minutes=10)

    old_eids = [f"ev_old_{i}_{secrets.token_hex(3)}" for i in range(5)]
    fresh_eid = f"ev_fresh_{secrets.token_hex(4)}"
    # Pin commit_seq far below any active consumer's last_acked_cursor.
    # Left NULL, a later DB-init backfill (commit_seq = id) can promote the
    # newest old event above a shared-DB active cursor, and prune then
    # correctly protects it as unacknowledged recovery data (deleted == 4).
    old_seq_base = -int(secrets.token_hex(4), 16)

    with db_module.SessionLocal() as s:
        for i, eid in enumerate(old_eids):
            s.add(
                RealtimeEventRecord(
                    event_id=eid,
                    event_type="session.classified",
                    site_id="site_prune",
                    session_id=f"s_old_{i}",
                    sequence_key=f"s_old_{i}:1",
                    is_alert=False,
                    origin_worker="w_old",
                    payload={"event_id": eid, "type": "session_event"},
                    commit_seq=old_seq_base - i,
                    created_at=old_ts,
                    expires_at=now - timedelta(hours=1),
                )
            )
            s.add(
                RealtimeEventAck(
                    consumer_key="user:stale:tab",
                    event_id=eid,
                    event_cursor=i + 1,
                    acked_at=old_ts,
                )
            )
            s.add(
                RealtimeEventDelivery(
                    consumer_key="user:stale:tab",
                    event_id=eid,
                    event_cursor=i + 1,
                    site_id="site_prune",
                    delivery_channel="ws",
                    delivered_at=old_ts,
                )
            )
        s.add(
            RealtimeEventRecord(
                event_id=fresh_eid,
                event_type="session.classified",
                site_id="site_prune",
                session_id="s_fresh",
                sequence_key="s_fresh:1",
                is_alert=False,
                origin_worker="w_fresh",
                payload={"event_id": fresh_eid, "type": "session_event"},
                created_at=fresh_ts,
                expires_at=now + timedelta(hours=2),
            )
        )
        s.add(
            RealtimeEventDelivery(
                consumer_key="user:active_cur:tab",
                event_id=fresh_eid,
                event_cursor=99,
                site_id="site_prune",
                delivery_channel="rest",
                delivered_at=fresh_ts,
            )
        )
        s.add(
            RealtimeConsumerCursor(
                consumer_key="user:stale_cur:tab",
                client_id="tab_old",
                site_scope="ALL",
                last_acked_cursor=3,
                last_seen_at=now - timedelta(days=20),
                created_at=now - timedelta(days=20),
                updated_at=now - timedelta(days=20),
            )
        )
        s.add(
            RealtimeConsumerCursor(
                consumer_key="user:active_cur:tab",
                client_id="tab_new",
                site_scope="ALL",
                last_acked_cursor=9,
                last_seen_at=fresh_ts,
                created_at=fresh_ts,
                updated_at=fresh_ts,
            )
        )
        s.commit()

    # Batch size 2 across 5 old events should delete all 5 via batched loop while leaving fresh rows intact
    deleted = prune_old_realtime_events(max_age_hours=2, batch_size=2)
    assert deleted >= 5

    db_session.expire_all()
    assert (
        db_session.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.event_id.in_(old_eids))
        .count()
        == 0
    )
    assert (
        db_session.query(RealtimeEventRecord).filter_by(event_id=fresh_eid).count() == 1
    )
    assert (
        db_session.query(RealtimeEventAck)
        .filter(RealtimeEventAck.event_id.in_(old_eids))
        .count()
        == 0
    )
    assert (
        db_session.query(RealtimeEventDelivery)
        .filter(RealtimeEventDelivery.event_id.in_(old_eids))
        .count()
        == 0
    )
    assert (
        db_session.query(RealtimeEventDelivery).filter_by(event_id=fresh_eid).count()
        == 1
    )
    assert (
        db_session.query(RealtimeConsumerCursor)
        .filter_by(consumer_key="user:stale_cur:tab")
        .count()
        == 0
    )
    assert (
        db_session.query(RealtimeConsumerCursor)
        .filter_by(consumer_key="user:active_cur:tab")
        .count()
        == 1
    )

    # Verify _run_observability_loop logs failures structurally instead of swallowing silently
    before_loop_err = metrics_registry.build_operational_snapshot()["components"][
        "realtime"
    ]["worker_loop_errors"]
    recovered_seen = False

    def _flaky_flush():
        unhealthy = any(
            "observability_loop_unhealthy" in r.getMessage() for r in caplog.records
        )
        if not unhealthy:
            raise RuntimeError("Simulated metrics flush failure")
        return True

    prune_calls = 0

    def _flaky_prune(**_kwargs):
        nonlocal prune_calls, recovered_seen
        prune_calls += 1
        if prune_calls == 1:
            raise RuntimeError("Simulated prune failure after flush recovery")
        recovered_seen = True
        return 0

    monkeypatch.setattr(metrics_registry, "flush", _flaky_flush)
    monkeypatch.setattr(main_module, "prune_old_realtime_events", _flaky_prune)
    monkeypatch.setattr(settings, "REALTIME_PRUNE_INTERVAL_SECONDS", 5.0)

    async def _run_loop_check():
        stop_ev = asyncio.Event()
        task = asyncio.create_task(_run_observability_loop(stop_ev))
        try:
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline:
                if recovered_seen and any(
                    "observability_loop_recovered" in r.getMessage()
                    for r in caplog.records
                ):
                    break
                await asyncio.sleep(0.15)
        finally:
            stop_ev.set()
            await task

    with caplog.at_level(logging.INFO, logger="sentineltrace.observability.loop"):
        asyncio.run(_run_loop_check())

    monkeypatch.undo()
    metrics_registry.flush()

    messages = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "observability_loop_error" in messages
    assert "observability_loop_unhealthy consecutive_failures=3" in messages
    assert "observability_loop_recovered" in messages

    after_loop_err = metrics_registry.build_operational_snapshot()["components"][
        "realtime"
    ]["worker_loop_errors"]
    assert after_loop_err >= before_loop_err + 4

    db_session.expire_all()
    hb = db_session.query(WorkerHeartbeatRecord).filter_by(worker_id=WORKER_ID).first()
    assert hb is not None
    # Loop exited only after passing healthy recovery or degraded earlier; summary reflects error counter cleanly
    summary = _fresh_client().get(
        "/api/v1/observability/summary", headers=TEST_ADMIN_HEADERS
    )
    assert summary.status_code == 200
    assert (
        summary.json()["components"]["realtime"]["worker_loop_errors"]
        >= before_loop_err + 4
    )


def test_high_volume_event_delivery_and_reconnect_e2e(capsys):
    """
    High-volume load + end-to-end WS ACK & reconnect verification (250 concurrent events).
    Logs actual throughput & latency telemetry for performance impact verification.
    """
    super_client = _login_super_admin_cookie()
    site = _create_site(
        super_client, name="PR5 Load Benchmark", origin="https://load.example"
    )
    sid = site["site_id"]

    burst_count = 250
    live_mgr = ConnectionManager(worker_id="w_load")
    sockets = [_FakeWebSocket() for _ in range(3)]
    eids = [f"ev_load_{i:03d}_{secrets.token_hex(4)}" for i in range(burst_count)]

    async def _burst():
        for idx, s in enumerate(sockets):
            await live_mgr.connect(s, site_id=sid if idx < 2 else "ALL")

        t0 = time.perf_counter()
        await asyncio.gather(
            *(
                live_mgr.broadcast(
                    _make_event_payload(
                        event_id=eids[i],
                        site_id=sid,
                        session_id=f"sess_load_{i:03d}",
                        is_alert=(i % 10 == 0),
                        label="AGENTIC_AI" if (i % 10 == 0) else "HUMAN",
                        seq=i + 1,
                    )
                )
                for i in range(burst_count)
            )
        )
        elapsed = time.perf_counter() - t0
        for s in sockets:
            delivered_ids = [
                m["event_id"]
                for m in s.session_events()
                if m["event_id"].startswith("ev_load_")
            ]
            assert len(delivered_ids) == burst_count
            assert len(set(delivered_ids)) == burst_count
        return elapsed

    elapsed_s = asyncio.run(_burst())
    throughput = burst_count / max(elapsed_s, 1e-6)
    avg_ms = (elapsed_s * 1000.0) / burst_count
    print(
        f"\nPR5_BENCHMARK events={burst_count} sockets=3 elapsed_s={elapsed_s:.3f} throughput_ev_s={throughput:.1f} avg_ms={avg_ms:.2f}"
    )

    # End-to-end live ASGI WebSocket catch-up & ACK handshake using genuine checkpoint + `since_id` + `client_id`
    page1 = super_client.get(
        f"/api/v1/realtime/events?site_id={sid}&cursor=0&limit=10&client_id=e2e_load_tab"
    ).json()
    anchor_cursor = int(
        page1["items"][-1]["cursor"]
    )  # Genuinely deliver & ACK first 10 -> 240 remain across pages
    anchor_ack = super_client.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": sid,
            "client_id": "e2e_load_tab",
            "event_ids": [it["event_id"] for it in page1["items"]],
        },
    ).json()
    assert anchor_ack["cursor"] == anchor_cursor

    with super_client.websocket_connect(
        f"/ws/sessions?site_id={sid}&since_id={anchor_cursor}&client_id=e2e_load_tab&page_size=60"
    ) as ws:
        status_frame = ws.receive_json()
        assert status_frame["type"] == "ws_status"
        page1_ids = {it["event_id"] for it in page1["items"]}
        assert len(page1_ids) == 10
        assert page1_ids <= set(eids)
        expected_remaining = [eid for eid in eids if eid not in page1_ids]
        session_by_eid = {
            eid: f"sess_load_{i:03d}" for i, eid in enumerate(eids)
        }
        received = receive_distinct_session_events(
            ws,
            burst_count - 10,
            expected_event_ids=expected_remaining,
            expected_site_id=sid,
            expected_frames=[
                {
                    "event_id": eid,
                    "site_id": sid,
                    "session_id": session_by_eid[eid],
                }
                for eid in expected_remaining
            ],
        )

        assert len(received) == burst_count - 10
        assert {r["event_id"] for r in received} == set(expected_remaining)
        received_cursors = [r["cursor"] for r in received]
        assert received_cursors == sorted(received_cursors)
        assert len(set(received_cursors)) == burst_count - 10
        assert all(cursor > anchor_cursor for cursor in received_cursors)

        # Partial ACK of only final event must NOT jump checkpoint past 239 unacked events
        last_ev = received[-1]
        ws.send_json(
            {
                "type": "ack",
                "event_id": last_ev["event_id"],
                "cursor": last_ev["cursor"],
            }
        )
        ack_partial = receive_ack_ok(
            ws, retry_frames=received, expected_site_id=sid
        )
        assert ack_partial["acked"] == [last_ev["event_id"]]
        assert (
            ack_partial["cursor"] == anchor_cursor
        )  # Cannot jump over unacked events!

        # Batch-acking all remaining received events advances checkpoint contiguously to last_ev
        ws.send_json(
            {
                "type": "ack",
                "event_ids": [r["event_id"] for r in received[:-1]],
            }
        )
        ack_batch = receive_ack_ok(
            ws, retry_frames=received, expected_site_id=sid
        )
        assert set(ack_batch["acked"]) == {
            r["event_id"] for r in received[:-1]
        }
        assert len(ack_batch["acked"]) == len(received) - 1
        assert ack_batch["cursor"] == last_ev["cursor"]


def test_live_postgres_and_redis_pr5_durable_delivery():
    """
    Runs against real PostgreSQL 16 + Redis 7 when TEST_POSTGRES_URL & TEST_REDIS_URL are set:
    validates cross-worker Pub/Sub fan-out, concurrent out-of-order PostgreSQL TX commit safety,
    >50 event cursor catch-up, and ACK checkpointing.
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
        pytest.skip(
            "TEST_POSTGRES_URL / TEST_REDIS_URL not configured in this environment."
        )

    import redis as redis_lib
    from sqlalchemy.orm import sessionmaker

    pg_engine = create_engine(pg_url, echo=False)
    PGSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=pg_engine)
    r_client = redis_lib.Redis.from_url(redis_url, decode_responses=True)
    r_client.ping()

    orig_engine = db_module.engine
    orig_sessionlocal = db_module.SessionLocal
    orig_redis_url = os.environ.get("REDIS_URL")
    ooo_site_id = f"site_pg_ooo_{secrets.token_hex(4)}"
    site_id = f"site_pg_pr5_{secrets.token_hex(4)}"
    consumer_key = f"pg_user_{secrets.token_hex(4)}:{site_id}:tab1"
    try:
        db_module.engine = pg_engine
        db_module.SessionLocal = PGSessionLocal
        db_module.init_db()
        os.environ["REDIS_URL"] = redis_url
        set_redis_client_for_tests(None)

        # Real PostgreSQL two-connection concurrent out-of-order commit check (isolated site_id):
        # Tx A obtains lower SERIAL id first and holds open; Tx B obtains higher SERIAL id & commits first.
        tx_a = PGSessionLocal()
        tx_b = PGSessionLocal()
        slow_eid = f"ev_pg_ooo_slow_{secrets.token_hex(4)}"
        fast_eid = f"ev_pg_ooo_fast_{secrets.token_hex(4)}"
        try:
            _, _ = persist_realtime_event_in_session(
                tx_a,
                _make_event_payload(
                    event_id=slow_eid, site_id=ooo_site_id, session_id="pg_ooo_slow"
                ),
                worker_id="pg_tx_a",
            )
            tx_a.flush()

            _, _ = persist_realtime_event_in_session(
                tx_b,
                _make_event_payload(
                    event_id=fast_eid, site_id=ooo_site_id, session_id="pg_ooo_fast"
                ),
                worker_id="pg_tx_b",
            )
            tx_b.commit()
            promote_committed_events_sync()

            mgr_pg = ConnectionManager(worker_id="pg_ooo_poller")
            ws_ooo = _FakeWebSocket()
            asyncio.run(
                mgr_pg.connect(ws_ooo, site_id=ooo_site_id, since_ts=time.time() - 60.0)
            )
            assert [e["event_id"] for e in ws_ooo.session_events()] == [fast_eid]

            tx_a.commit()
            mgr_pg._db_cursor = max(
                mgr_pg._db_cursor, int(ws_ooo.session_events()[-1]["cursor"])
            )
            asyncio.run(mgr_pg.poll_db_once())
            assert [e["event_id"] for e in ws_ooo.session_events()] == [
                fast_eid,
                slow_eid,
            ]
        finally:
            tx_a.close()
            tx_b.close()

        async def _scenario():
            w1 = ConnectionManager(worker_id=f"pg_pr5_w1_{secrets.token_hex(3)}")
            w2 = ConnectionManager(worker_id=f"pg_pr5_w2_{secrets.token_hex(3)}")
            await w1.start()
            await w2.start()
            try:
                ws2 = _FakeWebSocket()
                await w2.connect(
                    ws2,
                    site_id=site_id,
                    consumer_key=consumer_key,
                    client_id="tab1",
                )
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline and w2._pubsub_status != "connected":
                    await asyncio.sleep(0.05)
                assert w2._pubsub_status == "connected"

                # Emit 65 mixed events across live Redis Pub/Sub -> PostgreSQL realtime_events
                eids: List[str] = []
                for idx in range(65):
                    eid = f"ev_pg_{idx:03d}_{secrets.token_hex(3)}"
                    eids.append(eid)
                    await w1.broadcast(
                        _make_event_payload(
                            event_id=eid,
                            site_id=site_id,
                            session_id=f"sess_pg_{idx}",
                            is_alert=(idx % 5 == 0),
                            seq=idx + 1,
                        )
                    )

                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline and len(ws2.session_events()) < 65:
                    await asyncio.sleep(0.05)
                got_live = ws2.session_events()
                assert [g["event_id"] for g in got_live] == eids

                # Verify forged & cross-client ACKs are rejected on real PostgreSQL + Redis too
                forged_ws_res = await w2.handle_client_ack(
                    ws2,
                    {"type": "ack", "event_id": "ev_pg_forged_999"},
                )
                assert forged_ws_res["acked"] == []
                assert "ev_pg_forged_999" in forged_ws_res["rejected"]

                other_pg_ck = f"pg_other_{secrets.token_hex(4)}:{site_id}:tab_other"
                x_client_pg = w2.record_consumer_acks_sync(
                    consumer_key=other_pg_ck,
                    event_ids=[eids[0]],
                    site_scope=site_id,
                )
                assert x_client_pg["acked"] == []
                assert eids[0] in x_client_pg["rejected"]

                # ACK first 15 delivered events then reconnect a new socket resuming from cursor #15 (>50 catchup!)
                ack_res = await w2.handle_client_ack(
                    ws2,
                    {
                        "type": "ack",
                        "event_ids": [g["event_id"] for g in got_live[:15]],
                    },
                )
                assert len(ack_res["acked"]) == 15
                assert ack_res["cursor"] == int(got_live[14]["cursor"])

                ws_resume = _FakeWebSocket()
                await w2.connect(
                    ws_resume,
                    site_id=site_id,
                    consumer_key=consumer_key,
                    client_id="tab1",
                    since_id=999999,
                    page_size=20,
                )
                assert [g["event_id"] for g in ws_resume.session_events()] == eids[15:]

                ws_new_pg = _FakeWebSocket()
                await w2.connect(
                    ws_new_pg,
                    site_id=site_id,
                    consumer_key=other_pg_ck,
                    client_id="tab_other",
                    since_id=999999,
                    page_size=25,
                )
                assert [g["event_id"] for g in ws_new_pg.session_events()] == eids
            finally:
                await w1.stop()
                await w2.stop()

        asyncio.run(_scenario())
    finally:
        set_redis_client_for_tests(None)
        if orig_redis_url is None:
            os.environ.pop("REDIS_URL", None)
        else:
            os.environ["REDIS_URL"] = orig_redis_url
        db_module.engine = orig_engine
        db_module.SessionLocal = orig_sessionlocal
        pg_engine.dispose()


def test_out_of_order_commit_lower_id_not_skipped(client, db_session):
    """
    Reproduces out-of-order DB commit (Tx A receives lower PK `id=k+1` but commits AFTER Tx B `id=k+2`):
    even after consumers read & ACK `ev_fast` (`id=k+2`), late-committing `ev_slow` (`id=k+1`)
    receives a higher `commit_seq` and is never skipped across DB poll, REST replay, or WS reconnect.
    """
    super_client = _login_super_admin_cookie()
    site = _create_site(
        super_client, name="PR5 CommitSeq Gap Safety", origin="https://gap.example"
    )
    sid = site["site_id"]

    # Insert an anchor event so we know current max PK id
    mgr = ConnectionManager(worker_id="w_gap_poller")
    eid_anchor = f"ev_anchor_{secrets.token_hex(4)}"
    asyncio.run(
        mgr.broadcast(
            _make_event_payload(event_id=eid_anchor, site_id=sid, session_id="s_anchor")
        )
    )
    anchor_row = (
        db_session.query(RealtimeEventRecord).filter_by(event_id=eid_anchor).first()
    )
    assert anchor_row is not None and anchor_row.commit_seq is not None
    base_pk = int(anchor_row.id)
    slow_pk = base_pk + 1
    fast_pk = base_pk + 2
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    eid_fast = f"ev_ooo_fast_{secrets.token_hex(4)}"
    eid_slow = f"ev_ooo_slow_{secrets.token_hex(4)}"

    # Step 1 & 2: Tx B (`fast_pk = k+2`) commits first with commit_seq=None while `slow_pk = k+1` is still uncommitted
    with db_module.SessionLocal() as s:
        s.add(
            RealtimeEventRecord(
                id=fast_pk,
                event_id=eid_fast,
                event_type="session.classified",
                site_id=sid,
                session_id="s_ooo_fast",
                sequence_key=f"s_ooo_fast:1",
                commit_seq=None,
                is_alert=False,
                origin_worker="w_tx_b",
                payload={
                    "event_id": eid_fast,
                    "site_id": sid,
                    "session_id": "s_ooo_fast",
                    "type": "session_event",
                },
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        s.commit()

    # Step 3: Live worker polls, REST client fetches for `ooo_tab`, and consumer ACKs `ev_fast`
    mgr._db_cursor = int(anchor_row.commit_seq)
    ws_live = _FakeWebSocket()
    asyncio.run(mgr.connect(ws_live, site_id=sid))
    polled_n = asyncio.run(mgr.poll_db_once())
    assert polled_n == 1
    assert [e["event_id"] for e in ws_live.session_events()] == [eid_fast]
    fast_cursor = int(ws_live.session_events()[0]["cursor"])

    anchor_fetch = super_client.get(
        f"/api/v1/realtime/events?site_id={sid}&cursor=0&limit=1&client_id=ooo_tab"
    ).json()
    assert [e["event_id"] for e in anchor_fetch["items"]] == [eid_anchor]

    rest_page = super_client.get(
        f"/api/v1/realtime/events?site_id={sid}&cursor={anchor_row.commit_seq}&limit=10&client_id=ooo_tab"
    ).json()
    assert [e["event_id"] for e in rest_page["items"]] == [eid_fast]
    assert rest_page["next_cursor"] == fast_cursor

    ack_res = super_client.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": sid,
            "client_id": "ooo_tab",
            "event_ids": [eid_anchor, eid_fast],
        },
    ).json()
    assert ack_res["cursor"] == fast_cursor

    # Step 4: Slow Tx A (`slow_pk = k+1 < fast_pk`) finally commits!
    with db_module.SessionLocal() as s:
        s.add(
            RealtimeEventRecord(
                id=slow_pk,
                event_id=eid_slow,
                event_type="session.classified",
                site_id=sid,
                session_id="s_ooo_slow",
                sequence_key=f"s_ooo_slow:1",
                commit_seq=None,
                is_alert=True,
                origin_worker="w_tx_a",
                payload={
                    "event_id": eid_slow,
                    "site_id": sid,
                    "session_id": "s_ooo_slow",
                    "type": "session_event",
                },
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        s.commit()

    # Worker DB poll catches `ev_slow` without re-sending `ev_fast`
    polled_2 = asyncio.run(mgr.poll_db_once())
    assert polled_2 == 1
    assert [e["event_id"] for e in ws_live.session_events()] == [eid_fast, eid_slow]

    # REST cursor pagination `cursor=fast_cursor` returns `ev_slow` cleanly!
    rest_next = super_client.get(
        f"/api/v1/realtime/events?site_id={sid}&cursor={fast_cursor}&limit=10"
    ).json()
    assert [e["event_id"] for e in rest_next["items"]] == [eid_slow]

    # WS reconnect resuming from consumer checkpoint / `since_id=fast_cursor` delivers `ev_slow`!
    with super_client.websocket_connect(
        f"/ws/sessions?site_id={sid}&since_id={fast_cursor}&client_id=ooo_tab"
    ) as ws_reconn:
        assert ws_reconn.receive_json()["type"] == "ws_status"
        ev = ws_reconn.receive_json()
        assert ev["event_id"] == eid_slow
        assert int(ev["cursor"]) > fast_cursor


def test_out_of_order_ack_and_forged_cursor_cannot_skip_unacked_events(
    client, db_session
):
    """
    Verifies:
      - ACKing `e3, e4` while `e2` is still unacknowledged records ACKs for `e3, e4`
        WITHOUT advancing `last_acked_cursor` past `e1`.
      - Passing forged `cursor=9999999` with `event_ids=[]` or unknown `event_id`s
        never advances `last_acked_cursor` and never pollutes `realtime_event_acks`.
      - Reconnect replays ONLY unacked `e2`; ACKing `e2` contiguously advances cursor to `c4`.
    """
    super_client = _login_super_admin_cookie()
    site = _create_site(
        super_client, name="PR5 Contiguous ACK", origin="https://contig.example"
    )
    sid = site["site_id"]

    eids = [f"ev_contig_{i}_{secrets.token_hex(4)}" for i in range(4)]
    mgr = ConnectionManager(worker_id="w_contig")
    for i, eid in enumerate(eids):
        asyncio.run(
            mgr.broadcast(
                _make_event_payload(
                    event_id=eid, site_id=sid, session_id=f"s_c_{i}", seq=i + 1
                )
            )
        )

    rows = (
        db_session.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.site_id == sid)
        .order_by(RealtimeEventRecord.commit_seq.asc())
        .all()
    )
    cursors = [int(r.commit_seq) for r in rows]

    # Forged ACK BEFORE delivery to `contig_tab` is strictly rejected
    pre_delivery = super_client.post(
        "/api/v1/realtime/ack",
        json={"site_id": sid, "client_id": "contig_tab", "event_ids": [eids[0]]},
    ).json()
    assert pre_delivery["acked"] == []
    assert eids[0] in pre_delivery["ignored"]
    assert pre_delivery["cursor"] == 0

    # Deliver all 4 events to `contig_tab` via REST pagination first
    fetched = super_client.get(
        f"/api/v1/realtime/events?site_id={sid}&cursor=0&limit=10&client_id=contig_tab"
    ).json()
    assert [e["event_id"] for e in fetched["items"]] == eids

    # ACK e0 cleanly -> checkpoint == c0
    r0 = super_client.post(
        "/api/v1/realtime/ack",
        json={"site_id": sid, "client_id": "contig_tab", "event_ids": [eids[0]]},
    ).json()
    assert r0["cursor"] == cursors[0]

    # Out-of-order ACK for e2, e3 skipping e1 + forged bogus event + empty forged cursor!
    forged = super_client.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": sid,
            "client_id": "contig_tab",
            "event_ids": [],
            "cursor": 9999999,
        },
    )
    assert forged.status_code == 200
    assert forged.json()["cursor"] == cursors[0]

    partial = super_client.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": sid,
            "client_id": "contig_tab",
            "event_ids": [eids[2], eids[3], "ev_forged_unknown_123"],
            "cursor": 9999999,
        },
    ).json()
    assert set(partial["acked"]) == {eids[2], eids[3]}
    assert partial["ignored"] == ["ev_forged_unknown_123"]
    assert partial["cursor"] == cursors[0]  # Held strictly before unacked e1!
    assert (
        db_session.query(RealtimeEventAck)
        .filter_by(event_id="ev_forged_unknown_123")
        .count()
        == 0
    )

    # Reconnect using `client_id` auto-resume -> receives ONLY missing `e1`!
    with super_client.websocket_connect(
        f"/ws/sessions?site_id={sid}&client_id=contig_tab"
    ) as ws:
        assert ws.receive_json()["type"] == "ws_status"
        caught = ws.receive_json()
        assert caught["event_id"] == eids[1]
        ws.send_json({"type": "ack", "event_id": eids[1]})
        ack_final = receive_ack_ok(
            ws, retry_frames=[caught], expected_site_id=sid
        )
        assert ack_final["acked"] == [eids[1]]
        assert (
            ack_final["cursor"] == cursors[3]
        )  # Contiguous cursor now catches up across e2 & e3!


def test_site_scope_switch_isolates_consumer_checkpoints(client):
    """Switching dashboard site scope on the same browser tab `client_id` must not skip unseen site events."""
    super_client = _login_super_admin_cookie()
    site_a = _create_site(super_client, name="Scope A", origin="https://sa.example")
    site_b = _create_site(super_client, name="Scope B", origin="https://sb.example")

    analyst, _pw, _uid = _invite_and_activate(
        super_client,
        email=f"scope_{secrets.token_hex(4)}@example.com",
        full_name="Multi-Site Analyst",
        role="analyst",
        site_ids=[site_a["site_id"], site_b["site_id"]],
    )

    mgr = ConnectionManager(worker_id="w_scope")
    ev_b1 = f"ev_sb_1_{secrets.token_hex(4)}"
    ev_b2 = f"ev_sb_2_{secrets.token_hex(4)}"
    ev_a1 = f"ev_sa_1_{secrets.token_hex(4)}"

    asyncio.run(
        mgr.broadcast(
            _make_event_payload(
                event_id=ev_b1, site_id=site_b["site_id"], session_id="sb1"
            )
        )
    )
    asyncio.run(
        mgr.broadcast(
            _make_event_payload(
                event_id=ev_b2, site_id=site_b["site_id"], session_id="sb2"
            )
        )
    )
    asyncio.run(
        mgr.broadcast(
            _make_event_payload(
                event_id=ev_a1, site_id=site_a["site_id"], session_id="sa1"
            )
        )
    )

    # Analyst fetches & ACKs site_a (higher commit_seq) on tab_shared
    fetched_a = analyst.get(
        f"/api/v1/realtime/events?site_id={site_a['site_id']}&cursor=0&limit=10&client_id=tab_shared"
    ).json()
    assert [e["event_id"] for e in fetched_a["items"]] == [ev_a1]
    ack_a = analyst.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": site_a["site_id"],
            "client_id": "tab_shared",
            "event_ids": [ev_a1],
        },
    ).json()
    assert ev_a1 in ack_a["acked"]

    # Switching same `tab_shared` to site_b starts from `ev_b1` checkpoint cleanly without skipping `site_b`!
    fetched_b1 = analyst.get(
        f"/api/v1/realtime/events?site_id={site_b['site_id']}&cursor=0&limit=1&client_id=tab_shared"
    ).json()
    assert [e["event_id"] for e in fetched_b1["items"]] == [ev_b1]
    res_b1 = analyst.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": site_b["site_id"],
            "client_id": "tab_shared",
            "event_ids": [ev_b1],
        },
    ).json()
    with analyst.websocket_connect(
        f"/ws/sessions?site_id={site_b['site_id']}&client_id=tab_shared"
    ) as ws_b:
        assert ws_b.receive_json()["type"] == "ws_status"
        frame = ws_b.receive_json()
        assert frame["event_id"] == ev_b2
    assert res_b1["cursor"] < ack_a["cursor"]


def test_cross_tenant_ack_no_oracle_and_cross_worker_ack_suppresses_retries(client):
    """
    1. Cross-tenant ACK rejection never leaks target tenant's `site_id` in error details.
    2. HTTP ACK submitted to another worker cancels overdue pending WS retry cleanly.
    """
    super_client = _login_super_admin_cookie()
    site_a = _create_site(super_client, name="Oracle A", origin="https://oa.example")
    site_b = _create_site(super_client, name="Oracle B", origin="https://ob.example")

    ev_a = f"ev_cw_a_{secrets.token_hex(4)}"
    ev_b = f"ev_cw_b_{secrets.token_hex(4)}"
    mgr_w1 = ConnectionManager(worker_id="w_cw_1")
    asyncio.run(
        mgr_w1.broadcast(
            _make_event_payload(
                event_id=ev_a, site_id=site_a["site_id"], session_id="soa"
            )
        )
    )
    asyncio.run(
        mgr_w1.broadcast(
            _make_event_payload(
                event_id=ev_b, site_id=site_b["site_id"], session_id="sob"
            )
        )
    )

    analyst_a, _pw, uid_a = _invite_and_activate(
        super_client,
        email=f"cw_{secrets.token_hex(4)}@example.com",
        full_name="CW Analyst",
        role="analyst",
        site_ids=[site_a["site_id"]],
    )

    # Cross-tenant ACK must fail with 403 WITHOUT leaking site_b's ID
    bad = analyst_a.post(
        "/api/v1/realtime/ack",
        json={"site_id": site_a["site_id"], "client_id": "cw_tab", "event_ids": [ev_b]},
    )
    assert bad.status_code == 403
    assert site_b["site_id"] not in bad.text

    # Worker 1 delivers ev_a via WS; HTTP ACK lands cleanly in DB (e.g. via Worker 2)
    ws_sock = _FakeWebSocket()
    ck = f"{uid_a}:{site_a['site_id']}:cw_tab"
    asyncio.run(
        mgr_w1.connect(
            ws_sock,
            site_id=site_a["site_id"],
            consumer_key=ck,
            client_id="cw_tab",
            user_id=uid_a,
            since_ts=time.time() - 60.0,
        )
    )
    assert any(e["event_id"] == ev_a for e in ws_sock.session_events())
    assert ev_a in mgr_w1._pending_acks[id(ws_sock)]

    ok_http = analyst_a.post(
        "/api/v1/realtime/ack",
        json={"site_id": site_a["site_id"], "client_id": "cw_tab", "event_ids": [ev_a]},
    )
    assert ok_http.status_code == 200
    assert ev_a in ok_http.json()["acked"]

    # Overdue pending entry on Worker 1 must NOT resend now that DB has ACK!
    mgr_w1._pending_acks[id(ws_sock)][ev_a].last_sent_mono = time.monotonic() - 30.0
    retried = asyncio.run(
        mgr_w1.process_ack_retries_once(ack_timeout_sec=1.0, max_attempts=3)
    )
    assert retried == 0
    assert ev_a not in mgr_w1._pending_acks.get(id(ws_sock), {})


def test_spool_overflow_and_durable_vs_volatile_distinction(
    monkeypatch, caplog, db_session, tmp_path
):
    """
    During sustained DB outage:
      - Events delivered only over WS before DB commit carry `durable=False` and no DB cursor.
      - Exceeding `max_db_spool_size` logs `ws_db_spool_overflow`, increments `spool_dropped`, and bounds disk/memory spool.
      - Before DB flush, zero rows exist in `realtime_events`; flush writes exact surviving bounded items.
    """
    site_id = f"site_ovf_{secrets.token_hex(4)}"
    spool_cap = 16
    mgr = ConnectionManager(
        worker_id="w_ovf", max_db_spool_size=spool_cap, spool_dir=str(tmp_path)
    )
    ws_live = _FakeWebSocket()
    before_snap = metrics_registry.build_operational_snapshot()["components"][
        "realtime"
    ]

    def _failing_session_local(*_a, **_kw):
        raise RuntimeError("Simulated sustained DB outage")

    total = spool_cap + 5
    eids = [f"ev_ovf_{i:04d}_{secrets.token_hex(3)}" for i in range(total)]

    async def _run():
        await mgr.connect(ws_live, site_id=site_id)
        monkeypatch.setattr(db_module, "SessionLocal", _failing_session_local)
        try:
            for i, eid in enumerate(eids):
                await mgr.broadcast(
                    _make_event_payload(
                        event_id=eid, site_id=site_id, session_id=f"s_ovf_{i}"
                    )
                )
        finally:
            monkeypatch.undo()

    with caplog.at_level(logging.ERROR, logger="sentineltrace.ws"):
        asyncio.run(_run())

    assert "ws_db_spool_overflow" in "\n".join(r.getMessage() for r in caplog.records)
    live_evs = ws_live.session_events()
    assert len(live_evs) == total
    assert all(ev.get("durable") is False and "cursor" not in ev for ev in live_evs)
    assert len(mgr._pending_db_spool) == spool_cap
    assert mgr.get_status_snapshot()["spooled_events"] == spool_cap
    assert mgr.get_status_snapshot()["spool_capacity"] == spool_cap

    snap = metrics_registry.build_operational_snapshot()["components"]["realtime"]
    assert snap["spool_dropped"] >= before_snap["spool_dropped"] + 5
    prom = metrics_registry.render_prometheus()
    assert "sentineltrace_websocket_spool_dropped_total" in prom
    assert "sentineltrace_websocket_spool_depth" in prom

    # Before flush: ZERO rows persisted in DB (volatile only - lost if process crashes now)
    assert db_session.query(RealtimeEventRecord).filter_by(site_id=site_id).count() == 0

    # Recovery flush writes exact surviving `spool_cap` items (oldest 5 dropped on overflow)
    flushed = mgr.flush_pending_db_events_sync()
    assert flushed == spool_cap
    assert (
        db_session.query(RealtimeEventRecord).filter_by(site_id=site_id).count()
        == spool_cap
    )


def test_mid_stream_ws_revocation_deactivation_and_site_removal(client):
    """Deactivating a user or stripping site access revokes an already-open WebSocket stream."""
    from starlette.websockets import WebSocketDisconnect

    super_client = _login_super_admin_cookie()
    site_a = _create_site(
        super_client, name="Revoke WS Site", origin="https://revws.example"
    )
    analyst, _pw, analyst_uid = _invite_and_activate(
        super_client,
        email=f"revws_{secrets.token_hex(4)}@example.com",
        full_name="Revoke Analyst",
        role="analyst",
        site_ids=[site_a["site_id"]],
    )

    # Opening WS while active succeeds; deactivating user mid-stream forces close 4401/4403 on next check
    with analyst.websocket_connect(f"/ws/sessions?site_id={site_a['site_id']}") as ws:
        assert ws.receive_json()["type"] == "ws_status"
        deact = super_client.post(f"/api/v1/users/{analyst_uid}/deactivate")
        assert deact.status_code == 200, deact.text

        ws.send_json({"type": "ack", "event_id": "ev_probe"})
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_json()
        assert exc_info.value.code in (4401, 4403)


def test_alembic_postgres_offline_ddl_generation():
    """Verifies migration 0005 generates valid reversible PostgreSQL DDL (`--sql`) for upgrade and rollback."""
    cfg = AlembicConfig("alembic.ini")
    cfg.set_main_option(
        "sqlalchemy.url", "postgresql+psycopg2://user:pass@localhost:5432/sentineltrace"
    )

    up_buf = io.StringIO()
    cfg.output_buffer = up_buf
    alembic_command.upgrade(
        cfg, "0004_multi_user_rbac:0005_durable_ws_delivery", sql=True
    )
    up_sql = up_buf.getvalue()
    assert "ADD COLUMN commit_seq BIGINT" in up_sql
    assert "CREATE UNIQUE INDEX ix_rt_commit_seq" in up_sql
    assert "CREATE INDEX ix_rt_unpromoted" in up_sql
    assert "WHERE commit_seq IS NULL" in up_sql
    assert "CREATE TABLE realtime_delivery_seq" in up_sql
    assert "CREATE TABLE realtime_consumer_cursors" in up_sql
    assert "CREATE TABLE realtime_event_acks" in up_sql
    assert "CREATE TABLE realtime_event_deliveries" in up_sql

    down_buf = io.StringIO()
    cfg.output_buffer = down_buf
    alembic_command.downgrade(
        cfg, "0005_durable_ws_delivery:0004_multi_user_rbac", sql=True
    )
    down_sql = down_buf.getvalue()
    assert "DROP TABLE realtime_event_deliveries" in down_sql
    assert "DROP TABLE realtime_event_acks" in down_sql
    assert "DROP TABLE realtime_consumer_cursors" in down_sql
    assert "DROP TABLE realtime_delivery_seq" in down_sql
    assert "DROP COLUMN commit_seq" in down_sql


def test_ws_ack_rejects_forged_undelivered_cross_client_and_cross_site(
    client, db_session
):
    """
    WebSocket ACKs strictly accept only events actually sent to THAT particular connection:
      - Rejects events existing in DB (same site) never sent to that socket.
      - Rejects fabricated unknown event IDs (both stateful & stateless WS).
      - Rejects events delivered only to another client / connection.
      - Rejects events belonging to another website even for multi-site users.
      - Preserves idempotent duplicate ACK detection on the receiving socket and never skips missed events.
    """
    super_client = _login_super_admin_cookie()
    site_a = _create_site(
        super_client, name="WS ACK Site A", origin="https://wsa.example"
    )
    site_b = _create_site(
        super_client, name="WS ACK Site B", origin="https://wsb.example"
    )

    analyst_1, _p1, uid_1 = _invite_and_activate(
        super_client,
        email=f"wsack1_{secrets.token_hex(4)}@example.com",
        full_name="WS Analyst One",
        role="analyst",
        site_ids=[site_a["site_id"]],
    )
    analyst_2, _p2, uid_2 = _invite_and_activate(
        super_client,
        email=f"wsack2_{secrets.token_hex(4)}@example.com",
        full_name="WS Analyst Two",
        role="analyst",
        site_ids=[site_a["site_id"]],
    )

    ev_a_sent = f"ev_ws_sent_{secrets.token_hex(4)}"
    ev_a_never = f"ev_ws_never_{secrets.token_hex(4)}"
    ev_b_other = f"ev_ws_siteb_{secrets.token_hex(4)}"
    ev_a_later = f"ev_ws_later_{secrets.token_hex(4)}"

    with db_module.SessionLocal() as s:
        persist_realtime_event_in_session(
            s,
            _make_event_payload(
                event_id=ev_a_never,
                site_id=site_a["site_id"],
                session_id="ws_s_never",
                seq=1,
                ts_offset=-300.0,
            ),
            worker_id="w_test",
        )
        persist_realtime_event_in_session(
            s,
            _make_event_payload(
                event_id=ev_a_sent, site_id=site_a["site_id"], session_id="ws_s1", seq=2
            ),
            worker_id="w_test",
        )
        persist_realtime_event_in_session(
            s,
            _make_event_payload(
                event_id=ev_b_other,
                site_id=site_b["site_id"],
                session_id="ws_sb1",
                seq=1,
            ),
            worker_id="w_test",
        )
        s.commit()
    _, c_never = promote_committed_events_sync(target_event_id=ev_a_never)
    _, c_sent = promote_committed_events_sync(target_event_id=ev_a_sent)
    promote_committed_events_sync(target_event_id=ev_b_other)
    assert c_never is not None and c_sent is not None and c_never < c_sent

    # Ensure background DB poller won't push earlier ev_a_never while ws1 is open
    with ws_route.ws_manager._delivery_state_lock:
        ws_route.ws_manager._db_cursor = max(ws_route.ws_manager._db_cursor, c_sent)

    with analyst_1.websocket_connect(
        f"/ws/sessions?site_id={site_a['site_id']}&since_ts={time.time() - 30.0}&client_id=tab_one"
    ) as ws1:
        assert ws1.receive_json()["type"] == "ws_status"
        received = ws1.receive_json()
        assert received["event_id"] == ev_a_sent

        # 1) Forged ACK for existing undelivered same-site event + nonexistent + cross-site event
        ws1.send_json(
            {
                "type": "ack",
                "event_ids": [ev_a_never, "ev_forged_bogus_001", ev_b_other],
                "cursor": 999999,
            }
        )
        bad_res = receive_ack_ok(
            ws1, retry_frames=[received], expected_site_id=site_a["site_id"]
        )
        assert bad_res["acked"] == []
        assert bad_res["cursor"] == 0
        for eid in (ev_a_never, "ev_forged_bogus_001", ev_b_other):
            assert eid in bad_res["ignored"]
            assert eid in bad_res["rejected"]

        # 2) Valid WS ACK for the event genuinely sent to ws1 + duplicate ACK idempotency
        # (contiguous checkpoint stays 0 because earlier ev_a_never is still unacked)
        ws1.send_json({"type": "ack", "event_id": ev_a_sent})
        ok_res = receive_ack_ok(
            ws1, retry_frames=[received], expected_site_id=site_a["site_id"]
        )
        assert ok_res["acked"] == [ev_a_sent]
        assert ok_res["cursor"] == 0

        ws1.send_json({"type": "ack", "event_id": ev_a_sent})
        dup_res = receive_ack_ok(
            ws1, retry_frames=[received], expected_site_id=site_a["site_id"]
        )
        assert dup_res["acked"] == []
        assert dup_res["duplicate"] == [ev_a_sent]
        assert dup_res["cursor"] == 0

    # 3) Cross-client WS ACK: different client tab & different user that never received ev_a_sent
    with analyst_1.websocket_connect(
        f"/ws/sessions?site_id={site_a['site_id']}&client_id=tab_two"
    ) as ws_tab2:
        assert ws_tab2.receive_json()["type"] == "ws_status"
        ws_tab2.send_json({"type": "ack", "event_id": ev_a_sent})
        res_tab2 = receive_ack_ok(ws_tab2)
        assert res_tab2["acked"] == []
        assert ev_a_sent in res_tab2["rejected"]

    with analyst_2.websocket_connect(
        f"/ws/sessions?site_id={site_a['site_id']}&client_id=tab_one"
    ) as ws_other_user:
        assert ws_other_user.receive_json()["type"] == "ws_status"
        ws_other_user.send_json({"type": "ack", "event_id": ev_a_sent})
        res_u2 = receive_ack_ok(ws_other_user)
        assert res_u2["acked"] == []
        assert ev_a_sent in res_u2["rejected"]

    # 4) Stateless WS (no client_id) also rejects forged / undelivered event IDs
    with analyst_2.websocket_connect(
        f"/ws/sessions?site_id={site_a['site_id']}"
    ) as ws_sl:
        assert ws_sl.receive_json()["type"] == "ws_status"
        ws_sl.send_json({"type": "ack", "event_id": ev_a_never})
        sl_res = receive_ack_ok(ws_sl)
        assert sl_res["acked"] == []
        assert ev_a_never in sl_res["rejected"]
        assert sl_res["cursor"] == 0

    # 5) Super Admin scoped to site_a cannot ACK site_b event over that WS
    with super_client.websocket_connect(
        f"/ws/sessions?site_id={site_a['site_id']}&client_id=sa_site_a"
    ) as ws_sa:
        assert ws_sa.receive_json()["type"] == "ws_status"
        ws_sa.send_json({"type": "ack", "event_id": ev_b_other})
        sa_res = receive_ack_ok(ws_sa)
        assert sa_res["acked"] == []
        assert ev_b_other in sa_res["rejected"]

    # 6) Forged ACK attempts followed by reconnect recovery for a fresh client tab
    with analyst_1.websocket_connect(
        f"/ws/sessions?site_id={site_a['site_id']}&client_id=tab_forged_reconn"
    ) as ws_pre:
        assert ws_pre.receive_json()["type"] == "ws_status"
        ws_pre.send_json({"type": "ack", "event_id": ev_a_never, "cursor": 999999})
        forged_reconn_ack = receive_ack_ok(ws_pre)
        assert forged_reconn_ack["acked"] == []
        assert ev_a_never in forged_reconn_ack["rejected"]
        assert forged_reconn_ack["cursor"] == 0

    with db_module.SessionLocal() as s:
        persist_realtime_event_in_session(
            s,
            _make_event_payload(
                event_id=ev_a_later,
                site_id=site_a["site_id"],
                session_id="ws_s_later",
                seq=3,
            ),
            worker_id="w_test",
        )
        s.commit()
    _, c_later = promote_committed_events_sync(target_event_id=ev_a_later)

    db_session.expire_all()
    forged_key = f"{uid_1}:{site_a['site_id']}:tab_forged_reconn"
    assert (
        db_session.query(RealtimeEventAck)
        .filter_by(consumer_key=forged_key, event_id=ev_a_never)
        .count()
        == 0
    )
    assert (
        db_session.query(RealtimeEventAck)
        .filter_by(consumer_key=f"{uid_2}:{site_a['site_id']}:tab_one")
        .count()
        == 0
    )

    # Returning consumer (even passing fabricated high since_id=999999) receives all 3 missed events
    with analyst_1.websocket_connect(
        f"/ws/sessions?site_id={site_a['site_id']}&since_id=999999&client_id=tab_forged_reconn"
    ) as ws_reconn:
        assert ws_reconn.receive_json()["type"] == "ws_status"
        caught_reconn = receive_session_events(
            ws_reconn,
            [ev_a_never, ev_a_sent, ev_a_later],
            expected_site_id=site_a["site_id"],
            expected_frames=[
                {
                    "event_id": ev_a_never,
                    "site_id": site_a["site_id"],
                    "cursor": c_never,
                    "session_id": "ws_s_never",
                },
                {
                    "event_id": ev_a_sent,
                    "site_id": site_a["site_id"],
                    "cursor": c_sent,
                    "session_id": "ws_s1",
                },
                {
                    "event_id": ev_a_later,
                    "site_id": site_a["site_id"],
                    "cursor": c_later,
                    "session_id": "ws_s_later",
                },
            ],
        )
        assert [c["event_id"] for c in caught_reconn] == [
            ev_a_never,
            ev_a_sent,
            ev_a_later,
        ]
        ws_reconn.send_json(
            {"type": "ack", "event_ids": [ev_a_never, ev_a_sent, ev_a_later]}
        )
        final_ack = receive_ack_ok(
            ws_reconn,
            retry_frames=caught_reconn,
            expected_site_id=site_a["site_id"],
        )
        assert final_ack["acked"] == [ev_a_never, ev_a_sent, ev_a_later]
        assert final_ack["cursor"] == c_later


def test_rest_ack_rejects_undelivered_cross_client_cross_site_and_preserves_replay(
    client, db_session
):
    """
    REST POST /api/v1/realtime/ack uses server-side delivery records:
      - Rejects events never delivered to that consumer_key.
      - Rejects events delivered only to another client_id or user.
      - Rejects cross-website ACKs with 403 without leaking foreign site_id.
      - Preserves duplicate idempotency, mixed-batch filtering, contiguous cursors, and replay.
    """
    super_client = _login_super_admin_cookie()
    site_a = _create_site(
        super_client, name="REST ACK Site A", origin="https://ra.example"
    )
    site_b = _create_site(
        super_client, name="REST ACK Site B", origin="https://rb.example"
    )

    analyst_1, _p1, uid_1 = _invite_and_activate(
        super_client,
        email=f"rest1_{secrets.token_hex(4)}@example.com",
        full_name="REST Analyst 1",
        role="analyst",
        site_ids=[site_a["site_id"]],
    )
    analyst_2, _p2, uid_2 = _invite_and_activate(
        super_client,
        email=f"rest2_{secrets.token_hex(4)}@example.com",
        full_name="REST Analyst 2",
        role="analyst",
        site_ids=[site_a["site_id"]],
    )
    analyst_multi, _pm, _uid_m = _invite_and_activate(
        super_client,
        email=f"restmulti_{secrets.token_hex(4)}@example.com",
        full_name="REST Multi",
        role="analyst",
        site_ids=[site_a["site_id"], site_b["site_id"]],
    )

    ev1 = f"ev_r1_{secrets.token_hex(4)}"
    ev2 = f"ev_r2_{secrets.token_hex(4)}"
    ev3 = f"ev_r3_{secrets.token_hex(4)}"
    ev_b1 = f"ev_rb1_{secrets.token_hex(4)}"
    mgr = ConnectionManager(worker_id="w_rest_ack")
    for eid, sid_val, seq in (
        (ev1, site_a["site_id"], 1),
        (ev2, site_a["site_id"], 2),
        (ev3, site_a["site_id"], 3),
        (ev_b1, site_b["site_id"], 1),
    ):
        asyncio.run(
            mgr.broadcast(
                _make_event_payload(
                    event_id=eid, site_id=sid_val, session_id=f"s_{eid}", seq=seq
                )
            )
        )

    cursors = {
        r.event_id: int(r.commit_seq)
        for r in db_session.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.event_id.in_([ev1, ev2, ev3, ev_b1]))
        .all()
    }

    # Fetch ONLY page 1 (ev1) for rest_c1 -> ev2 and ev3 are NOT yet delivered to rest_c1
    page1 = analyst_1.get(
        f"/api/v1/realtime/events?site_id={site_a['site_id']}&cursor=0&limit=1&client_id=rest_c1"
    )
    assert page1.status_code == 200
    assert [it["event_id"] for it in page1.json()["items"]] == [ev1]

    # 1) Never-delivered event + forged event rejected cleanly
    forged = analyst_1.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": site_a["site_id"],
            "client_id": "rest_c1",
            "event_ids": [ev2, "ev_forged_rest_xyz"],
            "cursor": 9999999,
        },
    )
    assert forged.status_code == 200
    f_body = forged.json()
    assert f_body["acked"] == []
    assert set(f_body["ignored"]) == {ev2, "ev_forged_rest_xyz"}
    assert set(f_body["rejected"]) == {ev2, "ev_forged_rest_xyz"}
    assert f_body["cursor"] == 0

    # 2) Cross-client REST ACK (same user different client_id AND another user same site)
    x_tab = analyst_1.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": site_a["site_id"],
            "client_id": "rest_c2",
            "event_ids": [ev1],
        },
    ).json()
    assert x_tab["acked"] == []
    assert ev1 in x_tab["rejected"]
    assert x_tab["cursor"] == 0

    x_user = analyst_2.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": site_a["site_id"],
            "client_id": "rest_c1",
            "event_ids": [ev1],
        },
    ).json()
    assert x_user["acked"] == []
    assert ev1 in x_user["rejected"]

    # 3) Cross-website REST ACKs blocked with 403 (unauthorized user & site-scoped multi-site user)
    x_site_unauth = analyst_1.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": site_a["site_id"],
            "client_id": "rest_c1",
            "event_ids": [ev_b1],
        },
    )
    assert x_site_unauth.status_code == 403
    assert site_b["site_id"] not in x_site_unauth.text

    x_site_scope = analyst_multi.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": site_a["site_id"],
            "client_id": "multi_tab",
            "event_ids": [ev_b1],
        },
    )
    assert x_site_scope.status_code == 403
    assert site_b["site_id"] not in x_site_scope.text

    # 4) Mixed batch ACK (delivered ev1 + undelivered ev2) & duplicate ACK idempotency
    mixed = analyst_1.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": site_a["site_id"],
            "client_id": "rest_c1",
            "event_ids": [ev1, ev2],
        },
    ).json()
    assert mixed["acked"] == [ev1]
    assert mixed["rejected"] == [ev2]
    assert mixed["cursor"] == cursors[ev1]

    dup = analyst_1.post(
        "/api/v1/realtime/ack",
        json={
            "site_id": site_a["site_id"],
            "client_id": "rest_c1",
            "event_ids": [ev1],
        },
    ).json()
    assert dup["acked"] == []
    assert dup["duplicate"] == [ev1]
    assert dup["cursor"] == cursors[ev1]

    # 5) Reconnect recovery proves forged ACKs never suppressed ev2 or ev3
    db_session.expire_all()
    c1_key = f"{uid_1}:{site_a['site_id']}:rest_c1"
    c2_key = f"{uid_2}:{site_a['site_id']}:rest_c1"
    assert (
        db_session.query(RealtimeEventAck).filter_by(consumer_key=c2_key).count() == 0
    )
    assert (
        db_session.query(RealtimeEventAck)
        .filter_by(consumer_key=c1_key, event_id=ev2)
        .count()
        == 0
    )

    with analyst_1.websocket_connect(
        f"/ws/sessions?site_id={site_a['site_id']}&client_id=rest_c1"
    ) as ws:
        assert ws.receive_json()["type"] == "ws_status"
        m2, m3 = receive_session_events(
            ws,
            [ev2, ev3],
            expected_site_id=site_a["site_id"],
            expected_frames=[
                {
                    "event_id": ev2,
                    "site_id": site_a["site_id"],
                    "cursor": cursors[ev2],
                    "session_id": f"s_{ev2}",
                },
                {
                    "event_id": ev3,
                    "site_id": site_a["site_id"],
                    "cursor": cursors[ev3],
                    "session_id": f"s_{ev3}",
                },
            ],
        )

        # Contiguous check: ACKing ev3 before ev2 leaves cursor at ev1 until ev2 is ACKed
        ws.send_json({"type": "ack", "event_id": ev3})
        out_of_order = receive_ack_ok(
            ws, retry_frames=[m2, m3], expected_site_id=site_a["site_id"]
        )
        assert out_of_order["acked"] == [ev3]
        assert out_of_order["cursor"] == cursors[ev1]

        ws.send_json({"type": "ack", "event_id": ev2})
        contig_done = receive_ack_ok(
            ws, retry_frames=[m2, m3], expected_site_id=site_a["site_id"]
        )
        assert contig_done["acked"] == [ev2]
        assert contig_done["cursor"] == cursors[ev3]


def test_ws_midstream_site_revocation_blocks_pending_ack_gracefully(client, db_session):
    """Revoking a user's site grant mid-stream prevents ACKing pending events from the revoked site."""
    super_client = _login_super_admin_cookie()
    site_a = _create_site(
        super_client, name="Revoke Grant A", origin="https://rga.example"
    )
    site_b = _create_site(
        super_client, name="Revoke Grant B", origin="https://rgb.example"
    )

    multi, _pw, uid_m = _invite_and_activate(
        super_client,
        email=f"revgrant_{secrets.token_hex(4)}@example.com",
        full_name="Revoke Grant Analyst",
        role="analyst",
        site_ids=[site_a["site_id"], site_b["site_id"]],
    )

    ev_b = f"ev_revg_b_{secrets.token_hex(4)}"
    with db_module.SessionLocal() as s:
        persist_realtime_event_in_session(
            s,
            _make_event_payload(
                event_id=ev_b, site_id=site_b["site_id"], session_id="s_revg", seq=1
            ),
            worker_id="w_revg",
        )
        s.commit()
    _, c_b = promote_committed_events_sync(target_event_id=ev_b)
    assert c_b is not None

    # Part A: Unit check when WS scope narrows without session revocation: pending event from removed site is cleanly rejected
    mgr = ConnectionManager(worker_id="w_revg_scope")
    ws_mem = _FakeWebSocket()
    ck = f"{uid_m}:ALL:revg_mem"

    async def _mem_revocation_check():
        await mgr.connect(
            ws_mem,
            site_id="ALL",
            since_ts=time.time() - 60.0,
            allowed_site_ids=frozenset({site_a["site_id"], site_b["site_id"]}),
            consumer_key=ck,
            client_id="revg_mem",
            user_id=uid_m,
        )
        assert ev_b in [e["event_id"] for e in ws_mem.session_events()]
        # Shrink site grant on live socket to only site_a before ACK arrives
        with mgr._delivery_state_lock:
            mgr._ws_scopes[id(ws_mem)] = frozenset({site_a["site_id"]})
        res_mem = await mgr.handle_client_ack(ws_mem, {"type": "ack", "event_id": ev_b})
        assert res_mem["acked"] == []
        assert ev_b in res_mem["rejected"]

    asyncio.run(_mem_revocation_check())

    # Part B: Full HTTP site revocation also revokes the user's sessions and closes open WS (4401) without ACKing
    from starlette.websockets import WebSocketDisconnect

    with multi.websocket_connect(
        f"/ws/sessions?site_id=ALL&since_ts={time.time() - 60.0}&client_id=revg_tab"
    ) as ws:
        assert ws.receive_json()["type"] == "ws_status"
        frame = ws.receive_json()
        assert frame["event_id"] == ev_b

        # Revoke access to site_b -> update_user revokes sessions cleanly
        upd = super_client.patch(
            f"/api/v1/users/{uid_m}",
            json={"site_ids": [site_a["site_id"]]},
        )
        assert upd.status_code == 200, upd.text

        ws.send_json({"type": "ack", "event_id": ev_b})
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_json()
        assert exc_info.value.code in (4401, 4403)

    db_session.expire_all()
    assert (
        db_session.query(RealtimeEventAck)
        .filter_by(consumer_key=ck, event_id=ev_b)
        .count()
        == 0
    )
    assert (
        db_session.query(RealtimeEventAck)
        .filter_by(consumer_key=f"{uid_m}:ALL:revg_tab", event_id=ev_b)
        .count()
        == 0
    )


def test_fabricated_high_cursor_on_first_time_and_returning_consumer_cannot_skip_events(
    client, db_session, caplog, monkeypatch
):
    """
    Verifies `_resolve_resume_state_sync` and REST cursor handling never allow untrusted
    client-supplied `since_id` / `cursor` values to initialize or advance checkpoints or
    skip historical/missing events across:
      1. First-time consumer passing fabricated high `since_id=999999`.
      2. First-time consumer passing `since_id=999999` + future `since_ts`.
      3. Returning consumer with missing gap (`e2` unacked, `e1`/`e3` acked) passing `since_id=999999`.
      4. Returning consumer initialized with 0 ACKs recovering missed events without `since_id`.
      5. REST `GET /api/v1/realtime/events?cursor=999999` leaves server checkpoints untouched.
    """
    super_client = _login_super_admin_cookie()
    site_a = _create_site(
        super_client, name="Resume Guard Site", origin="https://rg.example"
    )
    sid = site_a["site_id"]

    analyst, _pw, uid = _invite_and_activate(
        super_client,
        email=f"resumeguard_{secrets.token_hex(4)}@example.com",
        full_name="Resume Guard Analyst",
        role="analyst",
        site_ids=[sid],
    )

    mgr = ConnectionManager(worker_id="w_resume_guard")
    ev_ids = [f"ev_rg_{i}_{secrets.token_hex(4)}" for i in range(1, 5)]
    for i, eid in enumerate(ev_ids, start=1):
        asyncio.run(
            mgr.broadcast(
                _make_event_payload(
                    event_id=eid, site_id=sid, session_id=f"s_rg_{i}", seq=i
                )
            )
        )

    rows = (
        db_session.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.site_id == sid)
        .order_by(RealtimeEventRecord.commit_seq.asc())
        .all()
    )
    cursors = [int(r.commit_seq) for r in rows]
    e1, e2, e3, e4 = ev_ids
    c1, c2, c3, c4 = cursors

    # 1) First-time consumer passing fabricated high `since_id=999999`
    monkeypatch.setattr(logging.getLogger("sentineltrace"), "propagate", True)
    monkeypatch.setattr(ws_route.logger, "disabled", False)
    with caplog.at_level(logging.WARNING, logger="sentineltrace.ws"):
        with analyst.websocket_connect(
            f"/ws/sessions?site_id={sid}&since_id=999999&client_id=first_high"
        ) as ws_new:
            assert ws_new.receive_json()["type"] == "ws_status"
            caught_1 = [
                f["event_id"]
                for f in receive_session_events(
                    ws_new,
                    ev_ids,
                    expected_site_id=sid,
                    expected_frames=[
                        {
                            "event_id": eid,
                            "site_id": sid,
                            "cursor": cursors[i],
                            "session_id": f"s_rg_{i + 1}",
                        }
                        for i, eid in enumerate(ev_ids)
                    ],
                )
            ]
            assert caught_1 == ev_ids

    db_session.expire_all()
    cur_first = (
        db_session.query(RealtimeConsumerCursor)
        .filter_by(consumer_key=f"{uid}:{sid}:first_high")
        .first()
    )
    assert cur_first is not None
    assert int(cur_first.last_acked_cursor) == 0
    assert "ws_untrusted_client_cursor_ignored" in "\n".join(
        r.getMessage() for r in caplog.records
    )

    # 2) First-time consumer pairing fabricated `since_id=999999` with future `since_ts`
    future_ts = time.time() + 86400.0
    with analyst.websocket_connect(
        f"/ws/sessions?site_id={sid}&since_id=999999&since_ts={future_ts}&client_id=first_combo"
    ) as ws_combo:
        assert ws_combo.receive_json()["type"] == "ws_status"
        caught_combo = [
            f["event_id"]
            for f in receive_session_events(
                ws_combo,
                ev_ids,
                expected_site_id=sid,
                expected_frames=[
                    {
                        "event_id": eid,
                        "site_id": sid,
                        "cursor": cursors[i],
                        "session_id": f"s_rg_{i + 1}",
                    }
                    for i, eid in enumerate(ev_ids)
                ],
            )
        ]
        assert caught_combo == ev_ids

    db_session.expire_all()
    cur_combo = (
        db_session.query(RealtimeConsumerCursor)
        .filter_by(consumer_key=f"{uid}:{sid}:first_combo")
        .first()
    )
    assert cur_combo is not None
    assert int(cur_combo.last_acked_cursor) == 0

    # 3) Returning consumer with missing gap (`e2` never ACKed, `e1` & `e3` ACKed)
    #    passes fabricated `since_id=999999` (and `since_id=c4`) -> must STILL receive `[e2, e4]`!
    rest_all = analyst.get(
        f"/api/v1/realtime/events?site_id={sid}&cursor=0&limit=10&client_id=tab_ret"
    ).json()
    assert [it["event_id"] for it in rest_all["items"]] == ev_ids
    partial_ack = analyst.post(
        "/api/v1/realtime/ack",
        json={"site_id": sid, "client_id": "tab_ret", "event_ids": [e1, e3]},
    ).json()
    assert partial_ack["cursor"] == c1

    with analyst.websocket_connect(
        f"/ws/sessions?site_id={sid}&since_id=999999&client_id=tab_ret"
    ) as ws_ret:
        assert ws_ret.receive_json()["type"] == "ws_status"
        missed_frames = receive_session_events(
            ws_ret,
            [e2, e4],
            expected_site_id=sid,
            expected_frames=[
                {
                    "event_id": e2,
                    "site_id": sid,
                    "cursor": c2,
                    "session_id": "s_rg_2",
                },
                {
                    "event_id": e4,
                    "site_id": sid,
                    "cursor": c4,
                    "session_id": "s_rg_4",
                },
            ],
        )
        assert [f["event_id"] for f in missed_frames] == [e2, e4]

        # ACK missing e2 first -> checkpoint advances contiguously past e3 to c3
        ws_ret.send_json({"type": "ack", "event_id": e2})
        a_e2 = receive_ack_ok(
            ws_ret, retry_frames=missed_frames, expected_site_id=sid
        )
        assert a_e2["acked"] == [e2]
        assert a_e2["cursor"] == c3

        ws_ret.send_json({"type": "ack", "event_id": e4})
        a_e4 = receive_ack_ok(
            ws_ret, retry_frames=missed_frames, expected_site_id=sid
        )
        assert a_e4["acked"] == [e4]
        assert a_e4["cursor"] == c4

    # 4) Returning consumer initially connected cleanly at live tail (`stored_cursor == 0`)
    #    reconnects cleanly without `since_id` -> receives unacked events from 0
    with analyst.websocket_connect(
        f"/ws/sessions?site_id={sid}&client_id=tab_zero_ret"
    ) as ws_z1:
        assert ws_z1.receive_json()["type"] == "ws_status"

    e5 = f"ev_rg_5_{secrets.token_hex(4)}"
    asyncio.run(
        mgr.broadcast(
            _make_event_payload(event_id=e5, site_id=sid, session_id="s_rg_5", seq=5)
        )
    )
    with analyst.websocket_connect(
        f"/ws/sessions?site_id={sid}&client_id=tab_zero_ret"
    ) as ws_z2:
        assert ws_z2.receive_json()["type"] == "ws_status"
        recovered_zero = [
            f["event_id"]
            for f in receive_session_events(
                ws_z2,
                [*ev_ids, e5],
                expected_site_id=sid,
                expected_frames=[
                    *[
                        {
                            "event_id": eid,
                            "site_id": sid,
                            "cursor": cursors[i],
                            "session_id": f"s_rg_{i + 1}",
                        }
                        for i, eid in enumerate(ev_ids)
                    ],
                    {
                        "event_id": e5,
                        "site_id": sid,
                        "session_id": "s_rg_5",
                    },
                ],
            )
        ]
        assert recovered_zero == [*ev_ids, e5]

    # 5) REST high cursor query returns empty & does not grant delivery or advance cursor
    rest_high = analyst.get(
        f"/api/v1/realtime/events?site_id={sid}&cursor=999999&limit=10&client_id=tab_rest_spoof"
    )
    assert rest_high.status_code == 200
    assert rest_high.json()["items"] == []

    denied_after_high = analyst.post(
        "/api/v1/realtime/ack",
        json={"site_id": sid, "client_id": "tab_rest_spoof", "event_ids": [e1, e2]},
    ).json()
    assert denied_after_high["acked"] == []
    assert set(denied_after_high["rejected"]) == {e1, e2}
    assert denied_after_high["cursor"] == 0

    with analyst.websocket_connect(
        f"/ws/sessions?site_id={sid}&since_id=999999&client_id=tab_rest_spoof"
    ) as ws_rs:
        assert ws_rs.receive_json()["type"] == "ws_status"
        assert [
            f["event_id"]
            for f in receive_session_events(
                ws_rs,
                [*ev_ids, e5],
                expected_site_id=sid,
                expected_frames=[
                    *[
                        {
                            "event_id": eid,
                            "site_id": sid,
                            "cursor": cursors[i],
                            "session_id": f"s_rg_{i + 1}",
                        }
                        for i, eid in enumerate(ev_ids)
                    ],
                    {
                        "event_id": e5,
                        "site_id": sid,
                        "session_id": "s_rg_5",
                    },
                ],
            )
        ] == [*ev_ids, e5]


def test_lagging_db_poll_never_redelivers_rest_acked_event_to_returning_consumer(
    db_session,
):
    """
    Regression (CI runs 48847567924 / 48843765414): a returning consumer
    REST-acked e1+e3 (cursor=c1), reconnected over WS and caught up on the
    missing e2+e4, then a lagging DB-poll sweep on the app worker (missed
    Redis pub/sub) live-delivered e1 again as a fresh attempt-1 frame
    before the ack_ok for e4. Already-acked events must never be
    redelivered to that consumer by the live poll/pubsub path.
    """
    sid = f"site_lagpoll_{secrets.token_hex(4)}"
    consumer_key = f"usr_lagpoll:{sid}:tab_ret"
    mgr = ConnectionManager(worker_id="w_lagpoll_pub")
    ev_ids = [f"ev_lagpoll_{i}_{secrets.token_hex(4)}" for i in range(1, 5)]
    for i, eid in enumerate(ev_ids, start=1):
        asyncio.run(
            mgr.broadcast(
                _make_event_payload(
                    event_id=eid, site_id=sid, session_id=f"s_lagpoll_{i}", seq=i
                )
            )
        )
    db_session.expire_all()
    rows = (
        db_session.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.site_id == sid)
        .order_by(RealtimeEventRecord.commit_seq.asc())
        .all()
    )
    cursors = [int(r.commit_seq) for r in rows]
    e1, e2, e3, e4 = ev_ids
    c1, _c2, c3, c4 = cursors

    # REST delivery + partial ACK of e1/e3, exactly as the failing test.
    mgr._record_deliveries_sync(
        [(consumer_key, eid, cur, sid) for eid, cur in zip(ev_ids, cursors)],
        channel="rest",
    )
    partial = mgr.record_consumer_acks_sync(
        consumer_key=consumer_key,
        event_ids=[e1, e3],
        site_scope=sid,
        user_id="usr_lagpoll",
        client_id="tab_ret",
    )
    assert partial["cursor"] == c1

    async def _scenario():
        # App worker whose DB cursor lagged behind (missed pub/sub frames).
        w2 = ConnectionManager(worker_id="w_lagpoll_app")
        w2._db_cursor = c1 - 1
        ws = _FakeWebSocket()
        await w2.connect(
            ws,
            site_id=sid,
            since_id=999999,
            consumer_key=consumer_key,
            client_id="tab_ret",
            user_id="usr_lagpoll",
        )
        assert [f["event_id"] for f in ws.session_events()] == [e2, e4]

        # Lagging sweep now walks e1..e4; none may be (re)delivered:
        # e1/e3 are acked, e2/e4 were just sent on this socket.
        await w2.poll_db_once()
        assert [f["event_id"] for f in ws.session_events()] == [e2, e4]

        ack_e2 = await w2.handle_client_ack(ws, {"type": "ack", "event_id": e2})
        assert ack_e2["cursor"] == c3
        ack_e4 = await w2.handle_client_ack(ws, {"type": "ack", "event_id": e4})
        assert ack_e4["cursor"] == c4

        # Even a duplicate live delivery attempt after full ACK is suppressed.
        dup = _make_event_payload(
            event_id=e1, site_id=sid, session_id="s_lagpoll_1", seq=1
        )
        dup["cursor"] = c1
        dup["durable"] = True
        await w2.deliver_local(dup, deduplicate=False)
        assert [f["event_id"] for f in ws.session_events()] == [e2, e4]
        w2.disconnect(ws, site_id=sid)

    asyncio.run(_scenario())


# --- ACK-ledger branch isolation (PR #13 review blocker 5) ---
# Each case below keeps the target event out of the per-socket sent/acked
# rings, so ring dedupe alone cannot pass it: deleting the deliver_local
# ledger-suppression block must make these fail.


def _ledger_cursors(db_session, sid, ev_ids):
    db_session.expire_all()
    rows = (
        db_session.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.site_id == sid)
        .order_by(RealtimeEventRecord.commit_seq.asc())
        .all()
    )
    assert [r.event_id for r in rows] == list(ev_ids)
    return [int(r.commit_seq) for r in rows]


def _ledger_publish(db_session, mgr, sid, ev_ids):
    for i, eid in enumerate(ev_ids, start=1):
        asyncio.run(
            mgr.broadcast(
                _make_event_payload(
                    event_id=eid, site_id=sid, session_id=f"s_{eid}", seq=i
                )
            )
        )
    return _ledger_cursors(db_session, sid, ev_ids)


async def _ledger_publish_async(db_session, mgr, sid, ev_ids, prior_ev_ids=()):
    for i, eid in enumerate(ev_ids, start=1):
        await mgr.broadcast(
            _make_event_payload(
                event_id=eid, site_id=sid, session_id=f"s_{eid}", seq=i
            )
        )
    cursors = _ledger_cursors(db_session, sid, [*prior_ev_ids, *ev_ids])
    return cursors[len(prior_ev_ids) :]


def _ledger_payload(eid, sid, cursor, seq=1):
    payload = _make_event_payload(
        event_id=eid, site_id=sid, session_id=f"s_{eid}", seq=seq
    )
    payload["cursor"] = cursor
    payload["durable"] = True
    return payload


def _ledger_ack(mgr, consumer_key, sid, eid, cursor, user_id, client_id):
    mgr._record_deliveries_sync([(consumer_key, eid, cursor, sid)], channel="rest")
    res = mgr.record_consumer_acks_sync(
        consumer_key=consumer_key,
        event_ids=[eid],
        site_scope=sid,
        user_id=user_id,
        client_id=client_id,
    )
    assert eid in res["acked"], res
    return res


def test_ledger_suppression_ack_after_connect_isolates_branch(db_session):
    """ACK committed after connect (in no ring) still suppresses live delivery."""
    sid = f"site_ledgafter_{secrets.token_hex(4)}"
    consumer_key = f"usr_ledgafter:{sid}:tab_a"
    pub = ConnectionManager(worker_id="w_ledgafter_pub")
    e1, e2 = [f"ev_ledgafter_{i}_{secrets.token_hex(4)}" for i in (1, 2)]
    _ledger_publish(db_session, pub, sid, [e1, e2])

    async def _scenario():
        w2 = ConnectionManager(worker_id="w_ledgafter_app")
        ws = _FakeWebSocket()
        await w2.connect(
            ws,
            site_id=sid,
            since_ts=time.time() - 60.0,
            allowed_site_ids=frozenset({sid}),
            consumer_key=consumer_key,
            client_id="tab_a",
            user_id="usr_ledgafter",
        )
        assert [f["event_id"] for f in ws.session_events()] == [e1, e2]

        # e3 is published and REST-acked only after the socket connected,
        # so neither ring on this socket knows about it.
        e3 = f"ev_ledgafter_3_{secrets.token_hex(4)}"
        (c3,) = await _ledger_publish_async(
            db_session, pub, sid, [e3], prior_ev_ids=[e1, e2]
        )
        _ledger_ack(pub, consumer_key, sid, e3, c3, "usr_ledgafter", "tab_a")
        assert e3 not in w2._socket_sent_ids.get(id(ws), {})
        assert e3 not in w2._socket_acked_ids.get(id(ws), {})

        sent = await w2.deliver_local(
            _ledger_payload(e3, sid, c3, seq=3), deduplicate=False
        )
        assert sent == 0
        assert [f["event_id"] for f in ws.session_events()] == [e1, e2]
        assert e3 in w2._socket_acked_ids[id(ws)]
        w2.disconnect(ws, site_id=sid)

    asyncio.run(_scenario())


def test_ledger_suppression_below_checkpoint_isolates_branch(db_session):
    """Acked event below the checkpoint is not preloaded; ledger must suppress."""
    sid = f"site_ledgbelow_{secrets.token_hex(4)}"
    consumer_key = f"usr_ledgbelow:{sid}:tab_b"
    pub = ConnectionManager(worker_id="w_ledgbelow_pub")
    ev_ids = [f"ev_ledgbelow_{i}_{secrets.token_hex(4)}" for i in (1, 2, 3)]
    cursors = _ledger_publish(db_session, pub, sid, ev_ids)
    pub._record_deliveries_sync(
        [(consumer_key, eid, cur, sid) for eid, cur in zip(ev_ids, cursors)],
        channel="rest",
    )
    res = pub.record_consumer_acks_sync(
        consumer_key=consumer_key,
        event_ids=ev_ids,
        site_scope=sid,
        user_id="usr_ledgbelow",
        client_id="tab_b",
    )
    assert res["cursor"] == cursors[-1]
    e1, _e2, e3 = ev_ids
    c1 = cursors[0]

    async def _scenario():
        w2 = ConnectionManager(worker_id="w_ledgbelow_app")
        ws = _FakeWebSocket()
        await w2.connect(
            ws,
            site_id=sid,
            allowed_site_ids=frozenset({sid}),
            consumer_key=consumer_key,
            client_id="tab_b",
            user_id="usr_ledgbelow",
        )
        assert ws.session_events() == []
        # Preload (>= checkpoint) only carries e3; e1 is below checkpoint.
        assert e3 in w2._socket_acked_ids.get(id(ws), {})
        assert e1 not in w2._socket_acked_ids.get(id(ws), {})
        assert e1 not in w2._socket_sent_ids.get(id(ws), {})

        sent = await w2.deliver_local(
            _ledger_payload(e1, sid, c1, seq=1), deduplicate=False
        )
        assert sent == 0
        assert ws.session_events() == []
        assert e1 in w2._socket_acked_ids[id(ws)]
        w2.disconnect(ws, site_id=sid)

    asyncio.run(_scenario())


def test_ledger_suppression_two_consumers_only_acked_one_suppressed(db_session):
    """Suppression is per-consumer: the unacked consumer still receives."""
    sid = f"site_ledgtwo_{secrets.token_hex(4)}"
    ck_a = f"usr_ledgtwo:{sid}:tab_a"
    ck_b = f"usr_ledgtwo:{sid}:tab_b"
    pub = ConnectionManager(worker_id="w_ledgtwo_pub")

    async def _scenario():
        w2 = ConnectionManager(worker_id="w_ledgtwo_app")
        ws_a, ws_b = _FakeWebSocket(), _FakeWebSocket()
        for ws, ck, tab in ((ws_a, ck_a, "tab_a"), (ws_b, ck_b, "tab_b")):
            await w2.connect(
                ws,
                site_id=sid,
                allowed_site_ids=frozenset({sid}),
                consumer_key=ck,
                client_id=tab,
                user_id="usr_ledgtwo",
            )
        assert ws_a.session_events() == [] and ws_b.session_events() == []

        eid = f"ev_ledgtwo_1_{secrets.token_hex(4)}"
        (cursor,) = await _ledger_publish_async(db_session, pub, sid, [eid])
        pub._record_deliveries_sync(
            [(ck_a, eid, cursor, sid), (ck_b, eid, cursor, sid)], channel="rest"
        )
        _ledger_ack(pub, ck_a, sid, eid, cursor, "usr_ledgtwo", "tab_a")
        for ws in (ws_a, ws_b):
            assert eid not in w2._socket_sent_ids.get(id(ws), {})
            assert eid not in w2._socket_acked_ids.get(id(ws), {})

        sent = await w2.deliver_local(
            _ledger_payload(eid, sid, cursor), deduplicate=False
        )
        assert sent == 1
        assert ws_a.session_events() == []
        assert [f["event_id"] for f in ws_b.session_events()] == [eid]
        w2.disconnect(ws_a, site_id=sid)
        w2.disconnect(ws_b, site_id=sid)

    asyncio.run(_scenario())


def test_ledger_suppression_fails_open_on_db_error(db_session, monkeypatch):
    """DB error during ledger lookup preserves at-least-once delivery."""
    sid = f"site_ledgopen_{secrets.token_hex(4)}"
    consumer_key = f"usr_ledgopen:{sid}:tab_o"
    pub = ConnectionManager(worker_id="w_ledgopen_pub")

    async def _scenario():
        w2 = ConnectionManager(worker_id="w_ledgopen_app")
        ws = _FakeWebSocket()
        await w2.connect(
            ws,
            site_id=sid,
            allowed_site_ids=frozenset({sid}),
            consumer_key=consumer_key,
            client_id="tab_o",
            user_id="usr_ledgopen",
        )
        eid = f"ev_ledgopen_1_{secrets.token_hex(4)}"
        (cursor,) = await _ledger_publish_async(db_session, pub, sid, [eid])
        _ledger_ack(pub, consumer_key, sid, eid, cursor, "usr_ledgopen", "tab_o")
        db_session.expire_all()
        assert (
            db_session.query(RealtimeEventAck)
            .filter_by(consumer_key=consumer_key, event_id=eid)
            .count()
            == 1
        )
        assert eid not in w2._socket_sent_ids.get(id(ws), {})
        assert eid not in w2._socket_acked_ids.get(id(ws), {})

        def _boom():
            raise RuntimeError("simulated DB outage")

        monkeypatch.setattr(db_module, "SessionLocal", _boom)
        sent = await w2.deliver_local(
            _ledger_payload(eid, sid, cursor), deduplicate=False
        )
        monkeypatch.undo()
        assert sent == 1
        assert [f["event_id"] for f in ws.session_events()] == [eid]
        w2.disconnect(ws, site_id=sid)

    asyncio.run(_scenario())


def test_deliver_local_disconnect_or_revoke_during_ledger_lookup(db_session):
    """Disconnect/scope-revoke during the lookup await: no frame, no orphans."""
    for mode in ("disconnect", "revoke", "acked_disconnect"):
        sid = f"site_ledgrace_{mode}_{secrets.token_hex(4)}"
        consumer_key = f"usr_ledgrace:{sid}:tab_r"
        pub = ConnectionManager(worker_id=f"w_ledgrace_pub_{mode}")

        async def _scenario(mode=mode, sid=sid, consumer_key=consumer_key, pub=pub):
            w2 = ConnectionManager(worker_id=f"w_ledgrace_app_{mode}")
            ws = _FakeWebSocket()
            await w2.connect(
                ws,
                site_id=sid,
                allowed_site_ids=frozenset({sid}),
                consumer_key=consumer_key,
                client_id="tab_r",
                user_id="usr_ledgrace",
            )
            eid = f"ev_ledgrace_{mode}_{secrets.token_hex(4)}"
            (cursor,) = await _ledger_publish_async(db_session, pub, sid, [eid])

            def _lookup_during_race(pairs):
                if mode == "revoke":
                    with w2._delivery_state_lock:
                        w2._ws_scopes[id(ws)] = frozenset({"site_revoked_away"})
                    return {}
                w2.disconnect(ws, site_id=sid)
                return {consumer_key: {eid}} if mode == "acked_disconnect" else {}

            w2._lookup_already_acked_sync = _lookup_during_race
            sent = await w2.deliver_local(
                _ledger_payload(eid, sid, cursor), deduplicate=False
            )
            assert sent == 0
            assert ws.session_events() == []
            assert eid not in w2._socket_sent_ids.get(id(ws), {})
            assert eid not in w2._socket_acked_ids.get(id(ws), {})
            assert eid not in w2._pending_acks.get(id(ws), {})
            if mode == "revoke":
                assert w2._ws_refs.get(id(ws)) is ws
                w2.disconnect(ws, site_id=sid)
            else:
                assert id(ws) not in w2._ws_refs
                assert id(ws) not in w2._socket_sent_ids
                assert id(ws) not in w2._socket_acked_ids
                assert id(ws) not in w2._pending_acks

        asyncio.run(_scenario())


def test_concurrent_consumer_cursor_init_and_multiworker_resume_race(db_session):
    """
    Simulates two workers simultaneously resolving resume state for a brand-new `consumer_key`
    while one supplies untrusted `since_id=999999`: zero IntegrityError failures and
    `last_acked_cursor` stays strictly 0.
    """
    site_id = f"site_race_{secrets.token_hex(4)}"
    ck = f"usr_race:{site_id}:tab_concurrent"
    w1 = ConnectionManager(worker_id="w_race_1")
    w2 = ConnectionManager(worker_id="w_race_2")

    async def _race():
        return await asyncio.gather(
            asyncio.to_thread(
                w1._resolve_resume_state_sync,
                consumer_key=ck,
                client_id="tab_concurrent",
                user_id="usr_race",
                site_scope=site_id,
                since_ts=0.0,
                since_id=999999,
            ),
            asyncio.to_thread(
                w2._resolve_resume_state_sync,
                consumer_key=ck,
                client_id="tab_concurrent",
                user_id="usr_race",
                site_scope=site_id,
                since_ts=0.0,
                since_id=50000,
            ),
        )

    res1, res2 = asyncio.run(_race())
    assert res1 == (0, 0.0, True)
    assert res2 == (0, 0.0, True)
    db_session.expire_all()
    row = db_session.query(RealtimeConsumerCursor).filter_by(consumer_key=ck).first()
    assert row is not None
    assert int(row.last_acked_cursor) == 0


def test_durable_disk_spool_survives_worker_crash_and_orphaned_restart(
    tmp_path, monkeypatch, db_session
):
    """
    Verifies DB-outage disk WAL durability:
      1. Worker 1 writes events during DB outage to fsynced JSONL WAL on disk, then crashes before flush.
      2. Restarted Worker 2 on the same spool path reloads all queued events and flushes idempotently to DB.
      3. Dead-PID orphaned spool files (`ws_spool_w_<dead_pid>_*.jsonl`) are adopted safely on startup without touching live PIDs.
    """
    site_id = f"site_disk_{secrets.token_hex(4)}"
    spool_dir = tmp_path / "durable_spool"
    spool_dir.mkdir(parents=True, exist_ok=True)
    spool_file = spool_dir / "ws_spool_w_fixed_restart.jsonl"

    mgr1 = ConnectionManager(
        worker_id="w_fixed_restart", spool_file_path=str(spool_file)
    )
    assert mgr1.get_status_snapshot()["spool_durable"] is True
    assert mgr1.get_status_snapshot()["spool_backend"] == "disk_wal"

    def _failing_session_local(*_a, **_kw):
        raise RuntimeError("Simulated hard DB outage")

    eids = [f"ev_wal_{i}_{secrets.token_hex(4)}" for i in range(5)]
    monkeypatch.setattr(db_module, "SessionLocal", _failing_session_local)
    try:
        for i, eid in enumerate(eids):
            asyncio.run(
                mgr1.broadcast(
                    _make_event_payload(
                        event_id=eid,
                        site_id=site_id,
                        session_id=f"s_wal_{i}",
                        seq=i + 1,
                    )
                )
            )
    finally:
        monkeypatch.undo()

    # Worker 1 crashed before flushing: 0 rows in DB, 5 fsynced lines on disk
    assert db_session.query(RealtimeEventRecord).filter_by(site_id=site_id).count() == 0
    assert spool_file.is_file()
    lines = spool_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 5

    # Simulate partial pre-crash write of duplicate / corrupt tail line tolerance
    with open(spool_file, "a", encoding="utf-8") as fh:
        fh.write('{"partial_corrupt_tail": ')

    # Discard mgr1 (simulate process crash) and boot restarted mgr2 on same disk spool
    del mgr1
    mgr2 = ConnectionManager(
        worker_id="w_fixed_restart", spool_file_path=str(spool_file)
    )
    assert len(mgr2._pending_db_spool) == 5

    # Simulate first 2 events having already committed before a mid-flush crash (idempotent check)
    with db_module.SessionLocal() as s:
        for i in range(2):
            persist_realtime_event_in_session(
                s,
                _make_event_payload(
                    event_id=eids[i],
                    site_id=site_id,
                    session_id=f"s_wal_{i}",
                    seq=i + 1,
                ),
                worker_id="w_fixed_restart",
            )
        s.commit()

    flushed = mgr2.flush_pending_db_events_sync()
    assert flushed == 5
    assert len(mgr2._pending_db_spool) == 0
    assert not spool_file.exists()

    db_session.expire_all()
    persisted = (
        db_session.query(RealtimeEventRecord)
        .filter_by(site_id=site_id)
        .order_by(RealtimeEventRecord.commit_seq.asc())
        .all()
    )
    assert [r.event_id for r in persisted] == eids
    assert all(r.commit_seq is not None for r in persisted)

    # Part B: Orphaned dead-PID spool file adoption without touching live PID sibling files
    orphan_file = spool_dir / "ws_spool_w_99999991_crashed.jsonl"
    live_file = spool_dir / f"ws_spool_w_{os.getpid()}_sibling.jsonl"
    orphan_eid = f"ev_orphan_{secrets.token_hex(4)}"
    live_eid = f"ev_live_sib_{secrets.token_hex(4)}"

    import json as _json

    orphan_file.write_text(
        _json.dumps(
            ws_route.sanitize_ws_event(
                _make_event_payload(
                    event_id=orphan_eid, site_id=site_id, session_id="s_orphan"
                ),
                worker_id="w_99999991_crashed",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    live_file.write_text(
        _json.dumps(
            ws_route.sanitize_ws_event(
                _make_event_payload(
                    event_id=live_eid, site_id=site_id, session_id="s_live_sib"
                ),
                worker_id=f"w_{os.getpid()}_sibling",
            )
        )
        + "\n",
        encoding="utf-8",
    )

    mgr3 = ConnectionManager(
        worker_id=f"w_{os.getpid()}_adopter", spool_dir=str(spool_dir)
    )
    adopted = mgr3.recover_orphaned_spools_sync()
    assert adopted == 1
    assert not orphan_file.exists()
    assert live_file.exists()  # Live sibling worker file untouched!
    assert mgr3.flush_pending_db_events_sync() == 1
    assert (
        db_session.query(RealtimeEventRecord).filter_by(event_id=orphan_eid).count()
        == 1
    )
    assert (
        db_session.query(RealtimeEventRecord).filter_by(event_id=live_eid).count() == 0
    )


def test_retention_batched_drain_retry_exhaustion_reconnect_and_query_plans(
    client, db_session
):
    """
    Verifies:
      1. Batched multi-round pruning drains >batch_size expired events, ACKs, deliveries, and stale cursors.
      2. Retry exhaustion clears `_pending_acks` safely without memory leak while reconnect recovers the unacked event.
      3. SQLite `EXPLAIN QUERY PLAN` uses indexes on all hot PR #5 queries (zero full table scans).
    """
    super_client = _login_super_admin_cookie()
    site = _create_site(
        super_client, name="PR5 Perf & Retry", origin="https://perf.example"
    )
    sid = site["site_id"]

    # 1) Multi-round batched retention drain (7 expired items > batch_size=2 across ALL 4 tables)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    old_ts = now - timedelta(hours=12)
    fresh_ts = now - timedelta(minutes=5)
    exp_eids = [f"ev_drain_{i}_{secrets.token_hex(3)}" for i in range(7)]
    fresh_eid = f"ev_drain_fresh_{secrets.token_hex(4)}"
    # Pin commit_seq far below any active consumer's last_acked_cursor.
    # Left NULL, a later DB-init backfill (commit_seq = id) can promote most
    # expired events above a shared-DB active cursor, and prune then
    # correctly protects them as unacknowledged recovery data (deleted == 2
    # in CI). Same fixture pattern as the configurable-retention test above.
    exp_seq_base = -int(secrets.token_hex(4), 16)

    with db_module.SessionLocal() as s:
        for i, eid in enumerate(exp_eids):
            s.add(
                RealtimeEventRecord(
                    event_id=eid,
                    event_type="session.classified",
                    site_id=sid,
                    session_id=f"sd_{i}",
                    sequence_key=f"sd_{i}:1",
                    is_alert=False,
                    origin_worker="w_old",
                    payload={"event_id": eid, "type": "session_event"},
                    commit_seq=exp_seq_base - i,
                    created_at=old_ts,
                    expires_at=now - timedelta(hours=1),
                )
            )
            s.add(
                RealtimeEventAck(
                    consumer_key=f"u_drain_{i}:ALL:tab",
                    event_id=eid,
                    event_cursor=i + 1,
                    acked_at=old_ts,
                )
            )
            s.add(
                RealtimeEventDelivery(
                    consumer_key=f"u_drain_{i}:ALL:tab",
                    event_id=eid,
                    event_cursor=i + 1,
                    site_id=sid,
                    delivery_channel="ws",
                    delivered_at=old_ts,
                )
            )
            s.add(
                RealtimeConsumerCursor(
                    consumer_key=f"u_cur_stale_{i}:ALL:tab",
                    client_id="tab_old",
                    site_scope="ALL",
                    last_acked_cursor=1,
                    last_seen_at=now - timedelta(days=15),
                    created_at=now - timedelta(days=15),
                    updated_at=now - timedelta(days=15),
                )
            )
        s.add(
            RealtimeEventRecord(
                event_id=fresh_eid,
                event_type="session.classified",
                site_id=sid,
                session_id="sd_fresh",
                sequence_key="sd_fresh:1",
                is_alert=False,
                origin_worker="w_fresh",
                payload={"event_id": fresh_eid, "type": "session_event"},
                created_at=fresh_ts,
                expires_at=now + timedelta(hours=4),
            )
        )
        s.add(
            RealtimeEventDelivery(
                consumer_key="u_drain_fresh:ALL:tab",
                event_id=fresh_eid,
                event_cursor=999,
                site_id=sid,
                delivery_channel="ws",
                delivered_at=fresh_ts,
            )
        )
        s.commit()

    from apps.api.observability import prune_old_realtime_events as _prune

    deleted = _prune(max_age_hours=2, batch_size=2)
    assert deleted >= 7
    db_session.expire_all()
    assert (
        db_session.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.event_id.in_(exp_eids))
        .count()
        == 0
    )
    assert (
        db_session.query(RealtimeEventAck)
        .filter(RealtimeEventAck.event_id.in_(exp_eids))
        .count()
        == 0
    )
    assert (
        db_session.query(RealtimeEventDelivery)
        .filter(RealtimeEventDelivery.event_id.in_(exp_eids))
        .count()
        == 0
    )
    assert (
        db_session.query(RealtimeConsumerCursor)
        .filter(RealtimeConsumerCursor.consumer_key.like("u_cur_stale_%"))
        .count()
        == 0
    )
    assert (
        db_session.query(RealtimeEventRecord).filter_by(event_id=fresh_eid).count() == 1
    )
    assert (
        db_session.query(RealtimeEventDelivery).filter_by(event_id=fresh_eid).count()
        == 1
    )

    # 2) Retry exhaustion clears `_pending_acks` safely without losing event on subsequent reconnect
    site_retry = _create_site(
        super_client, name="PR5 Retry Isolation", origin="https://retry.example"
    )
    sid_retry = site_retry["site_id"]
    mgr = ConnectionManager(worker_id="w_exhaust_reconn")
    ck = f"usr_ex:{sid_retry}:tab_ex"
    ev_ex = f"ev_ex_{secrets.token_hex(4)}"

    async def _exhaust_and_recover():
        ws_stuck = _FakeWebSocket()
        await mgr.connect(
            ws_stuck,
            site_id=sid_retry,
            consumer_key=ck,
            client_id="tab_ex",
            user_id="usr_ex",
        )
        await mgr.broadcast(
            _make_event_payload(
                event_id=ev_ex, site_id=sid_retry, session_id="s_ex", seq=1
            )
        )
        assert mgr.pending_ack_count() == 1

        # Trigger 2 retries reaching max_attempts=3 then 1 final pass exhausting and freeing pending map
        for _ in range(3):
            entry = mgr._pending_acks.get(id(ws_stuck), {}).get(ev_ex)
            if entry is not None:
                entry.last_sent_mono = time.monotonic() - 20.0
            await mgr.process_ack_retries_once(ack_timeout_sec=1.0, max_attempts=3)

        assert mgr.pending_ack_count() == 0
        assert mgr.get_status_snapshot()["pending_acks"] == 0
        mgr.disconnect(ws_stuck, site_id=sid_retry)

        # Returning consumer still recovers unacked `ev_ex` cleanly upon reconnect
        ws_reconn = _FakeWebSocket()
        await mgr.connect(
            ws_reconn,
            site_id=sid_retry,
            consumer_key=ck,
            client_id="tab_ex",
            user_id="usr_ex",
        )
        assert [e["event_id"] for e in ws_reconn.session_events()] == [ev_ex]

    asyncio.run(_exhaust_and_recover())

    # 3) EXPLAIN QUERY PLAN check ensuring indexed hot paths (no unindexed table scans on SQLite)
    if db_session.get_bind().dialect.name == "sqlite":
        queries = [
            "EXPLAIN QUERY PLAN SELECT id FROM realtime_events WHERE commit_seq IS NULL ORDER BY id ASC LIMIT 500",
            "EXPLAIN QUERY PLAN SELECT * FROM realtime_events WHERE commit_seq IS NOT NULL AND site_id = 's1' AND commit_seq > 10 ORDER BY commit_seq ASC LIMIT 100",
            "EXPLAIN QUERY PLAN SELECT * FROM realtime_events WHERE commit_seq IS NOT NULL AND commit_seq > 10 ORDER BY commit_seq ASC LIMIT 200",
            "EXPLAIN QUERY PLAN SELECT event_id FROM realtime_event_deliveries WHERE consumer_key = 'ck' AND event_id IN ('e1')",
            "EXPLAIN QUERY PLAN SELECT event_id FROM realtime_event_acks WHERE consumer_key = 'ck' AND event_id IN ('e1')",
        ]
        for sql in queries:
            plan_rows = db_session.execute(text(sql)).fetchall()
            plan_txt = " | ".join(str(r[-1]) for r in plan_rows)
            assert (
                "INDEX" in plan_txt.upper()
            ), f"Expected index usage for '{sql}', got: {plan_txt}"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_browser_dashboard_js_real_websocket_reconnect_ack_and_dedup(tmp_path):
    """
    Executes the real `apps/web/public/dashboard.js` WebSocket client state machine in Node 22
    against a live multi-threaded Uvicorn ASGI FastAPI backend with real cookie sessions:
      1. Live connect + immediate ACK + `ack_ok` updates `lastWsCursor` & DOM KPI counters.
      2. Dropped/delayed ACK before network disconnect: `lastWsCursor` refuses premature advance;
         events ingested during disconnect are caught up automatically on backoff reconnect;
         `seenWsEventIds` prevents duplicate DOM/KPI inflation on redelivery.
      3. Duplicate frame injection does not double-count DOM/KPIs.
      4. Site filter change (`reconnectWebSocketForSiteChange`) does not leak cursors or double-connect.
      5. Page/tab reload (`sessionStorage` preserves `wsClientId`) resumes cleanly without replaying ACKed events.
    """
    node_bin = shutil.which("node")
    if not node_bin:
        if os.getenv("REQUIRE_BROWSER_JS_TEST") == "1":
            pytest.fail(
                "REQUIRE_BROWSER_JS_TEST=1 but Node.js is not installed; "
                "refusing to silently skip dashboard JS verification."
            )
        pytest.skip("Node.js >= 22 not installed in environment.")

    ver_out = subprocess.check_output([node_bin, "-v"], text=True).strip()
    major = int(ver_out.lstrip("v").split(".", 1)[0])
    if major < 21:
        if os.getenv("REQUIRE_BROWSER_JS_TEST") == "1":
            pytest.fail(
                f"REQUIRE_BROWSER_JS_TEST=1 but Node.js >= 21 required, "
                f"found {ver_out}"
            )
        pytest.skip(
            f"Node.js >= 21 required for native WebSocket client, found {ver_out}"
        )

    repo_root = Path(__file__).resolve().parent.parent
    dashboard_js_path = repo_root / "apps" / "web" / "public" / "dashboard.js"
    assert dashboard_js_path.is_file()

    db_file = tmp_path / "browser_e2e.db"
    spool_dir = tmp_path / "browser_spool"
    model_file = tmp_path / "browser_tmp_model.joblib"
    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    admin_pwd = "BrowserE2E!Pass2026"

    env = subprocess_env_without_proxies()
    env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
    env["REDIS_URL"] = ""
    env["WS_DB_SPOOL_DIR"] = str(spool_dir)
    env["MODEL_PATH"] = str(model_file)
    env["ENABLE_DEMO_SEED"] = "false"
    env["DEMO_MODE"] = "false"
    env["ADMIN_USERNAME"] = "dashadmin"
    env["ADMIN_PASSWORD"] = admin_pwd
    env["ADMIN_API_KEY"] = "browser_admin_key_2026"
    env["ADMIN_SESSION_SECRET"] = "browser_cookie_secret_2026"
    env["CORS_ORIGINS"] = base_url
    env["PUBLIC_BASE_URL"] = base_url
    env["DEFAULT_SITE_ALLOWED_ORIGINS"] = base_url

    cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "apps.api.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--log-level",
        "warning",
    ]
    proc = start_logged_process(
        cmd, cwd=str(repo_root), env=env, log_path=tmp_path / "uvicorn.log"
    )
    try:
        with httpx.Client(timeout=5.0, trust_env=False) as hc:
            wait_for_servers_ready(
                hc, [(base_url, proc, tmp_path / "uvicorn.log")], timeout=90.0
            )

            login_res = hc.post(
                f"{base_url}/api/v1/auth/login",
                json={"username": "dashadmin", "password": admin_pwd},
            )
            assert login_res.status_code == 200, login_res.text
            cookie_val = hc.cookies.get("st_admin_session")
            assert cookie_val

            # Create second site for site-switch test + grab default site key via REST
            site_b_res = hc.post(
                f"{base_url}/api/v1/sites",
                json={
                    "name": "Browser Site B",
                    "allowed_origins": base_url,
                    "task_type": "shopping",
                    "enforcement_mode": "monitor",
                    "risk_threshold": 80,
                },
            )
            assert site_b_res.status_code == 201, site_b_res.text
            site_b_id = site_b_res.json()["site_id"]
            site_b_key = site_b_res.json()["api_key"]

            site_a_res = hc.post(
                f"{base_url}/api/v1/sites",
                json={
                    "name": "Browser Site A",
                    "allowed_origins": base_url,
                    "task_type": "shopping",
                    "enforcement_mode": "monitor",
                    "risk_threshold": 80,
                },
            )
            assert site_a_res.status_code == 201, site_a_res.text
            site_a_id = site_a_res.json()["site_id"]
            site_a_key = site_a_res.json()["api_key"]

        payloads: Dict[str, Dict[str, Any]] = {}
        for key, label, idx in [
            ("s1", "HUMAN", 501),
            ("s2", "AGENTIC_AI", 502),
            ("s3", "HUMAN", 503),
            ("s4", "HUMAN", 504),
        ]:
            payload = generate_synthetic_session(
                label=label, task="shopping", index=idx
            )
            payload["site_id"] = site_a_id
            payload["is_synthetic"] = False
            payload["data_source"] = "realtime_sdk"
            payloads[key] = payload

        payloads_file = tmp_path / "browser_ingest_payloads.json"
        payloads_file.write_text(json.dumps(payloads), encoding="utf-8")

        # Node 22 script that loads exact `dashboard.js` inside a `vm` browser DOM sandbox
        node_driver = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const baseUrl = process.env.E2E_BASE_URL;
const wsHost = baseUrl.replace(/^http:\/\//, "");
const cookieHeader = process.env.E2E_COOKIE;
const siteA = process.env.E2E_SITE_A;
const keyA = process.env.E2E_KEY_A;
const siteB = process.env.E2E_SITE_B;
const keyB = process.env.E2E_KEY_B;
const payloads = JSON.parse(fs.readFileSync(process.env.E2E_PAYLOADS_FILE, "utf8"));
const jsSource = fs.readFileSync(process.env.E2E_DASHBOARD_JS, "utf8");

function makeSessionStorage(store = {}) {
  return {
    getItem: (k) => (Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null),
    setItem: (k, v) => { store[k] = String(v); },
  };
}

function makeSandbox(storageObj) {
  const domNodes = {};
  const getEl = (id) => {
    if (!domNodes[id]) {
      domNodes[id] = {
        id,
        textContent: id.startsWith("kpi-") ? "0" : "",
        innerHTML: "",
        className: "",
        classList: { toggle() {}, add() {}, remove() {}, contains: () => false },
        addEventListener() {},
      };
    }
    return domNodes[id];
  };

  let dropOutboundAcks = false;
  let openedSocketCount = 0;
  let currentWrappedWs = null;
  const BaseWebSocket = globalThis.WebSocket;

  class BrowserCookieWebSocket {
    constructor(url) {
      openedSocketCount += 1;
      const inner = new BaseWebSocket(url, { headers: { Cookie: cookieHeader } });
      this._inner = inner;
      currentWrappedWs = this;
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      inner.addEventListener("open", () => { if (this.onopen) this.onopen(); });
      inner.addEventListener("message", (ev) => { if (this.onmessage) this.onmessage({ data: ev.data }); });
      inner.addEventListener("close", (ev) => { if (this.onclose) this.onclose(ev); });
      inner.addEventListener("error", (ev) => { if (this.onerror) this.onerror(ev); });
    }
    get readyState() { return this._inner.readyState; }
    static get OPEN() { return BaseWebSocket.OPEN; }
    send(data) {
      if (dropOutboundAcks) {
        try {
          const parsed = JSON.parse(data);
          if (parsed && parsed.type === "ack") return; // Simulate dropped/delayed ACK before disconnect!
        } catch (_) {}
      }
      return this._inner.send(data);
    }
    close() { return this._inner.close(); }
  }

  const storage = makeSessionStorage(storageObj);
  const ctx = {
    window: { sessionStorage: storage, addEventListener() {} },
    document: { addEventListener() {}, getElementById: getEl, querySelectorAll: () => [], documentElement: { classList: { contains: () => false } } },
    location: { protocol: "http:", host: wsHost },
    WebSocket: BrowserCookieWebSocket,
    Set, Math, JSON, Number, String, Boolean, Array, Object, encodeURIComponent,
    parseInt, parseFloat, setTimeout, clearTimeout,
    requestAnimationFrame: (fn) => setTimeout(fn, 0),
    console,
    fetch: globalThis.fetch,
    applySessionFilters: () => {},
  };
  vm.createContext(ctx);
  vm.runInContext(jsSource, ctx, { filename: "dashboard.js" });

  return {
    ctx,
    getEl,
    setDropAcks: (v) => { dropOutboundAcks = v; },
    getSocketOpens: () => openedSocketCount,
    getCurrentWs: () => currentWrappedWs,
  };
}

async function waitFor(pred, label, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (pred()) return;
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error("Timed out waiting for: " + label);
}

async function ingestSession(siteId, apiKey, payloadKey) {
  const res = await fetch(`${baseUrl}/api/v1/sessions`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Origin": baseUrl, "Authorization": `Bearer ${apiKey}` },
    body: JSON.stringify(payloads[payloadKey]),
  });
  const bodyText = await res.text();
  assert.strictEqual(res.status, 200, `Ingest ${payloadKey} failed (${res.status}): ${bodyText}`);
  return JSON.parse(bodyText);
}

(async () => {
  const tabStorage = {};
  const sb = makeSandbox(tabStorage);
  const { ctx, getEl, setDropAcks, getSocketOpens, getCurrentWs } = sb;

  // Bind to siteA cleanly and open WebSocket via real dashboard.js `initWebSocket()`
  vm.runInContext(`selectedSite = ${JSON.stringify(siteA)}; initWebSocket();`, ctx);
  await waitFor(() => getCurrentWs() && getCurrentWs().readyState === WebSocket.OPEN && getEl("sidebar-ws-status").textContent.startsWith("Live ("), "initial ws open & status");
  assert.strictEqual(getEl("sidebar-engine-label").textContent, "Engine Active");
  const initialClientId = vm.runInContext("wsClientId", ctx);
  assert(initialClientId.startsWith("dash_"));
  assert.strictEqual(tabStorage.st_ws_client_id, initialClientId);

  // 1) Ingest session #1 -> live WS frame -> auto ACK -> ack_ok advances lastWsCursor
  const s1 = await ingestSession(siteA, keyA, "s1");
  await waitFor(() => vm.runInContext("allSessions.length", ctx) >= 1 && vm.runInContext("lastWsCursor", ctx) > 0, "live event #1 acked & cursor advanced");
  const cAfter1 = vm.runInContext("lastWsCursor", ctx);

  // 2) Dropped ACK before network interruption: event #2 renders, ACK dropped -> cursor MUST NOT advance!
  setDropAcks(true);
  const s2 = await ingestSession(siteA, keyA, "s2");
  await waitFor(() => vm.runInContext("allSessions.length", ctx) === 2, "event #2 rendered while ACK dropped");
  await new Promise((r) => setTimeout(r, 150));
  assert.strictEqual(vm.runInContext("lastWsCursor", ctx), cAfter1, "lastWsCursor must not advance without ack_ok");

  // Force WS disconnect & verify Stream Offline / Reconnecting state, then ingest #3 while offline
  setDropAcks(false);
  getCurrentWs().close();
  await waitFor(() => getEl("sidebar-engine-label").textContent === "Stream Offline" && getEl("sidebar-ws-status").textContent.startsWith("Reconnecting"), "reconnecting UI");
  const s3 = await ingestSession(siteA, keyA, "s3");

  // Wait for automatic exponential backoff reconnect (~1s) to catch up #2 AND #3
  await waitFor(() => vm.runInContext("lastWsCursor", ctx) > cAfter1 && vm.runInContext("allSessions.length", ctx) === 3, "reconnect catchup #2 and #3");
  const cAfter3 = vm.runInContext("lastWsCursor", ctx);
  assert.strictEqual(vm.runInContext("allSessions.length", ctx), 3, "must deduplicate replayed event #2");

  // 3) Inject duplicate delivery frame into live onmessage handler -> UI & KPI must not duplicate!
  const dupSid = s2.session_id;
  const dupEvRes = await fetch(`${baseUrl}/api/v1/realtime/events?site_id=${encodeURIComponent(siteA)}&limit=10`, { headers: { Cookie: cookieHeader } });
  const dupEvList = (await dupEvRes.json()).items;
  const ev2Obj = dupEvList.find((x) => x.session_id === dupSid);
  assert(ev2Obj && ev2Obj.event_id);
  getCurrentWs().onmessage({ data: JSON.stringify(ev2Obj) });
  assert.strictEqual(vm.runInContext("allSessions.length", ctx), 3);
  assert.strictEqual(vm.runInContext("allSessions.length", ctx), 3);

  // 4) Site switch (`reconnectWebSocketForSiteChange`) resets cursor cleanly & opens exactly 1 socket (no stale onclose timer!)
  const opensBeforeSwitch = getSocketOpens();
  vm.runInContext(`selectedSite = ${JSON.stringify(siteB)}; reconnectWebSocketForSiteChange();`, ctx);
  await waitFor(() => getCurrentWs() && getCurrentWs().readyState === WebSocket.OPEN && getSocketOpens() === opensBeforeSwitch + 1, "site switch ws open");
  assert.strictEqual(vm.runInContext("lastWsCursor", ctx), 0, "site switch resets lastWsCursor");
  await new Promise((r) => setTimeout(r, 1200));
  assert.strictEqual(getSocketOpens(), opensBeforeSwitch + 1, "stale onclose must not spawn duplicate socket");

  // Ingest onto siteA cleanly, then simulate tab reload sharing `tabStorage` (`st_ws_client_id`) back on siteA
  await ingestSession(siteA, keyA, "s4");
  vm.runInContext("isLoggingOut = true; if (liveWebSocket) liveWebSocket.close();", ctx);

  // Switch back / reload tab with preserved sessionStorage client_id
  const tabReload = makeSandbox(tabStorage);
  vm.runInContext(`selectedSite = ${JSON.stringify(siteA)}; wsReconnectAttempt = 0; initWebSocket();`, tabReload.ctx);
  // Server persisted last_acked_cursor = cAfter3 for (dashadmin, siteA, initialClientId), so returning tab MUST resume cleanly & receive ONLY s4!
  await waitFor(() => vm.runInContext("allSessions.length", tabReload.ctx) === 1 && vm.runInContext("lastWsCursor", tabReload.ctx) > cAfter3, "tab reload resumes from server ACK checkpoint and delivers only s4");
  const reloadSessionIds = vm.runInContext("allSessions.map(s => s.session_id)", tabReload.ctx);
  assert.strictEqual(reloadSessionIds.length, 1);
  assert.notStrictEqual(reloadSessionIds[0], s1.session_id);
  assert.notStrictEqual(reloadSessionIds[0], s2.session_id);
  assert.notStrictEqual(reloadSessionIds[0], s3.session_id);
  vm.runInContext("isLoggingOut = true; if (liveWebSocket) liveWebSocket.close();", tabReload.ctx);

  console.log("BROWSER_JS_E2E_OK");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        node_script = tmp_path / "browser_ws_e2e.js"
        node_script.write_text(node_driver, encoding="utf-8")

        node_env = os.environ.copy()
        for proxy_key in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ):
            node_env.pop(proxy_key, None)
        node_env["NO_PROXY"] = "127.0.0.1,localhost"
        node_env["E2E_BASE_URL"] = base_url
        node_env["E2E_COOKIE"] = f"st_admin_session={cookie_val}"
        node_env["E2E_SITE_A"] = site_a_id
        node_env["E2E_KEY_A"] = site_a_key
        node_env["E2E_SITE_B"] = site_b_id
        node_env["E2E_KEY_B"] = site_b_key
        node_env["E2E_PAYLOADS_FILE"] = str(payloads_file)
        node_env["E2E_DASHBOARD_JS"] = str(dashboard_js_path)

        res = subprocess.run(
            [node_bin, str(node_script)],
            env=node_env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert (
            res.returncode == 0
        ), f"Node browser E2E failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        assert "BROWSER_JS_E2E_OK" in res.stdout
    finally:
        stop_subprocess(proc)
