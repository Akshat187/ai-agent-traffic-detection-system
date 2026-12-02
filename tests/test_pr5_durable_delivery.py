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
import logging
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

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
from apps.api.routes.ws import ConnectionManager, persist_realtime_event_in_session
from packages.database.models import (
    RealtimeConsumerCursor,
    RealtimeEventAck,
    RealtimeEventRecord,
    UserRecord,
    WorkerHeartbeatRecord,
)
from packages.generators.seed_data import generate_synthetic_session
from tests.conftest import TEST_ADMIN_HEADERS, TEST_ADMIN_PASSWORD, TEST_ADMIN_USERNAME
from tests.test_distributed_reliability_pr2 import _MiniFakeRedis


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
        assert r.expires_at is not None
        assert isinstance(r.payload, dict)
        assert r.payload.get("cursor") == int(r.id)
    assert rows[0].id < rows[1].id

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

            assert ws2.session_events() == []  # Subscriber missed Pub/Sub messages

            # Worker 2 periodic DB cursor sweep recovers all 5 missed events even while Redis is healthy
            set_redis_client_for_tests(sub_drop_redis)
            delivered = await w2.poll_db_once()
            assert delivered == 5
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
            await asyncio.sleep(0.15)
            live_eid = f"ev_restored_{secrets.token_hex(4)}"
            await w1.broadcast(
                _make_event_payload(
                    event_id=live_eid,
                    site_id=site_id,
                    session_id="sess_restored",
                    is_alert=False,
                )
            )
            deadline = time.monotonic() + 2.0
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
                .order_by(RealtimeEventRecord.id.asc())
                .all()
            )
            cursors.extend(int(r.id) for r in rows)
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


def test_database_failure_spool_and_recovery(monkeypatch, db_session):
    """Simulates transient DB outage during broadcasts: events spool in memory and flush idempotently on recovery."""
    site_id = f"site_dbfail_{secrets.token_hex(4)}"
    mgr = ConnectionManager(worker_id="w_dbfail")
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

        assert len(mgr._pending_db_spool) == 6
        assert mgr.get_status_snapshot()["spooled_events"] == 6

        flushed = mgr.flush_pending_db_events_sync()
        assert flushed == 6
        assert len(mgr._pending_db_spool) == 0

        # New client reconnecting via DB catches up on every recovered spooled event
        reconnect_ws = _FakeWebSocket()
        await mgr.connect(reconnect_ws, site_id=site_id, since_ts=time.time() - 60.0)
        reconn_ids = {ev["event_id"] for ev in reconnect_ws.session_events()}
        assert set(spooled_ids).issubset(reconn_ids)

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
    consumer_key = f"{analyst_uid}:tab_alpha"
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
        f"since_id={p_a['cursor'] - 1}"
        if p_a["cursor"] > 1
        else f"since_ts={time.time() - 60.0}"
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
        json={"client_id": "bad_tab", "event_ids": [ev_b], "cursor": p_b["cursor"]},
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
            deadline = time.monotonic() + 12.0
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

    # End-to-end live ASGI WebSocket catch-up & ACK handshake using `since_id` + `client_id`
    page1 = super_client.get(
        f"/api/v1/realtime/events?site_id={sid}&cursor=0&limit=10"
    ).json()
    anchor_cursor = int(
        page1["items"][-1]["cursor"]
    )  # Skip first 10 -> 240 events must stream across pages
    with super_client.websocket_connect(
        f"/ws/sessions?site_id={sid}&since_id={anchor_cursor}&client_id=e2e_load_tab&page_size=60"
    ) as ws:
        status_frame = ws.receive_json()
        assert status_frame["type"] == "ws_status"
        received: List[Dict[str, Any]] = []
        for _ in range(burst_count - 10):
            frame = ws.receive_json()
            assert frame["type"] == "session_event"
            received.append(frame)

        assert len(received) == burst_count - 10
        assert len({r["event_id"] for r in received}) == burst_count - 10

        # Acknowledge the final batch via WS ACK frame and verify server ack_ok response
        last_ev = received[-1]
        ws.send_json(
            {
                "type": "ack",
                "event_id": last_ev["event_id"],
                "cursor": last_ev["cursor"],
            }
        )
        ack_ok = ws.receive_json()
        assert ack_ok["type"] == "ack_ok"
        assert last_ev["event_id"] in ack_ok["acked"]
        assert ack_ok["cursor"] == last_ev["cursor"]


def test_live_postgres_and_redis_pr5_durable_delivery():
    """
    Runs against real PostgreSQL 16 + Redis 7 when TEST_POSTGRES_URL & TEST_REDIS_URL are set:
    validates cross-worker Pub/Sub fan-out, >50 event cursor catch-up, and ACK checkpointing.
    """
    pg_url = os.getenv("TEST_POSTGRES_URL", "").strip()
    redis_url = os.getenv("TEST_REDIS_URL", "").strip()
    if not pg_url or not redis_url:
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
    site_id = f"site_pg_pr5_{secrets.token_hex(4)}"
    consumer_key = f"pg_user:{secrets.token_hex(4)}:tab1"
    try:
        db_module.engine = pg_engine
        db_module.SessionLocal = PGSessionLocal
        db_module.init_db()
        os.environ["REDIS_URL"] = redis_url
        set_redis_client_for_tests(None)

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
                deadline = time.monotonic() + 3.0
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

                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and len(ws2.session_events()) < 65:
                    await asyncio.sleep(0.05)
                got_live = ws2.session_events()
                assert [g["event_id"] for g in got_live] == eids

                # ACK first 15 events then reconnect a new socket resuming from cursor #15 (>50 catchup!)
                ack_res = await w2.handle_client_ack(
                    ws2,
                    {
                        "type": "ack",
                        "event_ids": [g["event_id"] for g in got_live[:15]],
                        "cursor": got_live[14]["cursor"],
                    },
                )
                assert len(ack_res["acked"]) == 15

                ws_resume = _FakeWebSocket()
                await w2.connect(
                    ws_resume,
                    site_id=site_id,
                    consumer_key=consumer_key,
                    client_id="tab1",
                    page_size=20,
                )
                assert [g["event_id"] for g in ws_resume.session_events()] == eids[15:]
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
