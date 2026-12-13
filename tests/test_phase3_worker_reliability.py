"""Phase 3 worker-reliability regression tests.

Each test targets a failure mode found in the Phase 3 audit:
poison webhook deliveries blocking a batch, manual requeue racing an
in-flight delivery, stale workers overwriting newer delivery state,
orphaned spool claim files, silent WS bus-loop death, shutdown not
awaiting cancelled tasks, concurrent retrains, non-atomic model
artifact writes, and a non-positive telemetry-prune TTL.
"""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException

import apps.api.webhooks as webhooks
from apps.api.config import settings
from apps.api.security import WebhookAttemptResult
from apps.api.webhooks import (
    enqueue_webhook_delivery,
    process_due_webhook_deliveries,
    requeue_webhook_delivery,
)
from packages.database.models import WebhookDelivery
from tests.conftest import TEST_ADMIN_HEADERS


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _enqueue(db_session, *, max_attempts=5):
    row, created = enqueue_webhook_delivery(
        db_session,
        site_id=settings.DEFAULT_SITE_ID,
        session_id=None,
        webhook_url="https://hooks.example.com/ingest",
        payload={"probe": True},
        event_id=f"wh_phase3_{uuid.uuid4().hex[:12]}",
        event_type="webhook.test",
        max_attempts=max_attempts,
    )
    assert created
    db_session.commit()
    return row


def test_poison_webhook_does_not_block_batch_and_counts_attempt(db_session, monkeypatch):
    poison = _enqueue(db_session, max_attempts=2)
    good = _enqueue(db_session)
    base = _now()
    # Poison is due first; make every other pre-existing due row not due
    # during this sweep by scheduling ours in the near future and sweeping
    # with a `now` before any real retry would be scheduled.
    for row, offset in ((poison, 3600), (good, 3601)):
        r = db_session.query(WebhookDelivery).filter_by(id=row.id).first()
        r.next_attempt_at = base + timedelta(seconds=offset)
    db_session.commit()

    def fake_deliver(url, secret, payload, **kwargs):
        if kwargs.get("delivery_id") == poison.id:
            raise RuntimeError("simulated unexpected dispatcher crash")
        return WebhookAttemptResult(success=True, status_code=200, retryable=False)

    monkeypatch.setattr(webhooks, "deliver_safe_webhook", fake_deliver)
    processed = process_due_webhook_deliveries(
        now=base + timedelta(seconds=3602), recover_stale=False, batch_size=50
    )
    assert processed >= 2
    db_session.expire_all()
    poison_row = db_session.query(WebhookDelivery).filter_by(id=poison.id).first()
    good_row = db_session.query(WebhookDelivery).filter_by(id=good.id).first()
    assert good_row.status == "delivered"
    # Unexpected exception is accounted as an attempt and rescheduled,
    # not left stuck in `delivering` to poison every future sweep.
    assert poison_row.status == "retrying"
    assert poison_row.attempt_count == 1
    assert poison_row.locked_by is None
    assert poison_row.next_attempt_at is not None


def test_requeue_refuses_in_flight_delivery(db_session, client):
    row = _enqueue(db_session)
    r = db_session.query(WebhookDelivery).filter_by(id=row.id).first()
    r.status = "delivering"
    r.locked_by = "wh_worker_someone_else"
    r.locked_at = _now()
    r.attempt_count = 1
    db_session.commit()

    result = requeue_webhook_delivery(db_session, row.id)
    assert result is not None
    db_session.expire_all()
    after = db_session.query(WebhookDelivery).filter_by(id=row.id).first()
    assert after.status == "delivering"
    assert after.locked_by == "wh_worker_someone_else"
    assert after.attempt_count == 1

    resp = client.post(
        f"/api/v1/webhooks/deliveries/{row.id}/retry", headers=TEST_ADMIN_HEADERS
    )
    assert resp.status_code == 409


def test_stale_worker_cannot_overwrite_reclaimed_delivery(db_session, monkeypatch):
    row = _enqueue(db_session)
    r = db_session.query(WebhookDelivery).filter_by(id=row.id).first()
    # Another worker reclaimed and delivered it after our lock expired.
    r.status = "delivered"
    r.locked_by = None
    r.locked_at = None
    r.attempt_count = 2
    r.delivered_at = _now()
    db_session.commit()

    calls = []
    monkeypatch.setattr(
        webhooks,
        "deliver_safe_webhook",
        lambda *a, **k: calls.append(k) or WebhookAttemptResult(success=True, status_code=200),
    )
    webhooks._execute_claimed_delivery(row.id)
    assert calls == []
    db_session.expire_all()
    after = db_session.query(WebhookDelivery).filter_by(id=row.id).first()
    assert after.status == "delivered"
    assert after.attempt_count == 2


def test_orphaned_spool_claiming_file_is_recovered(tmp_path):
    from apps.api.routes.ws import ConnectionManager, sanitize_ws_event

    spool_dir = tmp_path / "spool"
    spool_dir.mkdir()
    eid = f"ev_claim_{uuid.uuid4().hex[:8]}"
    # A previous adopter renamed the dead worker's spool to a claim file
    # and then crashed before loading it.
    claim_file = spool_dir / "ws_spool_w_99999991_crashed.jsonl.claiming_99999992"
    claim_file.write_text(
        json.dumps(
            sanitize_ws_event(
                {
                    "event_id": eid,
                    "site_id": settings.DEFAULT_SITE_ID,
                    "session_id": "s_claim",
                    "type": "session_update",
                },
                worker_id="w_99999991_crashed",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    mgr = ConnectionManager(worker_id=f"w_{os.getpid()}_adopter3", spool_dir=str(spool_dir))
    adopted = mgr.recover_orphaned_spools_sync()
    assert adopted == 1
    assert [x["event_id"] for x in mgr._pending_db_spool] == [eid]
    assert not claim_file.exists()


def test_ws_bus_loop_survives_transient_flush_failure(tmp_path, monkeypatch):
    from apps.api.routes.ws import ConnectionManager

    mgr = ConnectionManager(worker_id=f"w_{os.getpid()}_busloop", spool_dir=str(tmp_path))
    mgr._pending_db_spool = deque([{"event_id": "ev_bus_1"}])
    mgr._stop_event = asyncio.Event()
    calls = {"flush": 0}

    def flaky_flush():
        calls["flush"] += 1
        if calls["flush"] == 1:
            raise RuntimeError("simulated spool flush crash")
        mgr._pending_db_spool.clear()
        mgr._stop_event.set()
        return 0

    async def noop(*args, **kwargs):
        return 0

    monkeypatch.setattr(mgr, "flush_pending_db_events_sync", flaky_flush)
    monkeypatch.setattr(mgr, "process_ack_retries_once", noop)
    monkeypatch.setattr(mgr, "poll_db_once", noop)
    monkeypatch.setattr(mgr, "broadcast_status", noop)
    monkeypatch.setattr(mgr, "revalidate_connections", noop)
    monkeypatch.delenv("REDIS_URL", raising=False)

    asyncio.run(asyncio.wait_for(mgr._run_bus_loop(), timeout=10))
    assert calls["flush"] >= 2


def test_ws_stop_awaits_cancelled_bus_task(tmp_path):
    from apps.api.routes.ws import ConnectionManager

    mgr = ConnectionManager(worker_id=f"w_{os.getpid()}_stop", spool_dir=str(tmp_path))
    state = {"cleaned": False}

    async def stubborn():
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            await asyncio.sleep(0.05)
            state["cleaned"] = True
            raise

    async def run():
        mgr._stop_event = asyncio.Event()
        mgr._bus_task = asyncio.create_task(stubborn())
        await mgr.stop()

    asyncio.run(run())
    assert state["cleaned"] is True
    assert mgr._bus_task is None


def test_concurrent_retrain_is_rejected_with_409():
    import apps.api.routes.model as model_route

    lock = model_route._retrain_lock
    assert lock.acquire(blocking=False)
    try:
        with pytest.raises(HTTPException) as excinfo:
            model_route.trigger_model_retrain(
                request=None, payload=None, admin=None, db=None, engine=None
            )
        assert excinfo.value.status_code == 409
    finally:
        lock.release()


def test_model_artifact_save_is_atomic_on_failure(tmp_path, monkeypatch):
    import joblib

    from scripts.train_model import _save_artifact

    target = tmp_path / "model.joblib"
    target.write_bytes(b"previous-good-artifact")

    def exploding_dump(artifact, path):
        with open(path, "wb") as fh:
            fh.write(b"torn-partial-write")
        raise RuntimeError("simulated crash mid-dump")

    monkeypatch.setattr(joblib, "dump", exploding_dump)
    with pytest.raises(RuntimeError):
        _save_artifact({"classifier": object()}, target)
    assert target.read_bytes() == b"previous-good-artifact"
    assert list(tmp_path.glob("*.tmp*")) == []


def test_prune_rejects_nonpositive_ttl(monkeypatch):
    import scripts.prune_telemetry as prune

    def forbidden_init():
        raise AssertionError("init_db must not run for an invalid TTL")

    monkeypatch.setattr(prune, "init_db", forbidden_init)
    with pytest.raises(ValueError):
        prune.prune_expired_telemetry(ttl_days=0)
    with pytest.raises(ValueError):
        prune.prune_expired_telemetry(ttl_days=-3)
