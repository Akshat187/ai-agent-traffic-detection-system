"""
Regression & Integration Tests for PR #2: Distributed Reliability & Webhook Delivery.

Covers:
  1. Multi-worker shared sliding-window rate limiting (DB backend & Redis backend + graceful fallback)
  2. Shared admin cookie nonce revocation and runtime detection config synchronization
  3. Multi-worker shared Layer-4 DTW replay detection & tenant isolation (DB & Redis backends)
  4. Durable webhook outbox persistence before delivery, exponential backoff retries,
     max-attempt failure tracking, and stale-lock recovery across restarts
  5. Event-ID idempotency / duplicate delivery prevention
  6. Admin webhook delivery history, manual retry, test webhook endpoint, and URL secret redaction
"""

from __future__ import annotations

import json
import socket
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest

from apps.api.distributed import (
    SharedNonceRevocationStore,
    SharedReplayStore,
    SharedSlidingWindowLimiter,
    set_redis_client_for_tests,
    shared_replay_store,
    shared_runtime_config,
)
from apps.api.security import WebhookValidationError
from apps.api.webhooks import (
    compute_webhook_backoff_seconds,
    enqueue_webhook_delivery,
    process_due_webhook_deliveries,
)
from packages.core.features import extract_all_features
from packages.database.models import WebhookDelivery
from packages.detection.engine import DecisionEngine
from packages.detection.replay import ReplayDetector
from packages.generators.seed_data import generate_synthetic_session
from tests.conftest import TEST_ADMIN_HEADERS


class _MiniFakeRedis:
    """In-memory subset of Redis commands (SortedSet + Hash + List + String + PubSub + Lua eval) for unit tests."""

    def __init__(self, fail_commands: bool = False):
        self.fail_commands = fail_commands
        self.kv: dict[str, str] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.lists: dict[str, list[str]] = {}
        self.channels: dict[str, list[list[dict]]] = {}

    def _check(self):
        if self.fail_commands:
            raise ConnectionError("Simulated Redis outage")

    def ping(self):
        self._check()
        return True

    def get(self, key: str):
        self._check()
        return self.kv.get(key)

    def set(self, key: str, value: str):
        self._check()
        self.kv[key] = str(value)
        return True

    def setex(self, key: str, ttl: int, value: str):
        self._check()
        self.kv[key] = str(value)
        return True

    def delete(self, *keys: str):
        self._check()
        deleted = 0
        for k in keys:
            deleted += int(k in self.kv or k in self.zsets or k in self.hashes or k in self.lists)
            self.kv.pop(k, None)
            self.zsets.pop(k, None)
            self.hashes.pop(k, None)
            self.lists.pop(k, None)
        return deleted

    def scan_iter(self, match: str = "*"):
        self._check()
        prefix = match.rstrip("*")
        all_keys = set(self.kv) | set(self.zsets) | set(self.hashes) | set(self.lists)
        return [k for k in all_keys if k.startswith(prefix)]

    def zremrangebyscore(self, key: str, min_s: str | float, max_s: str | float):
        self._check()
        z = self.zsets.setdefault(key, {})
        hi = float(max_s)
        lo = float("-inf") if str(min_s) == "-inf" else float(min_s)
        to_del = [m for m, s in z.items() if lo <= s <= hi]
        for m in to_del:
            del z[m]
        return len(to_del)

    def zcard(self, key: str):
        self._check()
        return len(self.zsets.get(key, {}))

    def zadd(self, key: str, mapping: dict[str, float]):
        self._check()
        z = self.zsets.setdefault(key, {})
        for m, s in mapping.items():
            z[str(m)] = float(s)
        return len(mapping)

    def zrange(self, key: str, start: int, end: int):
        self._check()
        ordered = [m for m, _ in sorted(self.zsets.get(key, {}).items(), key=lambda kv: (kv[1], kv[0]))]
        if not ordered:
            return []
        length = len(ordered)
        if start < 0:
            start = max(0, length + start)
        if end < 0:
            end = length + end
        if end < start or start >= length:
            return []
        return ordered[start : end + 1]

    def zrem(self, key: str, *members: str):
        self._check()
        z = self.zsets.get(key, {})
        cnt = 0
        for m in members:
            if m in z:
                del z[m]
                cnt += 1
        return cnt

    def pexpire(self, key: str, ttl_ms: int):
        self._check()
        return True

    def expire(self, key: str, ttl_s: int):
        self._check()
        return True

    def hset(self, key: str, field: str | None = None, value: str | None = None, mapping: dict | None = None):
        self._check()
        h = self.hashes.setdefault(key, {})
        added = 0
        if mapping:
            for fk, fv in mapping.items():
                if str(fk) not in h:
                    added += 1
                h[str(fk)] = str(fv)
        if field is not None:
            if str(field) not in h:
                added += 1
            h[str(field)] = str(value)
        return added

    def hgetall(self, key: str):
        self._check()
        return dict(self.hashes.get(key, {}))

    def hincrbyfloat(self, key: str, field: str, amount: float = 1.0):
        self._check()
        h = self.hashes.setdefault(key, {})
        cur = float(h.get(str(field), 0.0)) + float(amount)
        h[str(field)] = str(cur)
        return cur

    def hmget(self, key: str, fields: list[str]):
        self._check()
        h = self.hashes.get(key, {})
        return [h.get(str(f)) for f in fields]

    def hdel(self, key: str, *fields: str):
        self._check()
        h = self.hashes.get(key, {})
        cnt = 0
        for f in fields:
            if str(f) in h:
                del h[str(f)]
                cnt += 1
        return cnt

    def lpush(self, key: str, *values: str):
        self._check()
        lst = self.lists.setdefault(key, [])
        for v in values:
            lst.insert(0, str(v))
        return len(lst)

    def ltrim(self, key: str, start: int, end: int):
        self._check()
        lst = self.lists.get(key, [])
        if end < 0:
            end = len(lst) + end
        self.lists[key] = lst[max(0, start) : end + 1]
        return True

    def lrange(self, key: str, start: int, end: int):
        self._check()
        lst = self.lists.get(key, [])
        if not lst:
            return []
        if end < 0:
            end = len(lst) + end
        return list(lst[max(0, start) : end + 1])

    def publish(self, channel: str, message: str):
        self._check()
        subs = self.channels.get(channel, [])
        for q in subs:
            q.append({"type": "message", "channel": channel, "data": str(message)})
        return len(subs)

    def pubsub(self):
        fake = self

        class _PubSub:
            def __init__(self):
                self._queues: list[list[dict]] = []
                self._channels: list[str] = []

            def subscribe(self, *channels: str):
                fake._check()
                for ch in channels:
                    q: list[dict] = []
                    fake.channels.setdefault(ch, []).append(q)
                    self._queues.append(q)
                    self._channels.append(ch)

            def get_message(self, ignore_subscribe_messages: bool = True, timeout: float = 0.0):
                fake._check()
                for q in self._queues:
                    if q:
                        return q.pop(0)
                return None

            def close(self):
                for ch, q in zip(self._channels, self._queues):
                    subs = fake.channels.get(ch, [])
                    if q in subs:
                        subs.remove(q)

        return _PubSub()

    def eval(self, _script: str, _numkeys: int, key: str, cutoff: str, now_ms: str, limit: str, member: str, _ttl: str):
        self._check()
        self.zremrangebyscore(key, "-inf", float(cutoff))
        if self.zcard(key) >= int(limit):
            return 0
        self.zadd(key, {member: float(now_ms)})
        return 1

    def pipeline(self, transaction: bool = True):
        fake = self

        class _Pipe:
            def __init__(self):
                self._ops = []

            def __getattr__(self, name):
                fn = getattr(fake, name)
                def _queued(*args, **kwargs):
                    self._ops.append((fn, args, kwargs))
                    return self
                return _queued

            def execute(self):
                return [fn(*a, **kw) for fn, a, kw in self._ops]

        return _Pipe()


def test_shared_rate_limiting_across_workers_database_and_redis():
    """Multiple worker instances share ingest & login failure rate-limit quotas across DB and Redis."""
    set_redis_client_for_tests(None)
    ns = f"test_mw_{uuid.uuid4().hex[:8]}"
    worker_a = SharedSlidingWindowLimiter(namespace=ns, limit=3, window_sec=60.0)
    worker_b = SharedSlidingWindowLimiter(namespace=ns, limit=3, window_sec=60.0)

    assert worker_a.backend_name == "database"
    assert worker_a.hit("tenant:1.2.3.4") is True
    assert worker_b.hit("tenant:1.2.3.4") is True
    assert worker_a.hit("tenant:1.2.3.4") is True
    assert worker_b.hit("tenant:1.2.3.4") is False  # quota exhausted across workers
    assert worker_a.hit("tenant:5.6.7.8") is True   # distinct key isolated

    # Login failure limiter across workers
    login_a = SharedSlidingWindowLimiter(namespace=f"login_{ns}", window_sec=300.0)
    login_b = SharedSlidingWindowLimiter(namespace=f"login_{ns}", window_sec=300.0)
    login_a.record_failure("9.9.9.9")
    login_b.record_failure("9.9.9.9")
    assert login_a.is_limited("9.9.9.9", max_attempts=2) is True
    login_b.clear("9.9.9.9")
    assert login_a.is_limited("9.9.9.9", max_attempts=2) is False
    worker_a.reset_all()

    # Redis backend across two worker limiters + graceful fallback if Redis disconnects
    fake_redis = _MiniFakeRedis()
    set_redis_client_for_tests(fake_redis)
    try:
        r_ns = f"test_redis_{uuid.uuid4().hex[:8]}"
        r_a = SharedSlidingWindowLimiter(namespace=r_ns, limit=2, window_sec=60.0)
        r_b = SharedSlidingWindowLimiter(namespace=r_ns, limit=2, window_sec=60.0)
        assert r_a.backend_name == "redis"
        assert r_a.hit("k1") is True
        assert r_b.hit("k1") is True
        assert r_b.hit("k1") is False

        # Simulate Redis outage -> transparently falls back to shared DB without crashing
        fake_redis.fail_commands = True
        assert r_a.hit("k_fallback") is True
        assert r_b.hit("k_fallback") is True
        assert r_a.hit("k_fallback") is False
        r_a.reset_all()
    finally:
        set_redis_client_for_tests(None)


def test_shared_nonce_revocation_and_runtime_config_across_workers(client):
    """Revoked cookie nonces and /api/v1/model/config updates synchronize across workers."""
    import time

    store_worker_1 = SharedNonceRevocationStore()
    store_worker_2 = SharedNonceRevocationStore()
    nonce = f"nonce_{uuid.uuid4().hex[:10]}"
    assert store_worker_2.is_revoked(nonce) is False
    store_worker_1.revoke(nonce, int(time.time()) + 600)
    assert store_worker_2.is_revoked(nonce) is True

    # Runtime threshold config persisted for sibling workers
    orig_cfg = client.get("/api/v1/model/config", headers=TEST_ADMIN_HEADERS).json()
    try:
        resp = client.post(
            "/api/v1/model/config",
            json={"replay_similarity_threshold": 0.91},
            headers=TEST_ADMIN_HEADERS,
        )
        assert resp.status_code == 200
        assert resp.json()["replay_similarity_threshold"] == pytest.approx(0.91)

        from apps.api.dependencies import sync_detection_engine_config

        sibling_engine = DecisionEngine()
        assert sibling_engine.replay.similarity_threshold != pytest.approx(0.91)
        sync_detection_engine_config(sibling_engine)
        assert sibling_engine.replay.similarity_threshold == pytest.approx(0.91)
    finally:
        client.post(
            "/api/v1/model/config",
            json={
                "straightness_threshold": orig_cfg["straightness_threshold"],
                "replay_similarity_threshold": orig_cfg["replay_similarity_threshold"],
                "key_cv_threshold": orig_cfg["key_cv_threshold"],
            },
            headers=TEST_ADMIN_HEADERS,
        )
        shared_runtime_config.clear_cache()


def test_shared_replay_detection_across_workers_db_and_redis():
    """Worker 1 registers trajectory; independent Worker 2 catches cloned replay via DB and Redis."""
    human = generate_synthetic_session(label="HUMAN", task="shopping", index=401, seed=99)
    clone = dict(human)
    clone["session_id"] = f"clone_{uuid.uuid4().hex[:10]}"
    feats = extract_all_features(human)
    scope = f"site_{uuid.uuid4().hex[:8]}"

    # Database backend across separate DecisionEngine instances
    set_redis_client_for_tests(None)
    try:
        store_1 = SharedReplayStore()
        store_2 = SharedReplayStore()
        e1 = DecisionEngine()
        e1.replay = ReplayDetector(store=store_1)
        e2 = DecisionEngine()
        e2.replay = ReplayDetector(store=store_2)

        assert e1.replay.backend_name == "database"
        v1 = e1.evaluate_session(
            human["session_id"], "shopping", human, feats, register_replay=True, replay_scope=scope
        )
        assert v1["l4_is_replay"] is False

        v2 = e2.evaluate_session(
            clone["session_id"], "shopping", clone, feats, register_replay=False, replay_scope=scope
        )
        assert v2["l4_is_replay"] is True
        assert v2["l4_matched_session_id"] == human["session_id"]

        # Tenant isolation check: different site_id scope does not match
        v_other = e2.evaluate_session(
            f"other_{uuid.uuid4().hex[:8]}",
            "shopping",
            clone,
            feats,
            register_replay=False,
            replay_scope=f"other_{scope}",
        )
        assert v_other["l4_is_replay"] is False
    finally:
        shared_replay_store.clear(scope)

    # Redis backend across separate DecisionEngine instances
    fake_redis = _MiniFakeRedis()
    set_redis_client_for_tests(fake_redis)
    r_scope = f"site_r_{uuid.uuid4().hex[:8]}"
    try:
        e1 = DecisionEngine()
        e1.replay = ReplayDetector(store=SharedReplayStore())
        e2 = DecisionEngine()
        e2.replay = ReplayDetector(store=SharedReplayStore())
        assert e1.replay.backend_name == "redis"

        e1.evaluate_session(
            human["session_id"], "shopping", human, feats, register_replay=True, replay_scope=r_scope
        )
        v2 = e2.evaluate_session(
            clone["session_id"], "shopping", clone, feats, register_replay=False, replay_scope=r_scope
        )
        assert v2["l4_is_replay"] is True
    finally:
        set_redis_client_for_tests(None)


def test_webhook_durable_queue_retries_backoff_and_history(client, db_session, monkeypatch):
    """
    Webhooks persist before delivery, retry with exponential backoff on failure,
    include event_id headers, transition to 'failed' after max attempts, and support
    history listing, manual retry, test pings, and secret query redaction.
    """
    monkeypatch.setattr(
        "apps.api.security.socket.getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    outcomes = [
        SimpleNamespace(status_code=503, text="upstream overloaded"),
        httpx.ConnectTimeout("timed out connecting"),
        SimpleNamespace(status_code=200, text='{"ok":true}'),
    ]
    recorded_posts = []
    orig_post = httpx.Client.post

    def fake_post(self, url, **kwargs):
        if "93.184.216.34" not in str(url):
            return orig_post(self, url, **kwargs)
        recorded_posts.append({"url": str(url), "headers": dict(kwargs.get("headers") or {}), "content": kwargs.get("content")})
        nxt = outcomes.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    monkeypatch.setattr(httpx.Client, "post", fake_post)

    # 1. Register a site with secret token in webhook query string and low threshold
    reg = client.post(
        "/api/v1/sites",
        json={
            "name": "Webhook Queue Test Site",
            "allowed_origins": "https://hooks-site.example.com",
            "risk_threshold": 30,
            "enforcement_mode": "monitor",
            "webhook_url": "https://hooks.example.com/ingest?token=super_secret_token",
        },
        headers=TEST_ADMIN_HEADERS,
    )
    assert reg.status_code == 201
    site_id = reg.json()["site_id"]

    # 2. Ingest a high-risk bot session -> attempt #1 fails with 503 -> scheduled for retry
    bot = generate_synthetic_session(label="TRADITIONAL_AUTOMATION", task="shopping", index=888111, seed=77)
    bot["site_id"] = site_id
    ing = client.post(
        "/api/v1/sessions",
        json=bot,
        headers={"Origin": "https://hooks-site.example.com"},
    )
    assert ing.status_code == 200
    assert len(recorded_posts) == 1
    assert "X-SentinelTrace-Event-Id" in recorded_posts[0]["headers"]
    event_id = recorded_posts[0]["headers"]["X-SentinelTrace-Event-Id"]
    body_json = json.loads(recorded_posts[0]["content"].decode("utf-8"))
    assert body_json["event_id"] == event_id

    row = db_session.query(WebhookDelivery).filter(WebhookDelivery.event_id == event_id).first()
    assert row is not None
    assert row.status == "retrying"
    assert row.attempt_count == 1
    assert row.last_http_status == 503
    assert row.next_attempt_at is not None

    # 3. Attempting dispatch BEFORE backoff expires does nothing
    assert process_due_webhook_deliveries(now=row.last_attempt_at + timedelta(seconds=1), recover_stale=False) == 0
    assert len(recorded_posts) == 1

    # 4. Attempt #2 after backoff fails with ConnectTimeout -> exponential backoff increases
    t2 = row.next_attempt_at + timedelta(seconds=1)
    assert process_due_webhook_deliveries(now=t2, recover_stale=False) == 1
    assert len(recorded_posts) == 2
    assert recorded_posts[1]["headers"]["X-SentinelTrace-Event-Id"] == event_id
    assert recorded_posts[1]["headers"]["X-SentinelTrace-Attempt"] == "2"

    db_session.expire_all()
    row = db_session.query(WebhookDelivery).filter(WebhookDelivery.event_id == event_id).first()
    assert row.status == "retrying"
    assert row.attempt_count == 2
    assert "ConnectTimeout" in (row.last_error or "")
    expected_backoff_2 = compute_webhook_backoff_seconds(2)
    assert (row.next_attempt_at - row.last_attempt_at).total_seconds() == pytest.approx(expected_backoff_2, abs=1.0)

    # 5. Attempt #3 succeeds with HTTP 200 -> transitions to delivered
    t3 = row.next_attempt_at + timedelta(seconds=1)
    assert process_due_webhook_deliveries(now=t3, recover_stale=False) == 1
    assert len(recorded_posts) == 3

    db_session.expire_all()
    row = db_session.query(WebhookDelivery).filter(WebhookDelivery.event_id == event_id).first()
    assert row.status == "delivered"
    assert row.attempt_count == 3
    assert row.last_http_status == 200
    assert row.delivered_at is not None
    assert row.last_error is None

    # 6. Admin history endpoint redacts query secrets and requires admin auth
    assert client.get("/api/v1/webhooks/deliveries").status_code == 401
    hist = client.get(f"/api/v1/webhooks/deliveries?site_id={site_id}", headers=TEST_ADMIN_HEADERS)
    assert hist.status_code == 200
    data = hist.json()
    assert data["counts"]["delivered"] >= 1
    item = next(d for d in data["deliveries"] if d["event_id"] == event_id)
    assert "super_secret_token" not in item["target_url"]
    assert "<redacted>" in item["target_url"]

    # 7. Exhaust max_attempts -> transitions to 'failed', then admin retry succeeds
    outcomes.extend([
        SimpleNamespace(status_code=502, text="bad gateway"),
        SimpleNamespace(status_code=502, text="bad gateway"),
        SimpleNamespace(status_code=200, text="recovered"),
    ])
    d_fail, _ = enqueue_webhook_delivery(
        db_session,
        site_id=site_id,
        session_id=None,
        webhook_url="https://hooks.example.com/ingest",
        payload={"probe": True},
        event_id=f"wh_exhaust_{uuid.uuid4().hex[:10]}",
        event_type="webhook.test",
        max_attempts=2,
    )
    db_session.commit()
    base_now = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(seconds=1)
    assert process_due_webhook_deliveries(now=base_now, recover_stale=False) == 1
    assert process_due_webhook_deliveries(now=base_now + timedelta(seconds=60), recover_stale=False) == 1
    db_session.expire_all()
    failed_row = db_session.query(WebhookDelivery).filter(WebhookDelivery.id == d_fail.id).first()
    assert failed_row.status == "failed"
    assert failed_row.attempt_count == 2
    assert failed_row.last_http_status == 502

    # Admin manual retry endpoint + test-webhook endpoint
    retry_resp = client.post(
        f"/api/v1/webhooks/deliveries/{failed_row.id}/retry",
        headers=TEST_ADMIN_HEADERS,
    )
    assert retry_resp.status_code == 200
    assert retry_resp.json()["status"] == "delivered"

    outcomes.append(SimpleNamespace(status_code=200, text="ok"))
    test_resp = client.post(f"/api/v1/sites/{site_id}/webhook/test", headers=TEST_ADMIN_HEADERS)
    assert test_resp.status_code == 200
    assert test_resp.json()["event_type"] == "webhook.test"
    assert test_resp.json()["status"] == "delivered"


def test_webhook_restart_recovery_and_event_id_deduplication(client, db_session, monkeypatch):
    """Queued/stale deliveries recover after restart and duplicate event_ids never double-deliver."""
    monkeypatch.setattr(
        "apps.api.security.socket.getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    delivered_events = []
    orig_post = httpx.Client.post

    def fake_post(self, url, **kwargs):
        if "93.184.216.34" not in str(url):
            return orig_post(self, url, **kwargs)
        hdrs = dict(kwargs.get("headers") or {})
        delivered_events.append(hdrs.get("X-SentinelTrace-Event-Id"))
        return SimpleNamespace(status_code=200, text="ok")

    monkeypatch.setattr(httpx.Client, "post", fake_post)

    reg = client.post(
        "/api/v1/sites",
        json={
            "name": "Restart & Dedup Site",
            "allowed_origins": "https://dedup.example.com",
            "risk_threshold": 30,
            "enforcement_mode": "monitor",
            "webhook_url": "https://hooks.example.com/dedup",
        },
        headers=TEST_ADMIN_HEADERS,
    )
    site_id = reg.json()["site_id"]

    # 1. Duplicate event_id inserts once cleanly
    shared_eid = f"wh_dup_{uuid.uuid4().hex[:10]}"
    row1, created1 = enqueue_webhook_delivery(
        db_session,
        site_id=site_id,
        session_id=None,
        webhook_url="https://hooks.example.com/dedup",
        payload={"msg": 1},
        event_id=shared_eid,
        event_type="webhook.test",
    )
    row2, created2 = enqueue_webhook_delivery(
        db_session,
        site_id=site_id,
        session_id=None,
        webhook_url="https://hooks.example.com/dedup",
        payload={"msg": 1},
        event_id=shared_eid,
        event_type="webhook.test",
    )
    # Future-date both rows so the app's background webhook dispatcher
    # (real clock) cannot deliver one before the explicit call below and
    # leave processed == 1; the explicit call uses a matching future `now`.
    dispatch_base = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=10)
    row1.next_attempt_at = dispatch_base
    db_session.commit()
    assert created1 is True
    assert created2 is False
    assert row1.id == row2.id

    # 2. Simulate an API restart mid-delivery (stale locked row from 5 minutes ago)
    stale_eid = f"wh_stale_{uuid.uuid4().hex[:10]}"
    stale_row, _ = enqueue_webhook_delivery(
        db_session,
        site_id=site_id,
        session_id=None,
        webhook_url="https://hooks.example.com/dedup",
        payload={"msg": "recovered"},
        event_id=stale_eid,
        event_type="webhook.test",
    )
    stale_row.status = "delivering"
    stale_row.locked_by = "crashed_worker"
    stale_row.locked_at = dispatch_base - timedelta(minutes=5)
    stale_row.next_attempt_at = dispatch_base
    db_session.commit()

    processed = process_due_webhook_deliveries(
        now=dispatch_base + timedelta(seconds=61), recover_stale=True
    )
    assert processed >= 2
    assert shared_eid in delivered_events
    assert stale_eid in delivered_events
    assert delivered_events.count(shared_eid) == 1

    # 3. Re-sending duplicate ingest chunk seq=1 must not send a second webhook
    bot = generate_synthetic_session(label="TRADITIONAL_AUTOMATION", task="shopping", index=555222, seed=91)
    bot["site_id"] = site_id
    bot["seq"] = 1
    r1 = client.post("/api/v1/sessions", json=bot, headers={"Origin": "https://dedup.example.com"})
    r2 = client.post("/api/v1/sessions", json=bot, headers={"Origin": "https://dedup.example.com"})
    assert r1.status_code == 200
    assert r2.status_code == 200 and r2.json()["duplicate"] is True

    rows = db_session.query(WebhookDelivery).filter(WebhookDelivery.session_id == bot["session_id"]).all()
    assert len(rows) == 1
    assert delivered_events.count(rows[0].event_id) == 1

    # Verify /readyz exposes distributed backend & webhook queue status cleanly when authenticated
    readyz = client.get("/readyz", headers=TEST_ADMIN_HEADERS)
    assert readyz.status_code == 200
    rdata = readyz.json()
    assert rdata["rate_limit_backend"] in ("redis", "database")
    assert rdata["replay_backend"] in ("redis", "database", "memory")
    assert "webhook_queue" in rdata
