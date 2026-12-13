"""
Distributed Shared State Backends for SentinelTrace.

Provides multi-worker shared implementations for:
  - Sliding-window rate limiting (ingest session/IP quotas and admin login failures)
  - Logged-out admin session cookie nonce revocation
  - Layer-4 DTW replay trajectory cache
  - Runtime detection threshold configuration synchronization

Reliability & failover guarantees:
  - Rate limiting: Atomic Lua script on Redis when active; per-bucket serialized lock
    (PostgreSQL ``SELECT ... FOR UPDATE`` / SQLite immediate ``UPDATE``) on DB fallback so
    concurrent workers cannot overshoot limits; DB hits reconcile back into Redis upon recovery.
  - Security-critical login lockout & cookie revocation dual-write to both Redis and DB.
  - Replay cache: Dual-writes trajectory summaries to DB so failover never loses history,
    and automatically rehydrates a cold/restarted Redis ring from the DB.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func
from sqlalchemy.exc import OperationalError

import packages.database.db as db_module
from packages.database.models import (
    RateLimitBucket,
    RateLimitEntry,
    ReplayTrajectoryRecord,
    RevokedSessionNonce,
    RuntimeConfigEntry,
)

logger = logging.getLogger("sentineltrace.distributed")

try:
    import redis  # type: ignore
    from redis.exceptions import RedisError  # type: ignore
except ImportError:  # pragma: no cover - optional before install
    redis = None  # type: ignore

    class RedisError(Exception):  # type: ignore
        pass


_REDIS_LOCK = threading.Lock()
_CACHED_REDIS_URL: Optional[str] = None
_CACHED_REDIS_CLIENT: Optional[Any] = None
_REDIS_UNHEALTHY_UNTIL: float = 0.0
_TEST_REDIS_CLIENT: Optional[Any] = None
_REDIS_RETRY_COOLDOWN_SEC = 15.0
_RL_RECONCILE_NEEDED: bool = False
_RECONCILE_LOCK = threading.Lock()
_REDIS_ERROR_COUNT: int = 0
_REDIS_LAST_ERROR: str = ""
_REDIS_LAST_OK_TS: float = 0.0
_REDIS_NEED_REPING: bool = False

WORKER_ID = f"w_{os.getpid()}_{secrets.token_hex(4)}"
WS_PUBSUB_CHANNEL = "st:ws:events"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


_SLIDING_WINDOW_HIT_LUA = """
local key = KEYS[1]
local cutoff = tonumber(ARGV[1])
local now_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local ttl_ms = tonumber(ARGV[5])
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
  return 0
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, ttl_ms)
return 1
"""


def set_redis_client_for_tests(client: Optional[Any]) -> None:
    """Injects (or clears when None) a test Redis client for deterministic unit tests."""
    global _TEST_REDIS_CLIENT, _REDIS_UNHEALTHY_UNTIL, _RL_RECONCILE_NEEDED, _REDIS_NEED_REPING, _REDIS_LAST_ERROR
    with _REDIS_LOCK:
        _TEST_REDIS_CLIENT = client
        _REDIS_UNHEALTHY_UNTIL = 0.0
        _REDIS_NEED_REPING = False
        _REDIS_LAST_ERROR = ""
        if client is None:
            _RL_RECONCILE_NEEDED = False


def mark_redis_failover_recovery_for_tests() -> None:
    """Resets unhealthy cooldown immediately (useful for failover recovery tests)."""
    global _REDIS_UNHEALTHY_UNTIL, _REDIS_NEED_REPING
    with _REDIS_LOCK:
        _REDIS_UNHEALTHY_UNTIL = 0.0
        _REDIS_NEED_REPING = False


def is_redis_configured() -> bool:
    """Returns True when either REDIS_URL is set or an in-test Redis double is attached."""
    return bool(os.getenv("REDIS_URL", "").strip()) or (_TEST_REDIS_CLIENT is not None)


def is_test_redis_override_active() -> bool:
    """Returns True when unit/integration tests have injected an explicit Redis double."""
    return _TEST_REDIS_CLIENT is not None


def _mark_redis_unhealthy(reason: str) -> None:
    global _REDIS_UNHEALTHY_UNTIL, _RL_RECONCILE_NEEDED, _REDIS_ERROR_COUNT, _REDIS_LAST_ERROR, _REDIS_NEED_REPING
    now = time.monotonic()
    with _REDIS_LOCK:
        was_healthy = now >= _REDIS_UNHEALTHY_UNTIL
        _REDIS_UNHEALTHY_UNTIL = now + _REDIS_RETRY_COOLDOWN_SEC
        _RL_RECONCILE_NEEDED = True
        _REDIS_ERROR_COUNT += 1
        _REDIS_LAST_ERROR = reason
        _REDIS_NEED_REPING = True
    if was_healthy:
        logger.warning("redis_backend_fallback reason=%s", reason)


def active_redis_client() -> Optional[Any]:
    """
    Returns an active Redis client if injected for tests or ``REDIS_URL`` is
    configured and healthy; otherwise returns None cleanly.
    """
    global _CACHED_REDIS_URL, _CACHED_REDIS_CLIENT, _REDIS_UNHEALTHY_UNTIL, _REDIS_NEED_REPING, _REDIS_LAST_OK_TS

    with _REDIS_LOCK:
        if _TEST_REDIS_CLIENT is not None:
            if time.monotonic() < _REDIS_UNHEALTHY_UNTIL:
                return None
            return _TEST_REDIS_CLIENT

        url = os.getenv("REDIS_URL", "").strip()
        if not url or redis is None:
            return None

        if time.monotonic() < _REDIS_UNHEALTHY_UNTIL:
            return None

        if _CACHED_REDIS_CLIENT is None or _CACHED_REDIS_URL != url:
            try:
                client = redis.Redis.from_url(
                    url,
                    decode_responses=True,
                    socket_connect_timeout=1.5,
                    socket_timeout=1.5,
                )
                client.ping()
                _CACHED_REDIS_CLIENT = client
                _CACHED_REDIS_URL = url
                _REDIS_NEED_REPING = False
                _REDIS_LAST_OK_TS = time.time()
            except Exception as exc:
                _CACHED_REDIS_CLIENT = None
                _CACHED_REDIS_URL = url
                _REDIS_UNHEALTHY_UNTIL = time.monotonic() + _REDIS_RETRY_COOLDOWN_SEC
                logger.warning("redis_connect_failed err=%s", type(exc).__name__)
                return None
        elif _REDIS_NEED_REPING:
            try:
                _CACHED_REDIS_CLIENT.ping()
                _REDIS_NEED_REPING = False
                _REDIS_LAST_OK_TS = time.time()
            except Exception as exc:
                _REDIS_UNHEALTHY_UNTIL = time.monotonic() + _REDIS_RETRY_COOLDOWN_SEC
                logger.warning("redis_reping_failed err=%s", type(exc).__name__)
                return None

        return _CACHED_REDIS_CLIENT


def current_shared_backend_name() -> str:
    """Returns 'redis' when Redis is active, else 'database'."""
    return "redis" if active_redis_client() is not None else "database"


def probe_redis_health(*, force: bool = False) -> Dict[str, Any]:
    """
    Probes live Redis availability and latency without crashing callers.

    Statuses returned:
      - ``not_configured``: neither REDIS_URL nor test client is set
      - ``healthy``: configured and responding to PING
      - ``unavailable``: configured, but currently failing or inside reconnect cooldown
    """
    global _REDIS_UNHEALTHY_UNTIL, _REDIS_NEED_REPING, _REDIS_LAST_OK_TS

    if not is_redis_configured():
        return {
            "configured": False,
            "status": "not_configured",
            "latency_ms": None,
            "error_count": int(_REDIS_ERROR_COUNT),
            "last_error": None,
            "cooldown_remaining_sec": 0.0,
        }

    if force:
        with _REDIS_LOCK:
            _REDIS_UNHEALTHY_UNTIL = 0.0
            _REDIS_NEED_REPING = False

    now_mono = time.monotonic()
    with _REDIS_LOCK:
        cooldown_rem = max(0.0, _REDIS_UNHEALTHY_UNTIL - now_mono)

    if cooldown_rem > 0 and _TEST_REDIS_CLIENT is None:
        return {
            "configured": True,
            "status": "unavailable",
            "latency_ms": None,
            "error_count": int(_REDIS_ERROR_COUNT),
            "last_error": _REDIS_LAST_ERROR or "reconnect_cooldown",
            "cooldown_remaining_sec": round(cooldown_rem, 2),
        }

    client = active_redis_client()
    if client is None:
        return {
            "configured": True,
            "status": "unavailable",
            "latency_ms": None,
            "error_count": int(_REDIS_ERROR_COUNT),
            "last_error": _REDIS_LAST_ERROR or "connect_failed",
            "cooldown_remaining_sec": round(max(0.0, _REDIS_UNHEALTHY_UNTIL - time.monotonic()), 2),
        }

    t0 = time.perf_counter()
    try:
        client.ping()
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        with _REDIS_LOCK:
            _REDIS_LAST_OK_TS = time.time()
            _REDIS_NEED_REPING = False
        return {
            "configured": True,
            "status": "healthy",
            "latency_ms": latency_ms,
            "error_count": int(_REDIS_ERROR_COUNT),
            "last_error": None,
            "cooldown_remaining_sec": 0.0,
        }
    except Exception as exc:
        _mark_redis_unhealthy(f"probe:{type(exc).__name__}")
        return {
            "configured": True,
            "status": "unavailable",
            "latency_ms": None,
            "error_count": int(_REDIS_ERROR_COUNT),
            "last_error": _REDIS_LAST_ERROR or type(exc).__name__,
            "cooldown_remaining_sec": round(max(0.0, _REDIS_UNHEALTHY_UNTIL - time.monotonic()), 2),
        }


def _reconcile_db_rate_limits_to_redis(client: Any, *, window_ms: float = 3600_000.0) -> int:
    """
    Transfers recent DB fallback hits back into Redis Sorted Sets after Redis recovers
    so rate-limit budgets remain consistent across backend failovers.
    """
    global _RL_RECONCILE_NEEDED
    with _RECONCILE_LOCK:
        if not _RL_RECONCILE_NEEDED:
            return 0
        now_ms = time.time() * 1000.0
        cutoff_ms = now_ms - max(60_000.0, window_ms)
        db = db_module.SessionLocal()
        migrated = 0
        try:
            rows = (
                db.query(RateLimitEntry)
                .filter(RateLimitEntry.created_at_ms > cutoff_ms)
                .order_by(RateLimitEntry.created_at_ms.asc())
                .all()
            )
            if not rows:
                _RL_RECONCILE_NEEDED = False
                return 0
            pipe = client.pipeline(transaction=True)
            for idx, r in enumerate(rows):
                rkey = f"st:rl:{r.namespace}:{r.bucket_key}"
                member = f"reconcile:{float(r.created_at_ms):.3f}:{r.id}:{idx}"
                pipe.zadd(rkey, {member: float(r.created_at_ms)})
                pipe.pexpire(rkey, int(window_ms) + 5000)
                migrated += 1
            pipe.execute()

            migrated_ids = [r.id for r in rows]
            db.query(RateLimitEntry).filter(RateLimitEntry.id.in_(migrated_ids)).delete(
                synchronize_session=False
            )
            db.commit()
            _RL_RECONCILE_NEEDED = False
            logger.info("rate_limit_reconciled_to_redis count=%d", migrated)
            return migrated
        except Exception as exc:
            db.rollback()
            _mark_redis_unhealthy(f"reconcile_rl:{type(exc).__name__}")
            return 0
        finally:
            db.close()


class SharedSlidingWindowLimiter:
    """
    Shared sliding-window rate limiter supporting both:
      - ``hit(key) -> bool`` (for ingest chunk & tenant IP throttling)
      - ``is_limited(key, max_attempts)`` / ``record_failure(key)`` / ``clear(key)``
        (for admin login attempt rate limiting)

    Uses atomic Lua on Redis when available and strict serialized per-bucket locks
    in SQLAlchemy (PostgreSQL ``SELECT ... FOR UPDATE`` / SQLite immediate ``UPDATE``)
    for database fallback.
    """

    def __init__(
        self,
        namespace: str,
        limit: Optional[int] = None,
        window_sec: float = 60.0,
        *,
        mirror_to_db: bool = False,
    ) -> None:
        self.namespace = namespace
        self.limit = limit
        self.window_sec = float(window_sec)
        self.mirror_to_db = mirror_to_db
        self._prune_lock = threading.Lock()
        self._last_prune_ms = 0.0

    @property
    def backend_name(self) -> str:
        return current_shared_backend_name()

    def _redis_key(self, bucket_key: str) -> str:
        return f"st:rl:{self.namespace}:{bucket_key}"

    def _acquire_bucket_lock(self, db, key: str, now_ms: float) -> None:
        """
        Acquires an exclusive transaction lock for ``(self.namespace, key)`` BEFORE any
        read of ``rate_limit_entries`` occurs, preventing TOCTOU count-then-insert races.
        """
        bind = db.get_bind()
        dialect = bind.dialect.name if bind is not None else "sqlite"
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert as pg_insert

            stmt = (
                pg_insert(RateLimitBucket.__table__)
                .values(namespace=self.namespace, bucket_key=key, updated_at_ms=now_ms)
                .on_conflict_do_nothing()
            )
            db.execute(stmt)
            (
                db.query(RateLimitBucket.updated_at_ms)
                .filter(
                    RateLimitBucket.namespace == self.namespace,
                    RateLimitBucket.bucket_key == key,
                )
                .with_for_update()
                .one()
            )
        elif dialect == "sqlite":
            from sqlalchemy.dialects.sqlite import insert as sqlite_insert

            # Start transaction with a write statement so SQLite takes a RESERVED lock
            # immediately instead of upgrading from a stale DEFERRED read snapshot.
            upd = (
                db.query(RateLimitBucket)
                .filter(
                    RateLimitBucket.namespace == self.namespace,
                    RateLimitBucket.bucket_key == key,
                )
                .update({RateLimitBucket.updated_at_ms: now_ms}, synchronize_session=False)
            )
            if not upd:
                stmt = (
                    sqlite_insert(RateLimitBucket.__table__)
                    .values(namespace=self.namespace, bucket_key=key, updated_at_ms=now_ms)
                    .on_conflict_do_nothing()
                )
                db.execute(stmt)
        else:
            existing = (
                db.query(RateLimitBucket)
                .filter(
                    RateLimitBucket.namespace == self.namespace,
                    RateLimitBucket.bucket_key == key,
                )
                .first()
            )
            if not existing:
                db.add(
                    RateLimitBucket(
                        namespace=self.namespace,
                        bucket_key=key,
                        updated_at_ms=now_ms,
                    )
                )
                db.flush()

    def _run_serialized_db(self, fn):
        last_exc: Optional[Exception] = None
        for attempt in range(6):
            db = db_module.SessionLocal()
            try:
                result = fn(db)
                db.commit()
                return result
            except OperationalError as exc:
                db.rollback()
                last_exc = exc
                if "locked" not in str(exc).lower() and "deadlock" not in str(exc).lower():
                    raise
                time.sleep(0.008 * (attempt + 1))
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()
        if last_exc is not None:
            raise last_exc

    def _active_redis_reconciled(self) -> Optional[Any]:
        client = active_redis_client()
        if client is not None and _RL_RECONCILE_NEEDED:
            _reconcile_db_rate_limits_to_redis(client, window_ms=max(self.window_sec * 1000.0, 3600_000.0))
            client = active_redis_client()
        return client

    def hit(self, key: str, max_hits: Optional[int] = None) -> bool:
        """Atomically checks limit and records one hit if allowed."""
        effective_limit = self.limit if max_hits is None else max_hits
        if effective_limit is None or effective_limit <= 0:
            return True

        now_ms = time.time() * 1000.0
        window_ms = self.window_sec * 1000.0
        cutoff_ms = now_ms - window_ms
        ttl_ms = int(window_ms) + 5000

        client = self._active_redis_reconciled()
        if client is not None:
            rkey = self._redis_key(key)
            member = f"{now_ms:.3f}:{secrets.token_hex(4)}"
            try:
                allowed = client.eval(
                    _SLIDING_WINDOW_HIT_LUA,
                    1,
                    rkey,
                    str(cutoff_ms),
                    str(now_ms),
                    str(int(effective_limit)),
                    member,
                    str(ttl_ms),
                )
                ok = bool(int(allowed))
                if ok and self.mirror_to_db:
                    self._db_record_only(key, now_ms, cutoff_ms)
                return ok
            except NotImplementedError:
                try:
                    pipe = client.pipeline(transaction=True)
                    pipe.zremrangebyscore(rkey, "-inf", cutoff_ms)
                    pipe.zcard(rkey)
                    _, current_count = pipe.execute()
                    if int(current_count) >= int(effective_limit):
                        return False
                    pipe2 = client.pipeline(transaction=True)
                    pipe2.zadd(rkey, {member: now_ms})
                    pipe2.pexpire(rkey, ttl_ms)
                    pipe2.execute()
                    if self.mirror_to_db:
                        self._db_record_only(key, now_ms, cutoff_ms)
                    return True
                except Exception as exc:
                    _mark_redis_unhealthy(f"hit_pipeline:{type(exc).__name__}")
            except Exception as exc:
                _mark_redis_unhealthy(f"hit:{type(exc).__name__}")

        global _RL_RECONCILE_NEEDED
        if os.getenv("REDIS_URL", "").strip() or _TEST_REDIS_CLIENT is not None:
            _RL_RECONCILE_NEEDED = True
        return self._db_hit(key, int(effective_limit), now_ms, cutoff_ms)

    def _db_hit(self, key: str, limit: int, now_ms: float, cutoff_ms: float) -> bool:
        def _op(db) -> bool:
            self._acquire_bucket_lock(db, key, now_ms)
            db.query(RateLimitEntry).filter(
                RateLimitEntry.namespace == self.namespace,
                RateLimitEntry.bucket_key == key,
                RateLimitEntry.created_at_ms <= cutoff_ms,
            ).delete(synchronize_session=False)

            count = (
                db.query(func.count(RateLimitEntry.id))
                .filter(
                    RateLimitEntry.namespace == self.namespace,
                    RateLimitEntry.bucket_key == key,
                    RateLimitEntry.created_at_ms > cutoff_ms,
                )
                .scalar()
                or 0
            )
            if int(count) >= limit:
                return False

            db.add(
                RateLimitEntry(
                    namespace=self.namespace,
                    bucket_key=key,
                    created_at_ms=now_ms,
                )
            )
            self._maybe_prune_db(db, now_ms, cutoff_ms)
            return True

        return bool(self._run_serialized_db(_op))

    def _db_record_only(self, key: str, now_ms: float, cutoff_ms: float) -> None:
        def _op(db) -> None:
            self._acquire_bucket_lock(db, key, now_ms)
            db.query(RateLimitEntry).filter(
                RateLimitEntry.namespace == self.namespace,
                RateLimitEntry.bucket_key == key,
                RateLimitEntry.created_at_ms <= cutoff_ms,
            ).delete(synchronize_session=False)
            db.add(
                RateLimitEntry(
                    namespace=self.namespace,
                    bucket_key=key,
                    created_at_ms=now_ms,
                )
            )
            self._maybe_prune_db(db, now_ms, cutoff_ms)

        try:
            self._run_serialized_db(_op)
        except Exception:
            pass

    def is_limited(self, key: str, max_attempts: int) -> bool:
        """Checks whether ``key`` has reached ``max_attempts`` failures without adding a hit."""
        if max_attempts <= 0:
            return False
        now_ms = time.time() * 1000.0
        cutoff_ms = now_ms - (self.window_sec * 1000.0)

        client = self._active_redis_reconciled()
        if client is not None:
            rkey = self._redis_key(key)
            try:
                client.zremrangebyscore(rkey, "-inf", cutoff_ms)
                count = int(client.zcard(rkey) or 0)
                if count >= max_attempts:
                    return True
                if not self.mirror_to_db:
                    return False
            except Exception as exc:
                _mark_redis_unhealthy(f"is_limited:{type(exc).__name__}")

        def _op(db) -> bool:
            db.query(RateLimitEntry).filter(
                RateLimitEntry.namespace == self.namespace,
                RateLimitEntry.bucket_key == key,
                RateLimitEntry.created_at_ms <= cutoff_ms,
            ).delete(synchronize_session=False)
            count = (
                db.query(func.count(RateLimitEntry.id))
                .filter(
                    RateLimitEntry.namespace == self.namespace,
                    RateLimitEntry.bucket_key == key,
                    RateLimitEntry.created_at_ms > cutoff_ms,
                )
                .scalar()
                or 0
            )
            return int(count) >= max_attempts

        return bool(self._run_serialized_db(_op))

    def record_failure(self, key: str) -> None:
        """Appends one failure timestamp (dual-written when ``mirror_to_db=True``)."""
        now_ms = time.time() * 1000.0
        window_ms = self.window_sec * 1000.0
        cutoff_ms = now_ms - window_ms
        ttl_ms = int(window_ms) + 5000

        wrote_redis = False
        client = self._active_redis_reconciled()
        if client is not None:
            rkey = self._redis_key(key)
            member = f"{now_ms:.3f}:{secrets.token_hex(4)}"
            try:
                client.zremrangebyscore(rkey, "-inf", cutoff_ms)
                client.zadd(rkey, {member: now_ms})
                client.pexpire(rkey, ttl_ms)
                wrote_redis = True
            except Exception as exc:
                _mark_redis_unhealthy(f"record_failure:{type(exc).__name__}")

        if not wrote_redis and (os.getenv("REDIS_URL", "").strip() or _TEST_REDIS_CLIENT is not None):
            global _RL_RECONCILE_NEEDED
            _RL_RECONCILE_NEEDED = True

        if (not wrote_redis) or self.mirror_to_db:
            self._db_record_only(key, now_ms, cutoff_ms)

    def clear(self, key: str) -> None:
        """Clears rate-limit history for a single bucket key across all active backends."""
        client = active_redis_client()
        if client is not None:
            try:
                client.delete(self._redis_key(key))
            except Exception as exc:
                _mark_redis_unhealthy(f"clear:{type(exc).__name__}")

        def _op(db) -> None:
            db.query(RateLimitEntry).filter(
                RateLimitEntry.namespace == self.namespace,
                RateLimitEntry.bucket_key == key,
            ).delete(synchronize_session=False)
            db.query(RateLimitBucket).filter(
                RateLimitBucket.namespace == self.namespace,
                RateLimitBucket.bucket_key == key,
            ).delete(synchronize_session=False)

        self._run_serialized_db(_op)

    def reset(self) -> None:
        """Clears all buckets for this namespace (used by test fixtures)."""
        self.reset_all()

    def reset_all(self) -> None:
        client = active_redis_client()
        if client is not None:
            try:
                pattern = f"st:rl:{self.namespace}:*"
                keys = list(client.scan_iter(match=pattern))
                if keys:
                    client.delete(*keys)
            except Exception as exc:
                _mark_redis_unhealthy(f"reset_all:{type(exc).__name__}")

        db = db_module.SessionLocal()
        try:
            db.query(RateLimitEntry).filter(
                RateLimitEntry.namespace == self.namespace
            ).delete(synchronize_session=False)
            db.query(RateLimitBucket).filter(
                RateLimitBucket.namespace == self.namespace
            ).delete(synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()

    def _maybe_prune_db(self, db, now_ms: float, cutoff_ms: float) -> None:
        with self._prune_lock:
            if now_ms - self._last_prune_ms < 60_000.0:
                return
            self._last_prune_ms = now_ms
        db.query(RateLimitEntry).filter(
            RateLimitEntry.namespace == self.namespace,
            RateLimitEntry.created_at_ms <= cutoff_ms,
        ).delete(synchronize_session=False)


class SharedNonceRevocationStore:
    """Shares revoked admin cookie nonces across workers via Redis + DB durability."""

    def revoke(self, nonce: str, expires_at_ts: int) -> None:
        if not nonce:
            return
        now = int(time.time())
        ttl = max(1, int(expires_at_ts) - now)

        client = active_redis_client()
        if client is not None:
            try:
                client.setex(f"st:revoked_nonce:{nonce}", ttl, "1")
            except Exception as exc:
                _mark_redis_unhealthy(f"revoke_nonce:{type(exc).__name__}")

        db = db_module.SessionLocal()
        try:
            db.query(RevokedSessionNonce).filter(RevokedSessionNonce.expires_at_ts <= now).delete(
                synchronize_session=False
            )
            db.merge(RevokedSessionNonce(nonce=str(nonce), expires_at_ts=int(expires_at_ts)))
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()

    def is_revoked(self, nonce: Optional[str]) -> bool:
        if not nonce:
            return False
        now = int(time.time())

        client = active_redis_client()
        if client is not None:
            try:
                if client.get(f"st:revoked_nonce:{nonce}"):
                    return True
            except Exception as exc:
                _mark_redis_unhealthy(f"check_nonce:{type(exc).__name__}")

        db = db_module.SessionLocal()
        try:
            row = (
                db.query(RevokedSessionNonce.nonce)
                .filter(
                    RevokedSessionNonce.nonce == str(nonce),
                    RevokedSessionNonce.expires_at_ts > now,
                )
                .first()
            )
            return row is not None
        except Exception:
            return False
        finally:
            db.close()


class SharedReplayStore:
    """
    Shared Layer-4 trajectory replay cache with consistent dual-write durability.

    Always persists compact trajectory records to ``replay_trajectories`` in DB so
    Redis outages never drop history, mirrors writes to Redis (Hash + ZSET ring) when
    active, and automatically hydrates cold Redis rings from DB upon recovery.
    """

    def __init__(self, ttl_seconds: int = 86400) -> None:
        self.ttl_seconds = int(ttl_seconds)

    @property
    def backend_name(self) -> str:
        return current_shared_backend_name()

    def _redis_keys(self, scope: str) -> tuple[str, str, str]:
        clean = (scope or "global").strip() or "global"
        return (
            f"st:replay:items:{clean}",
            f"st:replay:order:{clean}",
            f"st:replay:warm:{clean}",
        )

    def _write_redis_ring(
        self,
        client: Any,
        scope: str,
        entries: List[Dict[str, Any]],
        max_history_size: int,
    ) -> None:
        items_key, order_key, warm_key = self._redis_keys(scope)
        pipe = client.pipeline(transaction=True)
        base_score = time.time() * 1000.0
        for idx, compact in enumerate(entries):
            score_ms = float(compact.pop("_score_ms", base_score + idx))
            pipe.hset(items_key, compact["session_id"], json.dumps(compact, separators=(",", ":")))
            pipe.zadd(order_key, {compact["session_id"]: score_ms})
        pipe.setex(warm_key, self.ttl_seconds, "1")
        pipe.expire(items_key, self.ttl_seconds)
        pipe.expire(order_key, self.ttl_seconds)
        pipe.zcard(order_key)
        res = pipe.execute()
        total = int(res[-1] or 0)
        if total > max_history_size:
            overflow = total - max_history_size
            evict_ids = list(client.zrange(order_key, 0, overflow - 1))
            if evict_ids:
                p2 = client.pipeline(transaction=True)
                p2.zrem(order_key, *evict_ids)
                p2.hdel(items_key, *evict_ids)
                p2.execute()

    def save_entry(
        self,
        scope: str,
        item: Dict[str, Any],
        max_history_size: int,
        db: Optional[Any] = None,
    ) -> None:
        clean_scope = (scope or "global").strip() or "global"
        compact = {
            "session_id": item["session_id"],
            "aspect_ratio": float(item.get("aspect_ratio", 1.0)),
            "event_count": int(item.get("event_count", 0)),
            "straightness": float(item.get("straightness", 0.0)),
            "endpoints": list(item.get("endpoints") or [0.0, 0.0, 0.0, 0.0]),
            "resampled": list(item.get("resampled") or []),
        }

        # 1. Always persist durably to the database first (reusing caller tx if open).
        owns_session = db is None
        session = db if db is not None else db_module.SessionLocal()
        try:
            existing = (
                session.query(ReplayTrajectoryRecord)
                .filter(ReplayTrajectoryRecord.session_id == compact["session_id"])
                .first()
            )
            now = _utcnow()
            if existing:
                existing.scope = clean_scope
                existing.aspect_ratio = compact["aspect_ratio"]
                existing.event_count = compact["event_count"]
                existing.straightness = compact["straightness"]
                existing.endpoints = compact["endpoints"]
                existing.resampled = compact["resampled"]
                existing.created_at = now
            else:
                session.add(
                    ReplayTrajectoryRecord(
                        session_id=compact["session_id"],
                        scope=clean_scope,
                        aspect_ratio=compact["aspect_ratio"],
                        event_count=compact["event_count"],
                        straightness=compact["straightness"],
                        endpoints=compact["endpoints"],
                        resampled=compact["resampled"],
                        created_at=now,
                    )
                )
            session.flush()

            stale_rows = (
                session.query(ReplayTrajectoryRecord.session_id)
                .filter(ReplayTrajectoryRecord.scope == clean_scope)
                .order_by(ReplayTrajectoryRecord.created_at.desc())
                .offset(max(1, int(max_history_size)))
                .all()
            )
            if stale_rows:
                stale_ids = [r[0] for r in stale_rows]
                session.query(ReplayTrajectoryRecord).filter(
                    ReplayTrajectoryRecord.session_id.in_(stale_ids)
                ).delete(synchronize_session=False)

            if owns_session:
                session.commit()
        except Exception:
            if owns_session:
                session.rollback()
            raise
        finally:
            if owns_session:
                session.close()

        # 2. Mirror into Redis ring when healthy (best-effort; DB remains authoritative backup).
        client = active_redis_client()
        if client is not None:
            try:
                self._write_redis_ring(client, clean_scope, [dict(compact)], max_history_size)
            except Exception as exc:
                _mark_redis_unhealthy(f"replay_save:{type(exc).__name__}")

    def _load_candidates_from_db(
        self,
        clean_scope: str,
        cap: int,
        db: Optional[Any] = None,
    ) -> List[Dict[str, Any]]:
        owns_session = db is None
        session = db if db is not None else db_module.SessionLocal()
        try:
            rows = (
                session.query(ReplayTrajectoryRecord)
                .filter(ReplayTrajectoryRecord.scope == clean_scope)
                .order_by(ReplayTrajectoryRecord.created_at.desc())
                .limit(cap)
                .all()
            )
            rows.reverse()
            return [
                {
                    "session_id": r.session_id,
                    "aspect_ratio": float(r.aspect_ratio or 1.0),
                    "event_count": int(r.event_count or 0),
                    "straightness": float(r.straightness or 0.0),
                    "endpoints": list(r.endpoints or [0.0, 0.0, 0.0, 0.0]),
                    "resampled": list(r.resampled or []),
                }
                for r in rows
            ]
        except Exception:
            return []
        finally:
            if owns_session:
                session.close()

    def load_candidates(
        self,
        scope: str,
        limit: int,
        db: Optional[Any] = None,
    ) -> List[Dict[str, Any]]:
        """
        Returns candidates ordered oldest -> newest.
        Automatically rehydrates cold Redis rings from DB after restarts or outages.
        """
        clean_scope = (scope or "global").strip() or "global"
        cap = max(1, int(limit))

        client = active_redis_client()
        if client is not None:
            items_key, order_key, warm_key = self._redis_keys(clean_scope)
            try:
                is_warm = bool(client.get(warm_key))
                if not is_warm:
                    db_entries = self._load_candidates_from_db(clean_scope, max(cap, 25), db=db)
                    if db_entries:
                        self._write_redis_ring(
                            client,
                            clean_scope,
                            [dict(e) for e in db_entries],
                            max(cap, 25),
                        )
                        return db_entries[-cap:]
                    client.setex(warm_key, self.ttl_seconds, "1")
                    return []

                ids = list(client.zrange(order_key, -cap, -1))
                if not ids:
                    return []
                raw_items = client.hmget(items_key, ids)
                parsed: List[Dict[str, Any]] = []
                for raw in raw_items:
                    if not raw:
                        continue
                    try:
                        parsed.append(json.loads(raw))
                    except Exception:
                        continue
                return parsed
            except Exception as exc:
                _mark_redis_unhealthy(f"replay_load:{type(exc).__name__}")

        return self._load_candidates_from_db(clean_scope, cap, db=db)

    def count(self, scope: Optional[str] = None) -> int:
        db = db_module.SessionLocal()
        try:
            q = db.query(func.count(ReplayTrajectoryRecord.session_id))
            if scope:
                q = q.filter(ReplayTrajectoryRecord.scope == scope)
            return int(q.scalar() or 0)
        except Exception:
            return 0
        finally:
            db.close()

    def clear(self, scope: Optional[str] = None) -> None:
        client = active_redis_client()
        if client is not None:
            try:
                if scope:
                    items_key, order_key, warm_key = self._redis_keys(scope)
                    client.delete(items_key, order_key, warm_key)
                else:
                    keys = list(client.scan_iter(match="st:replay:*"))
                    if keys:
                        client.delete(*keys)
            except Exception as exc:
                _mark_redis_unhealthy(f"replay_clear:{type(exc).__name__}")

        db = db_module.SessionLocal()
        try:
            q = db.query(ReplayTrajectoryRecord)
            if scope:
                q = q.filter(ReplayTrajectoryRecord.scope == scope)
            q.delete(synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()


class SharedRuntimeConfigStore:
    """Synchronizes runtime detection thresholds across API workers."""

    KEY_THRESHOLDS = "detection_thresholds"
    KEY_MODEL_ARTIFACT = "model_artifact"

    def __init__(self, cache_ttl_sec: float = 0.5) -> None:
        self._cache_ttl_sec = cache_ttl_sec
        self._lock = threading.Lock()
        self._cached_at = 0.0
        self._cached_payload: Optional[Dict[str, Any]] = None
        self._cached_model_at = 0.0
        self._cached_model_payload: Optional[Dict[str, Any]] = None

    def save_thresholds(self, payload: Dict[str, Any]) -> int:
        now = _utcnow()
        version = 1
        db = db_module.SessionLocal()
        try:
            entry = db.query(RuntimeConfigEntry).filter(RuntimeConfigEntry.key == self.KEY_THRESHOLDS).first()
            if entry:
                version = int(entry.version or 0) + 1
                entry.value = dict(payload)
                entry.version = version
                entry.updated_at = now
            else:
                entry = RuntimeConfigEntry(
                    key=self.KEY_THRESHOLDS,
                    value=dict(payload),
                    version=version,
                    updated_at=now,
                )
                db.add(entry)
            db.commit()
        finally:
            db.close()

        client = active_redis_client()
        if client is not None:
            try:
                client.set(
                    f"st:runtime_config:{self.KEY_THRESHOLDS}",
                    json.dumps({"version": version, "value": payload}, separators=(",", ":")),
                )
            except Exception as exc:
                _mark_redis_unhealthy(f"save_cfg:{type(exc).__name__}")

        with self._lock:
            self._cached_payload = dict(payload)
            self._cached_at = time.monotonic()
        return version

    def load_thresholds(self, *, force_refresh: bool = False) -> Optional[Dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            if not force_refresh and (now - self._cached_at) < self._cache_ttl_sec and self._cached_payload is not None:
                return dict(self._cached_payload)

        client = active_redis_client()
        if client is not None:
            try:
                raw = client.get(f"st:runtime_config:{self.KEY_THRESHOLDS}")
                if raw:
                    parsed = json.loads(raw)
                    val = parsed.get("value")
                    if isinstance(val, dict):
                        with self._lock:
                            self._cached_payload = dict(val)
                            self._cached_at = now
                        return dict(val)
            except Exception as exc:
                _mark_redis_unhealthy(f"load_cfg:{type(exc).__name__}")

        db = db_module.SessionLocal()
        try:
            entry = db.query(RuntimeConfigEntry).filter(RuntimeConfigEntry.key == self.KEY_THRESHOLDS).first()
            if not entry or not isinstance(entry.value, dict):
                return None
            val = dict(entry.value)
            with self._lock:
                self._cached_payload = dict(val)
                self._cached_at = now
            return val
        except Exception:
            return None
        finally:
            db.close()

    def save_model_artifact(self, payload: Dict[str, Any]) -> int:
        """Publish promoted artifact digest so sibling workers hot-reload."""
        now = _utcnow()
        version = 1
        db = db_module.SessionLocal()
        try:
            entry = db.query(RuntimeConfigEntry).filter(
                RuntimeConfigEntry.key == self.KEY_MODEL_ARTIFACT).first()
            if entry:
                version = int(entry.version or 0) + 1
                entry.value = dict(payload)
                entry.version = version
                entry.updated_at = now
            else:
                db.add(RuntimeConfigEntry(
                    key=self.KEY_MODEL_ARTIFACT, value=dict(payload),
                    version=version, updated_at=now))
            db.commit()
        finally:
            db.close()
        client = active_redis_client()
        if client is not None:
            try:
                client.set(
                    f"st:runtime_config:{self.KEY_MODEL_ARTIFACT}",
                    json.dumps({"version": version, "value": payload},
                               separators=(",", ":")))
            except Exception as exc:
                _mark_redis_unhealthy(f"save_model_cfg:{type(exc).__name__}")
        with self._lock:
            self._cached_model_payload = dict(payload)
            self._cached_model_at = time.monotonic()
        return version

    def load_model_artifact(self) -> Optional[Dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            if (now - self._cached_model_at) < self._cache_ttl_sec \
                    and self._cached_model_payload is not None:
                return dict(self._cached_model_payload)
        client = active_redis_client()
        if client is not None:
            try:
                raw = client.get(f"st:runtime_config:{self.KEY_MODEL_ARTIFACT}")
                if raw:
                    val = json.loads(raw).get("value")
                    if isinstance(val, dict):
                        with self._lock:
                            self._cached_model_payload = dict(val)
                            self._cached_model_at = now
                        return dict(val)
            except Exception as exc:
                _mark_redis_unhealthy(f"load_model_cfg:{type(exc).__name__}")
        db = db_module.SessionLocal()
        try:
            entry = db.query(RuntimeConfigEntry).filter(
                RuntimeConfigEntry.key == self.KEY_MODEL_ARTIFACT).first()
            if not entry or not isinstance(entry.value, dict):
                return None
            val = dict(entry.value)
            with self._lock:
                self._cached_model_payload = dict(val)
                self._cached_model_at = now
            return val
        except Exception:
            return None
        finally:
            db.close()

    def clear_cache(self) -> None:
        with self._lock:
            self._cached_payload = None
            self._cached_at = 0.0
            self._cached_model_payload = None
            self._cached_model_at = 0.0


shared_nonce_store = SharedNonceRevocationStore()
shared_replay_store = SharedReplayStore()
shared_runtime_config = SharedRuntimeConfigStore()
