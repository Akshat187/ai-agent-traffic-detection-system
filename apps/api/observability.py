"""
Observability, Structured JSON Logging, Shared Multi-Worker Metrics, and Health Checks.

Features:
  - Structured JSON logs with session_id / site_id correlation IDs.
  - Thread-safe per-worker metric buffering with atomic DB + Redis aggregation so
    metrics survive worker restarts and agree across horizontal API workers.
  - DB + Redis probe helpers distinguishing Healthy, Degraded, Unavailable, and Not Configured.
  - Shared worker heartbeat registry for multi-worker availability reporting.
"""

from __future__ import annotations

import contextvars
import json
import logging
import math
import os
import socket
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple

from sqlalchemy import func, text
from sqlalchemy.exc import OperationalError

import packages.database.db as db_module
from apps.api.config import settings
from apps.api.distributed import (
    WORKER_ID,
    _mark_redis_unhealthy,
    active_redis_client,
    current_shared_backend_name,
    probe_redis_health,
)
from packages.database.models import (
    MetricAggregateRecord,
    RealtimeConsumerCursor,
    RealtimeEventAck,
    RealtimeEventDelivery,
    RealtimeEventRecord,
    WebhookDelivery,
    WorkerHeartbeatRecord,
)

obs_logger = logging.getLogger("sentineltrace.observability")

# Correlation IDs for structured JSON logging
correlation_session_id: contextvars.ContextVar[str] = contextvars.ContextVar(
    "session_id", default="-"
)
correlation_site_id: contextvars.ContextVar[str] = contextvars.ContextVar(
    "site_id", default="-"
)

_METRICS_REDIS_HASH = "st:metrics:agg"
_METRICS_REDIS_WARM = "st:metrics:warm"
_METRICS_REDIS_LAT_LIST = "st:metrics:lat_ms"
_WORKERS_REDIS_HASH = "st:workers:heartbeats"
_WORKER_STALE_SECONDS = 45.0


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _compute_percentile(samples: List[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    if len(ordered) == 1:
        return round(float(ordered[0]), 2)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return round(float(ordered[lo]), 2)
    frac = rank - lo
    val = ordered[lo] * (1.0 - frac) + ordered[hi] * frac
    return round(float(val), 2)


class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON with session_id and site_id correlation IDs."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)
            ),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "session_id": getattr(record, "session_id", correlation_session_id.get()),
            "site_id": getattr(record, "site_id", correlation_site_id.get()),
            "worker_id": WORKER_ID,
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, separators=(",", ":"))


def configure_structured_logging(level: int = logging.INFO) -> None:
    """Configures root logger with StructuredJsonFormatter if not already configured."""
    root = logging.getLogger("sentineltrace")
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(StructuredJsonFormatter())
        root.addHandler(handler)
        root.setLevel(level)
        root.propagate = False


class MetricsRegistry:
    """
    Thread-safe metrics registry backed by both fast in-process counters and
    shared Redis/database persistence across multiple API workers and restarts.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self.http_requests: Dict[Tuple[str, str], int] = defaultdict(int)
        self.http_errors: Dict[Tuple[str, str], int] = defaultdict(int)
        self.classifications: Dict[str, int] = defaultdict(int)
        self.layer_latency_sum_ms: Dict[str, float] = defaultdict(float)
        self.layer_latency_count: Dict[str, int] = defaultdict(int)

        self._http_lat_samples: Deque[float] = deque(maxlen=512)
        self._pending_lat_samples: List[float] = []
        self._pending: Dict[str, float] = defaultdict(float)
        self._local_ws_connections: int = 0
        self._ws_pending_acks: int = 0
        self._last_flush_mono: float = 0.0
        self._last_flush_failed: bool = False
        self._started_at: datetime = _utcnow()

    def _add_delta_locked(self, key: str, amount: float = 1.0) -> None:
        self._pending[key] = self._pending.get(key, 0.0) + float(amount)

    def record_http(
        self, method: str, status_code: int, duration_ms: Optional[float] = None
    ) -> None:
        m = (method or "GET").upper()
        sc = str(int(status_code))
        with self._lock:
            self.http_requests[(m, sc)] += 1
            self._add_delta_locked(f"http_req|{m}|{sc}", 1.0)
            if int(status_code) >= 400:
                self.http_errors[(m, sc)] += 1
                self._add_delta_locked(f"http_err|{m}|{sc}", 1.0)
            if duration_ms is not None and duration_ms >= 0.0:
                val = float(duration_ms)
                self._http_lat_samples.append(val)
                if len(self._pending_lat_samples) < 256:
                    self._pending_lat_samples.append(val)
                self._add_delta_locked("http_lat_ms_sum", val)
                self._add_delta_locked("http_lat_ms_count", 1.0)

    def record_classification(
        self, label: str, duration_ms: Optional[float] = None
    ) -> None:
        lbl = label or "UNCERTAIN"
        with self._lock:
            self.classifications[lbl] += 1
            self._add_delta_locked(f"class|{lbl}", 1.0)
            if duration_ms is not None and duration_ms >= 0.0:
                self._add_delta_locked("det_lat_ms_sum", float(duration_ms))
                self._add_delta_locked("det_lat_ms_count", 1.0)

    def record_detection_latency(self, duration_ms: float) -> None:
        if duration_ms < 0.0:
            return
        with self._lock:
            self._add_delta_locked("det_lat_ms_sum", float(duration_ms))
            self._add_delta_locked("det_lat_ms_count", 1.0)

    def record_layer_latency(self, layer: str, duration_ms: float) -> None:
        with self._lock:
            self.layer_latency_sum_ms[layer] += duration_ms
            self.layer_latency_count[layer] += 1
            self._add_delta_locked(f"layer_ms_sum|{layer}", float(duration_ms))
            self._add_delta_locked(f"layer_ms_count|{layer}", 1.0)

    def record_webhook_delivery(
        self,
        status: str,
        *,
        duration_ms: float = 0.0,
        retried: bool = False,
    ) -> None:
        st = (status or "unknown").lower()
        with self._lock:
            self._add_delta_locked(f"wh_status|{st}", 1.0)
            if retried:
                self._add_delta_locked("wh_retries_total", 1.0)
            if st == "failed":
                self._add_delta_locked("wh_failures_total", 1.0)
            if duration_ms >= 0.0:
                self._add_delta_locked("wh_lat_ms_sum", float(duration_ms))
                self._add_delta_locked("wh_lat_ms_count", 1.0)

    def record_ws_event(
        self,
        *,
        published: int = 0,
        delivered: int = 0,
        deduped: int = 0,
        errors: int = 0,
        persisted: int = 0,
        persist_errors: int = 0,
        retries: int = 0,
        acks: int = 0,
        duplicate_acks: int = 0,
        catchup_sent: int = 0,
        spooled: int = 0,
        spool_dropped: int = 0,
        delivery_lag_ms: Optional[float] = None,
    ) -> None:
        with self._lock:
            if published:
                self._add_delta_locked("ws_pub_total", float(published))
            if delivered:
                self._add_delta_locked("ws_deliv_total", float(delivered))
            if deduped:
                self._add_delta_locked("ws_dedup_total", float(deduped))
            if errors:
                self._add_delta_locked("ws_err_total", float(errors))
            if persisted:
                self._add_delta_locked("ws_persisted_total", float(persisted))
            if persist_errors:
                self._add_delta_locked("ws_persist_err_total", float(persist_errors))
            if retries:
                self._add_delta_locked("ws_retry_total", float(retries))
            if acks:
                self._add_delta_locked("ws_ack_total", float(acks))
            if duplicate_acks:
                self._add_delta_locked("ws_ack_dup_total", float(duplicate_acks))
            if catchup_sent:
                self._add_delta_locked("ws_catchup_total", float(catchup_sent))
            if spooled:
                self._add_delta_locked("ws_spool_total", float(spooled))
            if spool_dropped:
                self._add_delta_locked("ws_spool_drop_total", float(spool_dropped))
            if delivery_lag_ms is not None and delivery_lag_ms >= 0.0:
                self._add_delta_locked("ws_lag_ms_sum", float(delivery_lag_ms))
                self._add_delta_locked("ws_lag_ms_count", 1.0)

    def set_ws_connections(self, count: int) -> None:
        with self._lock:
            self._local_ws_connections = max(0, int(count))

    def set_ws_pending_acks(self, count: int) -> None:
        with self._lock:
            self._ws_pending_acks = max(0, int(count))

    def record_worker_loop_error(self) -> None:
        with self._lock:
            self._add_delta_locked("worker_loop_err_total", 1.0)

    def record_redis_error(self) -> None:
        with self._lock:
            self._add_delta_locked("redis_err_total", 1.0)

    def _upsert_db_deltas(self, batch: Dict[str, float]) -> bool:
        """Atomically applies positive counter deltas into ``metric_aggregates``."""
        if not batch:
            return True
        now = _utcnow()
        items = [(k, float(v)) for k, v in batch.items() if abs(float(v)) > 0.0]
        if not items:
            return True

        for attempt in range(4):
            db = None
            try:
                db = db_module.SessionLocal()
                bind = db.get_bind()
                dialect = bind.dialect.name if bind is not None else "sqlite"
                rows_payload = [
                    {"metric_key": k, "value": v, "updated_at": now} for k, v in items
                ]
                if dialect == "postgresql":
                    from sqlalchemy.dialects.postgresql import insert as pg_insert

                    stmt = pg_insert(MetricAggregateRecord.__table__).values(
                        rows_payload
                    )
                    stmt = stmt.on_conflict_do_update(
                        index_elements=["metric_key"],
                        set_={
                            "value": MetricAggregateRecord.__table__.c.value
                            + stmt.excluded.value,
                            "updated_at": now,
                        },
                    )
                    db.execute(stmt)
                elif dialect == "sqlite":
                    from sqlalchemy.dialects.sqlite import insert as sqlite_insert

                    stmt = sqlite_insert(MetricAggregateRecord.__table__).values(
                        rows_payload
                    )
                    stmt = stmt.on_conflict_do_update(
                        index_elements=["metric_key"],
                        set_={
                            "value": MetricAggregateRecord.__table__.c.value
                            + stmt.excluded.value,
                            "updated_at": now,
                        },
                    )
                    db.execute(stmt)
                else:
                    for k, v in items:
                        existing = (
                            db.query(MetricAggregateRecord)
                            .filter(MetricAggregateRecord.metric_key == k)
                            .first()
                        )
                        if existing:
                            existing.value = float(existing.value or 0.0) + v
                            existing.updated_at = now
                        else:
                            db.add(
                                MetricAggregateRecord(
                                    metric_key=k, value=v, updated_at=now
                                )
                            )
                db.commit()
                return True
            except OperationalError as exc:
                if db is not None:
                    db.rollback()
                msg = str(exc).lower()
                if ("locked" in msg or "deadlock" in msg) and attempt < 3:
                    time.sleep(0.01 * (attempt + 1))
                    continue
                obs_logger.warning(
                    "metrics_db_upsert_failed err=%s", type(exc).__name__
                )
                return False
            except Exception as exc:
                if db is not None:
                    db.rollback()
                obs_logger.warning("metrics_db_upsert_error err=%s", type(exc).__name__)
                return False
            finally:
                if db is not None:
                    db.close()
        return False

    def _load_db_counters(self) -> Dict[str, float]:
        db = db_module.SessionLocal()
        try:
            rows = db.query(MetricAggregateRecord).all()
            return {r.metric_key: float(r.value or 0.0) for r in rows}
        except Exception as exc:
            obs_logger.warning("metrics_db_load_failed err=%s", type(exc).__name__)
            return {}
        finally:
            db.close()

    def _sync_redis_metrics(
        self, batch: Dict[str, float], lat_samples: List[float]
    ) -> None:
        client = active_redis_client()
        if client is None:
            return
        try:
            if not client.get(_METRICS_REDIS_WARM):
                db_totals = self._load_db_counters()
                pipe = client.pipeline(transaction=True)
                if db_totals:
                    pipe.hset(
                        _METRICS_REDIS_HASH,
                        mapping={k: str(v) for k, v in db_totals.items()},
                    )
                pipe.setex(_METRICS_REDIS_WARM, 86400, "1")
                pipe.execute()
            elif batch:
                pipe = client.pipeline(transaction=True)
                for k, v in batch.items():
                    if abs(float(v)) > 0.0:
                        pipe.hincrbyfloat(_METRICS_REDIS_HASH, k, float(v))
                pipe.setex(_METRICS_REDIS_WARM, 86400, "1")
                pipe.execute()

            if lat_samples:
                p2 = client.pipeline(transaction=True)
                p2.lpush(_METRICS_REDIS_LAT_LIST, *[f"{x:.3f}" for x in lat_samples])
                p2.ltrim(_METRICS_REDIS_LAT_LIST, 0, 511)
                p2.expire(_METRICS_REDIS_LAT_LIST, 3600)
                p2.execute()
        except Exception as exc:
            _mark_redis_unhealthy(f"metrics_sync:{type(exc).__name__}")
            with self._lock:
                self._add_delta_locked("redis_err_total", 1.0)

    def flush(self) -> int:
        """Flushes pending worker deltas into shared DB and Redis storage."""
        with self._flush_lock:
            with self._lock:
                if not self._pending and not self._pending_lat_samples:
                    self._last_flush_failed = False
                    return 0
                batch = dict(self._pending)
                self._pending.clear()
                lat_batch = list(self._pending_lat_samples)
                self._pending_lat_samples.clear()
                self._last_flush_mono = time.monotonic()

            db_ok = self._upsert_db_deltas(batch)
            if not db_ok and batch:
                # Re-credit pending deltas so transient DB locks never lose metrics.
                with self._lock:
                    for k, v in batch.items():
                        self._pending[k] = self._pending.get(k, 0.0) + float(v)
                    for x in lat_batch[:64]:
                        if len(self._pending_lat_samples) < 256:
                            self._pending_lat_samples.append(x)
                self._last_flush_failed = True
                return 0

            self._last_flush_failed = False
            self._sync_redis_metrics(batch, lat_batch)
            return len(batch)

    def flush_if_due(self, min_interval: float = 0.25) -> int:
        now_mono = time.monotonic()
        if (now_mono - self._last_flush_mono) < max(0.0, float(min_interval)):
            return 0
        return self.flush()

    def read_aggregated_counters(self, *, flush_local: bool = True) -> Dict[str, float]:
        """Returns cluster-wide aggregated counters across all live & restarted workers."""
        if flush_local:
            self.flush()

        client = active_redis_client()
        if client is not None:
            try:
                if not client.get(_METRICS_REDIS_WARM):
                    self._sync_redis_metrics({}, [])
                raw_map = client.hgetall(_METRICS_REDIS_HASH) or {}
                if raw_map:
                    return {str(k): float(v) for k, v in raw_map.items()}
            except Exception as exc:
                _mark_redis_unhealthy(f"metrics_read:{type(exc).__name__}")

        db_totals = self._load_db_counters()
        if db_totals:
            return db_totals

        # Final graceful fallback to local in-memory counters
        local: Dict[str, float] = {}
        with self._lock:
            for (m, sc), c in self.http_requests.items():
                local[f"http_req|{m}|{sc}"] = float(c)
            for (m, sc), c in self.http_errors.items():
                local[f"http_err|{m}|{sc}"] = float(c)
            for lbl, c in self.classifications.items():
                local[f"class|{lbl}"] = float(c)
            for layer, s in self.layer_latency_sum_ms.items():
                local[f"layer_ms_sum|{layer}"] = float(s)
            for layer, c in self.layer_latency_count.items():
                local[f"layer_ms_count|{layer}"] = float(c)
        return local

    def get_http_latency_quantiles(self) -> Tuple[float, float]:
        """Returns (p50_ms, p95_ms) across cluster Redis samples or local process ring."""
        client = active_redis_client()
        if client is not None:
            try:
                raw_list = client.lrange(_METRICS_REDIS_LAT_LIST, 0, 511) or []
                vals = [float(x) for x in raw_list if x is not None]
                if vals:
                    return _compute_percentile(vals, 50.0), _compute_percentile(
                        vals, 95.0
                    )
            except Exception:
                pass
        with self._lock:
            local_samples = list(self._http_lat_samples)
        return _compute_percentile(local_samples, 50.0), _compute_percentile(
            local_samples, 95.0
        )

    def reset_shared(self) -> None:
        """Clears local and shared metric counters (intended strictly for test isolation)."""
        with self._flush_lock:
            with self._lock:
                self.http_requests.clear()
                self.http_errors.clear()
                self.classifications.clear()
                self.layer_latency_sum_ms.clear()
                self.layer_latency_count.clear()
                self._http_lat_samples.clear()
                self._pending_lat_samples.clear()
                self._pending.clear()
                self._local_ws_connections = 0

            client = active_redis_client()
            if client is not None:
                try:
                    client.delete(
                        _METRICS_REDIS_HASH,
                        _METRICS_REDIS_WARM,
                        _METRICS_REDIS_LAT_LIST,
                    )
                except Exception:
                    pass

            db = db_module.SessionLocal()
            try:
                db.query(MetricAggregateRecord).delete(synchronize_session=False)
                db.commit()
            except Exception:
                db.rollback()
            finally:
                db.close()

    def heartbeat_worker(
        self,
        *,
        status: str = "healthy",
        redis_status: Optional[str] = None,
        ws_connections: Optional[int] = None,
    ) -> None:
        """Publishes worker liveness and WS connection count to DB and Redis."""
        now = _utcnow()
        now_ts = time.time()
        ws_cnt = int(
            ws_connections if ws_connections is not None else self._local_ws_connections
        )
        r_status = redis_status or probe_redis_health()["status"]
        host = socket.gethostname()[:120]

        payload = {
            "worker_id": WORKER_ID,
            "pid": os.getpid(),
            "hostname": host,
            "status": status,
            "redis_status": r_status,
            "ws_connections": ws_cnt,
            "started_at": self._started_at.isoformat(),
            "last_heartbeat_ts": now_ts,
        }

        client = active_redis_client()
        if client is not None:
            try:
                client.hset(
                    _WORKERS_REDIS_HASH,
                    WORKER_ID,
                    json.dumps(payload, separators=(",", ":")),
                )
                client.expire(_WORKERS_REDIS_HASH, 120)
            except Exception as exc:
                obs_logger.warning(
                    "worker_heartbeat_redis_failed err=%s", type(exc).__name__
                )

        db = db_module.SessionLocal()
        try:
            row = (
                db.query(WorkerHeartbeatRecord)
                .filter(WorkerHeartbeatRecord.worker_id == WORKER_ID)
                .first()
            )
            if row:
                row.pid = os.getpid()
                row.hostname = host
                row.status = status
                row.redis_status = r_status
                row.ws_connections = ws_cnt
                row.last_heartbeat_at = now
            else:
                db.add(
                    WorkerHeartbeatRecord(
                        worker_id=WORKER_ID,
                        pid=os.getpid(),
                        hostname=host,
                        status=status,
                        redis_status=r_status,
                        ws_connections=ws_cnt,
                        started_at=self._started_at,
                        last_heartbeat_at=now,
                    )
                )
            cutoff = now - timedelta(seconds=_WORKER_STALE_SECONDS * 2.0)
            db.query(WorkerHeartbeatRecord).filter(
                WorkerHeartbeatRecord.last_heartbeat_at < cutoff
            ).delete(synchronize_session=False)
            db.commit()
        except Exception as exc:
            db.rollback()
            obs_logger.warning("worker_heartbeat_db_failed err=%s", type(exc).__name__)
        finally:
            db.close()

    def mark_worker_stopped(self) -> None:
        self.flush()
        client = active_redis_client()
        if client is not None:
            try:
                client.hdel(_WORKERS_REDIS_HASH, WORKER_ID)
            except Exception:
                pass
        db = db_module.SessionLocal()
        try:
            row = (
                db.query(WorkerHeartbeatRecord)
                .filter(WorkerHeartbeatRecord.worker_id == WORKER_ID)
                .first()
            )
            if row:
                row.status = "stopped"
                row.ws_connections = 0
                row.last_heartbeat_at = _utcnow()
                db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()

    def list_active_workers(self) -> List[Dict[str, Any]]:
        """Returns workers with a heartbeat inside the active window."""
        now_dt = _utcnow()
        cutoff_dt = now_dt - timedelta(seconds=_WORKER_STALE_SECONDS)
        now_ts = time.time()

        client = active_redis_client()
        if client is not None:
            try:
                raw_workers = client.hgetall(_WORKERS_REDIS_HASH) or {}
                active: List[Dict[str, Any]] = []
                for wid, raw in raw_workers.items():
                    try:
                        item = json.loads(raw)
                        if (
                            item.get("status") != "stopped"
                            and (now_ts - float(item.get("last_heartbeat_ts", 0.0)))
                            <= _WORKER_STALE_SECONDS
                        ):
                            active.append(item)
                    except Exception:
                        continue
                if active:
                    return sorted(active, key=lambda w: str(w.get("worker_id", "")))
            except Exception:
                pass

        db = db_module.SessionLocal()
        try:
            rows = (
                db.query(WorkerHeartbeatRecord)
                .filter(
                    WorkerHeartbeatRecord.status != "stopped",
                    WorkerHeartbeatRecord.last_heartbeat_at >= cutoff_dt,
                )
                .order_by(WorkerHeartbeatRecord.worker_id.asc())
                .all()
            )
            return [
                {
                    "worker_id": r.worker_id,
                    "pid": int(r.pid),
                    "hostname": r.hostname,
                    "status": r.status,
                    "redis_status": r.redis_status,
                    "ws_connections": int(r.ws_connections or 0),
                    "started_at": r.started_at.isoformat() if r.started_at else None,
                    "last_heartbeat_at": (
                        r.last_heartbeat_at.isoformat() if r.last_heartbeat_at else None
                    ),
                }
                for r in rows
            ]
        except Exception:
            return []
        finally:
            db.close()

    def build_operational_snapshot(
        self,
        *,
        db: Optional[Any] = None,
        ws_status: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Builds full cross-worker operational telemetry & component health summary."""
        counters = self.read_aggregated_counters(flush_local=True)
        p50_ms, p95_ms = self.get_http_latency_quantiles()

        # Database probe + webhook queue counts
        db_t0 = time.perf_counter()
        db_connected = False
        db_backend = "Unknown"
        schema_version = "unknown"
        wh_queue = {
            "pending": 0,
            "retrying": 0,
            "delivering": 0,
            "delivered": 0,
            "failed": 0,
        }
        owns_db = db is None
        session = db if db is not None else db_module.SessionLocal()
        try:
            session.execute(text("SELECT 1"))
            db_connected = True
            dialect = (
                session.get_bind().dialect.name
                if session.get_bind() is not None
                else "unknown"
            )
            db_backend = (
                "PostgreSQL"
                if "postgres" in dialect
                else ("SQLite" if "sqlite" in dialect else dialect.title())
            )
            schema_version = db_module.get_schema_revision(session.get_bind())
            rows = (
                session.query(WebhookDelivery.status, func.count(WebhookDelivery.id))
                .group_by(WebhookDelivery.status)
                .all()
            )
            for st, cnt in rows:
                if st in wh_queue:
                    wh_queue[st] = int(cnt or 0)
        except Exception:
            db_connected = False
        finally:
            if owns_db:
                session.close()
        db_latency_ms = (
            round((time.perf_counter() - db_t0) * 1000.0, 2) if db_connected else None
        )

        redis_probe = probe_redis_health()

        if ws_status is None:
            try:
                from apps.api.routes.ws import ws_manager

                ws_status = ws_manager.get_status_snapshot()
            except Exception:
                ws_status = {
                    "backend": current_shared_backend_name(),
                    "pubsub_status": "unknown",
                    "active_connections": self._local_ws_connections,
                }

        workers = self.list_active_workers()
        workers_count = max(1 if db_connected else 0, len(workers))
        cluster_ws_connections = (
            sum(int(w.get("ws_connections", 0)) for w in workers)
            if workers
            else int(ws_status.get("active_connections", 0))
        )

        # Parse flat counters cleanly into domain maps
        http_total = 0
        http_errors = 0
        http_by_key: Dict[Tuple[str, str], int] = {}
        err_by_key: Dict[Tuple[str, str], int] = {}
        verdicts: Dict[str, int] = {}
        layer_sum: Dict[str, float] = {}
        layer_count: Dict[str, int] = {}
        wh_delivered = 0
        wh_failed = 0
        wh_retrying = 0

        for k, val in counters.items():
            if k.startswith("http_req|"):
                _, m, sc = k.split("|", 2)
                c = int(round(val))
                http_by_key[(m, sc)] = c
                http_total += c
            elif k.startswith("http_err|"):
                _, m, sc = k.split("|", 2)
                c = int(round(val))
                err_by_key[(m, sc)] = c
                http_errors += c
            elif k.startswith("class|"):
                _, lbl = k.split("|", 1)
                verdicts[lbl] = int(round(val))
            elif k.startswith("layer_ms_sum|"):
                _, layer = k.split("|", 1)
                layer_sum[layer] = float(val)
            elif k.startswith("layer_ms_count|"):
                _, layer = k.split("|", 1)
                layer_count[layer] = int(round(val))
            elif k == "wh_status|delivered":
                wh_delivered = int(round(val))
            elif k == "wh_status|failed":
                wh_failed = int(round(val))
            elif k == "wh_status|retrying":
                wh_retrying = int(round(val))

        http_lat_sum = float(counters.get("http_lat_ms_sum", 0.0))
        http_lat_cnt = int(round(counters.get("http_lat_ms_count", 0.0)))
        http_avg_ms = round(http_lat_sum / http_lat_cnt, 2) if http_lat_cnt > 0 else 0.0

        det_sum = float(counters.get("det_lat_ms_sum", 0.0))
        det_cnt = int(round(counters.get("det_lat_ms_count", 0.0)))
        det_avg_ms = round(det_sum / det_cnt, 2) if det_cnt > 0 else 0.0

        layer_avg_ms = {
            layer: round(layer_sum[layer] / layer_count[layer], 2)
            for layer in sorted(layer_sum)
            if layer_count.get(layer, 0) > 0
        }

        wh_lat_sum = float(counters.get("wh_lat_ms_sum", 0.0))
        wh_lat_cnt = int(round(counters.get("wh_lat_ms_count", 0.0)))
        wh_avg_ms = round(wh_lat_sum / wh_lat_cnt, 2) if wh_lat_cnt > 0 else 0.0

        wh_retries_total = int(round(counters.get("wh_retries_total", 0.0)))
        wh_failures_total = int(round(counters.get("wh_failures_total", 0.0)))

        # Realtime & system condition classification: healthy | degraded | unavailable
        if not db_connected:
            realtime_state = (
                "unavailable" if redis_probe["status"] != "healthy" else "degraded"
            )
            overall_condition = "unavailable"
        elif redis_probe["configured"] and redis_probe["status"] != "healthy":
            realtime_state = "degraded"
            overall_condition = "degraded"
        else:
            realtime_state = "healthy"
            overall_condition = "healthy"

        if not db_connected:
            db_component_status = "unavailable"
        else:
            db_component_status = "healthy"

        wh_component_status = (
            "degraded"
            if (wh_queue["failed"] > 0 and wh_queue["delivered"] == 0)
            else "healthy"
        )

        ws_lag_sum = float(counters.get("ws_lag_ms_sum", 0.0))
        ws_lag_cnt = int(round(counters.get("ws_lag_ms_count", 0.0)))
        ws_avg_lag_ms = round(ws_lag_sum / ws_lag_cnt, 2) if ws_lag_cnt > 0 else 0.0

        return {
            "condition": overall_condition,
            "worker_id": WORKER_ID,
            "workers_active": workers_count,
            "workers": workers,
            "components": {
                "database": {
                    "status": db_component_status,
                    "backend": db_backend,
                    "latency_ms": db_latency_ms,
                    "schema_version": schema_version,
                },
                "redis": redis_probe,
                "realtime": {
                    "status": realtime_state,
                    "backend": ws_status.get("backend", current_shared_backend_name()),
                    "pubsub_status": ws_status.get("pubsub_status", "disabled"),
                    "local_connections": int(
                        ws_status.get("active_connections", self._local_ws_connections)
                    ),
                    "cluster_connections": cluster_ws_connections,
                    "events_published": int(round(counters.get("ws_pub_total", 0.0))),
                    "events_persisted": int(
                        round(counters.get("ws_persisted_total", 0.0))
                    ),
                    "persist_errors": int(
                        round(counters.get("ws_persist_err_total", 0.0))
                    ),
                    "events_delivered": int(round(counters.get("ws_deliv_total", 0.0))),
                    "events_deduped": int(round(counters.get("ws_dedup_total", 0.0))),
                    "events_retried": int(round(counters.get("ws_retry_total", 0.0))),
                    "events_acked": int(round(counters.get("ws_ack_total", 0.0))),
                    "duplicate_acks": int(round(counters.get("ws_ack_dup_total", 0.0))),
                    "catchup_sent": int(round(counters.get("ws_catchup_total", 0.0))),
                    "spooled_events": int(round(counters.get("ws_spool_total", 0.0))),
                    "spool_dropped": int(
                        round(counters.get("ws_spool_drop_total", 0.0))
                    ),
                    "spooled_queue_depth": int(ws_status.get("spooled_events", 0)),
                    "pending_acks": int(
                        ws_status.get("pending_acks", self._ws_pending_acks)
                    ),
                    "avg_delivery_lag_ms": ws_avg_lag_ms,
                    "broadcast_errors": int(round(counters.get("ws_err_total", 0.0))),
                    "worker_loop_errors": int(
                        round(counters.get("worker_loop_err_total", 0.0))
                    ),
                },
                "webhooks": {
                    "status": wh_component_status,
                    "queue": wh_queue,
                    "deliveries_succeeded": wh_delivered,
                    "deliveries_failed": wh_failed,
                    "deliveries_retrying": wh_retrying,
                    "retries_total": wh_retries_total,
                    "failures_total": wh_failures_total,
                    "avg_latency_ms": wh_avg_ms,
                },
            },
            "http": {
                "requests_total": http_total,
                "errors_total": http_errors,
                "error_rate_pct": (
                    round((http_errors / http_total) * 100.0, 2)
                    if http_total > 0
                    else 0.0
                ),
                "avg_latency_ms": http_avg_ms,
                "p50_latency_ms": p50_ms,
                "p95_latency_ms": p95_ms,
                "by_status": http_by_key,
                "errors_by_status": err_by_key,
                "latency_sum_ms": http_lat_sum,
                "latency_count": http_lat_cnt,
            },
            "detection": {
                "classifications": verdicts,
                "total_classified": sum(verdicts.values()),
                "avg_latency_ms": det_avg_ms,
                "latency_sum_ms": det_sum,
                "latency_count": det_cnt,
                "layer_latency_sum_ms": layer_sum,
                "layer_latency_count": layer_count,
                "layer_avg_ms": layer_avg_ms,
            },
            "raw_counters": counters,
        }

    def render_prometheus(self) -> str:
        snap = self.build_operational_snapshot()
        http_info = snap["http"]
        det_info = snap["detection"]
        comps = snap["components"]
        wh_info = comps["webhooks"]
        rt_info = comps["realtime"]
        redis_info = comps["redis"]
        db_info = comps["database"]
        raw = snap["raw_counters"]

        lines = [
            "# HELP sentineltrace_http_requests_total Total HTTP requests processed across workers",
            "# TYPE sentineltrace_http_requests_total counter",
        ]
        for (method, status), count in sorted(http_info["by_status"].items()):
            lines.append(
                f'sentineltrace_http_requests_total{{method="{method}",status="{status}"}} {count}'
            )

        lines.extend(
            [
                "# HELP sentineltrace_http_errors_total Total HTTP 4xx/5xx error responses across workers",
                "# TYPE sentineltrace_http_errors_total counter",
            ]
        )
        for (method, status), count in sorted(http_info["errors_by_status"].items()):
            lines.append(
                f'sentineltrace_http_errors_total{{method="{method}",status="{status}"}} {count}'
            )

        lines.extend(
            [
                "# HELP sentineltrace_http_request_duration_ms_sum Cumulative HTTP request duration in ms",
                "# TYPE sentineltrace_http_request_duration_ms_sum counter",
                f'sentineltrace_http_request_duration_ms_sum {http_info["latency_sum_ms"]:.4f}',
                "# HELP sentineltrace_http_request_duration_ms_count Total timed HTTP requests",
                "# TYPE sentineltrace_http_request_duration_ms_count counter",
                f'sentineltrace_http_request_duration_ms_count {http_info["latency_count"]}',
                "# HELP sentineltrace_http_request_duration_p50_ms Median HTTP latency in ms",
                "# TYPE sentineltrace_http_request_duration_p50_ms gauge",
                f'sentineltrace_http_request_duration_p50_ms {http_info["p50_latency_ms"]:.2f}',
                "# HELP sentineltrace_http_request_duration_p95_ms 95th percentile HTTP latency in ms",
                "# TYPE sentineltrace_http_request_duration_p95_ms gauge",
                f'sentineltrace_http_request_duration_p95_ms {http_info["p95_latency_ms"]:.2f}',
                "# HELP sentineltrace_classifications_total Total actor classifications by verdict",
                "# TYPE sentineltrace_classifications_total counter",
            ]
        )
        for label, count in sorted(det_info["classifications"].items()):
            lines.append(
                f'sentineltrace_classifications_total{{verdict="{label}"}} {count}'
            )

        lines.extend(
            [
                "# HELP sentineltrace_detection_duration_ms_sum Cumulative detection pipeline latency in ms",
                "# TYPE sentineltrace_detection_duration_ms_sum counter",
                f'sentineltrace_detection_duration_ms_sum {det_info["latency_sum_ms"]:.4f}',
                "# HELP sentineltrace_detection_duration_ms_count Total evaluated detection sessions",
                "# TYPE sentineltrace_detection_duration_ms_count counter",
                f'sentineltrace_detection_duration_ms_count {det_info["latency_count"]}',
                "# HELP sentineltrace_layer_latency_ms_sum Cumulative latency in ms per detection layer",
                "# TYPE sentineltrace_layer_latency_ms_sum counter",
            ]
        )
        for layer, total_ms in sorted(det_info["layer_latency_sum_ms"].items()):
            lines.append(
                f'sentineltrace_layer_latency_ms_sum{{layer="{layer}"}} {total_ms:.4f}'
            )

        lines.extend(
            [
                "# HELP sentineltrace_layer_latency_ms_count Number of evaluations per detection layer",
                "# TYPE sentineltrace_layer_latency_ms_count counter",
            ]
        )
        for layer, cnt in sorted(det_info["layer_latency_count"].items()):
            lines.append(
                f'sentineltrace_layer_latency_ms_count{{layer="{layer}"}} {cnt}'
            )

        lines.extend(
            [
                "# HELP sentineltrace_webhook_queue_depth Current queued webhook counts by status",
                "# TYPE sentineltrace_webhook_queue_depth gauge",
            ]
        )
        for st, cnt in sorted(wh_info["queue"].items()):
            lines.append(f'sentineltrace_webhook_queue_depth{{status="{st}"}} {cnt}')

        lines.extend(
            [
                "# HELP sentineltrace_webhook_deliveries_total Completed webhook delivery attempts by outcome status",
                "# TYPE sentineltrace_webhook_deliveries_total counter",
                f'sentineltrace_webhook_deliveries_total{{status="delivered"}} {wh_info["deliveries_succeeded"]}',
                f'sentineltrace_webhook_deliveries_total{{status="retrying"}} {wh_info["deliveries_retrying"]}',
                f'sentineltrace_webhook_deliveries_total{{status="failed"}} {wh_info["deliveries_failed"]}',
                "# HELP sentineltrace_webhook_retries_total Total webhook retry attempts",
                "# TYPE sentineltrace_webhook_retries_total counter",
                f'sentineltrace_webhook_retries_total {wh_info["retries_total"]}',
                "# HELP sentineltrace_webhook_failures_total Total terminal webhook failures",
                "# TYPE sentineltrace_webhook_failures_total counter",
                f'sentineltrace_webhook_failures_total {wh_info["failures_total"]}',
                "# HELP sentineltrace_websocket_active_connections Active dashboard WebSocket subscribers across workers",
                "# TYPE sentineltrace_websocket_active_connections gauge",
                f'sentineltrace_websocket_active_connections {rt_info["cluster_connections"]}',
                "# HELP sentineltrace_websocket_events_published_total Realtime events published across bus",
                "# TYPE sentineltrace_websocket_events_published_total counter",
                f'sentineltrace_websocket_events_published_total {rt_info["events_published"]}',
                "# HELP sentineltrace_websocket_events_delivered_total Realtime events pushed to WebSocket clients",
                "# TYPE sentineltrace_websocket_events_delivered_total counter",
                f'sentineltrace_websocket_events_delivered_total {rt_info["events_delivered"]}',
                "# HELP sentineltrace_websocket_events_deduped_total Duplicate realtime events suppressed",
                "# TYPE sentineltrace_websocket_events_deduped_total counter",
                f'sentineltrace_websocket_events_deduped_total {rt_info["events_deduped"]}',
                "# HELP sentineltrace_websocket_events_persisted_total Realtime events persisted durably to DB",
                "# TYPE sentineltrace_websocket_events_persisted_total counter",
                f'sentineltrace_websocket_events_persisted_total {rt_info["events_persisted"]}',
                "# HELP sentineltrace_websocket_events_retried_total Unacknowledged WebSocket events retried",
                "# TYPE sentineltrace_websocket_events_retried_total counter",
                f'sentineltrace_websocket_events_retried_total {rt_info["events_retried"]}',
                "# HELP sentineltrace_websocket_events_acked_total WebSocket events acknowledged by clients",
                "# TYPE sentineltrace_websocket_events_acked_total counter",
                f'sentineltrace_websocket_events_acked_total {rt_info["events_acked"]}',
                "# HELP sentineltrace_websocket_duplicate_acks_total Idempotent duplicate client acknowledgements",
                "# TYPE sentineltrace_websocket_duplicate_acks_total counter",
                f'sentineltrace_websocket_duplicate_acks_total {rt_info["duplicate_acks"]}',
                "# HELP sentineltrace_websocket_catchup_events_total Missed events delivered during reconnect catch-up",
                "# TYPE sentineltrace_websocket_catchup_events_total counter",
                f'sentineltrace_websocket_catchup_events_total {rt_info["catchup_sent"]}',
                "# HELP sentineltrace_websocket_pending_acks In-flight unacknowledged WebSocket deliveries",
                "# TYPE sentineltrace_websocket_pending_acks gauge",
                f'sentineltrace_websocket_pending_acks {rt_info["pending_acks"]}',
                "# HELP sentineltrace_websocket_persist_errors_total Realtime DB persistence failures",
                "# TYPE sentineltrace_websocket_persist_errors_total counter",
                f'sentineltrace_websocket_persist_errors_total {rt_info["persist_errors"]}',
                "# HELP sentineltrace_websocket_spool_dropped_total Realtime events dropped after in-memory spool overflow",
                "# TYPE sentineltrace_websocket_spool_dropped_total counter",
                f'sentineltrace_websocket_spool_dropped_total {rt_info["spool_dropped"]}',
                "# HELP sentineltrace_websocket_spool_depth Current volatile in-memory spooled event backlog",
                "# TYPE sentineltrace_websocket_spool_depth gauge",
                f'sentineltrace_websocket_spool_depth {rt_info["spooled_queue_depth"]}',
                "# HELP sentineltrace_websocket_delivery_lag_ms Average ACK delivery lag in milliseconds",
                "# TYPE sentineltrace_websocket_delivery_lag_ms gauge",
                f'sentineltrace_websocket_delivery_lag_ms {float(rt_info["avg_delivery_lag_ms"]):.2f}',
                "# HELP sentineltrace_worker_loop_errors_total Background observability loop errors",
                "# TYPE sentineltrace_worker_loop_errors_total counter",
                f'sentineltrace_worker_loop_errors_total {rt_info["worker_loop_errors"]}',
                "# HELP sentineltrace_database_available Database connectivity status (1=healthy, 0=unavailable)",
                "# TYPE sentineltrace_database_available gauge",
                f'sentineltrace_database_available {1 if db_info["status"] == "healthy" else 0}',
                "# HELP sentineltrace_database_latency_ms Last database SELECT 1 probe latency in ms",
                "# TYPE sentineltrace_database_latency_ms gauge",
                f'sentineltrace_database_latency_ms {float(db_info["latency_ms"] or 0.0):.2f}',
                "# HELP sentineltrace_redis_available Redis availability (1=healthy, 0=unavailable/unconfigured)",
                "# TYPE sentineltrace_redis_available gauge",
                f'sentineltrace_redis_available {1 if redis_info["status"] == "healthy" else 0}',
                "# HELP sentineltrace_redis_latency_ms Last Redis PING latency in ms",
                "# TYPE sentineltrace_redis_latency_ms gauge",
                f'sentineltrace_redis_latency_ms {float(redis_info["latency_ms"] or 0.0):.2f}',
                "# HELP sentineltrace_redis_errors_total Total Redis operational errors triggering fallback",
                "# TYPE sentineltrace_redis_errors_total counter",
                f'sentineltrace_redis_errors_total {int(round(raw.get("redis_err_total", 0.0))) + int(redis_info.get("error_count", 0))}',
                "# HELP sentineltrace_workers_active Number of active API workers reporting recent heartbeats",
                "# TYPE sentineltrace_workers_active gauge",
                f'sentineltrace_workers_active {snap["workers_active"]}',
            ]
        )

        return "\n".join(lines) + "\n"


def _prune_table_in_batches(
    db: Any,
    model: Any,
    filter_expr: Any,
    limit_n: int,
    *,
    max_batches: int = 50,
) -> int:
    """Deletes expired rows in bounded batches without holding long DB locks."""
    total_deleted = 0
    for _ in range(max_batches):
        ids = [
            r[0]
            for r in db.query(model.id)
            .filter(filter_expr)
            .order_by(model.id.asc())
            .limit(limit_n)
            .all()
        ]
        if not ids:
            break
        res = (
            db.query(model).filter(model.id.in_(ids)).delete(synchronize_session=False)
        )
        total_deleted += int(res or 0)
        db.commit()
        if len(ids) < limit_n:
            break
    return total_deleted


def prune_old_realtime_events(
    *,
    max_age_hours: Optional[int] = None,
    batch_size: Optional[int] = None,
) -> int:
    """
    Deletes expired rows from ``realtime_events``, ``realtime_event_acks``,
    ``realtime_event_deliveries``, and stale ``realtime_consumer_cursors`` in bounded
    batches so retention stays configurable and lock-safe.
    """
    if max_age_hours is None:
        try:
            retention_hours = int(
                os.getenv(
                    "REALTIME_EVENT_RETENTION_HOURS",
                    str(settings.REALTIME_EVENT_RETENTION_HOURS),
                )
            )
        except ValueError:
            retention_hours = settings.REALTIME_EVENT_RETENTION_HOURS
    else:
        retention_hours = int(max_age_hours)
    retention_hours = max(1, retention_hours)

    if batch_size is None:
        try:
            limit_n = int(
                os.getenv(
                    "REALTIME_PRUNE_BATCH_SIZE", str(settings.REALTIME_PRUNE_BATCH_SIZE)
                )
            )
        except ValueError:
            limit_n = settings.REALTIME_PRUNE_BATCH_SIZE
    else:
        limit_n = int(batch_size)
    limit_n = (
        max(10, min(5000, limit_n))
        if batch_size is None
        else max(1, min(5000, limit_n))
    )

    now = _utcnow()
    cutoff = now - timedelta(hours=retention_hours)
    cursor_cutoff = now - timedelta(hours=max(retention_hours * 3, 72))

    db = db_module.SessionLocal()
    try:
        deleted_events = _prune_table_in_batches(
            db,
            RealtimeEventRecord,
            (
                RealtimeEventRecord.expires_at.isnot(None)
                & (RealtimeEventRecord.expires_at < now)
            )
            | (RealtimeEventRecord.created_at < cutoff),
            limit_n,
        )
        deleted_acks = _prune_table_in_batches(
            db,
            RealtimeEventAck,
            RealtimeEventAck.acked_at < cutoff,
            limit_n,
        )
        deleted_deliveries = _prune_table_in_batches(
            db,
            RealtimeEventDelivery,
            RealtimeEventDelivery.delivered_at < cutoff,
            limit_n,
        )
        deleted_cursors = _prune_table_in_batches(
            db,
            RealtimeConsumerCursor,
            RealtimeConsumerCursor.last_seen_at < cursor_cutoff,
            limit_n,
        )

        if (
            deleted_events > 0
            or deleted_acks > 0
            or deleted_deliveries > 0
            or deleted_cursors > 0
        ):
            obs_logger.info(
                "realtime_events_pruned events=%d acks=%d deliveries=%d cursors=%d retention_hours=%d",
                deleted_events,
                deleted_acks,
                deleted_deliveries,
                deleted_cursors,
                retention_hours,
            )
        return deleted_events
    except Exception as exc:
        db.rollback()
        obs_logger.warning("realtime_events_prune_failed err=%s", type(exc).__name__)
        return 0
    finally:
        db.close()


metrics_registry = MetricsRegistry()
