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
import hashlib
import json
import logging
import math
import os
import re
import socket
import threading
import time
import uuid
from collections import defaultdict, deque
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from sqlalchemy import exists, func, text
from sqlalchemy.exc import IntegrityError, OperationalError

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
    OperationalAlertRecord,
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
_ALERTS_REDIS_HASH = "st:alerts:operational"
_WORKER_STALE_SECONDS = 45.0

_SEVERITY_RANK = {"info": 1, "warning": 2, "critical": 3}
_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|cookie|auth|api[_-]?key|signature|dsn|"
    r"database_url|redis_url|credential|private[_-]?key)",
    re.IGNORECASE,
)
_SECRET_VALUE_RE = re.compile(
    r"(bearer\s+[A-Za-z0-9\-._~+/]+=*|"
    r"(?:postgres(?:ql)?|rediss?|mysql)://[^\s'\"<>]+|"
    r"st_(?:live|test|sess|key|adm)_[A-Za-z0-9_\-]+)",
    re.IGNORECASE,
)


def _worker_warning_seconds() -> float:
    return max(1.0, float(settings.WORKER_HEARTBEAT_WARNING_SECONDS))


def _worker_critical_seconds() -> float:
    return max(
        _worker_warning_seconds(),
        float(settings.WORKER_HEARTBEAT_CRITICAL_SECONDS),
    )


def _worker_retention_seconds() -> float:
    return max(
        _worker_critical_seconds() * 2.0,
        float(settings.WORKER_RECORD_RETENTION_SECONDS),
    )


def sanitize_alert_text(value: Any, *, max_len: int = 480) -> str:
    """Strips newlines, credentials, URLs with secrets, and overlong text from alert messages."""
    if value is None:
        return ""
    text_val = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", str(value)).strip()
    text_val = _SECRET_VALUE_RE.sub("[REDACTED]", text_val)
    return text_val[:max_len]


def sanitize_alert_value(value: Any, *, depth: int = 0) -> Any:
    """Recursively sanitizes structured alert detail payloads before storage/emission."""
    if depth >= 4:
        return "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
            return 0.0
        return value
    if isinstance(value, str):
        return sanitize_alert_text(value, max_len=240)
    if isinstance(value, dict):
        cleaned: Dict[str, Any] = {}
        for idx, (raw_k, raw_v) in enumerate(value.items()):
            if idx >= 32:
                break
            k = str(raw_k)[:64]
            if _SENSITIVE_KEY_RE.search(k):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = sanitize_alert_value(raw_v, depth=depth + 1)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [
            sanitize_alert_value(item, depth=depth + 1) for item in list(value)[:20]
        ]
    return sanitize_alert_text(value, max_len=240)


def sanitize_alert_data(details: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Ensures alert details are safe, bounded, JSON-serializable, and secret-free."""
    if not isinstance(details, dict):
        return {}
    result = sanitize_alert_value(details)
    return result if isinstance(result, dict) else {}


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
        self._http_recent: Deque[Tuple[float, bool]] = deque(maxlen=4096)
        self._auth_failure_timestamps: Deque[float] = deque(maxlen=512)
        self._pending_lat_samples: List[float] = []
        self._pending: Dict[str, float] = defaultdict(float)
        self._local_ws_connections: int = 0
        self._ws_pending_acks: int = 0
        self._ws_last_delivery_lag_ms: float = 0.0
        self._ws_last_delivery_lag_at: float = 0.0
        self._ws_last_ack_delay_ms: float = 0.0
        self._ws_oldest_pending_ack_age_seconds: float = 0.0
        self._last_processed_at: Optional[datetime] = None
        self._processing_failures: int = 0
        self._restart_count: int = 0
        self._last_flush_mono: float = 0.0
        self._last_flush_failed: bool = False
        self._started_at: datetime = _utcnow()

    def _add_delta_locked(self, key: str, amount: float = 1.0) -> None:
        self._pending[key] = self._pending.get(key, 0.0) + float(amount)

    def record_http(
        self, method: str, status_code: int, duration_ms: Optional[float] = None
    ) -> None:
        m = (method or "GET").upper()
        sc_int = int(status_code)
        sc = str(sc_int)
        now_m = time.monotonic()
        with self._lock:
            self.http_requests[(m, sc)] += 1
            self._add_delta_locked(f"http_req|{m}|{sc}", 1.0)
            self._http_recent.append((now_m, sc_int >= 500))
            if sc_int >= 400:
                self.http_errors[(m, sc)] += 1
                self._add_delta_locked(f"http_err|{m}|{sc}", 1.0)
            if sc_int >= 500:
                self._add_delta_locked("http_5xx_total", 1.0)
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
        delivery_failures: int = 0,
        failed_retries: int = 0,
        recovery_events: int = 0,
        catchup_requests: int = 0,
        spool_overflows: int = 0,
        spool_write_failures: int = 0,
        spool_replay_success: int = 0,
        spool_replay_failures: int = 0,
        ack_processing_delay_ms: Optional[float] = None,
        oldest_pending_ack_age_seconds: Optional[float] = None,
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
            if failed_retries:
                self._add_delta_locked("ws_retry_fail_total", float(failed_retries))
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
            if delivery_failures:
                self._add_delta_locked("ws_deliv_fail_total", float(delivery_failures))
            if recovery_events:
                self._add_delta_locked("ws_recovery_total", float(recovery_events))
            if catchup_requests:
                self._add_delta_locked("ws_catchup_req_total", float(catchup_requests))
            if spool_overflows:
                self._add_delta_locked("ws_spool_overflow_total", float(spool_overflows))
            if spool_write_failures:
                self._add_delta_locked(
                    "ws_spool_write_err_total", float(spool_write_failures)
                )
            if spool_replay_success:
                self._add_delta_locked(
                    "ws_spool_replay_ok_total", float(spool_replay_success)
                )
            if spool_replay_failures:
                self._add_delta_locked(
                    "ws_spool_replay_err_total", float(spool_replay_failures)
                )
            if delivery_lag_ms is not None and delivery_lag_ms >= 0.0:
                lag_ms_val = float(delivery_lag_ms)
                self._ws_last_delivery_lag_ms = lag_ms_val
                self._ws_last_delivery_lag_at = time.monotonic()
                self._add_delta_locked("ws_lag_ms_sum", lag_ms_val)
                self._add_delta_locked("ws_lag_ms_count", 1.0)
            if ack_processing_delay_ms is not None and ack_processing_delay_ms >= 0.0:
                ack_ms_val = float(ack_processing_delay_ms)
                self._ws_last_ack_delay_ms = ack_ms_val
                self._add_delta_locked("ws_ack_proc_ms_sum", ack_ms_val)
                self._add_delta_locked("ws_ack_proc_ms_count", 1.0)
            if (
                oldest_pending_ack_age_seconds is not None
                and oldest_pending_ack_age_seconds >= 0.0
            ):
                self._ws_oldest_pending_ack_age_seconds = float(
                    oldest_pending_ack_age_seconds
                )

    def set_ws_connections(self, count: int) -> None:
        with self._lock:
            self._local_ws_connections = max(0, int(count))

    def set_ws_pending_acks(
        self, count: int, *, oldest_age_seconds: Optional[float] = None
    ) -> None:
        with self._lock:
            self._ws_pending_acks = max(0, int(count))
            if oldest_age_seconds is not None:
                self._ws_oldest_pending_ack_age_seconds = max(
                    0.0, float(oldest_age_seconds)
                )

    def record_worker_processed(self, count: int = 1) -> None:
        with self._lock:
            self._last_processed_at = _utcnow()
            if count > 0:
                self._add_delta_locked("worker_processed_total", float(count))

    def record_worker_processing_failure(self, count: int = 1) -> None:
        with self._lock:
            self._processing_failures += max(1, int(count))
            self._add_delta_locked(
                "worker_proc_err_total", float(max(1, int(count)))
            )

    def record_worker_loop_error(self) -> None:
        with self._lock:
            self._add_delta_locked("worker_loop_err_total", 1.0)

    def record_redis_error(self) -> None:
        with self._lock:
            self._add_delta_locked("redis_err_total", 1.0)

    def record_alert_emitted(
        self, severity: str, component: str, *, deduplicated: bool = False
    ) -> None:
        sev = (severity or "warning").lower()
        comp = (component or "system").lower()
        with self._lock:
            if not deduplicated:
                self._add_delta_locked(f"alert_emit|{sev}|{comp}", 1.0)
            else:
                self._add_delta_locked("alert_dedup_total", 1.0)

    def record_alert_delivery_failure(self) -> None:
        with self._lock:
            self._add_delta_locked("alert_deliv_fail_total", 1.0)

    def record_auth_failure(self, reason: str = "auth_failed") -> int:
        """Records an authentication failure in the sliding window and emits an alert if threshold exceeded."""
        now_m = time.monotonic()
        win_sec = max(10, int(settings.AUTH_FAILURE_ALERT_WINDOW_SECONDS))
        threshold = max(1, int(settings.AUTH_FAILURE_ALERT_THRESHOLD))
        cutoff = now_m - float(win_sec)
        with self._lock:
            self._add_delta_locked("auth_failures_total", 1.0)
            self._auth_failure_timestamps.append(now_m)
            while (
                self._auth_failure_timestamps
                and self._auth_failure_timestamps[0] < cutoff
            ):
                self._auth_failure_timestamps.popleft()
            recent_count = len(self._auth_failure_timestamps)

        if recent_count >= threshold:
            sev = "critical" if recent_count >= (threshold * 2) else "warning"
            safe_reason = sanitize_alert_text(reason, max_len=64) or "auth_failed"
            alert_manager.emit_alert(
                alert_key="auth:repeated_failures",
                severity=sev,
                component="auth",
                event_type="repeated_auth_failures",
                message=(
                    f"Repeated authentication failures detected: {recent_count} "
                    f"failures within {win_sec}s (threshold={threshold})."
                ),
                details={
                    "failure_count": recent_count,
                    "window_seconds": win_sec,
                    "threshold": threshold,
                    "latest_reason": safe_reason,
                },
            )
        return recent_count

    def get_recent_http_5xx_stats(self, window_seconds: float = 300.0) -> Tuple[int, int, float]:
        """Returns (recent_total, recent_5xx, error_rate_pct) over the sliding window."""
        now_m = time.monotonic()
        cutoff = now_m - max(10.0, float(window_seconds))
        with self._lock:
            while self._http_recent and self._http_recent[0][0] < cutoff:
                self._http_recent.popleft()
            total = len(self._http_recent)
            err_5xx = sum(1 for _, is_err in self._http_recent if is_err)
        pct = round((err_5xx / total) * 100.0, 2) if total > 0 else 0.0
        return total, err_5xx, pct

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
                self._http_recent.clear()
                self._auth_failure_timestamps.clear()
                self._pending_lat_samples.clear()
                self._pending.clear()
                self._local_ws_connections = 0
                self._ws_pending_acks = 0
                self._ws_last_delivery_lag_ms = 0.0
                self._ws_last_delivery_lag_at = 0.0
                self._ws_last_ack_delay_ms = 0.0
                self._ws_oldest_pending_ack_age_seconds = 0.0
                self._last_processed_at = None
                self._processing_failures = 0
                self._restart_count = 0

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

            alert_manager.reset()

    def heartbeat_worker(
        self,
        *,
        status: str = "healthy",
        redis_status: Optional[str] = None,
        ws_connections: Optional[int] = None,
        worker_group: str = "api",
    ) -> None:
        """Publishes worker liveness, progress, and restart state to DB and Redis."""
        now = _utcnow()
        now_ts = time.time()
        ws_cnt = int(
            ws_connections if ws_connections is not None else self._local_ws_connections
        )
        r_status = redis_status or probe_redis_health()["status"]
        host = socket.gethostname()[:120]
        with self._lock:
            last_proc = self._last_processed_at
            proc_failures = self._processing_failures
            restart_cnt = self._restart_count

        db = db_module.SessionLocal()
        try:
            row = (
                db.query(WorkerHeartbeatRecord)
                .filter(WorkerHeartbeatRecord.worker_id == WORKER_ID)
                .first()
            )
            if row:
                started_diff = (
                    abs((row.started_at - self._started_at).total_seconds())
                    if row.started_at
                    else 0.0
                )
                if int(row.pid) != os.getpid() or started_diff > 2.0:
                    row.restart_count = int(row.restart_count or 0) + 1
                    row.started_at = self._started_at
                restart_cnt = int(row.restart_count or 0)
                with self._lock:
                    self._restart_count = restart_cnt
                row.pid = os.getpid()
                row.hostname = host
                row.worker_group = (worker_group or "api")[:64]
                row.status = status
                row.redis_status = r_status
                row.ws_connections = ws_cnt
                row.last_processed_at = last_proc or row.last_processed_at
                row.processing_failures = max(
                    int(row.processing_failures or 0), proc_failures
                )
                row.last_heartbeat_at = now
            else:
                db.add(
                    WorkerHeartbeatRecord(
                        worker_id=WORKER_ID,
                        pid=os.getpid(),
                        hostname=host,
                        worker_group=(worker_group or "api")[:64],
                        status=status,
                        redis_status=r_status,
                        ws_connections=ws_cnt,
                        restart_count=restart_cnt,
                        last_processed_at=last_proc,
                        processing_failures=proc_failures,
                        started_at=self._started_at,
                        last_heartbeat_at=now,
                    )
                )
            retention_cutoff = now - timedelta(seconds=_worker_retention_seconds())
            db.query(WorkerHeartbeatRecord).filter(
                WorkerHeartbeatRecord.last_heartbeat_at < retention_cutoff
            ).delete(synchronize_session=False)
            db.commit()
        except Exception as exc:
            db.rollback()
            obs_logger.warning("worker_heartbeat_db_failed err=%s", type(exc).__name__)
        finally:
            db.close()

        payload = {
            "worker_id": WORKER_ID,
            "pid": os.getpid(),
            "hostname": host,
            "worker_group": (worker_group or "api")[:64],
            "status": status,
            "redis_status": r_status,
            "ws_connections": ws_cnt,
            "restart_count": restart_cnt,
            "last_processed_at": last_proc.isoformat() if last_proc else None,
            "processing_failures": proc_failures,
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
                client.expire(
                    _WORKERS_REDIS_HASH, max(120, int(_worker_retention_seconds()))
                )
            except Exception as exc:
                obs_logger.warning(
                    "worker_heartbeat_redis_failed err=%s", type(exc).__name__
                )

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

    def summarize_workers(
        self, *, db: Optional[Any] = None
    ) -> Dict[str, Any]:
        """Evaluates registered workers into active, warning, and stale/critical states."""
        now_dt = _utcnow()
        now_ts = time.time()
        warn_sec = _worker_warning_seconds()
        crit_sec = _worker_critical_seconds()
        merged: Dict[str, Dict[str, Any]] = {}

        owns_db = db is None
        session = None
        try:
            session = db if db is not None else db_module.SessionLocal()
            rows = (
                session.query(WorkerHeartbeatRecord)
                .order_by(WorkerHeartbeatRecord.worker_id.asc())
                .all()
            )
            for r in rows:
                hb_dt = r.last_heartbeat_at or now_dt
                age_sec = max(0.0, (now_dt - hb_dt).total_seconds())
                merged[r.worker_id] = {
                    "worker_id": r.worker_id,
                    "pid": int(r.pid),
                    "hostname": r.hostname,
                    "worker_group": getattr(r, "worker_group", "api") or "api",
                    "status": r.status,
                    "redis_status": r.redis_status,
                    "ws_connections": int(r.ws_connections or 0),
                    "restart_count": int(getattr(r, "restart_count", 0) or 0),
                    "last_processed_at": (
                        r.last_processed_at.isoformat()
                        if getattr(r, "last_processed_at", None)
                        else None
                    ),
                    "processing_failures": int(
                        getattr(r, "processing_failures", 0) or 0
                    ),
                    "started_at": r.started_at.isoformat() if r.started_at else None,
                    "last_heartbeat_at": hb_dt.isoformat(),
                    "heartbeat_age_seconds": round(age_sec, 2),
                }
        except Exception:
            pass
        finally:
            if owns_db and session is not None:
                session.close()

        client = active_redis_client()
        if client is not None:
            try:
                raw_workers = client.hgetall(_WORKERS_REDIS_HASH) or {}
                for wid, raw in raw_workers.items():
                    try:
                        item = json.loads(raw)
                        hb_ts = float(item.get("last_heartbeat_ts", 0.0))
                        age_sec = max(0.0, now_ts - hb_ts) if hb_ts > 0 else crit_sec + 1.0
                        existing = merged.get(wid)
                        if (
                            existing is None
                            or age_sec < float(existing.get("heartbeat_age_seconds", age_sec))
                        ):
                            merged[wid] = {
                                "worker_id": item.get("worker_id", wid),
                                "pid": int(item.get("pid", 0)),
                                "hostname": item.get("hostname", "unknown"),
                                "worker_group": item.get("worker_group", "api"),
                                "status": item.get("status", "healthy"),
                                "redis_status": item.get("redis_status", "unknown"),
                                "ws_connections": int(item.get("ws_connections", 0)),
                                "restart_count": max(
                                    int(item.get("restart_count", 0) or 0),
                                    int(existing.get("restart_count", 0) if existing else 0),
                                ),
                                "last_processed_at": item.get("last_processed_at")
                                or (existing.get("last_processed_at") if existing else None),
                                "processing_failures": max(
                                    int(item.get("processing_failures", 0) or 0),
                                    int(
                                        existing.get("processing_failures", 0)
                                        if existing
                                        else 0
                                    ),
                                ),
                                "started_at": item.get("started_at"),
                                "last_heartbeat_at": (
                                    datetime.fromtimestamp(hb_ts, tz=timezone.utc)
                                    .replace(tzinfo=None)
                                    .isoformat()
                                    if hb_ts > 0
                                    else None
                                ),
                                "heartbeat_age_seconds": round(age_sec, 2),
                            }
                    except Exception:
                        continue
            except Exception:
                pass

        workers_out: List[Dict[str, Any]] = []
        active_cnt = 0
        warning_cnt = 0
        stale_cnt = 0
        restarts_total = 0
        proc_failures_total = 0

        for wid in sorted(merged):
            w = merged[wid]
            age = float(w.get("heartbeat_age_seconds", 0.0))
            raw_status = str(w.get("status", "healthy")).lower()
            if raw_status == "stopped":
                health = "stopped"
            elif age > crit_sec or raw_status == "unhealthy":
                health = "critical"
                stale_cnt += 1
            elif age >= warn_sec or raw_status == "degraded":
                health = "warning"
                active_cnt += 1
                warning_cnt += 1
            else:
                health = "healthy"
                active_cnt += 1
            w["health"] = health
            restarts_total += int(w.get("restart_count", 0) or 0)
            proc_failures_total += int(w.get("processing_failures", 0) or 0)
            workers_out.append(w)

        return {
            "workers": workers_out,
            "active_count": active_cnt,
            "warning_count": warning_cnt,
            "stale_count": stale_cnt,
            "total_registered": len([w for w in workers_out if w["health"] != "stopped"]),
            "restart_count_total": restarts_total,
            "processing_failures_total": proc_failures_total,
            "warning_threshold_seconds": warn_sec,
            "critical_threshold_seconds": crit_sec,
        }

    def list_active_workers(self) -> List[Dict[str, Any]]:
        """Returns workers with a heartbeat inside the critical active window."""
        summary = self.summarize_workers()
        return [
            w for w in summary["workers"] if w["health"] in {"healthy", "warning"}
        ]

    def _collect_ws_durable_stats(
        self,
        session: Optional[Any],
        *,
        db_connected: bool,
        ws_status: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Collects genuine DB + in-flight WebSocket queue, cursor, and age metrics."""
        now_dt = _utcnow()
        unpromoted_count = 0
        max_commit_seq = 0
        min_cursor_seq = 0
        active_consumers = 0
        cursor_backlog_events = 0
        oldest_db_pending_age = 0.0

        if db_connected and session is not None:
            try:
                unpromoted_count = int(
                    session.query(func.count(RealtimeEventRecord.id))
                    .filter(RealtimeEventRecord.commit_seq.is_(None))
                    .scalar()
                    or 0
                )
                max_commit_seq = int(
                    session.query(func.max(RealtimeEventRecord.commit_seq)).scalar()
                    or 0
                )
                oldest_unpromoted = (
                    session.query(func.min(RealtimeEventRecord.created_at))
                    .filter(RealtimeEventRecord.commit_seq.is_(None))
                    .scalar()
                )
                if oldest_unpromoted is not None:
                    oldest_db_pending_age = max(
                        oldest_db_pending_age,
                        max(0.0, (now_dt - oldest_unpromoted).total_seconds()),
                    )

                consumer_cutoff = now_dt - timedelta(
                    seconds=max(60, int(settings.WS_ACTIVE_CONSUMER_WINDOW_SECONDS))
                )
                cursors = (
                    session.query(RealtimeConsumerCursor)
                    .filter(RealtimeConsumerCursor.last_seen_at >= consumer_cutoff)
                    .order_by(RealtimeConsumerCursor.last_seen_at.desc())
                    .limit(100)
                    .all()
                )
                active_consumers = len(cursors)
                if cursors and max_commit_seq > 0:
                    acked_vals = [int(c.last_acked_cursor or 0) for c in cursors]
                    min_cursor_seq = min(acked_vals)
                    for c in cursors:
                        c_seq = int(c.last_acked_cursor or 0)
                        if c_seq >= max_commit_seq:
                            continue
                        if str(c.site_scope or "ALL") == "ALL":
                            unread_q = session.query(
                                func.count(RealtimeEventRecord.id)
                            ).filter(
                                RealtimeEventRecord.commit_seq.isnot(None),
                                RealtimeEventRecord.commit_seq > c_seq,
                            )
                        else:
                            unread_q = session.query(
                                func.count(RealtimeEventRecord.id)
                            ).filter(
                                RealtimeEventRecord.commit_seq.isnot(None),
                                RealtimeEventRecord.commit_seq > c_seq,
                                RealtimeEventRecord.site_id == c.site_scope,
                            )
                        unread = int(unread_q.scalar() or 0)
                        cursor_backlog_events = max(cursor_backlog_events, unread)

                    if cursor_backlog_events > 0:
                        oldest_unacked = (
                            session.query(func.min(RealtimeEventRecord.created_at))
                            .filter(
                                RealtimeEventRecord.commit_seq.isnot(None),
                                RealtimeEventRecord.commit_seq > min_cursor_seq,
                            )
                            .scalar()
                        )
                        if oldest_unacked is not None:
                            oldest_db_pending_age = max(
                                oldest_db_pending_age,
                                max(0.0, (now_dt - oldest_unacked).total_seconds()),
                            )
            except Exception as exc:
                obs_logger.warning(
                    "ws_durable_stats_query_failed err=%s", type(exc).__name__
                )

        pending_acks = int(ws_status.get("pending_acks", self._ws_pending_acks))
        spooled_depth = int(ws_status.get("spooled_events", 0))
        spool_capacity = max(
            1, int(ws_status.get("spool_capacity", settings.WS_DB_SPOOL_MAX_SIZE))
        )
        spool_utilization_pct = round(
            min(100.0, (spooled_depth / spool_capacity) * 100.0), 2
        )
        spool_utilization_ratio = round(min(1.0, spooled_depth / spool_capacity), 4)

        queue_depth = max(
            unpromoted_count + cursor_backlog_events + spooled_depth,
            unpromoted_count + pending_acks + spooled_depth,
        )
        cursor_lag_events = (
            max(0, max_commit_seq - min_cursor_seq) if active_consumers > 0 else 0
        )

        with self._lock:
            ws_oldest_mem_age = self._ws_oldest_pending_ack_age_seconds
            ws_last_lag_ms = self._ws_last_delivery_lag_ms if (time.monotonic()-self._ws_last_delivery_lag_at) <= 120.0 else 0.0
            ws_last_ack_delay_ms = self._ws_last_ack_delay_ms

        ws_status_oldest_ack = float(
            ws_status.get("oldest_pending_ack_age_seconds", ws_oldest_mem_age) or 0.0
        )
        ws_status_oldest_spool = float(
            ws_status.get("oldest_spool_age_seconds", 0.0) or 0.0
        )
        oldest_pending_age_sec = round(
            max(
                oldest_db_pending_age,
                ws_status_oldest_ack,
                ws_status_oldest_spool,
            ),
            4,
        )

        spool_write_healthy = bool(
            ws_status.get("spool_write_healthy", ws_status.get("spool_durable", True))
        )
        spool_persistent_configured = bool(
            ws_status.get(
                "spool_persistent_configured",
                ws_status.get(
                    "spool_dir_configured",
                    ws_status.get("spool_durable", False),
                ),
            )
        )
        spool_persistent_required = bool(
            ws_status.get("spool_persistent_required", False)
        )
        spool_durable = bool(
            ws_status.get(
                "spool_durable",
                spool_write_healthy and spool_persistent_configured,
            )
        )
        spool_storage_mode = str(
            ws_status.get(
                "spool_storage_mode",
                (
                    "persistent_volume"
                    if spool_persistent_configured
                    else "ephemeral_temp"
                ),
            )
        )

        return {
            "queue_depth": int(queue_depth),
            "pending_events": int(queue_depth),
            "unpromoted_events": int(unpromoted_count),
            "cursor_backlog_events": int(cursor_backlog_events),
            "active_consumers": int(active_consumers),
            "max_commit_seq": int(max_commit_seq),
            "min_cursor_seq": int(min_cursor_seq),
            "cursor_lag_events": int(cursor_lag_events),
            "pending_acks": int(pending_acks),
            "spooled_queue_depth": int(spooled_depth),
            "spool_capacity": int(spool_capacity),
            "spool_utilization_pct": spool_utilization_pct,
            "spool_utilization_ratio": spool_utilization_ratio,
            "spool_write_healthy": spool_write_healthy,
            "spool_persistent_configured": spool_persistent_configured,
            "spool_persistent_required": spool_persistent_required,
            "spool_storage_mode": spool_storage_mode,
            "spool_durable": spool_durable,
            "spool_last_error": ws_status.get("spool_last_error"),
            "spool_write_failures": int(ws_status.get("spool_write_failures", 0)),
            "spool_dropped_count": int(
                ws_status.get("spool_dropped_count", ws_status.get("spool_dropped", 0))
            ),
            "oldest_pending_event_age_seconds": oldest_pending_age_sec,
            "last_delivery_lag_ms": round(ws_last_lag_ms, 2),
            "last_ack_processing_delay_ms": round(ws_last_ack_delay_ms, 2),
        }

    def build_operational_snapshot(
        self,
        *,
        db: Optional[Any] = None,
        ws_status: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Builds full cross-worker operational telemetry & component health summary."""
        counters = self.read_aggregated_counters(flush_local=True)
        p50_ms, p95_ms = self.get_http_latency_quantiles()

        # Database probe, durable WS stats, worker summary, and webhook queue counts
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

        owns_db = db is None
        session = None
        ws_durable: Dict[str, Any] = {}
        worker_summary: Dict[str, Any] = {}
        try:
            session = db if db is not None else db_module.SessionLocal()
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
            ws_durable = self._collect_ws_durable_stats(
                session, db_connected=True, ws_status=ws_status
            )
            worker_summary = self.summarize_workers(db=session)
        except Exception:
            db_connected = False
            ws_durable = self._collect_ws_durable_stats(
                None, db_connected=False, ws_status=ws_status
            )
            worker_summary = self.summarize_workers(db=None)
        finally:
            if owns_db and session is not None:
                session.close()
        db_latency_ms = (
            round((time.perf_counter() - db_t0) * 1000.0, 2) if db_connected else None
        )

        redis_probe = probe_redis_health()

        workers = [
            w for w in worker_summary["workers"] if w["health"] in {"healthy", "warning"}
        ]
        workers_count = int(worker_summary["active_count"])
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

        ws_lag_sum = float(counters.get("ws_lag_ms_sum", 0.0))
        ws_lag_cnt = int(round(counters.get("ws_lag_ms_count", 0.0)))
        ws_avg_lag_ms = round(ws_lag_sum / ws_lag_cnt, 2) if ws_lag_cnt > 0 else 0.0

        ws_ack_sum = float(counters.get("ws_ack_proc_ms_sum", 0.0))
        ws_ack_cnt = int(round(counters.get("ws_ack_proc_ms_count", 0.0)))
        ws_ack_delay_ms = round(ws_ack_sum / ws_ack_cnt, 2) if ws_ack_cnt > 0 else 0.0

        oldest_age_sec = float(ws_durable.get("oldest_pending_event_age_seconds", 0.0))
        last_lag_sec = float(ws_durable.get("last_delivery_lag_ms", 0.0)) / 1000.0
        delivery_lag_seconds = round(
            max(last_lag_sec, oldest_age_sec), 4
        )
        ack_processing_delay_seconds = round(
            max(
                ws_ack_delay_ms / 1000.0,
                float(ws_durable.get("last_ack_processing_delay_ms", 0.0)) / 1000.0,
            ),
            4,
        )

        recent_req_cnt, recent_5xx_cnt, recent_5xx_pct = (
            self.get_recent_http_5xx_stats()
        )
        alert_summary = alert_manager.get_summary()

        spool_dropped = max(
            int(round(counters.get("ws_spool_drop_total", 0.0))),
            int(ws_durable.get("spool_dropped_count", 0)),
        )
        spool_overflows = int(round(counters.get("ws_spool_overflow_total", 0.0)))
        spool_write_failures = max(
            int(round(counters.get("ws_spool_write_err_total", 0.0))),
            int(ws_durable.get("spool_write_failures", 0)),
        )
        spool_write_healthy = bool(ws_durable.get("spool_write_healthy", True))
        spool_persistent_configured = bool(
            ws_durable.get("spool_persistent_configured", False)
        )
        spool_persistent_required = bool(
            ws_durable.get("spool_persistent_required", False)
        )
        spool_storage_mode = str(
            ws_durable.get(
                "spool_storage_mode",
                (
                    "persistent_volume"
                    if spool_persistent_configured
                    else "ephemeral_temp"
                ),
            )
        )
        spool_durable = bool(ws_durable.get("spool_durable", False))
        spool_config_degraded = bool(
            spool_persistent_required and not spool_persistent_configured
        )
        spool_io_degraded = not spool_write_healthy
        spool_replay_success = int(round(counters.get("ws_spool_replay_ok_total", 0.0)))
        spool_replay_failures = int(
            round(counters.get("ws_spool_replay_err_total", 0.0))
        )
        ws_delivery_failures = int(round(counters.get("ws_deliv_fail_total", 0.0)))
        ws_failed_retries = int(round(counters.get("ws_retry_fail_total", 0.0)))
        ws_recovery_events = int(round(counters.get("ws_recovery_total", 0.0)))
        ws_catchup_requests = int(round(counters.get("ws_catchup_req_total", 0.0)))
        spool_util_pct = float(ws_durable.get("spool_utilization_pct", 0.0))

        # Worker readiness evaluation: distinguish 'no worker started yet' (TestClient)
        # from stale registered workers or explicit REQUIRE_ACTIVE_WORKER enforcement.
        total_reg_workers = int(worker_summary.get("total_registered", 0))
        stale_workers = int(worker_summary.get("stale_count", 0))
        warning_workers = int(worker_summary.get("warning_count", 0))
        worker_requirement_met = True
        if settings.REQUIRE_ACTIVE_WORKER and workers_count < max(
            1, int(settings.MIN_REQUIRED_WORKERS)
        ):
            worker_requirement_met = False
        elif total_reg_workers > 0 and workers_count == 0 and stale_workers > 0:
            worker_requirement_met = False

        # Realtime & system condition classification: healthy | degraded | unavailable
        if not db_connected or not worker_requirement_met:
            realtime_state = (
                "unavailable"
                if (not db_connected and redis_probe["status"] != "healthy")
                else "degraded"
            )
            overall_condition = "unavailable"
        elif (
            (redis_probe["configured"] and redis_probe["status"] != "healthy")
            or spool_io_degraded
            or spool_config_degraded
            or stale_workers > 0
            or warning_workers > 0
            or spool_util_pct >= float(settings.SPOOL_CRITICAL_PCT)
            or delivery_lag_seconds >= float(settings.WS_DELIVERY_LAG_CRITICAL_SECONDS)
        ):
            realtime_state = (
                "degraded"
                if (redis_probe["configured"] and redis_probe["status"] != "healthy")
                or spool_io_degraded
                or spool_config_degraded
                or spool_util_pct >= float(settings.SPOOL_WARN_PCT)
                or delivery_lag_seconds >= float(settings.WS_DELIVERY_LAG_WARN_SECONDS)
                else "healthy"
            )
            overall_condition = "degraded"
        else:
            realtime_state = "healthy"
            overall_condition = "healthy"

        db_component_status = "healthy" if db_connected else "unavailable"
        wh_component_status = (
            "degraded"
            if (wh_queue["failed"] > 0 and wh_queue["delivered"] == 0)
            else "healthy"
        )

        # Normalized 4-state UI health indicators: healthy | warning | critical | unknown
        if not db_connected:
            db_health_level = "critical"
        else:
            db_health_level = "healthy"

        if not redis_probe["configured"]:
            redis_health_level = "unknown"
        elif redis_probe["status"] == "healthy":
            redis_health_level = "healthy"
        else:
            redis_health_level = "warning"

        if (
            recent_req_cnt >= int(settings.API_ERROR_RATE_MIN_REQUESTS)
            and recent_5xx_pct >= float(settings.API_ERROR_RATE_CRITICAL_PCT)
        ):
            api_health_level = "critical"
        elif (
            recent_req_cnt >= int(settings.API_ERROR_RATE_MIN_REQUESTS)
            and recent_5xx_pct >= float(settings.API_ERROR_RATE_WARN_PCT)
        ) or round(counters.get("worker_loop_err_total", 0.0)) > 0:
            api_health_level = "warning"
        else:
            api_health_level = "healthy"

        if stale_workers > 0 or not worker_requirement_met:
            workers_health_level = (
                "critical"
                if (workers_count == 0 or not worker_requirement_met)
                else "warning"
            )
        elif warning_workers > 0:
            workers_health_level = "warning"
        elif workers_count > 0:
            workers_health_level = "healthy"
        else:
            workers_health_level = "unknown"

        if (
            not spool_write_healthy
            or spool_util_pct >= float(settings.SPOOL_CRITICAL_PCT)
        ):
            spool_health_level = "critical"
        elif (
            spool_util_pct >= float(settings.SPOOL_WARN_PCT)
            or spool_config_degraded
        ):
            spool_health_level = "warning"
        else:
            spool_health_level = "healthy"

        return {
            "condition": overall_condition,
            "worker_id": WORKER_ID,
            "workers_active": workers_count,
            "workers_warning": warning_workers,
            "workers_stale": stale_workers,
            "workers_total_registered": total_reg_workers,
            "worker_requirement_met": worker_requirement_met,
            "worker_restarts_total": worker_summary["restart_count_total"],
            "worker_processing_failures_total": worker_summary[
                "processing_failures_total"
            ],
            "workers": worker_summary["workers"],
            "health_indicators": {
                "api": api_health_level,
                "database": db_health_level,
                "redis": redis_health_level,
                "workers": workers_health_level,
                "spool": spool_health_level,
            },
            "alerts_summary": alert_summary,
            "components": {
                "database": {
                    "status": db_component_status,
                    "health": db_health_level,
                    "backend": db_backend,
                    "latency_ms": db_latency_ms,
                    "schema_version": schema_version,
                },
                "redis": {**redis_probe, "health": redis_health_level},
                "realtime": {
                    "status": realtime_state,
                    "backend": ws_status.get("backend", current_shared_backend_name()),
                    "pubsub_status": ws_status.get("pubsub_status", "disabled"),
                    "local_connections": int(
                        ws_status.get("active_connections", self._local_ws_connections)
                    ),
                    "cluster_connections": cluster_ws_connections,
                    "queue_depth": ws_durable["queue_depth"],
                    "pending_events": ws_durable["queue_depth"],
                    "unpromoted_events": ws_durable["unpromoted_events"],
                    "cursor_backlog_events": ws_durable["cursor_backlog_events"],
                    "active_consumers": ws_durable["active_consumers"],
                    "max_commit_seq": ws_durable["max_commit_seq"],
                    "min_cursor_seq": ws_durable["min_cursor_seq"],
                    "cursor_lag_events": ws_durable["cursor_lag_events"],
                    "oldest_pending_event_age_seconds": oldest_age_sec,
                    "oldest_unacked_event_age_seconds": oldest_age_sec,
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
                    "failed_retries": ws_failed_retries,
                    "events_acked": int(round(counters.get("ws_ack_total", 0.0))),
                    "duplicate_acks": int(round(counters.get("ws_ack_dup_total", 0.0))),
                    "catchup_sent": int(round(counters.get("ws_catchup_total", 0.0))),
                    "catchup_requests": ws_catchup_requests,
                    "recovery_events_total": ws_recovery_events,
                    "delivery_failures_total": ws_delivery_failures,
                    "spooled_events": int(round(counters.get("ws_spool_total", 0.0))),
                    "spool_dropped": spool_dropped,
                    "spool_overflow_count": spool_overflows,
                    "spool_write_failures": spool_write_failures,
                    "spool_write_healthy": spool_write_healthy,
                    "spool_persistent_configured": spool_persistent_configured,
                    "spool_persistent_required": spool_persistent_required,
                    "spool_storage_mode": spool_storage_mode,
                    "spool_durable": spool_durable,
                    "spool_last_error": ws_durable.get("spool_last_error"),
                    "spool_replay_success": spool_replay_success,
                    "spool_replay_failures": spool_replay_failures,
                    "spooled_queue_depth": ws_durable["spooled_queue_depth"],
                    "spool_capacity": ws_durable["spool_capacity"],
                    "spool_utilization_pct": spool_util_pct,
                    "spool_utilization_ratio": ws_durable["spool_utilization_ratio"],
                    "pending_acks": ws_durable["pending_acks"],
                    "avg_delivery_lag_ms": ws_avg_lag_ms,
                    "delivery_lag_seconds": delivery_lag_seconds,
                    "ack_processing_delay_seconds": ack_processing_delay_seconds,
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
                "recent_requests": recent_req_cnt,
                "recent_5xx_errors": recent_5xx_cnt,
                "recent_5xx_rate_pct": recent_5xx_pct,
                "avg_latency_ms": http_avg_ms,
                "p50_latency_ms": p50_ms,
                "p95_latency_ms": p95_ms,
                "by_status": http_by_key,
                "errors_by_status": err_by_key,
                "latency_sum_ms": http_lat_sum,
                "latency_count": http_lat_cnt,
            },
            "auth": {
                "failures_total": int(round(counters.get("auth_failures_total", 0.0))),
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

    _cumulative_alert_seen: Dict[str, int] = {}

    def _cumulative_increased(self, key: str, total: int) -> bool:
        previous = self._cumulative_alert_seen.get(key)
        self._cumulative_alert_seen[key] = total
        return previous is not None and total > previous

    def evaluate_operational_conditions(
        self,
        snapshot: Optional[Dict[str, Any]] = None,
        *,
        emit_alerts: bool = True,
    ) -> Dict[str, Any]:
        """Evaluates runtime health conditions against thresholds and emits/resolves alerts."""
        snap = snapshot or self.build_operational_snapshot()
        if not emit_alerts:
            return snap

        comps = snap["components"]
        db_info = comps["database"]
        redis_info = comps["redis"]
        rt_info = comps["realtime"]
        http_info = snap["http"]

        # 1. Database connectivity
        if db_info["status"] != "healthy":
            alert_manager.emit_alert(
                alert_key="database:connection_failure",
                severity="critical",
                component="database",
                event_type="database_connection_failure",
                message="Database readiness probe failed; entering degraded/unavailable mode.",
                details={"backend": db_info.get("backend", "unknown")},
            )
        else:
            alert_manager.resolve_alert("database:connection_failure")

        # 2. Redis connectivity
        if redis_info.get("configured") and redis_info.get("status") != "healthy":
            alert_manager.emit_alert(
                alert_key="redis:connection_failure",
                severity="warning",
                component="redis",
                event_type="redis_connection_failure",
                message="Configured Redis dependency is unreachable; running in local/DB fallback mode.",
                details={
                    "status": redis_info.get("status"),
                    "error_count": int(redis_info.get("error_count", 0)),
                },
            )
        elif redis_info.get("configured"):
            alert_manager.resolve_alert("redis:connection_failure")

        # 3. Worker stale & heartbeat thresholds
        stale_cnt = int(snap.get("workers_stale", 0))
        warn_cnt = int(snap.get("workers_warning", 0))
        active_cnt = int(snap.get("workers_active", 0))
        if stale_cnt > 0:
            sev = "critical" if active_cnt == 0 else "warning"
            alert_manager.emit_alert(
                alert_key="worker:stale",
                severity=sev,
                component="worker",
                event_type="stale_worker_detected",
                message=(
                    f"Detected {stale_cnt} stale worker(s) exceeding heartbeat "
                    f"threshold ({_worker_critical_seconds()}s)."
                ),
                details={
                    "stale_workers": stale_cnt,
                    "active_workers": active_cnt,
                    "critical_threshold_seconds": _worker_critical_seconds(),
                },
            )
        elif warn_cnt > 0:
            alert_manager.emit_alert(
                alert_key="worker:stale",
                severity="warning",
                component="worker",
                event_type="worker_heartbeat_delayed",
                message=(
                    f"Detected {warn_cnt} worker(s) with delayed heartbeat exceeding "
                    f"warning threshold ({_worker_warning_seconds()}s)."
                ),
                details={
                    "warning_workers": warn_cnt,
                    "active_workers": active_cnt,
                    "warning_threshold_seconds": _worker_warning_seconds(),
                },
            )
        else:
            alert_manager.resolve_alert("worker:stale")

        if self._cumulative_increased(
            "worker:processing_failure",
            int(snap.get("worker_processing_failures_total", 0)),
        ):
            alert_manager.emit_alert(
                alert_key="worker:processing_failure",
                severity="warning",
                component="worker",
                event_type="worker_processing_failure",
                message="Background worker reported event processing failures.",
                details={
                    "processing_failures_total": int(
                        snap.get("worker_processing_failures_total", 0)
                    )
                },
            )
        # Cumulative failure: do not self-resolve next evaluation; an
        # operator must acknowledge/resolve after investigating.

        # 4. Spool utilization & overflow
        spool_pct = float(rt_info.get("spool_utilization_pct", 0.0))
        warn_pct = float(settings.SPOOL_WARN_PCT)
        crit_pct = float(settings.SPOOL_CRITICAL_PCT)
        if spool_pct >= crit_pct:
            alert_manager.emit_alert(
                alert_key="spool:capacity",
                severity="critical",
                component="spool",
                event_type="spool_capacity_critical",
                message=(
                    f"WebSocket DB outage spool utilization reached {spool_pct:.1f}% "
                    f"(critical threshold {crit_pct:.1f}%)."
                ),
                details={
                    "spooled_queue_depth": int(rt_info.get("spooled_queue_depth", 0)),
                    "spool_capacity": int(rt_info.get("spool_capacity", 0)),
                    "utilization_pct": spool_pct,
                },
            )
        elif spool_pct >= warn_pct:
            alert_manager.emit_alert(
                alert_key="spool:capacity",
                severity="warning",
                component="spool",
                event_type="spool_capacity_warning",
                message=(
                    f"WebSocket DB outage spool utilization reached {spool_pct:.1f}% "
                    f"(warning threshold {warn_pct:.1f}%)."
                ),
                details={
                    "spooled_queue_depth": int(rt_info.get("spooled_queue_depth", 0)),
                    "spool_capacity": int(rt_info.get("spool_capacity", 0)),
                    "utilization_pct": spool_pct,
                },
            )
        else:
            alert_manager.resolve_alert("spool:capacity")

        if not bool(rt_info.get("spool_write_healthy", True)):
            alert_manager.emit_alert(
                alert_key="spool:write_failure",
                severity="critical",
                component="spool",
                event_type="spool_write_failure",
                message="WebSocket disk-outage WAL spool is unwritable.",
                details={
                    "spool_last_error": rt_info.get("spool_last_error")
                    or "SpoolUnwritable",
                    "spool_write_failures": int(
                        rt_info.get("spool_write_failures", 0)
                    ),
                },
            )
        else:
            alert_manager.resolve_alert("spool:write_failure")
        if bool(rt_info.get("spool_persistent_required", False)) and not bool(
            rt_info.get("spool_persistent_configured", False)
        ):
            alert_manager.emit_alert(
                alert_key="spool:ephemeral_storage",
                severity="warning",
                component="spool",
                event_type="spool_ephemeral_storage",
                message=(
                    "WebSocket disk-outage spool is using ephemeral temporary storage "
                    "without WS_DB_SPOOL_DIR configured on a persistent volume."
                ),
                details={
                    "spool_storage_mode": rt_info.get(
                        "spool_storage_mode", "ephemeral_temp"
                    ),
                    "spool_persistent_required": True,
                },
            )
        else:
            alert_manager.resolve_alert("spool:ephemeral_storage")

        if self._cumulative_increased(
            "spool:overflow",
            int(rt_info.get("spool_dropped", 0))
            + int(rt_info.get("spool_overflow_count", 0)),
        ):
            alert_manager.emit_alert(
                alert_key="spool:overflow",
                severity="critical",
                component="spool",
                event_type="spool_overflow",
                message="WebSocket DB outage spool overflowed; event loss accounted.",
                details={
                    "spool_overflow_count": int(
                        rt_info.get("spool_overflow_count", 0)
                    ),
                    "spool_dropped": int(rt_info.get("spool_dropped", 0)),
                    "spool_capacity": int(rt_info.get("spool_capacity", 0)),
                },
            )
        # Data loss (dropped events) must not self-resolve when the
        # counter merely stops increasing; operator action required.

        # 5. WebSocket delivery lag
        lag_sec = float(rt_info.get("delivery_lag_seconds", 0.0))
        lag_warn = float(settings.WS_DELIVERY_LAG_WARN_SECONDS)
        lag_crit = float(settings.WS_DELIVERY_LAG_CRITICAL_SECONDS)
        if lag_sec >= lag_crit:
            alert_manager.emit_alert(
                alert_key="websocket:delivery_lag",
                severity="critical",
                component="websocket",
                event_type="ws_delivery_lag",
                message=(
                    f"WebSocket event delivery lag reached {lag_sec:.2f}s "
                    f"(critical threshold {lag_crit:.2f}s)."
                ),
                details={
                    "delivery_lag_seconds": lag_sec,
                    "queue_depth": int(rt_info.get("queue_depth", 0)),
                    "pending_acks": int(rt_info.get("pending_acks", 0)),
                },
            )
        elif lag_sec >= lag_warn:
            alert_manager.emit_alert(
                alert_key="websocket:delivery_lag",
                severity="warning",
                component="websocket",
                event_type="ws_delivery_lag",
                message=(
                    f"WebSocket event delivery lag reached {lag_sec:.2f}s "
                    f"(warning threshold {lag_warn:.2f}s)."
                ),
                details={
                    "delivery_lag_seconds": lag_sec,
                    "queue_depth": int(rt_info.get("queue_depth", 0)),
                    "pending_acks": int(rt_info.get("pending_acks", 0)),
                },
            )
        else:
            alert_manager.resolve_alert("websocket:delivery_lag")

        # 5b. ML model health (when snapshot carries it)
        ml_info = comps.get("ml_engine") or {}
        if ml_info.get("status") == "degraded":
            alert_manager.emit_alert(
                alert_key="model:health_degraded",
                severity="warning",
                component="model",
                event_type="model_health_degraded",
                message="Detection model health is degraded; verdicts may use fallback.",
                details={"init_status": ml_info.get("init_status"),
                         "integrity_failure": bool(ml_info.get("integrity_failure"))},
            )
        elif ml_info.get("status") == "healthy":
            alert_manager.resolve_alert("model:health_degraded")

        # 6. Abnormal API 5xx error rate
        req_cnt = int(http_info.get("recent_requests", 0))
        err_pct = float(http_info.get("recent_5xx_rate_pct", 0.0))
        min_reqs = max(1, int(settings.API_ERROR_RATE_MIN_REQUESTS))
        if req_cnt >= min_reqs and err_pct >= float(
            settings.API_ERROR_RATE_CRITICAL_PCT
        ):
            alert_manager.emit_alert(
                alert_key="api:error_rate",
                severity="critical",
                component="api",
                event_type="abnormal_api_error_rate",
                message=f"API HTTP 5xx error rate reached {err_pct:.2f}% over {req_cnt} requests.",
                details={
                    "recent_requests": req_cnt,
                    "recent_5xx_errors": int(http_info.get("recent_5xx_errors", 0)),
                    "recent_5xx_rate_pct": err_pct,
                },
            )
        elif req_cnt >= min_reqs and err_pct >= float(
            settings.API_ERROR_RATE_WARN_PCT
        ):
            alert_manager.emit_alert(
                alert_key="api:error_rate",
                severity="warning",
                component="api",
                event_type="abnormal_api_error_rate",
                message=f"Elevated API HTTP 5xx error rate detected ({err_pct:.2f}%).",
                details={
                    "recent_requests": req_cnt,
                    "recent_5xx_errors": int(http_info.get("recent_5xx_errors", 0)),
                    "recent_5xx_rate_pct": err_pct,
                },
            )
        else:
            alert_manager.resolve_alert("api:error_rate")

        return snap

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
                "# HELP sentineltrace_websocket_spool_depth Current disk-outage spooled event backlog",
                "# TYPE sentineltrace_websocket_spool_depth gauge",
                f'sentineltrace_websocket_spool_depth {rt_info["spooled_queue_depth"]}',
                "# HELP sentineltrace_websocket_spool_capacity Configured maximum disk WAL spool capacity",
                "# TYPE sentineltrace_websocket_spool_capacity gauge",
                f'sentineltrace_websocket_spool_capacity {rt_info["spool_capacity"]}',
                "# HELP sentineltrace_websocket_spool_utilization_pct Percentage of disk WAL spool capacity currently used",
                "# TYPE sentineltrace_websocket_spool_utilization_pct gauge",
                f'sentineltrace_websocket_spool_utilization_pct {float(rt_info["spool_utilization_pct"]):.2f}',
                "# HELP sentineltrace_websocket_spool_write_healthy Whether disk WAL spool writes succeed on the configured/temp path (1=writable, 0=failing)",
                "# TYPE sentineltrace_websocket_spool_write_healthy gauge",
                f'sentineltrace_websocket_spool_write_healthy {1 if rt_info["spool_write_healthy"] else 0}',
                "# HELP sentineltrace_websocket_spool_persistent_configured Whether WS_DB_SPOOL_DIR is explicitly configured on persistent storage outside temp fallback (1=persistent, 0=ephemeral)",
                "# TYPE sentineltrace_websocket_spool_persistent_configured gauge",
                f'sentineltrace_websocket_spool_persistent_configured {1 if rt_info["spool_persistent_configured"] else 0}',
                "# HELP sentineltrace_websocket_spool_durable Whether disk WAL spool is both write-healthy and persistent-volume configured (1=durable, 0=degraded_or_ephemeral)",
                "# TYPE sentineltrace_websocket_spool_durable gauge",
                f'sentineltrace_websocket_spool_durable {1 if rt_info["spool_durable"] else 0}',
                "# HELP sentineltrace_websocket_spool_write_failures_total Failed disk WAL spool write attempts",
                "# TYPE sentineltrace_websocket_spool_write_failures_total counter",
                f'sentineltrace_websocket_spool_write_failures_total {rt_info["spool_write_failures"]}',
                "# HELP sentineltrace_websocket_pending_events Pending WebSocket events waiting for promotion, delivery, or acknowledgement",
                "# TYPE sentineltrace_websocket_pending_events gauge",
                f'sentineltrace_websocket_pending_events {rt_info["pending_events"]}',
                "# HELP sentineltrace_websocket_oldest_unacked_age_seconds Age in seconds of oldest unacknowledged or pending WebSocket event",
                "# TYPE sentineltrace_websocket_oldest_unacked_age_seconds gauge",
                f'sentineltrace_websocket_oldest_unacked_age_seconds {float(rt_info["oldest_unacked_event_age_seconds"]):.4f}',
                "# HELP sentineltrace_websocket_failed_retries_total WebSocket delivery retries that failed or exhausted attempts",
                "# TYPE sentineltrace_websocket_failed_retries_total counter",
                f'sentineltrace_websocket_failed_retries_total {rt_info["failed_retries"]}',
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
                "# HELP sentineltrace_workers_warning Number of workers with delayed heartbeats",
                "# TYPE sentineltrace_workers_warning gauge",
                f'sentineltrace_workers_warning {snap.get("workers_warning", 0)}',
                "# HELP sentineltrace_workers_stale Number of stale/unresponsive workers exceeding critical heartbeat threshold",
                "# TYPE sentineltrace_workers_stale gauge",
                f'sentineltrace_workers_stale {snap.get("workers_stale", 0)}',
                "# HELP sentineltrace_worker_restarts_total Observed worker restarts across registered workers",
                "# TYPE sentineltrace_worker_restarts_total counter",
                f'sentineltrace_worker_restarts_total {snap.get("worker_restarts_total", 0)}',
                "# HELP sentineltrace_worker_processing_failures_total Total background worker event processing failures",
                "# TYPE sentineltrace_worker_processing_failures_total counter",
                f'sentineltrace_worker_processing_failures_total {snap.get("worker_processing_failures_total", 0)}',
                "# HELP sentineltrace_ws_queue_depth Actual pending WebSocket events awaiting delivery or acknowledgement",
                "# TYPE sentineltrace_ws_queue_depth gauge",
                f'sentineltrace_ws_queue_depth {rt_info["queue_depth"]}',
                "# HELP sentineltrace_ws_delivery_lag_seconds Effective WebSocket delivery lag in seconds",
                "# TYPE sentineltrace_ws_delivery_lag_seconds gauge",
                f'sentineltrace_ws_delivery_lag_seconds {float(rt_info["delivery_lag_seconds"]):.4f}',
                "# HELP sentineltrace_ws_oldest_pending_event_age_seconds Age in seconds of oldest pending WebSocket event",
                "# TYPE sentineltrace_ws_oldest_pending_event_age_seconds gauge",
                f'sentineltrace_ws_oldest_pending_event_age_seconds {float(rt_info["oldest_pending_event_age_seconds"]):.4f}',
                "# HELP sentineltrace_ws_ack_processing_delay_seconds Average ACK processing delay in seconds",
                "# TYPE sentineltrace_ws_ack_processing_delay_seconds gauge",
                f'sentineltrace_ws_ack_processing_delay_seconds {float(rt_info["ack_processing_delay_seconds"]):.4f}',
                "# HELP sentineltrace_ws_pending_acks Current unacknowledged in-flight WebSocket deliveries",
                "# TYPE sentineltrace_ws_pending_acks gauge",
                f'sentineltrace_ws_pending_acks {rt_info["pending_acks"]}',
                "# HELP sentineltrace_ws_delivery_failures_total Total WebSocket delivery failures",
                "# TYPE sentineltrace_ws_delivery_failures_total counter",
                f'sentineltrace_ws_delivery_failures_total {rt_info["delivery_failures_total"]}',
                "# HELP sentineltrace_ws_recovery_events_total Total events delivered via reconnect catch-up or spool recovery",
                "# TYPE sentineltrace_ws_recovery_events_total counter",
                f'sentineltrace_ws_recovery_events_total {rt_info["recovery_events_total"]}',
                "# HELP sentineltrace_ws_catchup_requests_total Total WebSocket reconnect catch-up recovery cycles",
                "# TYPE sentineltrace_ws_catchup_requests_total counter",
                f'sentineltrace_ws_catchup_requests_total {rt_info["catchup_requests"]}',
                "# HELP sentineltrace_ws_active_consumers Active durable WebSocket consumer cursors within active window",
                "# TYPE sentineltrace_ws_active_consumers gauge",
                f'sentineltrace_ws_active_consumers {rt_info["active_consumers"]}',
                "# HELP sentineltrace_ws_cursor_max_seq Highest committed realtime event sequence number",
                "# TYPE sentineltrace_ws_cursor_max_seq gauge",
                f'sentineltrace_ws_cursor_max_seq {rt_info["max_commit_seq"]}',
                "# HELP sentineltrace_ws_cursor_min_acked_seq Lowest ACKed sequence among active WebSocket consumers",
                "# TYPE sentineltrace_ws_cursor_min_acked_seq gauge",
                f'sentineltrace_ws_cursor_min_acked_seq {rt_info["min_cursor_seq"]}',
                "# HELP sentineltrace_ws_cursor_lag_events Unacknowledged sequence gap across active WebSocket consumers",
                "# TYPE sentineltrace_ws_cursor_lag_events gauge",
                f'sentineltrace_ws_cursor_lag_events {rt_info["cursor_lag_events"]}',
                "# HELP sentineltrace_ws_spool_depth Current disk-backed DB-outage spool queue depth",
                "# TYPE sentineltrace_ws_spool_depth gauge",
                f'sentineltrace_ws_spool_depth {rt_info["spooled_queue_depth"]}',
                "# HELP sentineltrace_ws_spool_capacity Configured maximum disk-backed DB-outage spool capacity",
                "# TYPE sentineltrace_ws_spool_capacity gauge",
                f'sentineltrace_ws_spool_capacity {rt_info["spool_capacity"]}',
                "# HELP sentineltrace_ws_spool_utilization_ratio Current DB-outage spool utilization ratio (0.0-1.0)",
                "# TYPE sentineltrace_ws_spool_utilization_ratio gauge",
                f'sentineltrace_ws_spool_utilization_ratio {float(rt_info["spool_utilization_ratio"]):.4f}',
                "# HELP sentineltrace_ws_spool_overflow_total Total DB-outage spool overflow incidents",
                "# TYPE sentineltrace_ws_spool_overflow_total counter",
                f'sentineltrace_ws_spool_overflow_total {rt_info["spool_overflow_count"]}',
                "# HELP sentineltrace_ws_spool_dropped_total Total events dropped due to bounded spool overflow",
                "# TYPE sentineltrace_ws_spool_dropped_total counter",
                f'sentineltrace_ws_spool_dropped_total {rt_info["spool_dropped"]}',
                "# HELP sentineltrace_ws_spool_write_failures_total Failed disk writes on DB-outage WAL spool",
                "# TYPE sentineltrace_ws_spool_write_failures_total counter",
                f'sentineltrace_ws_spool_write_failures_total {rt_info["spool_write_failures"]}',
                "# HELP sentineltrace_ws_spool_write_healthy Whether disk WAL spool writes succeed (1=writable, 0=failing)",
                "# TYPE sentineltrace_ws_spool_write_healthy gauge",
                f'sentineltrace_ws_spool_write_healthy {1 if rt_info["spool_write_healthy"] else 0}',
                "# HELP sentineltrace_ws_spool_persistent_configured Whether disk WAL spool uses explicit persistent storage (1=persistent, 0=ephemeral)",
                "# TYPE sentineltrace_ws_spool_persistent_configured gauge",
                f'sentineltrace_ws_spool_persistent_configured {1 if rt_info["spool_persistent_configured"] else 0}',
                "# HELP sentineltrace_ws_spool_durable Whether disk WAL spool is both write-healthy and persistent-configured (1=durable, 0=degraded_or_ephemeral)",
                "# TYPE sentineltrace_ws_spool_durable gauge",
                f'sentineltrace_ws_spool_durable {1 if rt_info["spool_durable"] else 0}',
                "# HELP sentineltrace_ws_spool_replay_success_total Spooled events successfully replayed into DB",
                "# TYPE sentineltrace_ws_spool_replay_success_total counter",
                f'sentineltrace_ws_spool_replay_success_total {rt_info["spool_replay_success"]}',
                "# HELP sentineltrace_ws_spool_replay_failures_total Failed spool replay/recovery cycles",
                "# TYPE sentineltrace_ws_spool_replay_failures_total counter",
                f'sentineltrace_ws_spool_replay_failures_total {rt_info["spool_replay_failures"]}',
                "# HELP sentineltrace_auth_failures_total Total authentication failure events",
                "# TYPE sentineltrace_auth_failures_total counter",
                f'sentineltrace_auth_failures_total {snap["auth"]["failures_total"]}',
                "# HELP sentineltrace_api_5xx_error_rate_pct Rolling window HTTP 5xx server error rate percentage",
                "# TYPE sentineltrace_api_5xx_error_rate_pct gauge",
                f'sentineltrace_api_5xx_error_rate_pct {float(http_info.get("recent_5xx_rate_pct", 0.0)):.2f}',
                "# HELP sentineltrace_alerts_active Active operational alerts by severity",
                "# TYPE sentineltrace_alerts_active gauge",
            ]
        )
        alerts_by_sev = snap.get("alerts_summary", {}).get("active_by_severity", {})
        for sev in ("info", "warning", "critical"):
            lines.append(
                f'sentineltrace_alerts_active{{severity="{sev}"}} {int(alerts_by_sev.get(sev, 0))}'
            )

        lines.extend(
            [
                "# HELP sentineltrace_alerts_deduplicated_total Total repeated operational alerts suppressed by deduplication",
                "# TYPE sentineltrace_alerts_deduplicated_total counter",
                f'sentineltrace_alerts_deduplicated_total {int(round(raw.get("alert_dedup_total", 0.0)))}',
                "# HELP sentineltrace_alert_delivery_failures_total Total operational alert webhook delivery failures",
                "# TYPE sentineltrace_alert_delivery_failures_total counter",
                f'sentineltrace_alert_delivery_failures_total {int(round(raw.get("alert_deliv_fail_total", 0.0)))}',
                "# HELP sentineltrace_alerts_emitted_total Distinct operational alerts emitted by severity and component",
                "# TYPE sentineltrace_alerts_emitted_total counter",
            ]
        )
        for key, val in sorted(raw.items()):
            if key.startswith("alert_emit|"):
                parts = key.split("|", 2)
                if len(parts) == 3:
                    _, sev, comp = parts
                    safe_sev = sev if sev in _SEVERITY_RANK else "warning"
                    safe_comp = re.sub(r"[^a-z0-9_]", "", comp.lower()) or "system"
                    lines.append(
                        f'sentineltrace_alerts_emitted_total{{severity="{safe_sev}",component="{safe_comp}"}} {int(round(val))}'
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
    min_recovery_hours: Optional[int] = None,
) -> int:
    """
    Deletes expired rows from ``realtime_events``, ``realtime_event_acks``,
    ``realtime_event_deliveries``, and stale ``realtime_consumer_cursors`` in bounded
    batches without silently removing events before the configured recovery requirement
    or unacknowledged active consumer recovery horizon (including higher-seq ACKs needed
    for contiguous cursor advancement).
    """
    if min_recovery_hours is None:
        raw_min_rec = os.getenv("REALTIME_MIN_RECOVERY_HOURS")
        if raw_min_rec is not None:
            try:
                eff_min_recovery = max(1, int(raw_min_rec))
            except ValueError:
                eff_min_recovery = settings.REALTIME_MIN_RECOVERY_HOURS
        else:
            eff_min_recovery = (
                int(max_age_hours)
                if max_age_hours is not None
                else max(1, int(settings.REALTIME_MIN_RECOVERY_HOURS))
            )
    else:
        eff_min_recovery = max(1, int(min_recovery_hours))

    if max_age_hours is None:
        try:
            configured_retention = int(
                os.getenv(
                    "REALTIME_EVENT_RETENTION_HOURS",
                    str(settings.REALTIME_EVENT_RETENTION_HOURS),
                )
            )
        except ValueError:
            configured_retention = settings.REALTIME_EVENT_RETENTION_HOURS
    else:
        configured_retention = int(max_age_hours)

    retention_hours = max(1, configured_retention, eff_min_recovery)
    if configured_retention < eff_min_recovery and max_age_hours is None:
        obs_logger.info(
            "realtime_retention_clamped configured_hours=%d min_recovery_hours=%d",
            configured_retention,
            eff_min_recovery,
        )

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
    cursor_cutoff = now - timedelta(
        hours=max(retention_hours * 3, int(settings.WS_ACTIVE_RECOVERY_WINDOW_HOURS))
    )
    active_recovery_cutoff = now - timedelta(
        hours=max(1, int(settings.WS_ACTIVE_RECOVERY_WINDOW_HOURS))
    )

    db = db_module.SessionLocal()
    try:
        active_min_acked = (
            db.query(func.min(RealtimeConsumerCursor.last_acked_cursor))
            .filter(RealtimeConsumerCursor.last_seen_at >= active_recovery_cutoff)
            .scalar()
        )
        base_event_expiry = (
            (RealtimeEventRecord.created_at < cutoff)
            & (
                RealtimeEventRecord.expires_at.is_(None)
                | (RealtimeEventRecord.expires_at < now)
            )
        )
        # Protect per-consumer out-of-order ACKs and delivery receipts above that
        # active consumer's cursor without blocking cleanup for unrelated consumers.
        ack_protected = exists().where(
            (RealtimeConsumerCursor.consumer_key == RealtimeEventAck.consumer_key)
            & (RealtimeConsumerCursor.last_seen_at >= active_recovery_cutoff)
            & (
                RealtimeEventAck.event_cursor
                > RealtimeConsumerCursor.last_acked_cursor
            )
        )
        delivery_protected = exists().where(
            (
                RealtimeConsumerCursor.consumer_key
                == RealtimeEventDelivery.consumer_key
            )
            & (RealtimeConsumerCursor.last_seen_at >= active_recovery_cutoff)
            & (
                RealtimeEventDelivery.event_cursor
                > RealtimeConsumerCursor.last_acked_cursor
            )
        )
        ack_filter = (RealtimeEventAck.acked_at < cutoff) & (~ack_protected)
        delivery_filter = (RealtimeEventDelivery.delivered_at < cutoff) & (
            ~delivery_protected
        )
        if active_min_acked is not None:
            min_acked_val = int(active_min_acked)
            event_filter = base_event_expiry & (
                RealtimeEventRecord.commit_seq.is_(None)
                | (RealtimeEventRecord.commit_seq <= min_acked_val)
            )
        else:
            event_filter = base_event_expiry

        deleted_events = _prune_table_in_batches(
            db,
            RealtimeEventRecord,
            event_filter,
            limit_n,
        )
        deleted_acks = _prune_table_in_batches(
            db,
            RealtimeEventAck,
            ack_filter,
            limit_n,
        )
        deleted_deliveries = _prune_table_in_batches(
            db,
            RealtimeEventDelivery,
            delivery_filter,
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


_SQLITE_ALERT_LOCK = threading.Lock()


def _dt_elapsed_seconds(now_dt: datetime, then_dt: Optional[datetime]) -> float:
    if then_dt is None:
        return 0.0
    a = (
        now_dt.astimezone(timezone.utc).replace(tzinfo=None)
        if now_dt.tzinfo is not None
        else now_dt
    )
    b = (
        then_dt.astimezone(timezone.utc).replace(tzinfo=None)
        if then_dt.tzinfo is not None
        else then_dt
    )
    return max(0.0, (a - b).total_seconds())


def _normalize_site_scope(site_id: Optional[str]) -> Optional[str]:
    if not site_id:
        return None
    cleaned = str(site_id).strip()[:64]
    return cleaned or None


def _scoped_alert_cache_key(alert_key: str, site_id: Optional[str]) -> str:
    clean_site = _normalize_site_scope(site_id)
    if clean_site is None:
        return f"global|{alert_key}"
    return f"site:{clean_site}|{alert_key}"


def _alert_pg_advisory_key(alert_key: str, site_id: Optional[str] = None) -> int:
    clean_site = _normalize_site_scope(site_id) or ""
    digest = hashlib.sha256(
        f"op_alert:{clean_site}:{alert_key}".encode("utf-8")
    ).digest()[:8]
    return int.from_bytes(digest, "big", signed=True)


class OperationalAlertManager:
    """
    Thread-safe operational alerting service with deduplication, secret redaction,
    DB + in-memory/Redis resilience during outages, and optional safe webhook dispatch.
    """

    def __init__(self, *, max_memory_alerts: int = 250) -> None:
        self._lock = threading.Lock()
        self._max_memory_alerts = max(50, int(max_memory_alerts))
        self._memory_alerts: Dict[str, Dict[str, Any]] = {}

    def _trim_memory_locked(self) -> None:
        if len(self._memory_alerts) <= self._max_memory_alerts:
            return
        # Evict oldest resolved alerts first, then oldest seen
        ordered = sorted(
            self._memory_alerts.items(),
            key=lambda kv: (
                0 if kv[1].get("status") != "active" else 1,
                str(kv[1].get("last_seen_at") or ""),
            ),
        )
        overflow = len(self._memory_alerts) - self._max_memory_alerts
        for key, _ in ordered[:overflow]:
            self._memory_alerts.pop(key, None)

    @staticmethod
    def _serialize_row(row: OperationalAlertRecord) -> Dict[str, Any]:
        return {
            "id": row.id,
            "alert_key": row.alert_key,
            "severity": row.severity,
            "component": row.component,
            "event_type": row.event_type,
            "status": row.status,
            "site_id": row.site_id,
            "worker_id": row.worker_id,
            "message": row.message,
            "details": sanitize_alert_data(row.details or {}),
            "occurrence_count": int(row.occurrence_count or 1),
            "first_seen_at": (
                row.first_seen_at.isoformat() if row.first_seen_at else None
            ),
            "last_seen_at": (
                row.last_seen_at.isoformat() if row.last_seen_at else None
            ),
            "last_notified_at": (
                row.last_notified_at.isoformat() if row.last_notified_at else None
            ),
            "notification_status": row.notification_status or "none",
            "notification_error": row.notification_error,
            "acknowledged_by": row.acknowledged_by,
            "acknowledged_at": (
                row.acknowledged_at.isoformat() if row.acknowledged_at else None
            ),
            "resolved_at": row.resolved_at.isoformat() if row.resolved_at else None,
        }

    def _sync_redis_alert(self, record: Dict[str, Any]) -> None:
        client = active_redis_client()
        if client is None:
            return
        try:
            field_key = _scoped_alert_cache_key(
                str(record["alert_key"]), record.get("site_id")
            )
            client.hset(
                _ALERTS_REDIS_HASH,
                field_key,
                json.dumps(record, separators=(",", ":")),
            )
            client.expire(_ALERTS_REDIS_HASH, 86400)
        except Exception:
            pass

    @staticmethod
    def _resolve_setting_or_env(name: str) -> str:
        if name in os.environ:
            return str(os.environ[name] or "").strip()
        return str(getattr(settings, name, "") or "").strip()

    @staticmethod
    def _session_dialect_name(session: Optional[Any]) -> str:
        if session is None:
            return ""
        try:
            bind = session.get_bind()
            if bind is not None and getattr(bind, "dialect", None) is not None:
                return str(bind.dialect.name or "").lower()
        except Exception:
            pass
        return ""

    @staticmethod
    def _acquire_pg_advisory_lock(
        session: Any, alert_key: str, site_id: Optional[str] = None
    ) -> None:
        session.execute(
            text("SELECT pg_advisory_xact_lock(:k)"),
            {"k": _alert_pg_advisory_key(alert_key, site_id)},
        )

    @classmethod
    def _query_unresolved_row(
        cls,
        session: Any,
        alert_key: str,
        *,
        site_id: Optional[str] = None,
        for_update: bool = False,
    ) -> Optional[OperationalAlertRecord]:
        clean_site = _normalize_site_scope(site_id)
        site_cond = (
            OperationalAlertRecord.site_id == clean_site
            if clean_site is not None
            else OperationalAlertRecord.site_id.is_(None)
        )
        q = (
            session.query(OperationalAlertRecord)
            .filter(
                OperationalAlertRecord.alert_key == alert_key,
                site_cond,
                OperationalAlertRecord.status.in_(["active", "acknowledged"]),
            )
            .order_by(OperationalAlertRecord.last_seen_at.desc())
        )
        if for_update and cls._session_dialect_name(session) == "postgresql":
            q = q.with_for_update()
        return q.first()

    @staticmethod
    def _apply_existing_unresolved_row(
        db_row: OperationalAlertRecord,
        *,
        clean_sev: str,
        clean_msg: str,
        clean_details: Dict[str, Any],
        worker_id: Optional[str],
        dedup_sec: float,
        notify: bool,
        has_webhook_target: bool,
        now: datetime,
    ) -> Tuple[bool, bool]:
        prev_rank = _SEVERITY_RANK.get(str(db_row.severity).lower(), 2)
        new_rank = _SEVERITY_RANK[clean_sev]
        escalated = new_rank > prev_rank
        should_notify = False
        deduplicated = False

        if str(db_row.status) == "acknowledged":
            if escalated:
                db_row.status = "active"
                db_row.severity = clean_sev
                db_row.acknowledged_by = None
                db_row.acknowledged_at = None
                should_notify = notify
            else:
                deduplicated = True
                should_notify = False
        else:
            last_notif = db_row.last_notified_at or db_row.first_seen_at or now
            elapsed = _dt_elapsed_seconds(now, last_notif)
            # A failed delivery was never notified: retry on next emit,
            # dedup window must not suppress it.
            delivery_failed = str(db_row.notification_status or "") == "failed"
            if not escalated and not delivery_failed and elapsed < dedup_sec:
                deduplicated = True
            else:
                should_notify = notify
            if escalated:
                db_row.severity = clean_sev

        db_row.message = clean_msg
        db_row.details = clean_details
        db_row.worker_id = worker_id[:80] if worker_id else db_row.worker_id
        db_row.occurrence_count = int(db_row.occurrence_count or 1) + 1
        db_row.last_seen_at = now
        # last_notified_at is set only after a successful delivery
        # (see emit_alert), never before/at attempt time.
        return deduplicated, should_notify

    def _deliver_webhook_safe(
        self, alert_record: Dict[str, Any]
    ) -> Tuple[str, Optional[str]]:
        url = self._resolve_setting_or_env("OPERATIONAL_ALERT_WEBHOOK_URL")
        if not url:
            return "none", None
        secret = self._resolve_setting_or_env("OPERATIONAL_ALERT_WEBHOOK_SECRET")
        if not secret:
            err_msg = "Operational alert webhook signing secret is not configured."
            metrics_registry.record_alert_delivery_failure()
            obs_logger.warning(
                "operational_alert_delivery_failed key=%s status=failed reason=missing_webhook_secret",
                alert_record["alert_key"],
            )
            return "failed", err_msg
        payload = {
            "event_type": "operational_alert",
            "alert_id": alert_record["id"],
            "alert_key": alert_record["alert_key"],
            "severity": alert_record["severity"],
            "component": alert_record["component"],
            "alert_event_type": alert_record["event_type"],
            "status": alert_record["status"],
            "message": alert_record["message"],
            "details": alert_record.get("details") or {},
            "occurrence_count": alert_record.get("occurrence_count", 1),
            "timestamp": alert_record.get("last_seen_at"),
        }
        try:
            from apps.api.security import deliver_safe_webhook

            allow_private = bool(getattr(settings, "ALLOW_PRIVATE_WEBHOOKS", False))
            res = deliver_safe_webhook(
                url,
                secret,
                payload,
                allow_private=allow_private,
                timeout=2.0,
                event_id=alert_record["id"],
            )
            if res.success:
                return "sent", None
            err_msg = sanitize_alert_text(
                res.error_message or res.error_code or "webhook_failed", max_len=280
            )
            metrics_registry.record_alert_delivery_failure()
            obs_logger.warning(
                "operational_alert_delivery_failed key=%s status=failed err=%s",
                alert_record["alert_key"],
                err_msg,
            )
            return "failed", err_msg
        except Exception as exc:
            err_msg = sanitize_alert_text(
                f"{type(exc).__name__}", max_len=280
            )
            metrics_registry.record_alert_delivery_failure()
            obs_logger.warning(
                "operational_alert_delivery_failed key=%s err=%s",
                alert_record["alert_key"],
                err_msg,
            )
            return "failed", err_msg

    def emit_alert(
        self,
        *,
        alert_key: str,
        severity: str,
        component: str,
        event_type: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
        site_id: Optional[str] = None,
        worker_id: Optional[str] = WORKER_ID,
        dedup_window_seconds: Optional[float] = None,
        notify: bool = True,
        db: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Emits a structured operational alert with deduplication and safe sanitization.
        Never raises even when DB, Redis, or webhook delivery fails.
        """
        now = _utcnow()
        now_iso = now.isoformat()
        clean_sev = str(severity or "warning").lower()
        if clean_sev not in _SEVERITY_RANK:
            clean_sev = "warning"
        clean_comp = (
            re.sub(r"[^a-z0-9_.-]", "", str(component or "system").lower())[:64]
            or "system"
        )
        clean_type = (
            re.sub(r"[^a-z0-9_.-]", "", str(event_type or "alert").lower())[:64]
            or "alert"
        )
        clean_key = str(alert_key or f"{clean_comp}:{clean_type}")[:160]
        clean_site = _normalize_site_scope(site_id)
        cache_key = _scoped_alert_cache_key(clean_key, clean_site)
        clean_msg = sanitize_alert_text(message, max_len=480) or clean_type
        clean_details = sanitize_alert_data(details)
        dedup_sec = max(
            1.0,
            float(
                dedup_window_seconds
                if dedup_window_seconds is not None
                else settings.ALERT_DEDUP_WINDOW_SECONDS
            ),
        )

        has_webhook_target = bool(
            self._resolve_setting_or_env("OPERATIONAL_ALERT_WEBHOOK_URL")
        )
        owns_db = db is None
        session = None
        dialect_name = ""
        db_ok = True
        deduplicated = False
        should_notify = False
        alert_row_id: Optional[str] = None
        record_dict: Optional[Dict[str, Any]] = None

        try:
            session = db if db is not None else db_module.SessionLocal()
            dialect_name = self._session_dialect_name(session)
        except Exception as exc:
            db_ok = False
            session = None
            obs_logger.warning(
                "operational_alert_session_open_failed key=%s err=%s",
                clean_key,
                type(exc).__name__,
            )

        if session is not None and db_ok:
            lock_ctx = (
                _SQLITE_ALERT_LOCK if dialect_name == "sqlite" else nullcontext()
            )
            try:
                with lock_ctx:
                    if dialect_name == "postgresql":
                        self._acquire_pg_advisory_lock(
                            session, clean_key, clean_site
                        )
                    db_row = self._query_unresolved_row(
                        session,
                        clean_key,
                        site_id=clean_site,
                        for_update=(dialect_name == "postgresql"),
                    )
                    if db_row is not None:
                        deduplicated, should_notify = (
                            self._apply_existing_unresolved_row(
                                db_row,
                                clean_sev=clean_sev,
                                clean_msg=clean_msg,
                                clean_details=clean_details,
                                worker_id=worker_id,
                                dedup_sec=dedup_sec,
                                notify=notify,
                                has_webhook_target=has_webhook_target,
                                now=now,
                            )
                        )
                    else:
                        new_id = f"alt_{uuid.uuid4().hex[:16]}"
                        should_notify = notify
                        db_row = OperationalAlertRecord(
                            id=new_id,
                            alert_key=clean_key,
                            severity=clean_sev,
                            component=clean_comp,
                            event_type=clean_type,
                            status="active",
                            site_id=clean_site,
                            worker_id=worker_id[:80] if worker_id else None,
                            message=clean_msg,
                            details=clean_details,
                            occurrence_count=1,
                            first_seen_at=now,
                            last_seen_at=now,
                            last_notified_at=None,
                        )
                        session.add(db_row)

                    try:
                        session.flush()
                    except IntegrityError:
                        session.rollback()
                        if dialect_name == "postgresql":
                            self._acquire_pg_advisory_lock(
                                session, clean_key, clean_site
                            )
                        db_row = self._query_unresolved_row(
                            session,
                            clean_key,
                            site_id=clean_site,
                            for_update=(dialect_name == "postgresql"),
                        )
                        if db_row is None:
                            raise
                        deduplicated, should_notify = (
                            self._apply_existing_unresolved_row(
                                db_row,
                                clean_sev=clean_sev,
                                clean_msg=clean_msg,
                                clean_details=clean_details,
                                worker_id=worker_id,
                                dedup_sec=dedup_sec,
                                notify=notify,
                                has_webhook_target=has_webhook_target,
                                now=now,
                            )
                        )

                    try:
                        session.commit()
                    except IntegrityError:
                        session.rollback()
                        if dialect_name == "postgresql":
                            self._acquire_pg_advisory_lock(
                                session, clean_key, clean_site
                            )
                        db_row = self._query_unresolved_row(
                            session,
                            clean_key,
                            site_id=clean_site,
                            for_update=(dialect_name == "postgresql"),
                        )
                        if db_row is None:
                            raise
                        deduplicated, should_notify = (
                            self._apply_existing_unresolved_row(
                                db_row,
                                clean_sev=clean_sev,
                                clean_msg=clean_msg,
                                clean_details=clean_details,
                                worker_id=worker_id,
                                dedup_sec=dedup_sec,
                                notify=notify,
                                has_webhook_target=has_webhook_target,
                                now=now,
                            )
                        )
                        session.commit()

                    alert_row_id = str(db_row.id)
                    record_dict = self._serialize_row(db_row)
            except Exception as exc:
                db_ok = False
                record_dict = None
                alert_row_id = None
                try:
                    session.rollback()
                except Exception:
                    pass
                obs_logger.warning(
                    "operational_alert_persist_failed key=%s err=%s",
                    clean_key,
                    type(exc).__name__,
                )
            finally:
                if owns_db and session is not None:
                    session.close()
                    session = None

        if not db_ok or record_dict is None:
            # DB unavailable fallback: preserve state in memory + Redis
            with self._lock:
                existing_mem = self._memory_alerts.get(cache_key)
                if existing_mem is not None and existing_mem.get("status") in {
                    "active",
                    "acknowledged",
                }:
                    prev_rank = _SEVERITY_RANK.get(
                        str(existing_mem.get("severity", "warning")).lower(), 2
                    )
                    new_rank = _SEVERITY_RANK[clean_sev]
                    escalated = new_rank > prev_rank
                    if existing_mem.get("status") == "acknowledged":
                        if escalated:
                            existing_mem["status"] = "active"
                            existing_mem["severity"] = clean_sev
                            existing_mem["acknowledged_by"] = None
                            existing_mem["acknowledged_at"] = None
                            should_notify = notify
                            deduplicated = False
                        else:
                            deduplicated = True
                            should_notify = False
                    else:
                        ref_ts = (
                            existing_mem.get("last_notified_at")
                            or existing_mem.get("first_seen_at")
                            or now_iso
                        )
                        try:
                            elapsed = _dt_elapsed_seconds(
                                now, datetime.fromisoformat(ref_ts)
                            )
                        except Exception:
                            elapsed = 0.0
                        delivery_failed = str(existing_mem.get("notification_status") or "") == "failed"
                        if not escalated and not delivery_failed and elapsed < dedup_sec:
                            deduplicated = True
                        else:
                            should_notify = notify
                        if escalated:
                            existing_mem["severity"] = clean_sev
                    existing_mem["message"] = clean_msg
                    existing_mem["details"] = clean_details
                    existing_mem["occurrence_count"] = (
                        int(existing_mem.get("occurrence_count", 1)) + 1
                    )
                    existing_mem["last_seen_at"] = now_iso
                    record_dict = dict(existing_mem)
                else:
                    new_id = f"alt_{uuid.uuid4().hex[:16]}"
                    should_notify = notify
                    record_dict = {
                        "id": new_id,
                        "alert_key": clean_key,
                        "severity": clean_sev,
                        "component": clean_comp,
                        "event_type": clean_type,
                        "status": "active",
                        "site_id": clean_site,
                        "worker_id": worker_id[:80] if worker_id else None,
                        "message": clean_msg,
                        "details": clean_details,
                        "occurrence_count": 1,
                        "first_seen_at": now_iso,
                        "last_seen_at": now_iso,
                        "last_notified_at": None,
                        "notification_status": "none",
                        "notification_error": None,
                        "acknowledged_by": None,
                        "acknowledged_at": None,
                        "resolved_at": None,
                    }
                    self._memory_alerts[cache_key] = dict(record_dict)
                    self._trim_memory_locked()

        if should_notify and has_webhook_target:
            notif_status, notif_err = self._deliver_webhook_safe(record_dict)
            record_dict["notification_status"] = notif_status
            record_dict["notification_error"] = notif_err
            if notif_status == "sent":
                record_dict["last_notified_at"] = now_iso
            if db_ok and alert_row_id:
                upd_sess = None
                try:
                    upd_sess = (
                        session if (not owns_db and session is not None) else db_module.SessionLocal()
                    )
                    upd_lock = (
                        _SQLITE_ALERT_LOCK
                        if dialect_name == "sqlite"
                        else nullcontext()
                    )
                    with upd_lock:
                        upd_values: Dict[str, Any] = {
                            "notification_status": notif_status,
                            "notification_error": notif_err,
                        }
                        if notif_status == "sent":
                            upd_values["last_notified_at"] = now
                        upd_sess.query(OperationalAlertRecord).filter(
                            OperationalAlertRecord.id == alert_row_id
                        ).update(upd_values, synchronize_session="fetch")
                        upd_sess.commit()
                except Exception as exc:
                    if upd_sess is not None:
                        try:
                            upd_sess.rollback()
                        except Exception:
                            pass
                    obs_logger.warning(
                        "operational_alert_notification_update_failed key=%s err=%s",
                        clean_key,
                        type(exc).__name__,
                    )
                finally:
                    if owns_db and upd_sess is not None:
                        upd_sess.close()

        with self._lock:
            cur_mem = self._memory_alerts.get(cache_key)
            if (
                cur_mem is None
                or cur_mem.get("id") != record_dict.get("id")
                or int(record_dict.get("occurrence_count", 1))
                >= int(cur_mem.get("occurrence_count", 0))
            ):
                self._memory_alerts[cache_key] = dict(record_dict)
            elif should_notify and has_webhook_target:
                cur_mem["notification_status"] = record_dict["notification_status"]
                cur_mem["notification_error"] = record_dict["notification_error"]
                cur_mem["last_notified_at"] = record_dict.get("last_notified_at")
            self._trim_memory_locked()

        self._sync_redis_alert(record_dict)
        metrics_registry.record_alert_emitted(
            clean_sev, clean_comp, deduplicated=deduplicated
        )

        if not deduplicated:
            log_fn = (
                obs_logger.error if clean_sev == "critical" else obs_logger.warning
            )
            log_fn(
                "operational_alert key=%s severity=%s component=%s count=%d msg=%s",
                clean_key,
                clean_sev,
                clean_comp,
                record_dict["occurrence_count"],
                clean_msg,
            )

        return {**record_dict, "deduplicated": deduplicated}

    def resolve_alert(
        self,
        alert_key: str,
        *,
        site_id: Optional[str] = None,
        db: Optional[Any] = None,
    ) -> bool:
        """Marks an unresolved alert matching ``(site_id, alert_key)`` resolved."""
        now = _utcnow()
        now_iso = now.isoformat()
        clean_site = _normalize_site_scope(site_id)
        cache_key = _scoped_alert_cache_key(alert_key, clean_site)
        resolved_any = False
        with self._lock:
            mem = self._memory_alerts.get(cache_key)
            if mem and mem.get("status") in {"active", "acknowledged"}:
                mem["status"] = "resolved"
                mem["resolved_at"] = now_iso
                resolved_any = True
                self._sync_redis_alert(mem)

        owns_db = db is None
        session = None
        try:
            session = db if db is not None else db_module.SessionLocal()
            site_cond = (
                OperationalAlertRecord.site_id == clean_site
                if clean_site is not None
                else OperationalAlertRecord.site_id.is_(None)
            )
            rows = (
                session.query(OperationalAlertRecord)
                .filter(
                    OperationalAlertRecord.alert_key == alert_key,
                    site_cond,
                    OperationalAlertRecord.status.in_(["active", "acknowledged"]),
                )
                .all()
            )
            for row in rows:
                row.status = "resolved"
                row.resolved_at = now
                resolved_any = True
            if rows:
                session.commit()
                for row in rows:
                    serialized = self._serialize_row(row)
                    with self._lock:
                        self._memory_alerts[
                            _scoped_alert_cache_key(row.alert_key, row.site_id)
                        ] = dict(serialized)
                    self._sync_redis_alert(serialized)
        except Exception:
            if session is not None:
                try:
                    session.rollback()
                except Exception:
                    pass
        finally:
            if owns_db and session is not None:
                session.close()

        return resolved_any

    def acknowledge_alert(
        self,
        alert_id: str,
        *,
        actor_user_id: Optional[str] = None,
        allowed_site_ids: Optional[Set[str]] = None,
        all_sites: bool = True,
        db: Optional[Any] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Acknowledges an active alert if visible and mutable within caller scope.
        Global alerts (``site_id IS NULL``) require ``all_sites=True``.
        """
        now = _utcnow()
        now_iso = now.isoformat()
        owns_db = db is None
        session = None
        try:
            session = db if db is not None else db_module.SessionLocal()
            row = (
                session.query(OperationalAlertRecord)
                .filter(OperationalAlertRecord.id == alert_id)
                .first()
            )
            if row is not None:
                if not all_sites and (
                    row.site_id is None
                    or row.site_id not in (allowed_site_ids or set())
                ):
                    return None
                if row.status not in ("active", "acknowledged"):
                    # Resolved alerts are not acknowledgeable; reporting
                    # success would mislead operators and audit logs.
                    return None
                if row.status == "active":
                    row.status = "acknowledged"
                    row.acknowledged_by = (
                        actor_user_id[:64] if actor_user_id else None
                    )
                    row.acknowledged_at = now
                    session.commit()
                serialized = self._serialize_row(row)
                cache_key = _scoped_alert_cache_key(row.alert_key, row.site_id)
                with self._lock:
                    self._memory_alerts[cache_key] = dict(serialized)
                self._sync_redis_alert(serialized)
                return serialized
        except Exception:
            if session is not None:
                try:
                    session.rollback()
                except Exception:
                    pass
        finally:
            if owns_db and session is not None:
                session.close()

        with self._lock:
            for item in self._memory_alerts.values():
                if item.get("id") == alert_id:
                    item_site = item.get("site_id")
                    if not all_sites and (
                        item_site is None or item_site not in (allowed_site_ids or set())
                    ):
                        return None
                    if item.get("status") not in ("active", "acknowledged"):
                        return None
                    if item.get("status") == "active":
                        item["status"] = "acknowledged"
                        item["acknowledged_by"] = actor_user_id
                        item["acknowledged_at"] = now_iso
                    self._sync_redis_alert(item)
                    return dict(item)
        return None

    def list_alerts(
        self,
        *,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 50,
        allowed_site_ids: Optional[Set[str]] = None,
        all_sites: bool = True,
        db: Optional[Any] = None,
    ) -> List[Dict[str, Any]]:
        """Lists operational alerts across DB, Redis, and in-memory fallback with tenant isolation."""
        merged: Dict[str, Dict[str, Any]] = {}

        with self._lock:
            for v in self._memory_alerts.values():
                item_id = str(v.get("id") or v.get("alert_key") or "")
                if item_id:
                    merged[item_id] = dict(v)

        client = active_redis_client()
        if client is not None:
            try:
                raw_alerts = client.hgetall(_ALERTS_REDIS_HASH) or {}
                for raw in raw_alerts.values():
                    try:
                        parsed = json.loads(raw)
                        item_id = str(
                            parsed.get("id") or parsed.get("alert_key") or ""
                        )
                        if not item_id:
                            continue
                        prev = merged.get(item_id)
                        if prev is None or str(parsed.get("last_seen_at", "")) >= str(
                            prev.get("last_seen_at", "")
                        ):
                            merged[item_id] = parsed
                    except Exception:
                        continue
            except Exception:
                pass

        owns_db = db is None
        session = None
        try:
            session = db if db is not None else db_module.SessionLocal()
            q = session.query(OperationalAlertRecord).order_by(
                OperationalAlertRecord.last_seen_at.desc()
            )
            for row in q.limit(250).all():
                ser = self._serialize_row(row)
                item_id = str(row.id)
                prev = merged.get(item_id)
                if prev is None or str(ser.get("last_seen_at", "")) >= str(
                    prev.get("last_seen_at", "")
                ):
                    merged[item_id] = ser
        except Exception:
            pass
        finally:
            if owns_db and session is not None:
                session.close()

        items = list(merged.values())
        filtered: List[Dict[str, Any]] = []
        allowed = allowed_site_ids or set()
        for item in items:
            item_site = item.get("site_id")
            # Global alerts (site_id IS NULL) are platform-scope: only
            # all-sites principals may see them, mirroring acknowledge_alert.
            if not all_sites and (item_site is None or item_site not in allowed):
                continue
            if status and str(item.get("status", "")).lower() != status.lower():
                continue
            if severity and str(item.get("severity", "")).lower() != severity.lower():
                continue
            if not all_sites:
                # Avoid exposing host/worker identifiers to site-scoped principals
                item = {**item, "worker_id": None}
            filtered.append(item)

        filtered.sort(key=lambda x: str(x.get("last_seen_at") or ""), reverse=True)
        return filtered[: max(1, min(200, int(limit)))]

    def get_summary(
        self,
        *,
        allowed_site_ids: Optional[Set[str]] = None,
        all_sites: bool = True,
    ) -> Dict[str, Any]:
        """Summarizes active alert counts by severity without leaking cross-tenant rows."""
        recent = self.list_alerts(
            limit=100, allowed_site_ids=allowed_site_ids, all_sites=all_sites
        )
        by_sev = {"info": 0, "warning": 0, "critical": 0}
        active_total = 0
        for item in recent:
            if item.get("status") == "active":
                active_total += 1
                sev = str(item.get("severity", "warning")).lower()
                if sev in by_sev:
                    by_sev[sev] += 1
        return {
            "active_total": active_total,
            "active_by_severity": by_sev,
            "recent_count": len(recent),
        }

    def reset(self, *, clear_db: bool = True) -> None:
        """Clears in-memory, Redis, and optionally DB alert state (intended for tests)."""
        with self._lock:
            self._memory_alerts.clear()
        client = active_redis_client()
        if client is not None:
            try:
                client.delete(_ALERTS_REDIS_HASH)
            except Exception:
                pass
        if clear_db:
            db = None
            try:
                db = db_module.SessionLocal()
                db.query(OperationalAlertRecord).delete(synchronize_session=False)
                db.commit()
            except Exception:
                if db is not None:
                    try:
                        db.rollback()
                    except Exception:
                        pass
            finally:
                if db is not None:
                    db.close()


alert_manager = OperationalAlertManager()
metrics_registry = MetricsRegistry()
