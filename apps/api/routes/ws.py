"""
Durable Real-Time Threat Stream WebSocket Router & Shared Event Bus for SentinelTrace.

PR #5 Architecture (Durable DB Event Log + Low-Latency Redis Pub/Sub Hinting):
  - Persists EVERY guaranteed real-time event (both high-risk alerts and ordinary
    classifications) to ``realtime_events`` with a monotonic ``cursor`` (DB ``id``)
    and deterministic ``event_id``.
  - Buffers sanitized events in a bounded, fsynced durable disk WAL spool (``WS_DB_SPOOL_DIR``)
    if the DB is transiently unavailable and replays them idempotently across worker restarts
    once DB connectivity recovers.
  - Uses Redis Pub/Sub (``st:ws:events``) when healthy for sub-millisecond cross-worker
    delivery AND runs a periodic indexed DB cursor sweep even while Redis is healthy so
    subscriber disconnects or worker crashes after persistence recover automatically.
  - Supports unlimited cursor-based reconnect catch-up pagination, per-consumer durable
    checkpoints (``realtime_consumer_cursors``), idempotent client ACKs
    (``realtime_event_acks``), and server-side unacked delivery retries.
  - Enforces PR #4/RBAC permissions (``sessions.read``), MFA compliance, and strict
    per-website/cross-tenant isolation on WebSocket streams, catch-up, REST pagination, and ACKs.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
import tempfile
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, FrozenSet, List, Optional, Tuple

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect,
)
from pydantic import BaseModel, Field
from sqlalchemy import func, text
from sqlalchemy.dialects import postgresql as pg_dialect
from sqlalchemy.dialects import sqlite as sqlite_dialect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import packages.database.db as db_module
from apps.api.auth import (
    AdminPrincipal,
    _is_production_environment,
    _strict_super_admin_mfa,
    assert_site_access,
    authenticate_connection,
    filter_site_scope,
    require_permission,
)
from apps.api.config import settings
from apps.api.distributed import (
    WORKER_ID,
    WS_PUBSUB_CHANNEL,
    _mark_redis_unhealthy,
    active_redis_client,
    is_redis_configured,
    is_test_redis_override_active,
    probe_redis_health,
)
from apps.api.observability import alert_manager, metrics_registry
from packages.database.db import get_db
from packages.database.models import (
    RealtimeConsumerCursor,
    RealtimeDeliverySequence,
    RealtimeEventAck,
    RealtimeEventDelivery,
    RealtimeEventRecord,
)

try:
    import redis.asyncio as redis_async  # type: ignore
except ImportError:  # pragma: no cover
    redis_async = None  # type: ignore

router = APIRouter(tags=["WebSocket"])
logger = logging.getLogger("sentineltrace.ws")
_PROCESS_START_WALLTIME: float = time.time()

_ALLOWED_WS_FIELDS = (
    "type",
    "event_id",
    "event_type",
    "session_id",
    "site_id",
    "predicted_label",
    "risk_score",
    "confidence",
    "action",
    "seq",
    "timestamp",
    "is_alert",
    "origin_worker",
    "cursor",
    "durable",
    "delivery_attempt",
)

_MAX_SEEN_EVENT_IDS = 4096
_MAX_SOCKET_SEEN_IDS = 2048
_MAX_DB_SPOOL_SIZE = 2048
_MAX_PENDING_ACKS_PER_SOCKET = 2000
_SAFE_CLIENT_ID_RE = re.compile(r"[^a-zA-Z0-9_.\-:]")
_PROMOTE_LOCK = threading.Lock()
_PG_PROMOTE_ADVISORY_KEY = 74829103


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _resolve_retention_hours() -> int:
    try:
        val = int(
            os.getenv(
                "REALTIME_EVENT_RETENTION_HOURS",
                str(settings.REALTIME_EVENT_RETENTION_HOURS),
            )
        )
    except ValueError:
        val = settings.REALTIME_EVENT_RETENTION_HOURS
    return max(1, val)


def _resolve_catchup_page_size(override: Optional[int] = None) -> int:
    if override is not None:
        return max(1, min(500, int(override)))
    try:
        val = int(os.getenv("WS_CATCHUP_PAGE_SIZE", str(settings.WS_CATCHUP_PAGE_SIZE)))
    except ValueError:
        val = settings.WS_CATCHUP_PAGE_SIZE
    return max(10, min(500, val))


def _resolve_ack_timeout(override: Optional[float] = None) -> float:
    if override is not None:
        return max(0.01, float(override))
    try:
        val = float(
            os.getenv("WS_ACK_TIMEOUT_SECONDS", str(settings.WS_ACK_TIMEOUT_SECONDS))
        )
    except ValueError:
        val = settings.WS_ACK_TIMEOUT_SECONDS
    return max(0.05, val)


def _resolve_max_retries(override: Optional[int] = None) -> int:
    if override is not None:
        return max(1, int(override))
    try:
        val = int(
            os.getenv("WS_MAX_RETRY_ATTEMPTS", str(settings.WS_MAX_RETRY_ATTEMPTS))
        )
    except ValueError:
        val = settings.WS_MAX_RETRY_ATTEMPTS
    return max(1, min(20, val))


def _resolve_db_poll_interval() -> float:
    try:
        val = float(
            os.getenv(
                "WS_DB_POLL_INTERVAL_SECONDS",
                str(settings.WS_DB_POLL_INTERVAL_SECONDS),
            )
        )
    except ValueError:
        val = settings.WS_DB_POLL_INTERVAL_SECONDS
    return max(0.05, min(10.0, val))


def _resolve_max_db_spool_size(override: Optional[int] = None) -> int:
    if override is not None:
        return max(1, int(override))
    try:
        val = int(os.getenv("WS_DB_SPOOL_MAX_SIZE", str(settings.WS_DB_SPOOL_MAX_SIZE)))
    except ValueError:
        val = settings.WS_DB_SPOOL_MAX_SIZE
    return max(1, val)


def _default_temp_spool_dir() -> str:
    return os.path.abspath(
        os.path.join(tempfile.gettempdir(), "sentineltrace_ws_spool")
    )


def _system_temp_dir() -> str:
    return os.path.abspath(tempfile.gettempdir())


def _is_persistent_spool_path(path: str) -> bool:
    """
    Returns True only when ``path`` targets an explicitly configured directory
    outside the shared system temp root and its automatic ``sentineltrace_ws_spool``
    fallback directory.
    """
    if not path:
        return False
    if not os.path.isabs(path):
        return False
    norm = os.path.realpath(path)
    # Known temp roots are non-persistent on every OS (e.g. /tmp on a
    # Windows checkout, where tempfile.gettempdir() is elsewhere).
    temp_roots = {os.path.normcase(os.path.realpath(root)) for root in
                  (_default_temp_spool_dir(), _system_temp_dir(),
                   "/tmp", "/var/tmp", "/dev/shm")}
    # Exact temp roots only: an explicitly configured subdirectory is
    # operator-chosen (tests use tmp_path subdirs); the production
    # validator separately rejects temp-root spool configuration.
    return os.path.normcase(norm) not in temp_roots


def _resolve_raw_spool_dir_config(override: Optional[str] = None) -> str:
    if override is not None:
        return str(override).strip()
    if "WS_DB_SPOOL_DIR" in os.environ:
        return os.environ["WS_DB_SPOOL_DIR"].strip()
    return (getattr(settings, "WS_DB_SPOOL_DIR", "") or "").strip()


def _is_persistent_spool_required() -> bool:
    """
    Returns True when unconfigured ephemeral temp spooling must degrade readiness.
    Respects ``REQUIRE_PERSISTENT_SPOOL`` overrides; defaults to True whenever
    any production environment indicator is active.
    """
    if "REQUIRE_PERSISTENT_SPOOL" in os.environ:
        raw = os.environ["REQUIRE_PERSISTENT_SPOOL"].strip().lower()
        if raw in ("1", "true", "yes", "on"):
            return True
        if raw in ("0", "false", "no", "off"):
            return False
    if bool(getattr(settings, "REQUIRE_PERSISTENT_SPOOL", False)):
        return True
    return _is_production_environment()


def _resolve_spool_dir(override: Optional[str] = None) -> str:
    raw = _resolve_raw_spool_dir_config(override)
    if raw:
        return os.path.abspath(raw)
    return _default_temp_spool_dir()


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            process_query_limited = 0x1000
            still_active = 259
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            handle = kernel32.OpenProcess(process_query_limited, False, int(pid))
            if not handle:
                return ctypes.get_last_error() == 5
            try:
                exit_code = ctypes.c_ulong()
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return int(exit_code.value) == still_active
                return False
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return False


def _normalize_client_id(raw_client_id: Optional[str]) -> Optional[str]:
    if not raw_client_id:
        return None
    cleaned = _SAFE_CLIENT_ID_RE.sub("", str(raw_client_id).strip())[:80]
    return cleaned or None


def _normalize_site_scope(site_scope: Optional[str]) -> str:
    cleaned = _SAFE_CLIENT_ID_RE.sub("", str(site_scope or "ALL").strip())[:40]
    return cleaned or "ALL"


def build_consumer_key(
    principal: AdminPrincipal,
    client_id: Optional[str],
    site_scope: str = "ALL",
) -> Optional[str]:
    """Binds durable consumer checkpoints strictly to authenticated principal + site scope + client_id."""
    clean_cid = _normalize_client_id(client_id)
    if not clean_cid:
        return None
    clean_scope = _normalize_site_scope(site_scope)
    actor_key = principal.user_id or f"apikey:{principal.username}"
    return f"{actor_key}:{clean_scope}:{clean_cid}"[:160]


def sanitize_ws_event(payload: Dict[str, Any], *, worker_id: str) -> Dict[str, Any]:
    """
    Normalizes an event dict and strips any raw behavioral telemetry or sensitive metadata
    before persisting to ``realtime_events`` or publishing onto WebSocket streams.
    """
    clean: Dict[str, Any] = {}
    for k in _ALLOWED_WS_FIELDS:
        if k in payload and payload[k] is not None:
            clean[k] = payload[k]

    clean.setdefault("type", "session_event")
    clean.setdefault("event_type", "session.classified")
    clean.setdefault("timestamp", time.time())
    clean["origin_worker"] = str(clean.get("origin_worker") or worker_id)

    if not clean.get("event_id"):
        sid = str(clean.get("session_id") or "")
        site_id = str(clean.get("site_id") or "ALL")
        seq = str(clean.get("seq") or "")
        if sid and seq:
            digest = hashlib.sha256(
                f"{clean['event_type']}|{site_id}|{sid}|{seq}".encode("utf-8")
            ).hexdigest()[:20]
            clean["event_id"] = f"ev_{digest}"
        else:
            clean["event_id"] = f"ev_{secrets.token_hex(10)}"
    else:
        clean["event_id"] = str(clean["event_id"])[:64]

    if "cursor" in clean:
        try:
            clean["cursor"] = int(clean["cursor"])
        except (TypeError, ValueError):
            clean.pop("cursor", None)

    if "delivery_attempt" in clean:
        try:
            clean["delivery_attempt"] = max(1, int(clean["delivery_attempt"]))
        except (TypeError, ValueError):
            clean["delivery_attempt"] = 1

    if "is_alert" not in clean:
        lbl = str(clean.get("predicted_label") or "")
        action = str(clean.get("action") or "")
        try:
            risk = float(clean.get("risk_score") or 0.0)
        except (TypeError, ValueError):
            risk = 0.0
        clean["is_alert"] = bool(
            lbl in ("AGENTIC_AI", "TRADITIONAL_AUTOMATION")
            or action in ("BLOCK", "CHALLENGE")
            or risk >= 70.0
            or str(clean.get("event_type", "")).endswith((".alert", ".high_risk"))
        )
    else:
        clean["is_alert"] = bool(clean["is_alert"])

    return clean


def _build_sequence_key(clean: Dict[str, Any]) -> Optional[str]:
    site_id = clean.get("site_id") or "ALL"
    sid = clean.get("session_id")
    seq = clean.get("seq")
    if sid:
        return f"{clean.get('event_type', 'session.classified')}:{site_id}:{sid}:{seq or 1}"[
            :160
        ]
    return None


def _row_to_wire_payload(
    row: RealtimeEventRecord, *, include_origin: bool = True
) -> Dict[str, Any]:
    item = dict(row.payload) if isinstance(row.payload, dict) else {}
    item["event_id"] = row.event_id
    item.setdefault("event_type", row.event_type)
    item.setdefault("type", "session_event")
    if row.site_id is not None:
        item.setdefault("site_id", row.site_id)
    if row.session_id is not None:
        item.setdefault("session_id", row.session_id)
    item["is_alert"] = bool(row.is_alert)
    item["durable"] = True
    if row.commit_seq is not None:
        item["cursor"] = int(row.commit_seq)
    else:
        item.pop("cursor", None)
    if include_origin:
        item.setdefault("origin_worker", row.origin_worker)
    else:
        item.pop("origin_worker", None)
    return item


def promote_committed_events_sync(
    db: Optional[Session] = None,
    *,
    batch_limit: int = 500,
    target_event_id: Optional[str] = None,
) -> Tuple[int, Optional[int]]:
    """
    Gap-safe committed cursor assigner.

    Assigns strictly monotonic, contiguous ``commit_seq`` values ONLY to rows whose inserting
    transaction has already committed and is visible in commit order. Prevents concurrent
    transactions that obtain lower auto-increment ``id``s and commit slowly from ever being
    skipped past higher-numbered faster commits.

    Returns ``(promoted_count, target_commit_seq_if_requested)``.
    """
    owns = db is None
    with _PROMOTE_LOCK:
        session = db
        try:
            if owns:
                session = db_module.SessionLocal()

            # Fast probe: skip locking if no committed unpromoted rows exist
            unpromoted_exists = (
                session.query(RealtimeEventRecord.id)
                .filter(RealtimeEventRecord.commit_seq.is_(None))
                .limit(1)
                .first()
            )
            if unpromoted_exists is None:
                target_seq: Optional[int] = None
                if target_event_id:
                    found = (
                        session.query(RealtimeEventRecord.commit_seq)
                        .filter(RealtimeEventRecord.event_id == target_event_id)
                        .first()
                    )
                    if found and found[0] is not None:
                        target_seq = int(found[0])
                return 0, target_seq

            bind = session.get_bind()
            dialect = bind.dialect.name if bind is not None else "sqlite"
            if dialect == "postgresql":
                session.execute(
                    text("SELECT pg_advisory_xact_lock(:k)"),
                    {"k": _PG_PROMOTE_ADVISORY_KEY},
                )
                session.expire_all()
                session.execute(
                    text(
                        "INSERT INTO realtime_delivery_seq (id, last_commit_seq, updated_at) "
                        "VALUES (1, 0, CURRENT_TIMESTAMP) ON CONFLICT (id) DO NOTHING"
                    )
                )
                seq_row = (
                    session.query(RealtimeDeliverySequence)
                    .filter(RealtimeDeliverySequence.id == 1)
                    .with_for_update()
                    .first()
                )
            else:
                if dialect == "sqlite":
                    session.execute(
                        text(
                            "INSERT OR IGNORE INTO realtime_delivery_seq (id, last_commit_seq, updated_at) "
                            "VALUES (1, 0, CURRENT_TIMESTAMP)"
                        )
                    )
                    # Take write lock before SELECT so concurrent workers cannot overlap commit_seq assignment
                    session.execute(
                        text(
                            "UPDATE realtime_delivery_seq SET updated_at = CURRENT_TIMESTAMP WHERE id = 1"
                        )
                    )
                    session.expire_all()
                seq_row = (
                    session.query(RealtimeDeliverySequence)
                    .filter(RealtimeDeliverySequence.id == 1)
                    .first()
                )
                if seq_row is None:
                    seq_row = RealtimeDeliverySequence(
                        id=1, last_commit_seq=0, updated_at=_utcnow()
                    )
                    session.add(seq_row)
                    session.flush()

            max_existing = int(
                session.query(func.max(RealtimeEventRecord.commit_seq)).scalar() or 0
            )
            cur_seq = max(int(seq_row.last_commit_seq or 0), max_existing)
            total_promoted = 0

            while True:
                rows = (
                    session.query(RealtimeEventRecord)
                    .filter(RealtimeEventRecord.commit_seq.is_(None))
                    .order_by(RealtimeEventRecord.id.asc())
                    .limit(batch_limit)
                    .all()
                )
                if not rows:
                    break
                for row in rows:
                    cur_seq += 1
                    row.commit_seq = cur_seq
                    base_payload = (
                        dict(row.payload) if isinstance(row.payload, dict) else {}
                    )
                    base_payload["cursor"] = cur_seq
                    base_payload["durable"] = True
                    row.payload = base_payload
                seq_row.last_commit_seq = cur_seq
                seq_row.updated_at = _utcnow()
                session.flush()
                total_promoted += len(rows)
                if len(rows) < batch_limit:
                    break

            target_seq = None
            if target_event_id:
                found = (
                    session.query(RealtimeEventRecord.commit_seq)
                    .filter(RealtimeEventRecord.event_id == target_event_id)
                    .first()
                )
                if found and found[0] is not None:
                    target_seq = int(found[0])

            if owns:
                session.commit()
            return total_promoted, target_seq
        except Exception as exc:
            if owns and session is not None:
                session.rollback()
            logger.warning("ws_promote_commit_seq_failed err=%s", type(exc).__name__)
            return 0, None
        finally:
            if owns and session is not None:
                session.close()


def persist_realtime_event_in_session(
    db: Session,
    payload: Dict[str, Any],
    *,
    worker_id: str,
) -> Tuple[Dict[str, Any], bool]:
    """
    Idempotently inserts an event into ``realtime_events`` inside the caller's open SQLAlchemy
    transaction with ``commit_seq=None`` (promoted monotonically upon visibility after commit).
    """
    clean = sanitize_ws_event(payload, worker_id=worker_id)
    existing = (
        db.query(RealtimeEventRecord)
        .filter(RealtimeEventRecord.event_id == clean["event_id"])
        .first()
    )
    if existing is not None:
        if existing.commit_seq is not None:
            clean["cursor"] = int(existing.commit_seq)
        else:
            clean.pop("cursor", None)
        clean["durable"] = True
        return clean, False

    ts = clean.get("timestamp")
    created_at = (
        datetime.fromtimestamp(float(ts), tz=timezone.utc).replace(tzinfo=None)
        if isinstance(ts, (int, float))
        else _utcnow()
    )
    expires_at = created_at + timedelta(hours=_resolve_retention_hours())
    wire = {
        k: v
        for k, v in clean.items()
        if k not in ("origin_worker", "cursor", "durable")
    }
    wire["durable"] = True
    rec = RealtimeEventRecord(
        event_id=clean["event_id"],
        event_type=str(clean.get("event_type") or "session.classified"),
        site_id=clean.get("site_id"),
        session_id=clean.get("session_id"),
        sequence_key=_build_sequence_key(clean),
        commit_seq=None,
        is_alert=bool(clean.get("is_alert", False)),
        origin_worker=str(clean.get("origin_worker") or worker_id),
        payload=wire,
        created_at=created_at,
        expires_at=expires_at,
    )
    db.add(rec)
    db.flush()
    clean.pop("cursor", None)
    clean["durable"] = True
    return clean, True


@dataclass
class _PendingAck:
    event_id: str
    cursor: int
    wire: Dict[str, Any]
    site_id: Optional[str]
    first_sent_mono: float
    last_sent_mono: float
    attempts: int = 1


class _RealtimeAckRequest(BaseModel):
    site_id: str = Field(default="ALL", max_length=64)
    client_id: Optional[str] = Field(default=None, max_length=80)
    event_ids: List[str] = Field(default_factory=list, max_length=500)
    cursor: Optional[int] = Field(default=None, ge=0)


class ConnectionManager:
    """
    Manages authenticated, site-scoped WebSocket connections and cross-worker durable
    event delivery backed by ``realtime_events`` + Redis Pub/Sub low-latency fan-out.
    """

    def __init__(
        self,
        worker_id: Optional[str] = None,
        *,
        max_db_spool_size: Optional[int] = None,
        spool_dir: Optional[str] = None,
        spool_file_path: Optional[str] = None,
    ) -> None:
        self.worker_id: str = worker_id or WORKER_ID
        self._max_db_spool_size: int = _resolve_max_db_spool_size(max_db_spool_size)
        self._explicit_spool_path: bool = bool(spool_file_path)
        self._explicit_spool_arg: bool = bool(spool_file_path) or (
            spool_dir is not None and str(spool_dir).strip() != ""
        )
        if spool_file_path:
            self._spool_path: str = os.path.abspath(spool_file_path)
            self._spool_dir: str = os.path.dirname(self._spool_path)
        else:
            self._spool_dir = _resolve_spool_dir(spool_dir)
            safe_wid = re.sub(r"[^a-zA-Z0-9_.\-]", "_", self.worker_id)[:64] or "worker"
            self._spool_path = os.path.join(
                self._spool_dir, f"ws_spool_{safe_wid}.jsonl"
            )
        self.active_connections: Dict[str, List[WebSocket]] = {}
        self._ws_refs: Dict[int, WebSocket] = {}
        # Unique token per registration: id(ws) can be reused by a new
        # socket after disconnect, so identity checks keyed by id alone
        # cannot distinguish a stale holder from the new registration.
        self._ws_tokens: Dict[int, object] = {}
        self._ws_scopes: Dict[int, Optional[FrozenSet[str]]] = {}
        self._ws_site_scopes: Dict[int, str] = {}
        self._ws_consumers: Dict[int, str] = {}
        self._ws_revalidators: Dict[int, Any] = {}
        self._seen_events: "OrderedDict[str, float]" = OrderedDict()
        self._socket_sent_ids: Dict[int, "OrderedDict[str, float]"] = {}
        self._socket_acked_ids: Dict[int, "OrderedDict[str, float]"] = {}
        self._pending_acks: Dict[int, Dict[str, _PendingAck]] = {}
        self._pending_db_spool: Deque[Dict[str, Any]] = deque()
        self._spool_lock = threading.Lock()
        self._persist_lock = threading.Lock()
        self._delivery_state_lock = threading.RLock()
        self._pubsub_status: str = "disabled"  # connected | reconnecting | disabled
        self._db_cursor: int = 0
        self._last_db_poll_mono: float = 0.0
        self._last_retry_check_mono: float = 0.0
        self._last_reauth_mono: float = 0.0
        self._bus_task: Optional[asyncio.Task] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._last_reported_condition: Optional[str] = None
        self._spool_write_healthy: bool = True
        self._spool_fallback: bool = False
        self._spool_configured_error: Optional[str] = None
        self._spool_last_error: Optional[str] = None
        self._spool_overflow_count: int = 0
        self._spool_dropped_count: int = 0
        self._spool_write_failures: int = 0
        self._spool_replay_success: int = 0
        self._spool_replay_failures: int = 0
        with self._spool_lock:
            self._probe_spool_directory_locked()
            self._load_disk_spool_locked(self._spool_path)

    def connection_count(self) -> int:
        with self._delivery_state_lock:
            return len(self._ws_refs)

    def pending_ack_count(self) -> int:
        with self._delivery_state_lock:
            return sum(len(entries) for entries in self._pending_acks.values())

    def _pending_ack_oldest_age_seconds(self) -> float:
        now_mono = time.monotonic()
        with self._delivery_state_lock:
            oldest: Optional[float] = None
            for entries in self._pending_acks.values():
                for entry in entries.values():
                    if oldest is None or entry.first_sent_mono < oldest:
                        oldest = entry.first_sent_mono
            if oldest is None:
                return 0.0
            return round(max(0.0, now_mono - oldest), 4)

    def _sync_pending_ack_metric(self) -> None:
        metrics_registry.set_ws_pending_acks(
            self.pending_ack_count(),
            oldest_age_seconds=self._pending_ack_oldest_age_seconds(),
        )

    def _remember_event_id(self, event_id: str) -> bool:
        """Records ``event_id`` in bounded worker LRU. Returns False if already seen."""
        if not event_id:
            return True
        if event_id in self._seen_events:
            self._seen_events.move_to_end(event_id)
            return False
        self._seen_events[event_id] = time.monotonic()
        while len(self._seen_events) > _MAX_SEEN_EVENT_IDS:
            self._seen_events.popitem(last=False)
        return True

    def _is_current_registration_locked(
        self, ws: WebSocket, token: Optional[object] = None
    ) -> bool:
        """True iff ``ws`` is still the registered socket for its id.

        Caller must hold ``_delivery_state_lock``. When ``token`` is given
        it must also match the token issued at connect time, so a stale
        holder cannot act on a new socket that reused the same id (or on
        the same object re-registered after a disconnect).
        """
        ws_id = id(ws)
        if self._ws_refs.get(ws_id) is not ws:
            return False
        return token is None or self._ws_tokens.get(ws_id) is token

    def _remember_socket_event(
        self, ws_id: int, event_id: str, *, ws: Optional[WebSocket] = None
    ) -> bool:
        if not event_id:
            return True
        with self._delivery_state_lock:
            # Never create a ring for an unregistered socket: an orphan
            # ring keyed by a dead id(ws) would be inherited by whatever
            # socket later reuses that id and could suppress its delivery.
            if ws is not None:
                if self._ws_refs.get(ws_id) is not ws:
                    return False
            elif ws_id not in self._ws_refs:
                return False
            ring = self._socket_sent_ids.setdefault(ws_id, OrderedDict())
            if event_id in ring:
                ring.move_to_end(event_id)
                return False
            ring[event_id] = time.monotonic()
            while len(ring) > _MAX_SOCKET_SEEN_IDS:
                ring.popitem(last=False)
            return True

    def _remember_socket_ack(
        self, ws_id: int, event_id: str, *, ws: Optional[WebSocket] = None
    ) -> bool:
        with self._delivery_state_lock:
            if ws is not None:
                if self._ws_refs.get(ws_id) is not ws:
                    return False
            elif ws_id not in self._ws_refs:
                return False
            ring = self._socket_acked_ids.setdefault(ws_id, OrderedDict())
            if event_id in ring:
                ring.move_to_end(event_id)
                return False
            ring[event_id] = time.monotonic()
            while len(ring) > _MAX_SOCKET_SEEN_IDS:
                ring.popitem(last=False)
            return True

    def _has_delivered_in_memory(
        self, consumer_key: Optional[str], candidate_ids: List[str]
    ) -> set[str]:
        """Checks live in-flight socket delivery records for a matching consumer_key."""
        if not consumer_key or not candidate_ids:
            return set()
        wanted = set(candidate_ids)
        found: set[str] = set()
        with self._delivery_state_lock:
            for ws_id, ck in self._ws_consumers.items():
                if ck != consumer_key:
                    continue
                pending = self._pending_acks.get(ws_id)
                if pending:
                    found.update(wanted.intersection(pending.keys()))
                sent_ring = self._socket_sent_ids.get(ws_id)
                if sent_ring:
                    found.update(wanted.intersection(sent_ring.keys()))
        return found

    def _record_deliveries_sync(
        self,
        entries: List[Tuple[str, str, int, Optional[str]]],
        *,
        channel: str = "ws",
        db: Optional[Session] = None,
    ) -> int:
        """Idempotently records server-side event deliveries per authenticated consumer_key."""
        if not entries:
            return 0
        dedup: Dict[Tuple[str, str], Dict[str, Any]] = {}
        now = _utcnow()
        clean_chan = (channel or "ws")[:16]
        for ck, ev_id, ev_cursor, site_id in entries:
            if not ck or not ev_id or ev_cursor is None or int(ev_cursor) <= 0:
                continue
            key = (str(ck)[:160], str(ev_id)[:64])
            if key not in dedup:
                dedup[key] = {
                    "consumer_key": key[0],
                    "event_id": key[1],
                    "event_cursor": int(ev_cursor),
                    "site_id": str(site_id)[:64] if site_id else None,
                    "delivery_channel": clean_chan,
                    "delivered_at": now,
                }
        if not dedup:
            return 0

        payloads = list(dedup.values())
        owns = db is None
        session = db
        try:
            if owns:
                session = db_module.SessionLocal()
            bind = session.get_bind()
            dialect = bind.dialect.name if bind is not None else "sqlite"
            inserted_count = 0

            # Keep chunks <=100 rows so older SQLite parameter caps are never exceeded
            for start in range(0, len(payloads), 100):
                chunk = payloads[start : start + 100]
                if dialect == "sqlite":
                    stmt = (
                        sqlite_dialect.insert(RealtimeEventDelivery)
                        .values(chunk)
                        .on_conflict_do_nothing(
                            index_elements=["consumer_key", "event_id"]
                        )
                    )
                    res = session.execute(stmt)
                    inserted_count += int(res.rowcount or 0)
                elif dialect == "postgresql":
                    stmt = (
                        pg_dialect.insert(RealtimeEventDelivery)
                        .values(chunk)
                        .on_conflict_do_nothing(
                            index_elements=["consumer_key", "event_id"]
                        )
                    )
                    res = session.execute(stmt)
                    inserted_count += int(res.rowcount or 0)
                else:
                    for item in chunk:
                        try:
                            with session.begin_nested():
                                session.add(RealtimeEventDelivery(**item))
                            inserted_count += 1
                        except IntegrityError:
                            pass

            if owns:
                session.commit()
            return inserted_count
        except Exception as exc:
            if owns and session is not None:
                session.rollback()
            logger.warning(
                "ws_record_deliveries_failed channel=%s err=%s",
                clean_chan,
                type(exc).__name__,
            )
            return 0
        finally:
            if owns and session is not None:
                session.close()

    def _load_disk_spool_locked(self, path: str) -> int:
        if not path or not os.path.isfile(path):
            return 0
        loaded = 0
        corrupt_lines = 0
        existing_ids = {
            str(x.get("event_id")) for x in self._pending_db_spool if x.get("event_id")
        }
        try:
            with open(path, "r", encoding="utf-8") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                    except Exception:
                        corrupt_lines += 1
                        continue
                    if not isinstance(item, dict) or not item.get("event_id"):
                        corrupt_lines += 1
                        continue
                    eid = str(item["event_id"])
                    if eid in existing_ids:
                        continue
                    if len(self._pending_db_spool) >= self._max_db_spool_size:
                        dropped = self._pending_db_spool.popleft()
                        existing_ids.discard(str(dropped.get("event_id")))
                        metrics_registry.record_ws_event(spool_dropped=1)
                    self._pending_db_spool.append(item)
                    existing_ids.add(eid)
                    loaded += 1
            if corrupt_lines > 0:
                # Rewrite clean spool so a crash-truncated final line cannot
                # poison the next append (which would join the partial line).
                try:
                    tmp_path = path + ".rewrite"
                    with open(tmp_path, "w", encoding="utf-8") as out:
                        for item in self._pending_db_spool:
                            out.write(json.dumps(item, separators=(",", ":")) + "\n")
                        out.flush(); os.fsync(out.fileno())
                    os.replace(tmp_path, path)
                except Exception:
                    pass
                logger.warning(
                    "ws_disk_spool_corrupt_lines_skipped count=%d path=%s",
                    corrupt_lines,
                    os.path.basename(path),
                )
        except Exception as exc:
            logger.warning("ws_disk_spool_load_failed err=%s", type(exc).__name__)
        return loaded

    def _probe_spool_directory_locked(self) -> bool:
        """Verifies WAL spool directory exists and accepts writes; marks write health false if unwritable."""
        if not self._spool_dir:
            self._spool_write_healthy = False
            self._spool_last_error = "SpoolDirUnconfigured"
            return False
        probe_path = os.path.join(
            self._spool_dir, f".st_spool_probe_{os.getpid()}_{id(self)}"
        )
        try:
            os.makedirs(self._spool_dir, exist_ok=True)
            with open(probe_path, "w", encoding="utf-8") as fh:
                fh.write("")
                fh.flush()
            if os.path.exists(probe_path):
                os.unlink(probe_path)
            self._spool_write_healthy = True
            self._spool_last_error = None
            return True
        except Exception as exc:
            try:
                if os.path.exists(probe_path):
                    os.unlink(probe_path)
            except Exception:
                pass
            # Configured persistent dir unwritable (e.g. volume owned by
            # root): fall back to ephemeral temp spool so live delivery
            # keeps working. Status stays honestly degraded (not durable),
            # instead of critical with every write failing.
            # Windows raises FileNotFoundError (errno 2), not
            # NotADirectoryError, when a regular file sits in the spool
            # path (blocker/spool); treat it the same way.
            if ((isinstance(exc, (NotADirectoryError, FileNotFoundError))
                    or (isinstance(exc, PermissionError)
                        and not self._explicit_spool_arg))
                    and not self._explicit_spool_path and not self._spool_fallback):
                fallback_dir = _default_temp_spool_dir()
                if os.path.abspath(fallback_dir) != os.path.abspath(self._spool_dir):
                    logger.error(
                        "ws_disk_spool_configured_dir_unwritable dir=%s err=%s; "
                        "falling back to ephemeral temp spool (degraded, not durable)",
                        self._spool_dir, type(exc).__name__,
                    )
                    self._spool_configured_error = type(exc).__name__
                    self._spool_fallback = True
                    self._spool_dir = fallback_dir
                    safe_wid = re.sub(r"[^a-zA-Z0-9_.\-]", "_", self.worker_id)[:64] or "worker"
                    self._spool_path = os.path.join(
                        self._spool_dir, f"ws_spool_{safe_wid}.jsonl")
                    return self._probe_spool_directory_locked()
            self._spool_write_healthy = False
            self._spool_last_error = type(exc).__name__
            self._spool_write_failures += 1
            metrics_registry.record_ws_event(spool_write_failures=1)
            logger.error(
                "ws_disk_spool_write_failed op=probe dir=%s err=%s errno=%s write_healthy=false",
                self._spool_dir,
                type(exc).__name__,
                getattr(exc, "errno", None),
            )
            return False

    def is_persistent_spool_configured(self) -> bool:
        """
        True only when spool storage uses an explicitly configured persistent
        directory rather than falling back to ephemeral OS temporary storage.
        """
        if self._spool_fallback:
            return False
        if self._explicit_spool_arg:
            return _is_persistent_spool_path(self._spool_dir)
        raw = _resolve_raw_spool_dir_config()
        if not raw:
            return False
        return _is_persistent_spool_path(os.path.abspath(raw))

    def _record_spool_write_failure_locked(
        self, op: str, exc: Exception, *, message: str
    ) -> None:
        self._spool_write_healthy = False
        self._spool_last_error = type(exc).__name__
        self._spool_write_failures += 1
        metrics_registry.record_ws_event(spool_write_failures=1)
        metrics_registry.record_worker_processing_failure(1)
        logger.error(
            "ws_disk_spool_write_failed op=%s err=%s errno=%s write_healthy=false",
            op,
            type(exc).__name__,
            getattr(exc, "errno", None),
        )
        alert_manager.emit_alert(
            alert_key="spool:write_failure",
            severity="critical",
            component="spool",
            event_type="spool_write_failure",
            message=message,
            details={
                "operation": op,
                "error_type": type(exc).__name__,
                "spool_write_failures": self._spool_write_failures,
            },
        )

    def _append_spool_disk_locked(self, item: Dict[str, Any]) -> bool:
        try:
            if self._spool_dir:
                os.makedirs(self._spool_dir, exist_ok=True)
            line = json.dumps(item, separators=(",", ":")) + "\n"
            with open(self._spool_path, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            self._spool_write_healthy = True
            self._spool_last_error = None
            return True
        except Exception as exc:
            self._record_spool_write_failure_locked(
                "append",
                exc,
                message="Failed to write durable event to WebSocket disk-outage WAL spool.",
            )
            return False

    def _rewrite_spool_disk_locked(self) -> bool:
        tmp_path = f"{self._spool_path}.tmp_{os.getpid()}"
        try:
            if not self._pending_db_spool:
                if os.path.exists(self._spool_path):
                    os.unlink(self._spool_path)
                self._spool_write_healthy = True
                self._spool_last_error = None
                return True
            if self._spool_dir:
                os.makedirs(self._spool_dir, exist_ok=True)
            with open(tmp_path, "w", encoding="utf-8") as fh:
                for entry in self._pending_db_spool:
                    fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self._spool_path)
            self._spool_write_healthy = True
            self._spool_last_error = None
            return True
        except Exception as exc:
            try:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
            except Exception:
                pass
            self._record_spool_write_failure_locked(
                "rewrite",
                exc,
                message="Failed to rewrite/compact WebSocket disk-outage WAL spool.",
            )
            return False

    def recover_orphaned_spools_sync(self) -> int:
        """
        Adopts leftover disk spool WAL files from dead worker PIDs or prior container
        restarts (including same-PID container restarts such as PID 1) without touching
        live sibling worker files or deleting claim WALs if rewrite fails.
        """
        if (
            self._explicit_spool_path
            or not self._spool_dir
            or not os.path.isdir(self._spool_dir)
        ):
            return 0
        adopted = 0
        my_pid = os.getpid()
        pid_pat = re.compile(r"^ws_spool_w_(\d+)_.*\.jsonl$")
        stale_claim_pat = re.compile(r"^(ws_spool_w_(\d+)_.*\.jsonl)\.claiming_(\d+)$")
        try:
            names = os.listdir(self._spool_dir)
        except Exception:
            return 0
        # First restore abandoned .claiming_<pid> files from crashed claimers
        for name in list(names):
            cm = stale_claim_pat.match(name)
            if not cm:
                continue
            orig_name = cm.group(1)
            claimer_pid = int(cm.group(3))
            stale_path = os.path.join(self._spool_dir, name)
            restored_path = os.path.join(self._spool_dir, orig_name)
            if claimer_pid != my_pid:
                if _is_pid_alive(claimer_pid):
                    continue
            else:
                try:
                    if os.path.getmtime(stale_path) >= _PROCESS_START_WALLTIME:
                        continue
                except OSError:
                    continue
            if not os.path.exists(restored_path):
                try:
                    os.replace(stale_path, restored_path)
                except OSError:
                    continue
        try:
            names = os.listdir(self._spool_dir)
        except Exception:
            return 0
        for name in names:
            m = pid_pat.match(name)
            if not m:
                continue
            cand_path = os.path.join(self._spool_dir, name)
            if os.path.abspath(cand_path) == os.path.abspath(self._spool_path):
                continue
            owner_pid = int(m.group(1))
            if owner_pid != my_pid:
                if _is_pid_alive(owner_pid):
                    continue
            else:
                try:
                    # Inside the same PID (e.g. PID 1 across container restarts), skip files
                    # created after this process booted while adopting pre-boot crashed WALs.
                    if os.path.getmtime(cand_path) >= _PROCESS_START_WALLTIME:
                        continue
                except OSError:
                    continue
            claim_path = f"{cand_path}.claiming_{my_pid}"
            try:
                os.replace(cand_path, claim_path)
            except (FileNotFoundError, PermissionError, OSError):
                continue
            try:
                unlink_claim = False
                rewrite_ok = True
                last_err: Optional[str] = None
                with self._spool_lock:
                    count = self._load_disk_spool_locked(claim_path)
                    if count > 0:
                        rewrite_ok = self._rewrite_spool_disk_locked()
                        if rewrite_ok:
                            adopted += count
                            unlink_claim = True
                        else:
                            self._spool_replay_failures += 1
                            last_err = self._spool_last_error
                    else:
                        unlink_claim = True
                if unlink_claim and os.path.exists(claim_path):
                    os.unlink(claim_path)
                elif not rewrite_ok:
                    # Preserve orphan events on disk so another restart recovers once space returns.
                    try:
                        if os.path.exists(claim_path) and not os.path.exists(cand_path):
                            os.replace(claim_path, cand_path)
                    except OSError:
                        pass
                    metrics_registry.record_ws_event(spool_replay_failures=1)
                    metrics_registry.record_worker_processing_failure(1)
                    alert_manager.emit_alert(
                        alert_key="spool:recovery_failure",
                        severity="critical",
                        component="spool",
                        event_type="db_recovery_failure",
                        message="Failed to persist adopted orphan spool WAL; orphan file preserved on disk.",
                        details={"error_type": last_err or "RewriteFailed"},
                    )
            except Exception as exc:
                try:
                    if os.path.exists(claim_path) and not os.path.exists(cand_path):
                        os.replace(claim_path, cand_path)
                except OSError:
                    pass
                with self._spool_lock:
                    self._spool_replay_failures += 1
                metrics_registry.record_ws_event(spool_replay_failures=1)
                metrics_registry.record_worker_processing_failure(1)
                logger.warning(
                    "ws_orphan_spool_adopt_failed err=%s", type(exc).__name__
                )
                alert_manager.emit_alert(
                    alert_key="spool:recovery_failure",
                    severity="critical",
                    component="spool",
                    event_type="db_recovery_failure",
                    message="Failed to adopt orphaned WebSocket spool WAL file.",
                    details={"error_type": type(exc).__name__},
                )
        if adopted > 0:
            metrics_registry.record_ws_event(recovery_events=adopted)
            logger.info("ws_orphan_spool_adopted count=%d", adopted)
        return adopted

    def _enqueue_db_spool(self, volatile_copy: Dict[str, Any]) -> None:
        eid = str(volatile_copy.get("event_id") or "")
        emit_overflow_alert = False
        capacity_severity: Optional[str] = None
        util_pct = 0.0
        cur_depth = 0
        with self._spool_lock:
            if eid and any(
                str(x.get("event_id")) == eid for x in self._pending_db_spool
            ):
                return
            overflowed = False
            if len(self._pending_db_spool) >= self._max_db_spool_size:
                dropped = self._pending_db_spool.popleft()
                overflowed = True
                emit_overflow_alert = True
                self._spool_overflow_count += 1
                self._spool_dropped_count += 1
                metrics_registry.record_ws_event(
                    spool_dropped=1, spool_overflows=1
                )
                logger.error(
                    "ws_db_spool_overflow dropped_event_id=%s site_id=%s capacity=%d",
                    dropped.get("event_id"),
                    dropped.get("site_id"),
                    self._max_db_spool_size,
                )
            metrics_registry.record_ws_event(spooled=1)
            self._pending_db_spool.append(dict(volatile_copy))
            cur_depth = len(self._pending_db_spool)
            util_pct = round(
                min(100.0, (cur_depth / max(1, self._max_db_spool_size)) * 100.0),
                2,
            )
            if util_pct >= float(settings.SPOOL_CRITICAL_PCT):
                capacity_severity = "critical"
            elif util_pct >= float(settings.SPOOL_WARN_PCT):
                capacity_severity = "warning"
            if overflowed:
                self._rewrite_spool_disk_locked()
            else:
                self._append_spool_disk_locked(volatile_copy)

        if emit_overflow_alert:
            alert_manager.emit_alert(
                alert_key="spool:overflow",
                severity="critical",
                component="spool",
                event_type="spool_overflow",
                message=(
                    f"WebSocket DB outage spool overflowed (capacity={self._max_db_spool_size}); "
                    "oldest event dropped."
                ),
                details={
                    "spool_depth": cur_depth,
                    "spool_capacity": self._max_db_spool_size,
                    "spool_overflow_count": self._spool_overflow_count,
                    "spool_dropped_count": self._spool_dropped_count,
                },
            )
        if capacity_severity is not None:
            alert_manager.emit_alert(
                alert_key="spool:capacity",
                severity=capacity_severity,
                component="spool",
                event_type=f"spool_capacity_{capacity_severity}",
                message=(
                    f"WebSocket DB outage spool reached {util_pct:.1f}% capacity "
                    f"({cur_depth}/{self._max_db_spool_size})."
                ),
                details={
                    "spool_depth": cur_depth,
                    "spool_capacity": self._max_db_spool_size,
                    "utilization_pct": util_pct,
                },
            )

    def get_status_snapshot(self) -> Dict[str, Any]:
        redis_health = probe_redis_health()
        redis_configured = bool(redis_health["configured"])
        redis_ok = redis_health["status"] == "healthy"
        if redis_configured and not redis_ok:
            condition = "degraded"
            backend = "database"
        elif redis_configured and redis_ok:
            condition = "healthy"
            backend = "redis"
        else:
            condition = "healthy"
            backend = "database"

        now_ts = time.time()
        with self._spool_lock:
            spooled_len = len(self._pending_db_spool)
            spool_write_healthy = bool(self._spool_write_healthy)
            last_spool_err = self._spool_last_error
            oldest_spool_age = 0.0
            if self._pending_db_spool:
                head_ts = self._pending_db_spool[0].get("timestamp")
                if isinstance(head_ts, (int, float)) and head_ts > 0:
                    oldest_spool_age = round(max(0.0, now_ts - float(head_ts)), 4)
            overflow_cnt = self._spool_overflow_count
            dropped_cnt = self._spool_dropped_count
            write_failures = self._spool_write_failures
            replay_ok = self._spool_replay_success
            replay_err = self._spool_replay_failures

        spool_persistent_configured = self.is_persistent_spool_configured()
        spool_persistent_required = _is_persistent_spool_required()
        spool_durable = bool(spool_write_healthy and spool_persistent_configured)
        spool_storage_mode = (
            "persistent_volume" if spool_persistent_configured else "ephemeral_temp"
        )
        raw_spool_cfg = _resolve_raw_spool_dir_config()
        spool_dir_configured = bool(raw_spool_cfg) or bool(self._explicit_spool_arg)

        if not spool_write_healthy or (
            spool_persistent_required and not spool_persistent_configured
        ):
            condition = "degraded"
        cap = max(1, int(self._max_db_spool_size))
        util_pct = round(min(100.0, (spooled_len / cap) * 100.0), 2)
        return {
            "type": "ws_status",
            "status": condition,
            "realtime_backend": backend,
            "backend": backend,
            "redis_status": redis_health["status"],
            "pubsub_status": self._pubsub_status,
            "active_connections": self.connection_count(),
            "pending_acks": self.pending_ack_count(),
            "oldest_pending_ack_age_seconds": self._pending_ack_oldest_age_seconds(),
            "spooled_events": spooled_len,
            "spool_capacity": cap,
            "spool_utilization_pct": util_pct,
            "spool_utilization_ratio": round(min(1.0, spooled_len / cap), 4),
            "spool_overflow_count": overflow_cnt,
            "spool_dropped_count": dropped_cnt,
            "spool_write_failures": write_failures,
            "spool_replay_success": replay_ok,
            "spool_replay_failures": replay_err,
            "oldest_spool_age_seconds": oldest_spool_age,
            "spool_write_healthy": spool_write_healthy,
            "spool_persistent_configured": spool_persistent_configured,
            "spool_persistent_required": spool_persistent_required,
            "spool_storage_mode": spool_storage_mode,
            "spool_durable": spool_durable,
            "spool_last_error": last_spool_err,
            "spool_fallback": bool(getattr(self, "_spool_fallback", False)),
            "spool_configured_error": getattr(self, "_spool_configured_error", None),
            "spool_dir_configured": spool_dir_configured,
            "spool_backend": "disk_wal",
            "db_cursor": self._db_cursor,
            "worker_id": self.worker_id,
            "timestamp": now_ts,
        }

    def _init_db_cursor_sync(self) -> int:
        promote_committed_events_sync()
        db = None
        try:
            db = db_module.SessionLocal()
            max_seq = db.query(func.max(RealtimeEventRecord.commit_seq)).scalar()
            return int(max_seq or 0)
        except Exception as exc:
            logger.warning("ws_init_db_cursor_failed err=%s", type(exc).__name__)
            return 0
        finally:
            if db is not None:
                db.close()

    async def start(self) -> None:
        """Starts the cross-worker Redis Pub/Sub subscriber + durable DB cursor sweep."""
        if self._bus_task is not None and not self._bus_task.done():
            return
        await asyncio.to_thread(self.flush_pending_db_events_sync)
        self._db_cursor = await asyncio.to_thread(self._init_db_cursor_sync)
        self._stop_event = asyncio.Event()
        self._bus_task = asyncio.create_task(self._run_bus_loop())

    async def stop(self) -> None:
        """Stops the background subscriber/poller cleanly."""
        if self._stop_event is not None:
            self._stop_event.set()
        if self._bus_task is not None:
            try:
                await asyncio.wait_for(self._bus_task, timeout=2.0)
            except asyncio.TimeoutError:
                self._bus_task.cancel()
                try:
                    await self._bus_task
                except (asyncio.CancelledError, Exception):
                    pass
            except Exception as exc:
                logger.warning("ws_bus_stop_error err=%s", type(exc).__name__)
            self._bus_task = None
        self._pubsub_status = "disabled"

    async def _send_ws_frame(
        self,
        ws: WebSocket,
        clean_payload: Dict[str, Any],
        *,
        is_catchup: bool = False,
        attempt: int = 1,
    ) -> bool:
        ws_id = id(ws)
        event_id = str(clean_payload.get("event_id") or "")
        with self._delivery_state_lock:
            if not self._is_current_registration_locked(ws):
                return False
            token = self._ws_tokens.setdefault(ws_id, object())
            if (
                attempt == 1
                and event_id
                and event_id in self._socket_acked_ids.get(ws_id, ())
            ):
                metrics_registry.record_ws_event(deduped=1)
                return True
            sent_ring = self._socket_sent_ids.get(ws_id)
            if (
                attempt == 1
                and event_id
                and sent_ring is not None
                and event_id in sent_ring
            ):
                sent_ring.move_to_end(event_id)
                metrics_registry.record_ws_event(deduped=1)
                return True

        wire = {k: v for k, v in clean_payload.items() if k != "origin_worker"}
        wire["delivery_attempt"] = attempt
        wire["durable"] = bool(
            wire.get("durable", True) and wire.get("cursor") is not None
        )
        if is_catchup:
            wire["catchup"] = True
        if attempt > 1:
            wire["retry"] = True

        try:
            await asyncio.wait_for(ws.send_json(wire), timeout=2.0)
        except Exception as exc:
            logger.debug(
                "ws_send_failed event_id=%s err=%s", event_id, type(exc).__name__
            )
            metrics_registry.record_ws_event(errors=1, delivery_failures=1)
            return False

        now_mono = time.monotonic()
        with self._delivery_state_lock:
            # The send awaited: if the socket disconnected (and its id may
            # already belong to a new socket), do not recreate sent-ring /
            # pending-ack state for the dead registration.
            if not self._is_current_registration_locked(ws, token):
                return False
            if event_id:
                self._remember_socket_event(ws_id, event_id, ws=ws)
            if event_id and wire["durable"] and wire.get("cursor") is not None:
                pending = self._pending_acks.setdefault(ws_id, {})
                existing = pending.get(event_id)
                if existing is None:
                    if len(pending) >= _MAX_PENDING_ACKS_PER_SOCKET:
                        oldest_key = next(iter(pending))
                        pending.pop(oldest_key, None)
                        logger.warning(
                            "ws_pending_ack_cap_evicted dropped_event_id=%s",
                            oldest_key,
                        )
                    pending[event_id] = _PendingAck(
                        event_id=event_id,
                        cursor=int(wire["cursor"]),
                        wire=wire,
                        site_id=wire.get("site_id"),
                        first_sent_mono=now_mono,
                        last_sent_mono=now_mono,
                        attempts=attempt,
                    )
                else:
                    existing.last_sent_mono = now_mono
                    existing.attempts = attempt
        if event_id and wire["durable"] and wire.get("cursor") is not None:
            self._sync_pending_ack_metric()
        return True

    def _resolve_resume_state_sync(
        self,
        *,
        consumer_key: Optional[str],
        client_id: Optional[str],
        user_id: Optional[str],
        site_scope: str,
        since_ts: float,
        since_id: int,
    ) -> Tuple[int, float, bool]:
        """
        Resolves catch-up start state ``(start_after_id, effective_since_ts, should_catchup)``.

        For durable consumers (``consumer_key`` set), ``RealtimeConsumerCursor.last_acked_cursor``
        is the authoritative server-side ACK checkpoint:
          - New consumers are initialized strictly at ``last_acked_cursor = 0`` (never ``since_id``).
          - Client-supplied ``since_id`` values above ``stored_cursor`` are never trusted and
            cannot skip historical or unacknowledged events.
          - Returning consumers resume from their persisted server ACK checkpoint.
        """
        safe_since_id = max(0, int(since_id or 0))
        now_ts = time.time()
        safe_since_ts = (
            min(max(0.0, float(since_ts or 0.0)), now_ts)
            if since_ts and float(since_ts) > 0.0
            else 0.0
        )
        if not consumer_key:
            should = bool(safe_since_id > 0 or safe_since_ts > 0.0)
            return safe_since_id, safe_since_ts, should

        db = None
        try:
            db = db_module.SessionLocal()
            row = (
                db.query(RealtimeConsumerCursor)
                .filter(RealtimeConsumerCursor.consumer_key == consumer_key)
                .first()
            )
            now = _utcnow()
            was_new = False
            if row is None:
                was_new = True
                row = RealtimeConsumerCursor(
                    consumer_key=consumer_key,
                    user_id=user_id,
                    client_id=client_id or consumer_key[-40:],
                    site_scope=site_scope,
                    last_acked_cursor=0,
                    last_acked_event_id=None,
                    last_seen_at=now,
                    created_at=now,
                    updated_at=now,
                )
                try:
                    db.add(row)
                    db.commit()
                    stored_cursor = 0
                except IntegrityError:
                    db.rollback()
                    was_new = False
                    row = (
                        db.query(RealtimeConsumerCursor)
                        .filter(RealtimeConsumerCursor.consumer_key == consumer_key)
                        .first()
                    )
                    stored_cursor = (
                        int(row.last_acked_cursor or 0) if row is not None else 0
                    )
                    if row is not None:
                        row.last_seen_at = now
                        row.site_scope = site_scope
                        row.updated_at = now
                        db.commit()
            else:
                stored_cursor = int(row.last_acked_cursor or 0)
                row.last_seen_at = now
                row.site_scope = site_scope
                row.updated_at = now
                db.commit()

            if safe_since_id > stored_cursor:
                logger.warning(
                    "ws_untrusted_client_cursor_ignored consumer=%s since_id=%d authoritative_cursor=%d",
                    consumer_key,
                    safe_since_id,
                    stored_cursor,
                )
                return stored_cursor, 0.0, True

            if stored_cursor > 0:
                return stored_cursor, 0.0, True

            if safe_since_ts > 0.0:
                return 0, safe_since_ts, True

            # Returning consumer with 0 persisted ACKs catches up from 0 rather than skipping missed events;
            # first-time connections without catch-up parameters join at the live tail cleanly.
            if not was_new:
                return 0, 0.0, True
            return 0, 0.0, False
        except Exception as exc:
            if db is not None:
                db.rollback()
            logger.warning(
                "ws_resolve_consumer_cursor_failed key=%s err=%s",
                consumer_key,
                type(exc).__name__,
            )
            # Fail closed: never advance past 0 from untrusted client hints on DB errors
            return 0, 0.0, bool(safe_since_id > 0 or safe_since_ts > 0.0)
        finally:
            if db is not None:
                db.close()

    def _load_catchup_page_sync(
        self,
        *,
        site_scope: str,
        after_id: int,
        since_ts: float,
        allowed_site_ids: Optional[FrozenSet[str]],
        consumer_key: Optional[str],
        page_size: int,
        alerts_only: bool = False,
    ) -> Tuple[List[Dict[str, Any]], int, bool]:
        """
        Loads one keyset-paginated slice from ``realtime_events`` ordered strictly by
        gap-safe ``commit_seq ASC``. Promotes any newly committed unpromoted events first so
        late-committing lower ``id`` transactions are never skipped.
        """
        promote_committed_events_sync()
        db = None
        try:
            db = db_module.SessionLocal()
            q = db.query(RealtimeEventRecord).filter(
                RealtimeEventRecord.commit_seq.isnot(None)
            )
            if alerts_only:
                q = q.filter(RealtimeEventRecord.is_alert.is_(True))
            if site_scope != "ALL":
                if allowed_site_ids is not None and site_scope not in allowed_site_ids:
                    return [], after_id, False
                q = q.filter(RealtimeEventRecord.site_id == site_scope)
            elif allowed_site_ids is not None:
                if not allowed_site_ids:
                    return [], after_id, False
                q = q.filter(RealtimeEventRecord.site_id.in_(tuple(allowed_site_ids)))

            if after_id > 0:
                q = q.filter(RealtimeEventRecord.commit_seq > after_id)
            elif since_ts > 0.0:
                dt_since = datetime.fromtimestamp(since_ts, tz=timezone.utc).replace(
                    tzinfo=None
                )
                q = q.filter(RealtimeEventRecord.created_at >= dt_since)

            rows = (
                q.order_by(RealtimeEventRecord.commit_seq.asc())
                .limit(page_size + 1)
                .all()
            )
            has_more = len(rows) > page_size
            page_rows = rows[:page_size]
            if not page_rows:
                return [], after_id, False

            acked_set: set[str] = set()
            if consumer_key:
                ev_ids = [r.event_id for r in page_rows]
                acked_rows = (
                    db.query(RealtimeEventAck.event_id)
                    .filter(
                        RealtimeEventAck.consumer_key == consumer_key,
                        RealtimeEventAck.event_id.in_(ev_ids),
                    )
                    .all()
                )
                acked_set = {str(r[0]) for r in acked_rows}

            next_cursor = int(page_rows[-1].commit_seq)
            items = [
                _row_to_wire_payload(r, include_origin=False)
                for r in page_rows
                if r.event_id not in acked_set
            ]
            return items, next_cursor, has_more
        except Exception as exc:
            logger.warning(
                "ws_catchup_page_failed scope=%s err=%s", site_scope, type(exc).__name__
            )
            return [], after_id, False
        finally:
            if db is not None:
                db.close()

    def _load_catchup_events_sync(
        self,
        site_scope: str,
        since_ts: float,
        since_id: int,
        allowed_site_ids: Optional[FrozenSet[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Compatibility helper loading all missed events via cursor pagination (no 50-row cap)."""
        all_items: List[Dict[str, Any]] = []
        cursor = max(0, int(since_id))
        page_size = _resolve_catchup_page_size()
        while True:
            items, next_cursor, has_more = self._load_catchup_page_sync(
                site_scope=site_scope,
                after_id=cursor,
                since_ts=since_ts if cursor == 0 else 0.0,
                allowed_site_ids=allowed_site_ids,
                consumer_key=None,
                page_size=page_size,
            )
            all_items.extend(items)
            if not has_more or next_cursor <= cursor:
                break
            cursor = next_cursor
        return all_items

    def _load_recent_acked_ids_sync(
        self, consumer_key: str, after_cursor: int
    ) -> List[str]:
        db = None
        try:
            db = db_module.SessionLocal()
            rows = (
                db.query(RealtimeEventAck.event_id)
                .filter(
                    RealtimeEventAck.consumer_key == consumer_key,
                    # >=, not >: the event AT the checkpoint cursor is acked
                    # too and must suppress lagging live redelivery.
                    RealtimeEventAck.event_cursor >= after_cursor,
                )
                .order_by(RealtimeEventAck.event_cursor.desc())
                .limit(_MAX_SOCKET_SEEN_IDS)
                .all()
            )
            return [str(r[0]) for r in rows]
        except Exception as exc:
            logger.debug("ws_load_acked_ids_failed err=%s", type(exc).__name__)
            return []
        finally:
            if db is not None:
                db.close()

    async def connect(
        self,
        websocket: WebSocket,
        site_id: str = "ALL",
        *,
        since_ts: float = 0.0,
        since_id: int = 0,
        allowed_site_ids: Optional[FrozenSet[str]] = None,
        consumer_key: Optional[str] = None,
        client_id: Optional[str] = None,
        user_id: Optional[str] = None,
        page_size: Optional[int] = None,
        revalidator: Optional[Any] = None,
    ) -> None:
        clean_site = (site_id or "ALL").strip() or "ALL"
        await websocket.accept()
        ws_id = id(websocket)
        with self._delivery_state_lock:
            self._ws_refs[ws_id] = websocket
            token = object()
            self._ws_tokens[ws_id] = token
            # A fresh registration must never inherit per-socket state left
            # under a reused id(ws).
            self._socket_sent_ids.pop(ws_id, None)
            self._socket_acked_ids.pop(ws_id, None)
            self._pending_acks.pop(ws_id, None)
            self._ws_scopes[ws_id] = allowed_site_ids
            self._ws_site_scopes[ws_id] = clean_site
            if consumer_key:
                self._ws_consumers[ws_id] = consumer_key
            else:
                self._ws_consumers.pop(ws_id, None)
            if revalidator is not None:
                self._ws_revalidators[ws_id] = revalidator
            else:
                self._ws_revalidators.pop(ws_id, None)

        # Send immediate realtime health status frame before catch-up
        try:
            await asyncio.wait_for(
                websocket.send_json(self.get_status_snapshot()), timeout=2.0
            )
        except Exception as exc:
            logger.debug("ws_initial_status_send_failed err=%s", type(exc).__name__)

        # Cursor-based durable catch-up BEFORE joining active live broadcast buckets
        # so out-of-order live/polled deliveries cannot precede ordered catch-up pages.
        after_cursor, eff_ts, should_catchup = await asyncio.to_thread(
            self._resolve_resume_state_sync,
            consumer_key=consumer_key,
            client_id=client_id,
            user_id=user_id,
            site_scope=clean_site,
            since_ts=since_ts,
            since_id=since_id,
        )
        if consumer_key:
            acked_eids = await asyncio.to_thread(
                self._load_recent_acked_ids_sync, consumer_key, after_cursor
            )
            for eid in acked_eids:
                self._remember_socket_ack(ws_id, eid, ws=websocket)

        limit_n = _resolve_catchup_page_size(page_size)
        cur = after_cursor
        cur_ts = eff_ts if cur == 0 else 0.0
        catchup_failed = False
        if should_catchup:
            metrics_registry.record_ws_event(catchup_requests=1)
            while True:
                items, next_cursor, has_more = await asyncio.to_thread(
                    self._load_catchup_page_sync,
                    site_scope=clean_site,
                    after_id=cur,
                    since_ts=cur_ts,
                    allowed_site_ids=allowed_site_ids,
                    consumer_key=consumer_key,
                    page_size=limit_n,
                )
                page_deliveries: List[Tuple[str, str, int, Optional[str]]] = []
                for ev in items:
                    ok = await self._send_ws_frame(
                        websocket, ev, is_catchup=True, attempt=1
                    )
                    if not ok:
                        catchup_failed = True
                        has_more = False
                        break
                    if (
                        consumer_key
                        and ev.get("event_id")
                        and ev.get("durable") is not False
                        and isinstance(ev.get("cursor"), int)
                    ):
                        page_deliveries.append(
                            (
                                consumer_key,
                                str(ev["event_id"]),
                                int(ev["cursor"]),
                                ev.get("site_id"),
                            )
                        )
                    metrics_registry.record_ws_event(
                        catchup_sent=1, delivered=1, recovery_events=1
                    )
                if page_deliveries:
                    await asyncio.to_thread(
                        self._record_deliveries_sync, page_deliveries, channel="ws"
                    )
                if not has_more or next_cursor <= cur:
                    cur = max(cur, next_cursor)
                    break
                cur = next_cursor
                cur_ts = 0.0

        if catchup_failed:
            self.disconnect(websocket, site_id=clean_site)
            return

        with self._delivery_state_lock:
            if not self._is_current_registration_locked(websocket, token):
                # Disconnected (or id reused) during catch-up: do not enroll
                # a dead socket into the live broadcast bucket.
                return
            conns = self.active_connections.setdefault(clean_site, [])
            if websocket not in conns:
                conns.append(websocket)
        metrics_registry.set_ws_connections(self.connection_count())

        # Delta sweep after live enrollment catches any event committed during catch-up
        if should_catchup:
            items, _, _ = await asyncio.to_thread(
                self._load_catchup_page_sync,
                site_scope=clean_site,
                after_id=cur,
                since_ts=eff_ts if cur == 0 else 0.0,
                allowed_site_ids=allowed_site_ids,
                consumer_key=consumer_key,
                page_size=limit_n,
            )
            delta_deliveries: List[Tuple[str, str, int, Optional[str]]] = []
            for ev in items:
                if await self._send_ws_frame(websocket, ev, is_catchup=True, attempt=1):
                    if (
                        consumer_key
                        and ev.get("event_id")
                        and ev.get("durable") is not False
                        and isinstance(ev.get("cursor"), int)
                    ):
                        delta_deliveries.append(
                            (
                                consumer_key,
                                str(ev["event_id"]),
                                int(ev["cursor"]),
                                ev.get("site_id"),
                            )
                        )
                    metrics_registry.record_ws_event(
                        catchup_sent=1, delivered=1, recovery_events=1
                    )
            if delta_deliveries:
                await asyncio.to_thread(
                    self._record_deliveries_sync, delta_deliveries, channel="ws"
                )

    def disconnect(self, websocket: WebSocket, site_id: Optional[str] = None) -> None:
        ws_id = id(websocket)
        with self._delivery_state_lock:
            registered = self._ws_refs.get(ws_id)
            if registered is not None and registered is not websocket:
                # Stale disconnect for a dead socket whose id was reused by
                # a newer registration; do not evict the new socket's state.
                return
            self._ws_refs.pop(ws_id, None)
            self._ws_tokens.pop(ws_id, None)
            self._ws_scopes.pop(ws_id, None)
            self._ws_site_scopes.pop(ws_id, None)
            self._ws_consumers.pop(ws_id, None)
            self._ws_revalidators.pop(ws_id, None)
            self._socket_sent_ids.pop(ws_id, None)
            self._socket_acked_ids.pop(ws_id, None)
            self._pending_acks.pop(ws_id, None)
            if site_id is not None:
                conns = self.active_connections.get(site_id, [])
                if websocket in conns:
                    conns.remove(websocket)
                if not conns and site_id in self.active_connections:
                    del self.active_connections[site_id]
            else:
                for sid, conns in list(self.active_connections.items()):
                    if websocket in conns:
                        conns.remove(websocket)
                    if not conns:
                        del self.active_connections[sid]
        metrics_registry.set_ws_connections(self.connection_count())
        self._sync_pending_ack_metric()

    def _persist_db_event_sync(
        self,
        clean: Dict[str, Any],
        *,
        spool_on_error: bool = True,
    ) -> Tuple[Dict[str, Any], bool]:
        """Persists ``clean`` synchronously under lock and assigns gap-safe ``commit_seq``."""
        with self._persist_lock:
            db = None
            persisted_ok = False
            try:
                try:
                    db = db_module.SessionLocal()
                    saved, inserted = persist_realtime_event_in_session(
                        db,
                        clean,
                        worker_id=self.worker_id,
                    )
                    db.commit()
                    if inserted:
                        metrics_registry.record_ws_event(persisted=1)
                    persisted_ok = True
                except IntegrityError:
                    if db is not None:
                        db.rollback()
                    persisted_ok = True
                    saved = dict(clean)
                except Exception as exc:
                    if db is not None:
                        db.rollback()
                    metrics_registry.record_ws_event(persist_errors=1)
                    logger.error(
                        "ws_persist_db_failed event_id=%s site_id=%s err=%s",
                        clean.get("event_id"),
                        clean.get("site_id"),
                        type(exc).__name__,
                    )
                    volatile_copy = dict(clean)
                    volatile_copy.pop("cursor", None)
                    volatile_copy["durable"] = False
                    if spool_on_error:
                        self._enqueue_db_spool(volatile_copy)
                    return volatile_copy, False

                if persisted_ok and db is not None:
                    try:
                        _, seq = promote_committed_events_sync(
                            db=db, target_event_id=clean["event_id"]
                        )
                        db.commit()
                        if seq is not None:
                            saved["cursor"] = int(seq)
                    except Exception as exc:
                        db.rollback()
                        logger.warning(
                            "ws_post_persist_promote_failed event_id=%s err=%s",
                            clean.get("event_id"),
                            type(exc).__name__,
                        )
                    saved["durable"] = True
                    return saved, True
                return clean, False
            finally:
                if db is not None:
                    db.close()

    def flush_pending_db_events_sync(self, *, adopt_orphans: bool = True) -> int:
        """Replays spooled durable disk-WAL events into ``realtime_events`` once DB recovers."""
        if adopt_orphans:
            self.recover_orphaned_spools_sync()
        with self._spool_lock:
            pending_count = len(self._pending_db_spool)
        if pending_count == 0:
            return 0
        flushed = 0
        dropped_on_flush = False
        replay_failed = False
        for _ in range(pending_count):
            with self._spool_lock:
                if not self._pending_db_spool:
                    break
                item = self._pending_db_spool.popleft()
            _, ok = self._persist_db_event_sync(item, spool_on_error=False)
            if ok:
                flushed += 1
            else:
                replay_failed = True
                with self._spool_lock:
                    if len(self._pending_db_spool) >= self._max_db_spool_size:
                        dropped = self._pending_db_spool.pop()
                        dropped_on_flush = True
                        self._spool_overflow_count += 1
                        self._spool_dropped_count += 1
                        metrics_registry.record_ws_event(
                            spool_dropped=1, spool_overflows=1
                        )
                        logger.error(
                            "ws_db_spool_overflow dropped_event_id=%s site_id=%s capacity=%d",
                            dropped.get("event_id"),
                            dropped.get("site_id"),
                            self._max_db_spool_size,
                        )
                    self._pending_db_spool.appendleft(item)
                break
        with self._spool_lock:
            if flushed > 0:
                self._spool_replay_success += flushed
                self._rewrite_spool_disk_locked()
            if replay_failed:
                self._spool_replay_failures += 1
            rem = len(self._pending_db_spool)
            prior_drops = self._spool_dropped_count

        if flushed > 0:
            metrics_registry.record_ws_event(
                recovery_events=flushed, spool_replay_success=flushed
            )
            metrics_registry.record_worker_processed(flushed)
            if rem == 0 and prior_drops == 0 and not dropped_on_flush:
                alert_manager.resolve_alert("spool:recovery_failure")
            logger.info(
                "ws_db_spool_flushed count=%d remaining=%d dropped_total=%d",
                flushed,
                rem,
                prior_drops,
            )

        if replay_failed:
            metrics_registry.record_ws_event(
                spool_replay_failures=1, failed_retries=1
            )
            metrics_registry.record_worker_processing_failure(1)
            alert_manager.emit_alert(
                alert_key="spool:recovery_failure",
                severity="critical",
                component="spool",
                event_type="db_recovery_failure",
                message=(
                    f"Database spool recovery failed with {rem} event(s) still spooled "
                    f"(flushed={flushed})."
                ),
                details={
                    "flushed": flushed,
                    "remaining_spooled": rem,
                    "dropped_total": prior_drops,
                },
            )
        if dropped_on_flush:
            alert_manager.emit_alert(
                alert_key="spool:overflow",
                severity="critical",
                component="spool",
                event_type="spool_overflow",
                message="WebSocket DB outage spool overflowed while re-queueing failed replay.",
                details={
                    "spool_depth": rem,
                    "spool_capacity": self._max_db_spool_size,
                    "spool_dropped_count": prior_drops,
                },
            )
        return flushed

    def _poll_db_events_sync(self) -> List[Dict[str, Any]]:
        self.flush_pending_db_events_sync()
        promote_committed_events_sync()
        db = None
        try:
            db = db_module.SessionLocal()
            rows = (
                db.query(RealtimeEventRecord)
                .filter(
                    RealtimeEventRecord.commit_seq.isnot(None),
                    RealtimeEventRecord.commit_seq > self._db_cursor,
                )
                .order_by(RealtimeEventRecord.commit_seq.asc())
                .limit(200)
                .all()
            )
            if not rows:
                return []
            self._db_cursor = max(self._db_cursor, int(rows[-1].commit_seq))
            out: List[Dict[str, Any]] = []
            for r in rows:
                if r.event_id in self._seen_events:
                    continue
                out.append(_row_to_wire_payload(r, include_origin=True))
            return out
        except Exception as exc:
            logger.warning(
                "ws_poll_db_failed cursor=%d err=%s",
                self._db_cursor,
                type(exc).__name__,
            )
            return []
        finally:
            if db is not None:
                db.close()

    async def deliver_local(
        self, payload: Dict[str, Any], *, deduplicate: bool = True
    ) -> int:
        """
        Delivers a sanitized event payload to matching, authorized local WebSocket clients.
        Deduplicates by worker LRU ``event_id`` and per-socket history, and
        never live-delivers an event the consumer has already ACKed (durable
        ACK ledger) -- a lagging DB-poll/pubsub sweep must not redeliver
        REST-acked events to a returning consumer as fresh attempt-1 frames.
        """
        clean = sanitize_ws_event(payload, worker_id=self.worker_id)
        event_id = clean["event_id"]

        if deduplicate and not self._remember_event_id(event_id):
            metrics_registry.record_ws_event(deduped=1)
            return 0

        target_site = clean.get("site_id")
        candidates: List[Tuple[WebSocket, object]] = []
        seen_sock_ids = set()
        with self._delivery_state_lock:
            for bucket_key in ("ALL", target_site):
                if not bucket_key:
                    continue
                for ws in list(self.active_connections.get(bucket_key, [])):
                    ws_id = id(ws)
                    if ws_id not in seen_sock_ids:
                        if self._ws_refs.get(ws_id) is not ws:
                            continue
                        allowed_scope = self._ws_scopes.get(ws_id)
                        if allowed_scope is not None:
                            if not target_site or target_site not in allowed_scope:
                                continue
                        seen_sock_ids.add(ws_id)
                        token = self._ws_tokens.setdefault(ws_id, object())
                        candidates.append((ws, token))

        if not candidates:
            return 0

        stale: List[WebSocket] = []
        sent = 0
        ws_deliveries: List[Tuple[str, str, int, Optional[str]]] = []
        cursor_val = clean.get("cursor")
        is_durable = bool(clean.get("durable", True) and isinstance(cursor_val, int))

        # Durable ACK-ledger suppression: per-socket sent/acked rings only
        # know this connection, so a consumer who ACKed via REST (or on a
        # previous socket) would otherwise get the event again when a
        # lagging DB-poll or delayed pub/sub frame live-delivers it.
        # Fail-open on DB error (lookup returns {}): at-least-once is
        # preserved and the in-memory dedupe layers still apply.
        acked_consumers: set[str] = set()
        if is_durable:
            with self._delivery_state_lock:
                candidate_consumers = {
                    ck
                    for ws, _token in candidates
                    if (ck := self._ws_consumers.get(id(ws)))
                }
            if candidate_consumers:
                acked_map = await asyncio.to_thread(
                    self._lookup_already_acked_sync,
                    [(ck, [event_id]) for ck in candidate_consumers],
                )
                acked_consumers = {
                    ck for ck, ids in acked_map.items() if event_id in ids
                }

        for ws, token in candidates:
            # The ledger lookup awaited (and earlier candidates' sends may
            # have awaited): revalidate registration and current site scope
            # before remembering or sending, so a socket disconnected or
            # scope-revoked during the lookup gets no frame and no orphan
            # ring/pending state is created for it.
            with self._delivery_state_lock:
                if not self._is_current_registration_locked(ws, token):
                    continue
                allowed_scope = self._ws_scopes.get(id(ws))
                if allowed_scope is not None and (
                    not target_site or target_site not in allowed_scope
                ):
                    continue
                ck = self._ws_consumers.get(id(ws))
                if ck and ck in acked_consumers:
                    self._remember_socket_ack(id(ws), event_id, ws=ws)
                    metrics_registry.record_ws_event(deduped=1)
                    continue
            if await self._send_ws_frame(ws, clean, is_catchup=False, attempt=1):
                sent += 1
                if is_durable:
                    with self._delivery_state_lock:
                        ck = (
                            self._ws_consumers.get(id(ws))
                            if self._is_current_registration_locked(ws, token)
                            else None
                        )
                    if ck:
                        ws_deliveries.append(
                            (ck, event_id, int(cursor_val), target_site)
                        )
            else:
                stale.append(ws)

        if ws_deliveries:
            await asyncio.to_thread(
                self._record_deliveries_sync, ws_deliveries, channel="ws"
            )

        for ws in stale:
            self.disconnect(ws)

        if sent > 0:
            metrics_registry.record_ws_event(delivered=sent)
        return sent

    async def broadcast_status(self) -> None:
        """Notifies connected local dashboards when realtime condition transitions."""
        snap = self.get_status_snapshot()
        cond_key = (
            f"{snap['status']}:{snap['realtime_backend']}:{snap['pubsub_status']}"
        )
        if cond_key == self._last_reported_condition:
            return
        self._last_reported_condition = cond_key

        with self._delivery_state_lock:
            candidates = list(self._ws_refs.values())
        stale: List[WebSocket] = []
        for ws in candidates:
            try:
                await asyncio.wait_for(ws.send_json(snap), timeout=1.5)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect(ws)

    async def poll_db_once(self) -> int:
        """Polls unseen DB cursor events (and flushes any spooled writes) onto local sockets."""
        events = await asyncio.to_thread(self._poll_db_events_sync)
        delivered_events = 0
        for ev in events:
            await self.deliver_local(ev, deduplicate=True)
            delivered_events += 1
        return delivered_events

    async def broadcast(
        self, payload: Dict[str, Any], *, pre_persisted: bool = False
    ) -> None:
        """
        Durable event broadcast pipeline:
          1. Persists EVERY guaranteed event (alerts & ordinary events) to ``realtime_events``
             and assigns monotonic committed ``commit_seq`` (or spools volatile copy on DB error).
          2. Delivers locally to authorized matching WebSocket subscribers.
          3. Emits low-latency notification over Redis Pub/Sub when Redis is healthy.
        """
        clean = sanitize_ws_event(payload, worker_id=self.worker_id)
        metrics_registry.record_ws_event(published=1)

        if pre_persisted:
            _, seq = await asyncio.to_thread(
                promote_committed_events_sync,
                None,
                target_event_id=clean["event_id"],
            )
            if seq is not None:
                persisted = {**clean, "cursor": int(seq), "durable": True}
            else:
                persisted, _ = await asyncio.to_thread(
                    self._persist_db_event_sync, clean
                )
        else:
            persisted, _ = await asyncio.to_thread(self._persist_db_event_sync, clean)

        c_seq = persisted.get("cursor")
        if persisted.get("durable") and isinstance(c_seq, int):
            if c_seq == self._db_cursor + 1:
                self._db_cursor = c_seq

        await self.deliver_local(persisted, deduplicate=True)

        client = active_redis_client()
        if client is not None:
            try:
                serialized = json.dumps(persisted, separators=(",", ":"))
                await asyncio.to_thread(client.publish, WS_PUBSUB_CHANNEL, serialized)
            except Exception as exc:
                _mark_redis_unhealthy(f"ws_publish:{type(exc).__name__}")
                metrics_registry.record_redis_error()
                logger.warning(
                    "ws_redis_publish_failed event_id=%s err=%s",
                    persisted.get("event_id"),
                    type(exc).__name__,
                )

    async def handle_pubsub_payload(self, raw_data: Any) -> bool:
        """Parses a Redis Pub/Sub notification, self-heals cursor gaps, and delivers locally."""
        if raw_data is None:
            return False
        try:
            if isinstance(raw_data, bytes):
                raw_data = raw_data.decode("utf-8", errors="replace")
            msg = json.loads(raw_data) if isinstance(raw_data, str) else dict(raw_data)
        except Exception as exc:
            logger.warning("ws_pubsub_decode_failed err=%s", type(exc).__name__)
            return False
        if not isinstance(msg, dict):
            return False
        if msg.get("origin_worker") == self.worker_id:
            return False

        msg_cursor = msg.get("cursor")
        if isinstance(msg_cursor, int) and msg_cursor > (self._db_cursor + 1):
            await self.poll_db_once()
        if isinstance(msg_cursor, int) and msg_cursor == (self._db_cursor + 1):
            self._db_cursor = msg_cursor

        await self.deliver_local(msg, deduplicate=True)
        return True

    def record_consumer_acks_sync(
        self,
        *,
        consumer_key: Optional[str],
        event_ids: List[str],
        cursor_hint: Optional[int] = None,
        site_scope: str = "ALL",
        allowed_site_ids: Optional[FrozenSet[str]] = None,
        enforce_site_check: bool = False,
        enforce_delivery_check: bool = True,
        delivered_in_session: Optional[FrozenSet[str]] = None,
        reject_cross_site_with_http_error: bool = True,
        user_id: Optional[str] = None,
        client_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Persists idempotent client ACKs and advances consumer cursor strictly contiguously.
        Verifies via server-side delivery records (``realtime_event_deliveries`` / live WS
        session deliveries) that the event was genuinely delivered to ``consumer_key``,
        enforces site-scope and tenant authorization, never advances checkpoints past
        unacknowledged events or forged cursors, and rejects undelivered/forged IDs.
        """
        del cursor_hint  # Untrusted client hints cannot advance consumer checkpoints
        clean_ids = list(
            dict.fromkeys(
                str(eid).strip()[:64]
                for eid in (event_ids or [])
                if eid and str(eid).strip()
            )
        )
        clean_scope = _normalize_site_scope(site_scope)
        acked: List[str] = []
        duplicates: List[str] = []
        ignored: List[str] = []
        rejected: List[str] = []
        if not consumer_key:
            for ev_id in clean_ids:
                ignored.append(ev_id)
                rejected.append(ev_id)
            return {
                "acked": acked,
                "duplicate": duplicates,
                "ignored": ignored,
                "rejected": rejected,
                "cursor": 0,
            }

        promote_committed_events_sync()

        db = None
        try:
            db = db_module.SessionLocal()
            now = _utcnow()
            ev_cursor_map: Dict[str, int] = {}
            cross_site_rejected: set[str] = set()
            if clean_ids:
                ev_rows = (
                    db.query(
                        RealtimeEventRecord.event_id,
                        RealtimeEventRecord.commit_seq,
                        RealtimeEventRecord.id,
                        RealtimeEventRecord.site_id,
                    )
                    .filter(RealtimeEventRecord.event_id.in_(clean_ids))
                    .all()
                )
                for ev_id, ev_seq, _ev_id_pk, ev_site in ev_rows:
                    if enforce_site_check and allowed_site_ids is not None:
                        if not ev_site or ev_site not in allowed_site_ids:
                            if reject_cross_site_with_http_error:
                                raise HTTPException(
                                    status_code=403,
                                    detail="Forbidden ACK for unauthorized event or website.",
                                )
                            cross_site_rejected.add(str(ev_id))
                            continue
                    if clean_scope != "ALL" and ev_site != clean_scope:
                        if reject_cross_site_with_http_error:
                            raise HTTPException(
                                status_code=403,
                                detail="Forbidden ACK for unauthorized event or website.",
                            )
                        cross_site_rejected.add(str(ev_id))
                        continue
                    if ev_seq is None:
                        continue
                    ev_cursor_map[str(ev_id)] = int(ev_seq)

            if clean_ids and ev_cursor_map:
                candidate_eids = list(ev_cursor_map.keys())
                existing_rows = (
                    db.query(RealtimeEventAck.event_id)
                    .filter(
                        RealtimeEventAck.consumer_key == consumer_key,
                        RealtimeEventAck.event_id.in_(candidate_eids),
                    )
                    .all()
                )
                existing_set = {str(r[0]) for r in existing_rows}

                delivered_set: set[str] = set()
                if enforce_delivery_check:
                    deliv_rows = (
                        db.query(RealtimeEventDelivery.event_id)
                        .filter(
                            RealtimeEventDelivery.consumer_key == consumer_key,
                            RealtimeEventDelivery.event_id.in_(candidate_eids),
                        )
                        .all()
                    )
                    delivered_set.update(str(r[0]) for r in deliv_rows)
                    if delivered_in_session:
                        delivered_set.update(
                            eid for eid in delivered_in_session if eid in ev_cursor_map
                        )
                    delivered_set.update(
                        self._has_delivered_in_memory(consumer_key, candidate_eids)
                    )

                for ev_id in clean_ids:
                    if ev_id in cross_site_rejected or ev_id not in ev_cursor_map:
                        ignored.append(ev_id)
                        rejected.append(ev_id)
                        continue
                    if ev_id in existing_set:
                        duplicates.append(ev_id)
                        metrics_registry.record_ws_event(duplicate_acks=1)
                        continue
                    if enforce_delivery_check and ev_id not in delivered_set:
                        logger.warning(
                            "ws_rest_ack_rejected_undelivered consumer=%s event_id=%s",
                            consumer_key,
                            ev_id,
                        )
                        ignored.append(ev_id)
                        rejected.append(ev_id)
                        continue
                    try:
                        with db.begin_nested():
                            db.add(
                                RealtimeEventAck(
                                    consumer_key=consumer_key,
                                    event_id=ev_id,
                                    event_cursor=ev_cursor_map[ev_id],
                                    acked_at=now,
                                )
                            )
                        acked.append(ev_id)
                        metrics_registry.record_ws_event(acks=1)
                    except IntegrityError:
                        duplicates.append(ev_id)
                        metrics_registry.record_ws_event(duplicate_acks=1)
            elif clean_ids:
                for ev_id in clean_ids:
                    ignored.append(ev_id)
                    rejected.append(ev_id)

            final_cursor = 0
            cur_row = (
                db.query(RealtimeConsumerCursor)
                .filter(RealtimeConsumerCursor.consumer_key == consumer_key)
                .first()
            )
            if cur_row is None:
                try:
                    with db.begin_nested():
                        cur_row = RealtimeConsumerCursor(
                            consumer_key=consumer_key,
                            user_id=user_id,
                            client_id=client_id or consumer_key[-40:],
                            site_scope=clean_scope,
                            last_acked_cursor=0,
                            last_acked_event_id=None,
                            last_seen_at=now,
                            created_at=now,
                            updated_at=now,
                        )
                        db.add(cur_row)
                except IntegrityError:
                    cur_row = (
                        db.query(RealtimeConsumerCursor)
                        .filter(RealtimeConsumerCursor.consumer_key == consumer_key)
                        .first()
                    )

            old_cur = int(cur_row.last_acked_cursor or 0)
            max_verified = max(
                (
                    ev_cursor_map[eid]
                    for eid in (*acked, *duplicates)
                    if eid in ev_cursor_map
                ),
                default=0,
            )
            new_contiguous = old_cur
            last_contiguous_eid = cur_row.last_acked_event_id
            if max_verified > old_cur:
                q_range = db.query(
                    RealtimeEventRecord.commit_seq,
                    RealtimeEventRecord.event_id,
                ).filter(
                    RealtimeEventRecord.commit_seq.isnot(None),
                    RealtimeEventRecord.commit_seq > old_cur,
                )
                if clean_scope != "ALL":
                    q_range = q_range.filter(RealtimeEventRecord.site_id == clean_scope)
                elif allowed_site_ids is not None:
                    if allowed_site_ids:
                        q_range = q_range.filter(
                            RealtimeEventRecord.site_id.in_(tuple(allowed_site_ids))
                        )
                    else:
                        q_range = None

                if q_range is not None:
                    scope_rows = (
                        q_range.order_by(RealtimeEventRecord.commit_seq.asc())
                        .limit(1000)
                        .all()
                    )
                    if scope_rows:
                        scope_eids = [str(r[1]) for r in scope_rows]
                        all_acked_rows = (
                            db.query(RealtimeEventAck.event_id)
                            .filter(
                                RealtimeEventAck.consumer_key == consumer_key,
                                RealtimeEventAck.event_id.in_(scope_eids),
                            )
                            .all()
                        )
                        acked_lookup = (
                            {str(r[0]) for r in all_acked_rows}
                            | set(acked)
                            | set(duplicates)
                        )
                        for r_seq, r_eid in scope_rows:
                            if str(r_eid) in acked_lookup:
                                new_contiguous = int(r_seq)
                                last_contiguous_eid = str(r_eid)
                            else:
                                # Stop strictly at first unacknowledged event in scope
                                break

            if new_contiguous > old_cur:
                cur_row.last_acked_cursor = new_contiguous
                if last_contiguous_eid:
                    cur_row.last_acked_event_id = last_contiguous_eid
            cur_row.site_scope = clean_scope
            cur_row.last_seen_at = now
            cur_row.updated_at = now
            final_cursor = int(cur_row.last_acked_cursor or 0)

            db.commit()
            return {
                "acked": acked,
                "duplicate": duplicates,
                "ignored": ignored,
                "rejected": rejected,
                "cursor": final_cursor,
            }
        except HTTPException:
            if db is not None:
                db.rollback()
            raise
        except Exception as exc:
            if db is not None:
                db.rollback()
            logger.warning("ws_record_ack_failed err=%s", type(exc).__name__)
            return {
                "acked": acked,
                "duplicate": duplicates,
                "ignored": ignored,
                "rejected": rejected,
                "cursor": 0,
            }
        finally:
            if db is not None:
                db.close()

    async def handle_client_ack(
        self,
        websocket: WebSocket,
        ack_payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Handles an inbound WebSocket ACK frame (single or batch) idempotently.
        Accepts ONLY event IDs that were genuinely transmitted to THIS particular WebSocket
        connection (matching pending deliveries, or duplicate ACKs of already-sent/acked
        events on this socket) and permitted within the connection's current site scope.
        """
        ws_id = id(websocket)
        raw_ids: List[str] = []
        if ack_payload.get("event_id"):
            raw_ids.append(str(ack_payload["event_id"]))
        if isinstance(ack_payload.get("event_ids"), list):
            raw_ids.extend(str(x) for x in ack_payload["event_ids"] if x)

        ids = list(
            dict.fromkeys(
                str(eid).strip()[:64] for eid in raw_ids if eid and str(eid).strip()
            )
        )

        now_mono = time.monotonic()
        fresh_verified_ids: List[str] = []
        dup_verified_ids: List[str] = []
        rejected_ids: List[str] = []
        lag_samples: List[float] = []

        with self._delivery_state_lock:
            # If this socket is no longer the registration for its id, the
            # per-socket state under that id belongs to a newer socket.
            registered = self._ws_refs.get(ws_id) is websocket
            consumer_key = self._ws_consumers.get(ws_id) if registered else None
            site_scope = _normalize_site_scope(
                self._ws_site_scopes.get(ws_id, "ALL") if registered else "ALL"
            )
            allowed_scope = self._ws_scopes.get(ws_id) if registered else None
            pending = self._pending_acks.get(ws_id, {}) if registered else {}
            sent_ids = self._socket_sent_ids.get(ws_id, ()) if registered else ()
            acked_ids = self._socket_acked_ids.get(ws_id, ()) if registered else ()

            for eid in ids:
                entry = pending.get(eid)
                if entry is not None:
                    ev_site = entry.site_id
                    if allowed_scope is not None and (
                        not ev_site or ev_site not in allowed_scope
                    ):
                        rejected_ids.append(eid)
                        logger.warning(
                            "ws_ack_rejected_unauthorized_site event_id=%s", eid
                        )
                        continue
                    if site_scope != "ALL" and ev_site != site_scope:
                        rejected_ids.append(eid)
                        logger.warning(
                            "ws_ack_rejected_scope_mismatch event_id=%s site_scope=%s",
                            eid,
                            site_scope,
                        )
                        continue

                    pending.pop(eid, None)
                    lag_samples.append(
                        max(0.0, (now_mono - entry.first_sent_mono) * 1000.0)
                    )
                    self._remember_socket_ack(ws_id, eid, ws=websocket)
                    fresh_verified_ids.append(eid)
                elif eid in sent_ids and eid in acked_ids:
                    dup_verified_ids.append(eid)
                else:
                    rejected_ids.append(eid)
                    logger.warning(
                        "ws_ack_rejected_not_delivered event_id=%s site_scope=%s has_consumer=%s",
                        eid,
                        site_scope,
                        bool(consumer_key),
                    )

        for lag_ms in lag_samples:
            metrics_registry.record_ws_event(delivery_lag_ms=lag_ms)
        self._sync_pending_ack_metric()

        if consumer_key:
            eligible_ids = list(dict.fromkeys([*fresh_verified_ids, *dup_verified_ids]))
            res = await asyncio.to_thread(
                self.record_consumer_acks_sync,
                consumer_key=consumer_key,
                event_ids=eligible_ids,
                site_scope=site_scope,
                allowed_site_ids=allowed_scope,
                enforce_site_check=allowed_scope is not None,
                enforce_delivery_check=True,
                delivered_in_session=frozenset(eligible_ids),
                reject_cross_site_with_http_error=False,
            )
            ack_proc_ms = max(0.0, (time.monotonic() - now_mono) * 1000.0)
            metrics_registry.record_ws_event(ack_processing_delay_ms=ack_proc_ms)
            if fresh_verified_ids:
                metrics_registry.record_worker_processed(len(fresh_verified_ids))
            if rejected_ids:
                res["ignored"] = list(
                    dict.fromkeys([*res.get("ignored", []), *rejected_ids])
                )
                res["rejected"] = list(
                    dict.fromkeys([*res.get("rejected", []), *rejected_ids])
                )
            else:
                res.setdefault("rejected", list(res.get("ignored", [])))
            return res

        ack_proc_ms = max(0.0, (time.monotonic() - now_mono) * 1000.0)
        metrics_registry.record_ws_event(ack_processing_delay_ms=ack_proc_ms)
        if fresh_verified_ids:
            metrics_registry.record_ws_event(acks=len(fresh_verified_ids))
            metrics_registry.record_worker_processed(len(fresh_verified_ids))
        if dup_verified_ids:
            metrics_registry.record_ws_event(duplicate_acks=len(dup_verified_ids))
        return {
            "acked": fresh_verified_ids,
            "duplicate": dup_verified_ids,
            "ignored": rejected_ids,
            "rejected": rejected_ids,
            "cursor": 0,
        }

    def _lookup_already_acked_sync(
        self, pairs: List[Tuple[str, List[str]]]
    ) -> Dict[str, set[str]]:
        """Batch-checks DB ACK ledger so HTTP ACKs on sibling workers suppress redundant retries."""
        out: Dict[str, set[str]] = {}
        if not pairs:
            return out
        db = None
        try:
            db = db_module.SessionLocal()
            keys = [k for k, _ in pairs]
            all_ids = list({eid for _, eids in pairs for eid in eids})
            if not keys or not all_ids:
                return out
            rows = (
                db.query(RealtimeEventAck.consumer_key, RealtimeEventAck.event_id)
                .filter(
                    RealtimeEventAck.consumer_key.in_(keys),
                    RealtimeEventAck.event_id.in_(all_ids),
                )
                .all()
            )
            for ck, eid in rows:
                out.setdefault(str(ck), set()).add(str(eid))
            return out
        except Exception as exc:
            logger.debug("ws_ack_reconcile_failed err=%s", type(exc).__name__)
            return out
        finally:
            if db is not None:
                db.close()

    async def revalidate_connections(self) -> int:
        """Re-validates active WS connections against live session/user/RBAC/site grants."""
        with self._delivery_state_lock:
            items = list(self._ws_revalidators.items())
        if not items:
            return 0
        revoked_count = 0
        for ws_id, check_fn in items:
            with self._delivery_state_lock:
                ws = self._ws_refs.get(ws_id)
                if ws is None:
                    self._ws_revalidators.pop(ws_id, None)
                    continue
            try:
                ok, code, reason, updated_scope = await asyncio.to_thread(check_fn)
            except Exception as exc:
                logger.warning("ws_reauth_check_failed err=%s", type(exc).__name__)
                continue
            if not ok:
                revoked_count += 1
                logger.info("ws_connection_revoked code=%d reason=%s", code, reason)
                try:
                    await ws.close(code=code, reason=reason)
                except Exception:
                    pass
                self.disconnect(ws)
            else:
                with self._delivery_state_lock:
                    if self._ws_refs.get(ws_id) is ws:
                        self._ws_scopes[ws_id] = updated_scope
        return revoked_count

    async def process_ack_retries_once(
        self,
        *,
        ack_timeout_sec: Optional[float] = None,
        max_attempts: Optional[int] = None,
    ) -> int:
        """Retries unacknowledged in-flight WebSocket events past ``ack_timeout_sec``."""
        timeout = _resolve_ack_timeout(ack_timeout_sec)
        max_att = _resolve_max_retries(max_attempts)
        now_mono = time.monotonic()
        retried = 0
        stale: List[WebSocket] = []

        with self._delivery_state_lock:
            pending_snapshot = list(self._pending_acks.items())
            overdue_by_consumer: List[Tuple[str, List[str]]] = []
            for ws_id, entries in pending_snapshot:
                ck = self._ws_consumers.get(ws_id)
                if ck and entries:
                    overdue_ids = [
                        eid
                        for eid, entry in entries.items()
                        if (now_mono - entry.last_sent_mono) >= timeout
                    ]
                    if overdue_ids:
                        overdue_by_consumer.append((ck, overdue_ids))

        acked_map = (
            await asyncio.to_thread(
                self._lookup_already_acked_sync, overdue_by_consumer
            )
            if overdue_by_consumer
            else {}
        )

        with self._delivery_state_lock:
            ws_entries_list = [
                (
                    ws_id,
                    self._ws_refs.get(ws_id),
                    self._ws_consumers.get(ws_id),
                    list(entries.items()),
                )
                for ws_id, entries in self._pending_acks.items()
            ]

        for ws_id, ws, ck, items in ws_entries_list:
            if ws is None:
                with self._delivery_state_lock:
                    self._pending_acks.pop(ws_id, None)
                continue
            already_acked = acked_map.get(ck, set()) if ck else set()
            for eid, entry in items:
                if eid in already_acked:
                    with self._delivery_state_lock:
                        if self._ws_refs.get(ws_id) is ws:
                            cur_map = self._pending_acks.get(ws_id)
                            if cur_map is not None:
                                cur_map.pop(eid, None)
                            self._remember_socket_ack(ws_id, eid, ws=ws)
                    continue
                if (now_mono - entry.last_sent_mono) < timeout:
                    continue
                if entry.attempts >= max_att:
                    logger.warning(
                        "ws_event_ack_exhausted event_id=%s site_id=%s attempts=%d",
                        eid,
                        entry.site_id,
                        entry.attempts,
                    )
                    metrics_registry.record_ws_event(
                        delivery_failures=1, failed_retries=1
                    )
                    alert_manager.emit_alert(
                        alert_key="websocket:delivery_failure",
                        severity="warning",
                        component="websocket",
                        event_type="ws_delivery_failure",
                        message="WebSocket event exceeded maximum unacknowledged retry attempts.",
                        details={"max_attempts": max_att},
                    )
                    with self._delivery_state_lock:
                        if self._ws_refs.get(ws_id) is ws:
                            cur_map = self._pending_acks.get(ws_id)
                            if cur_map is not None:
                                cur_map.pop(eid, None)
                    continue
                next_att = entry.attempts + 1
                ok = await self._send_ws_frame(
                    ws, entry.wire, is_catchup=False, attempt=next_att
                )
                if ok:
                    retried += 1
                    metrics_registry.record_ws_event(retries=1)
                    logger.info(
                        "ws_event_retried event_id=%s attempt=%d", eid, next_att
                    )
                else:
                    metrics_registry.record_ws_event(failed_retries=1)
                    stale.append(ws)
                    break

        for ws in stale:
            self.disconnect(ws)
        self._sync_pending_ack_metric()
        return retried

    async def _run_bus_loop(self) -> None:
        stop_ev = self._stop_event
        backoff = 0.4
        async_client = None
        async_pubsub = None
        test_pubsub = None
        test_pubsub_client = None

        async def _close_async_pubsub() -> None:
            nonlocal async_client, async_pubsub
            if async_pubsub is not None:
                try:
                    await async_pubsub.unsubscribe(WS_PUBSUB_CHANNEL)
                    await async_pubsub.close()
                except Exception as exc:
                    logger.debug("ws_pubsub_close_error err=%s", type(exc).__name__)
                async_pubsub = None
            if async_client is not None:
                try:
                    await async_client.aclose()
                except Exception as exc:
                    logger.debug("ws_redis_aclose_error err=%s", type(exc).__name__)
                async_client = None

        while stop_ev is not None and not stop_ev.is_set():
            url = os.getenv("REDIS_URL", "").strip()
            test_override = is_test_redis_override_active()
            sync_client = active_redis_client()
            now_mono = time.monotonic()

            try:
                if self._pending_db_spool:
                    await asyncio.to_thread(self.flush_pending_db_events_sync)

                if (now_mono - self._last_retry_check_mono) >= min(
                    1.0, _resolve_ack_timeout()
                ):
                    self._last_retry_check_mono = now_mono
                    await self.process_ack_retries_once()

                if (now_mono - self._last_reauth_mono) >= 15.0:
                    self._last_reauth_mono = now_mono
                    if self._ws_revalidators:
                        await self.revalidate_connections()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                # A transient failure must never kill the bus loop silently;
                # heartbeat would otherwise keep reporting a healthy worker
                # with no realtime delivery.
                logger.exception("ws_bus_loop_iteration_error err=%s", type(exc).__name__)
                metrics_registry.record_worker_loop_error()
                await self._sleep_or_stop(stop_ev, min(backoff, 5.0))
                backoff = min(backoff * 2.0, 5.0)
                continue

            # Path A: Test-injected synchronous pubsub double (unit failover tests)
            if (
                test_override
                and sync_client is not None
                and hasattr(sync_client, "pubsub")
            ):
                try:
                    if test_pubsub is None or test_pubsub_client is not sync_client:
                        test_pubsub = sync_client.pubsub()
                        test_pubsub.subscribe(WS_PUBSUB_CHANNEL)
                        test_pubsub_client = sync_client
                    was_reconnecting = self._pubsub_status == "reconnecting"
                    self._pubsub_status = "connected"
                    backoff = 0.4
                    if (
                        was_reconnecting
                        or (now_mono - self._last_db_poll_mono)
                        >= _resolve_db_poll_interval()
                    ):
                        self._last_db_poll_mono = now_mono
                        await self.poll_db_once()
                    await self.broadcast_status()
                    msg = test_pubsub.get_message(ignore_subscribe_messages=True)
                    if msg and msg.get("type") == "message":
                        await self.handle_pubsub_payload(msg.get("data"))
                    await self._sleep_or_stop(stop_ev, 0.05)
                    continue
                except Exception as exc:
                    _mark_redis_unhealthy(f"ws_test_sub:{type(exc).__name__}")
                    metrics_registry.record_redis_error()
                    logger.warning("ws_test_pubsub_error err=%s", type(exc).__name__)
                    test_pubsub = None
                    test_pubsub_client = None
                    self._pubsub_status = "reconnecting"
                    await self.broadcast_status()

            # Path B: Real async Redis Pub/Sub (production / CI Redis container)
            if (not test_override) and url and redis_async is not None:
                try:
                    if async_pubsub is None:
                        async_client = redis_async.Redis.from_url(
                            url,
                            decode_responses=True,
                            socket_connect_timeout=2.0,
                        )
                        await async_client.ping()
                        async_pubsub = async_client.pubsub()
                        await async_pubsub.subscribe(WS_PUBSUB_CHANNEL)
                        was_reconnecting = self._pubsub_status == "reconnecting"
                        self._pubsub_status = "connected"
                        backoff = 0.4
                        if was_reconnecting:
                            await self.poll_db_once()
                        await self.broadcast_status()

                    msg = await async_pubsub.get_message(
                        ignore_subscribe_messages=True, timeout=0.35
                    )
                    if msg and msg.get("type") == "message":
                        await self.handle_pubsub_payload(msg.get("data"))
                    if (
                        time.monotonic() - self._last_db_poll_mono
                    ) >= _resolve_db_poll_interval():
                        self._last_db_poll_mono = time.monotonic()
                        await self.poll_db_once()
                    continue
                except Exception as exc:
                    _mark_redis_unhealthy(f"ws_sub:{type(exc).__name__}")
                    metrics_registry.record_redis_error()
                    logger.warning("ws_async_pubsub_error err=%s", type(exc).__name__)
                    await _close_async_pubsub()
                    self._pubsub_status = "reconnecting"
                    await self.broadcast_status()
                    await self.poll_db_once()
                    await self._sleep_or_stop(stop_ev, min(backoff, 5.0))
                    backoff = min(backoff * 2.0, 5.0)
                    continue

            # Path C: DB polling mode (REDIS_URL unset or Redis temporarily down)
            if is_redis_configured():
                self._pubsub_status = "reconnecting"
            else:
                self._pubsub_status = "disabled"
            try:
                await self.broadcast_status()
                await self.poll_db_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.exception("ws_bus_poll_error err=%s", type(exc).__name__)
                metrics_registry.record_worker_loop_error()
                await self._sleep_or_stop(stop_ev, min(backoff, 5.0))
                backoff = min(backoff * 2.0, 5.0)
                continue
            backoff = 0.4
            delay = 0.25 if self.connection_count() > 0 else 1.0
            await self._sleep_or_stop(stop_ev, delay)

        await _close_async_pubsub()

    @staticmethod
    async def _sleep_or_stop(stop_ev: asyncio.Event, delay: float) -> None:
        try:
            await asyncio.wait_for(stop_ev.wait(), timeout=max(0.02, float(delay)))
        except asyncio.TimeoutError:
            pass


ws_manager = ConnectionManager()


@router.get("/api/v1/realtime/events", tags=["WebSocket"])
def list_realtime_events(
    site_id: str = Query("ALL"),
    cursor: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    alerts_only: bool = Query(False),
    client_id: Optional[str] = Query(None),
    principal: AdminPrincipal = Depends(require_permission("sessions.read")),
    db: Session = Depends(get_db),
):
    """Cursor-paginated durable event log ordered strictly by gap-safe ``commit_seq``."""
    promote_committed_events_sync()
    q = db.query(RealtimeEventRecord).filter(RealtimeEventRecord.commit_seq.isnot(None))
    if alerts_only:
        q = q.filter(RealtimeEventRecord.is_alert.is_(True))
    q = filter_site_scope(q, RealtimeEventRecord.site_id, principal, site_id)
    if cursor > 0:
        q = q.filter(RealtimeEventRecord.commit_seq > cursor)
    rows = q.order_by(RealtimeEventRecord.commit_seq.asc()).limit(limit + 1).all()
    has_more = len(rows) > limit
    page = rows[:limit]
    if page:
        clean_site = (site_id or "ALL").strip() or "ALL"
        clean_cid = _normalize_client_id(client_id) or "http_default"
        consumer_key = build_consumer_key(principal, clean_cid, clean_site)
        if consumer_key:
            deliveries = [
                (
                    consumer_key,
                    str(r.event_id),
                    int(r.commit_seq),
                    r.site_id,
                )
                for r in page
                if r.commit_seq is not None
            ]
            if deliveries:
                ws_manager._record_deliveries_sync(deliveries, channel="rest", db=db)
                db.commit()
    items = [_row_to_wire_payload(r, include_origin=False) for r in page]
    next_cursor = int(page[-1].commit_seq) if page else cursor
    return {
        "items": items,
        "cursor": cursor,
        "next_cursor": next_cursor,
        "has_more": has_more,
        "count": len(items),
    }


@router.post("/api/v1/realtime/ack", tags=["WebSocket"])
def acknowledge_realtime_events(
    payload: _RealtimeAckRequest,
    principal: AdminPrincipal = Depends(require_permission("sessions.read")),
):
    """Idempotently acknowledges received realtime events for the caller's consumer checkpoint."""
    clean_site = (payload.site_id or "ALL").strip() or "ALL"
    if clean_site != "ALL" and not (
        principal.all_sites_access or principal.is_super_admin
    ):
        assert_site_access(principal, clean_site)
    clean_cid = _normalize_client_id(payload.client_id) or "http_default"
    consumer_key = build_consumer_key(principal, clean_cid, clean_site)
    allowed = (
        None
        if (principal.all_sites_access or principal.is_super_admin)
        else frozenset(principal.allowed_site_ids)
    )
    return ws_manager.record_consumer_acks_sync(
        consumer_key=consumer_key,
        event_ids=payload.event_ids,
        cursor_hint=payload.cursor,
        site_scope=clean_site,
        allowed_site_ids=allowed,
        enforce_site_check=allowed is not None,
        enforce_delivery_check=True,
        reject_cross_site_with_http_error=True,
        user_id=principal.user_id,
        client_id=clean_cid,
    )


def _ws_origin_allowed(websocket: WebSocket, principal: AdminPrincipal) -> bool:
    """CSWSH defence for cookie-authenticated streams.

    Browsers always send Origin on a WebSocket handshake, and SameSite=Lax
    alone does not stop a same-site subdomain attacker from riding the
    session cookie into a live session stream. Mirror the HTTP CSRF rule:
    the Origin host must match Host, or be an explicitly allowed admin CORS
    origin. API-key clients (no cookie) and non-browser clients without an
    Origin header are unaffected.
    """
    if principal.auth_method != "cookie":
        return True
    origin = (websocket.headers.get("origin") or "").strip()
    if not origin:
        return True
    from urllib.parse import urlparse

    origin_host = urlparse(origin).netloc.lower()
    host = (websocket.headers.get("host") or "").lower()
    if origin_host and origin_host == host:
        return True
    # Loopback dev/test clients (e.g. Node's WebSocket sends
    # Origin: http://localhost against a 127.0.0.1:<port> host). Only
    # when the server itself is on loopback, so a local page still
    # cannot ride a production session.
    loopback = {"localhost", "127.0.0.1", "[::1]"}
    origin_name = origin_host.rsplit(":", 1)[0] if origin_host else ""
    host_name = host.rsplit(":", 1)[0] if host else ""
    if origin_name in loopback and host_name in loopback:
        return True
    raw = os.getenv("CORS_ORIGINS")
    if raw is not None and raw.strip():
        allowed = [o.strip().rstrip("/") for o in raw.split(",") if o.strip()]
    else:
        allowed = [o.rstrip("/") for o in (settings.CORS_ORIGINS or []) if o]
    if "*" in allowed and settings.APP_ENV not in ("production", "prod"):
        return True
    return origin.rstrip("/") in allowed


def _revalidate_ws_principal(
    websocket: WebSocket, clean_site: str
) -> Tuple[bool, int, str, Optional[FrozenSet[str]]]:
    """Re-validates active WS session against current DB user, MFA, RBAC, and site grants."""
    principal = authenticate_connection(websocket, allow_mfa_pending=True)
    if not principal:
        return False, 4401, "Session expired or revoked", None
    if principal.is_mfa_pending:
        return False, 4403, "Multi-factor authentication verification required", None
    if (
        principal.mfa_setup_required
        and _strict_super_admin_mfa()
        and principal.auth_method == "cookie"
    ):
        return False, 4403, "Super Admin MFA enrollment required", None
    if not principal.has_permission("sessions.read"):
        return False, 4403, "Missing required permission: sessions.read", None
    if not (principal.all_sites_access or principal.is_super_admin):
        if clean_site != "ALL":
            try:
                assert_site_access(principal, clean_site)
            except HTTPException:
                return False, 4403, "Forbidden website scope", None
        return True, 1000, "", frozenset(principal.allowed_site_ids)
    return True, 1000, "", None


@router.websocket("/ws/sessions")
async def websocket_sessions_endpoint(
    websocket: WebSocket,
    site_id: str = Query("ALL"),
    since_ts: float = Query(0.0),
    since_id: int = Query(0),
    client_id: Optional[str] = Query(None),
    page_size: Optional[int] = Query(None, ge=1, le=500),
):
    """WebSocket stream for durable real-time session events (RBAC, site-scoped, ACK-capable)."""
    principal = authenticate_connection(websocket, allow_mfa_pending=True)
    if not principal:
        metrics_registry.record_auth_failure("ws_unauthenticated")
        await websocket.close(code=4401, reason="Admin authentication required")
        return

    if not _ws_origin_allowed(websocket, principal):
        metrics_registry.record_auth_failure("ws_cross_origin")
        await websocket.close(code=4403, reason="Cross-origin WebSocket rejected")
        return

    if principal.is_mfa_pending:
        metrics_registry.record_auth_failure("ws_mfa_pending")
        await websocket.close(
            code=4403, reason="Multi-factor authentication verification required"
        )
        return

    if (
        principal.mfa_setup_required
        and _strict_super_admin_mfa()
        and principal.auth_method == "cookie"
    ):
        await websocket.close(code=4403, reason="Super Admin MFA enrollment required")
        return

    if not principal.has_permission("sessions.read"):
        await websocket.close(
            code=4403, reason="Missing required permission: sessions.read"
        )
        return

    clean_site = (site_id or "ALL").strip() or "ALL"
    allowed_scope: Optional[FrozenSet[str]] = None
    if not (principal.all_sites_access or principal.is_super_admin):
        if clean_site != "ALL":
            try:
                assert_site_access(principal, clean_site)
            except HTTPException:
                await websocket.close(
                    code=4403, reason="Forbidden website scope"
                )
                return
        allowed_scope = frozenset(principal.allowed_site_ids)

    clean_cid = _normalize_client_id(client_id)
    consumer_key = build_consumer_key(principal, clean_cid, clean_site)

    def _recheck() -> Tuple[bool, int, str, Optional[FrozenSet[str]]]:
        return _revalidate_ws_principal(websocket, clean_site)

    await ws_manager.connect(
        websocket,
        site_id=clean_site,
        since_ts=since_ts,
        since_id=since_id,
        allowed_site_ids=allowed_scope,
        consumer_key=consumer_key,
        client_id=clean_cid,
        user_id=principal.user_id,
        page_size=page_size,
        revalidator=_recheck,
    )
    try:
        while True:
            try:
                raw = await asyncio.wait_for(websocket.receive_text(), timeout=15.0)
            except asyncio.TimeoutError:
                ok, code, reason, new_scope = await asyncio.to_thread(_recheck)
                if not ok:
                    await websocket.close(code=code, reason=reason)
                    ws_manager.disconnect(websocket, site_id=clean_site)
                    return
                with ws_manager._delivery_state_lock:
                    if ws_manager._ws_refs.get(id(websocket)) is websocket:
                        ws_manager._ws_scopes[id(websocket)] = new_scope
                continue
            if not raw:
                continue
            stripped = raw.strip()
            if stripped.lower() in ("ping", '{"type":"ping"}'):
                await websocket.send_json({"type": "pong", "ts": time.time()})
                continue
            try:
                frame = json.loads(stripped)
            except Exception:
                continue
            if isinstance(frame, dict) and frame.get("type") == "ack":
                ok, code, reason, new_scope = await asyncio.to_thread(_recheck)
                if not ok:
                    await websocket.close(code=code, reason=reason)
                    ws_manager.disconnect(websocket, site_id=clean_site)
                    return
                with ws_manager._delivery_state_lock:
                    if ws_manager._ws_refs.get(id(websocket)) is websocket:
                        ws_manager._ws_scopes[id(websocket)] = new_scope
                ack_res = await ws_manager.handle_client_ack(websocket, frame)
                await websocket.send_json({"type": "ack_ok", **ack_res})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket, site_id=clean_site)
    except Exception as exc:
        logger.debug("ws_endpoint_closed err=%s", type(exc).__name__)
        ws_manager.disconnect(websocket, site_id=clean_site)
