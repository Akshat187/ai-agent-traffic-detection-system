"""
Distributed Real-Time Threat Stream WebSocket Router & Shared Event Bus for SentinelTrace.

Cross-worker guarantees:
  - Uses Redis Pub/Sub (``st:ws:events``) when Redis is configured and healthy so an event
    processed by Worker A reaches dashboards connected to Worker B with sub-millisecond latency.
  - Persists high-risk alert events AND fallback events during Redis absence/outages to
    ``realtime_events`` so sibling workers catch up reliably via DB polling and alerts survive crashes.
  - Whitelists strictly sanitized summary fields (no raw kinematics, user-agent, IPs, or secrets).
  - Deduplicates via deterministic ``event_id`` and bounded LRU ring across local delivery,
    Redis Pub/Sub echo, DB fallback poll, and client reconnect catch-up.
  - Emits live ``ws_status`` control frames on connect and Redis degrade/recovery transitions.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import secrets
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, List, Optional

from fastapi import APIRouter, HTTPException, Query, WebSocket, WebSocketDisconnect
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

import packages.database.db as db_module
from apps.api.auth import _strict_super_admin_mfa, assert_site_access, authenticate_connection
from apps.api.distributed import (
    WORKER_ID,
    WS_PUBSUB_CHANNEL,
    _mark_redis_unhealthy,
    active_redis_client,
    current_shared_backend_name,
    is_redis_configured,
    is_test_redis_override_active,
    probe_redis_health,
)
from apps.api.observability import metrics_registry
from packages.database.models import RealtimeEventRecord

try:
    import redis.asyncio as redis_async  # type: ignore
except ImportError:  # pragma: no cover
    redis_async = None  # type: ignore

router = APIRouter(tags=["WebSocket"])
logger = logging.getLogger("sentineltrace.ws")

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
)

_MAX_SEEN_EVENT_IDS = 4096


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def sanitize_ws_event(payload: Dict[str, Any], *, worker_id: str) -> Dict[str, Any]:
    """
    Normalizes an event dict and strips any raw behavioral telemetry or sensitive metadata
    before publishing onto the shared event bus or WebSocket streams.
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
            digest = hashlib.sha256(f"{clean['event_type']}|{site_id}|{sid}|{seq}".encode("utf-8")).hexdigest()[:20]
            clean["event_id"] = f"ev_{digest}"
        else:
            clean["event_id"] = f"ev_{secrets.token_hex(10)}"
    else:
        clean["event_id"] = str(clean["event_id"])[:64]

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


class ConnectionManager:
    """
    Manages WebSocket dashboard subscriptions and cross-worker broadcast fan-out.

    Each instance binds to a ``worker_id`` (process-level ``WORKER_ID`` by default).
    Multiple independent ``ConnectionManager`` instances can coexist cleanly inside
    multi-worker integration tests or across OS worker processes.
    """

    def __init__(self, worker_id: Optional[str] = None) -> None:
        self.worker_id: str = worker_id or WORKER_ID
        # Maps site_id ("ALL" or specific site_id) -> list of active WebSocket connections
        self.active_connections: Dict[str, List[WebSocket]] = {}
        # Maps id(ws) -> None (all sites permitted) or frozenset of permitted site_ids
        self._ws_scopes: Dict[int, Optional[FrozenSet[str]]] = {}
        self._seen_events: "OrderedDict[str, float]" = OrderedDict()
        self._pubsub_status: str = "disabled"  # connected | reconnecting | disabled
        self._db_cursor: int = 0
        self._bus_task: Optional[asyncio.Task] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._last_reported_condition: Optional[str] = None

    def connection_count(self) -> int:
        seen_ids = set()
        for conns in self.active_connections.values():
            for ws in conns:
                seen_ids.add(id(ws))
        return len(seen_ids)

    def _remember_event_id(self, event_id: str) -> bool:
        """Records ``event_id`` in bounded LRU set. Returns False if already seen."""
        if not event_id:
            return True
        if event_id in self._seen_events:
            self._seen_events.move_to_end(event_id)
            return False
        self._seen_events[event_id] = time.monotonic()
        while len(self._seen_events) > _MAX_SEEN_EVENT_IDS:
            self._seen_events.popitem(last=False)
        return True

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

        return {
            "type": "ws_status",
            "status": condition,
            "realtime_backend": backend,
            "backend": backend,
            "redis_status": redis_health["status"],
            "pubsub_status": self._pubsub_status,
            "active_connections": self.connection_count(),
            "worker_id": self.worker_id,
            "timestamp": time.time(),
        }

    def _init_db_cursor_sync(self) -> int:
        db = db_module.SessionLocal()
        try:
            max_id = db.query(func.max(RealtimeEventRecord.id)).scalar()
            return int(max_id or 0)
        except Exception:
            return 0
        finally:
            db.close()

    async def start(self) -> None:
        """Starts the cross-worker Redis Pub/Sub subscriber and DB fallback poller."""
        if self._bus_task is not None and not self._bus_task.done():
            return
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
            except Exception:
                pass
            self._bus_task = None
        self._pubsub_status = "disabled"

    async def connect(
        self,
        websocket: WebSocket,
        site_id: str = "ALL",
        *,
        since_ts: float = 0.0,
        since_id: int = 0,
        allowed_site_ids: Optional[FrozenSet[str]] = None,
    ) -> None:
        clean_site = (site_id or "ALL").strip() or "ALL"
        await websocket.accept()
        self._ws_scopes[id(websocket)] = allowed_site_ids
        conns = self.active_connections.setdefault(clean_site, [])
        if websocket not in conns:
            conns.append(websocket)
        metrics_registry.set_ws_connections(self.connection_count())

        # Send immediate realtime health status frame so UI knows live transport mode
        try:
            await asyncio.wait_for(websocket.send_json(self.get_status_snapshot()), timeout=2.0)
        except Exception:
            pass

        # Optional durable alert catch-up when a dashboard reconnects after a drop
        if since_ts > 0.0 or since_id > 0:
            catchup = await asyncio.to_thread(
                self._load_catchup_events_sync,
                clean_site,
                since_ts,
                since_id,
                allowed_site_ids,
            )
            for ev in catchup:
                try:
                    await asyncio.wait_for(websocket.send_json(ev), timeout=2.0)
                except Exception:
                    break

    def disconnect(self, websocket: WebSocket, site_id: Optional[str] = None) -> None:
        self._ws_scopes.pop(id(websocket), None)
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

    def _load_catchup_events_sync(
        self,
        site_scope: str,
        since_ts: float,
        since_id: int,
        allowed_site_ids: Optional[FrozenSet[str]] = None,
    ) -> List[Dict[str, Any]]:
        db = db_module.SessionLocal()
        try:
            q = db.query(RealtimeEventRecord).filter(RealtimeEventRecord.is_alert.is_(True))
            if site_scope != "ALL":
                if allowed_site_ids is not None and site_scope not in allowed_site_ids:
                    return []
                q = q.filter(RealtimeEventRecord.site_id == site_scope)
            elif allowed_site_ids is not None:
                if not allowed_site_ids:
                    return []
                q = q.filter(RealtimeEventRecord.site_id.in_(tuple(allowed_site_ids)))
            if since_id > 0:
                q = q.filter(RealtimeEventRecord.id > since_id)
            elif since_ts > 0.0:
                dt_since = datetime.fromtimestamp(since_ts, tz=timezone.utc).replace(tzinfo=None)
                q = q.filter(RealtimeEventRecord.created_at >= dt_since)
            rows = q.order_by(RealtimeEventRecord.id.asc()).limit(50).all()
            return [dict(r.payload) for r in rows if isinstance(r.payload, dict)]
        except Exception:
            return []
        finally:
            db.close()

    def _persist_db_event_sync(self, clean: Dict[str, Any]) -> None:
        db = db_module.SessionLocal()
        try:
            existing = (
                db.query(RealtimeEventRecord.id)
                .filter(RealtimeEventRecord.event_id == clean["event_id"])
                .first()
            )
            if existing is not None:
                return
            ts = clean.get("timestamp")
            created_at = (
                datetime.fromtimestamp(float(ts), tz=timezone.utc).replace(tzinfo=None)
                if isinstance(ts, (int, float))
                else _utcnow()
            )
            wire = {k: v for k, v in clean.items() if k != "origin_worker"}
            db.add(
                RealtimeEventRecord(
                    event_id=clean["event_id"],
                    event_type=str(clean.get("event_type") or "session.classified"),
                    site_id=clean.get("site_id"),
                    session_id=clean.get("session_id"),
                    is_alert=bool(clean.get("is_alert", False)),
                    origin_worker=str(clean.get("origin_worker") or self.worker_id),
                    payload=wire,
                    created_at=created_at,
                )
            )
            db.commit()
        except IntegrityError:
            db.rollback()
        except Exception:
            db.rollback()
        finally:
            db.close()

    def _poll_db_events_sync(self) -> List[Dict[str, Any]]:
        db = db_module.SessionLocal()
        try:
            rows = (
                db.query(RealtimeEventRecord)
                .filter(RealtimeEventRecord.id > self._db_cursor)
                .order_by(RealtimeEventRecord.id.asc())
                .limit(100)
                .all()
            )
            if not rows:
                return []
            self._db_cursor = max(self._db_cursor, int(rows[-1].id))
            out: List[Dict[str, Any]] = []
            for r in rows:
                if r.origin_worker == self.worker_id:
                    continue
                if isinstance(r.payload, dict):
                    item = dict(r.payload)
                    item["event_id"] = r.event_id
                    item.setdefault("origin_worker", r.origin_worker)
                    out.append(item)
            return out
        except Exception:
            return []
        finally:
            db.close()

    async def deliver_local(self, payload: Dict[str, Any], *, deduplicate: bool = True) -> int:
        """
        Delivers a sanitized event payload to matching local WebSocket connections.
        Deduplicates by ``event_id`` and by socket instance so clients never see duplicates.
        """
        clean = sanitize_ws_event(payload, worker_id=self.worker_id)
        event_id = clean["event_id"]

        if deduplicate and not self._remember_event_id(event_id):
            metrics_registry.record_ws_event(deduped=1)
            return 0

        target_site = clean.get("site_id")
        candidates: List[WebSocket] = []
        seen_sock_ids = set()
        for bucket_key in ("ALL", target_site):
            if not bucket_key:
                continue
            for ws in list(self.active_connections.get(bucket_key, [])):
                if id(ws) not in seen_sock_ids:
                    allowed_scope = self._ws_scopes.get(id(ws))
                    if allowed_scope is not None:
                        if not target_site or target_site not in allowed_scope:
                            continue
                    seen_sock_ids.add(id(ws))
                    candidates.append(ws)

        if not candidates:
            return 0

        wire = {k: v for k, v in clean.items() if k != "origin_worker"}
        stale: List[WebSocket] = []
        sent = 0
        for ws in candidates:
            try:
                await asyncio.wait_for(ws.send_json(wire), timeout=2.0)
                sent += 1
            except Exception:
                stale.append(ws)
                metrics_registry.record_ws_event(errors=1)

        if stale:
            for ws in stale:
                self.disconnect(ws)

        if sent > 0:
            metrics_registry.record_ws_event(delivered=sent)
        return sent

    async def broadcast_status(self) -> None:
        """Notifies connected local dashboards when realtime condition transitions."""
        snap = self.get_status_snapshot()
        cond_key = f"{snap['status']}:{snap['realtime_backend']}:{snap['pubsub_status']}"
        if cond_key == self._last_reported_condition:
            return
        self._last_reported_condition = cond_key

        candidates: List[WebSocket] = []
        seen_ids = set()
        for conns in self.active_connections.values():
            for ws in list(conns):
                if id(ws) not in seen_ids:
                    seen_ids.add(id(ws))
                    candidates.append(ws)
        stale: List[WebSocket] = []
        for ws in candidates:
            try:
                await asyncio.wait_for(ws.send_json(snap), timeout=1.5)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect(ws)

    async def poll_db_once(self) -> int:
        """Polls unseen cross-worker DB fallback events and pushes them to local clients."""
        events = await asyncio.to_thread(self._poll_db_events_sync)
        delivered_events = 0
        for ev in events:
            await self.deliver_local(ev, deduplicate=True)
            delivered_events += 1
        return delivered_events

    async def broadcast(self, payload: Dict[str, Any]) -> None:
        """
        Broadcasts a compact, sanitized session verdict event locally and across workers.

        Never raises even if Redis is unavailable:
          1. Delivers immediately to matching local WebSocket connections.
          2. Persists important alerts durably to ``realtime_events``.
          3. Publishes via Redis Pub/Sub (``st:ws:events``) when healthy.
          4. On Redis absence or publish failure, persists the event to ``realtime_events``
             so sibling workers pick it up via DB fallback polling without dropping traffic.
        """
        clean = sanitize_ws_event(payload, worker_id=self.worker_id)
        metrics_registry.record_ws_event(published=1)

        # 1. Local immediate delivery (respecting event_id dedup)
        await self.deliver_local(clean, deduplicate=True)

        # 2. Cross-worker Redis Pub/Sub delivery
        published_redis = False
        client = active_redis_client()
        if client is not None:
            try:
                import json

                serialized = json.dumps(clean, separators=(",", ":"))
                await asyncio.to_thread(client.publish, WS_PUBSUB_CHANNEL, serialized)
                published_redis = True
            except Exception as exc:
                _mark_redis_unhealthy(f"ws_publish:{type(exc).__name__}")
                metrics_registry.record_redis_error()

        # 3. Persist durably for alerts OR whenever Redis Pub/Sub did not publish cleanly
        if clean.get("is_alert") or not published_redis:
            await asyncio.to_thread(self._persist_db_event_sync, clean)

    async def handle_pubsub_payload(self, raw_data: Any) -> bool:
        """Parses a raw Redis Pub/Sub payload and delivers it locally if from another worker."""
        if raw_data is None:
            return False
        import json

        try:
            if isinstance(raw_data, bytes):
                raw_data = raw_data.decode("utf-8", errors="replace")
            msg = json.loads(raw_data) if isinstance(raw_data, str) else dict(raw_data)
        except Exception:
            return False
        if not isinstance(msg, dict):
            return False
        if msg.get("origin_worker") == self.worker_id:
            return False
        await self.deliver_local(msg, deduplicate=True)
        return True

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
                except Exception:
                    pass
                async_pubsub = None
            if async_client is not None:
                try:
                    await async_client.aclose()
                except Exception:
                    pass
                async_client = None

        while stop_ev is not None and not stop_ev.is_set():
            url = os.getenv("REDIS_URL", "").strip()
            test_override = is_test_redis_override_active()
            sync_client = active_redis_client()

            # Path A: Test-injected synchronous pubsub double (e.g. unit failover tests)
            if test_override and sync_client is not None and hasattr(sync_client, "pubsub"):
                try:
                    if test_pubsub is None or test_pubsub_client is not sync_client:
                        test_pubsub = sync_client.pubsub()
                        test_pubsub.subscribe(WS_PUBSUB_CHANNEL)
                        test_pubsub_client = sync_client
                    was_reconnecting = self._pubsub_status == "reconnecting"
                    self._pubsub_status = "connected"
                    backoff = 0.4
                    if was_reconnecting:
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
                            # Drain any events queued in DB during the Redis disconnect window
                            await self.poll_db_once()
                        await self.broadcast_status()

                    msg = await async_pubsub.get_message(ignore_subscribe_messages=True, timeout=0.35)
                    if msg and msg.get("type") == "message":
                        await self.handle_pubsub_payload(msg.get("data"))
                    continue
                except Exception as exc:
                    _mark_redis_unhealthy(f"ws_sub:{type(exc).__name__}")
                    metrics_registry.record_redis_error()
                    await _close_async_pubsub()
                    self._pubsub_status = "reconnecting"
                    await self.broadcast_status()
                    await self.poll_db_once()
                    await self._sleep_or_stop(stop_ev, min(backoff, 5.0))
                    backoff = min(backoff * 2.0, 5.0)
                    continue

            # Path C: DB fallback mode (REDIS_URL unset or Redis temporarily down)
            if is_redis_configured():
                self._pubsub_status = "reconnecting"
            else:
                self._pubsub_status = "disabled"
            await self.broadcast_status()
            await self.poll_db_once()
            delay = 0.35 if self.connection_count() > 0 else 1.0
            await self._sleep_or_stop(stop_ev, delay)

        await _close_async_pubsub()

    @staticmethod
    async def _sleep_or_stop(stop_ev: asyncio.Event, delay: float) -> None:
        try:
            await asyncio.wait_for(stop_ev.wait(), timeout=max(0.02, float(delay)))
        except asyncio.TimeoutError:
            pass


ws_manager = ConnectionManager()


@router.websocket("/ws/sessions")
async def websocket_sessions_endpoint(
    websocket: WebSocket,
    site_id: str = Query("ALL"),
    since_ts: float = Query(0.0),
    since_id: int = Query(0),
):
    """WebSocket stream for real-time session classification alerts (RBAC & site-scoped)."""
    principal = authenticate_connection(websocket, allow_mfa_pending=True)
    if not principal:
        await websocket.close(code=4401, reason="Admin authentication required")
        return

    if principal.is_mfa_pending:
        await websocket.close(code=4403, reason="Multi-factor authentication verification required")
        return

    if principal.mfa_setup_required and _strict_super_admin_mfa() and principal.auth_method == "cookie":
        await websocket.close(code=4403, reason="Super Admin MFA enrollment required")
        return

    if not principal.has_permission("sessions.read"):
        await websocket.close(code=4403, reason="Missing required permission: sessions.read")
        return

    clean_site = (site_id or "ALL").strip() or "ALL"
    allowed_scope: Optional[FrozenSet[str]] = None
    if not (principal.all_sites_access or principal.is_super_admin):
        if clean_site != "ALL":
            try:
                assert_site_access(principal, clean_site)
            except HTTPException:
                await websocket.close(code=4403, reason=f"Forbidden website scope: {clean_site}")
                return
        allowed_scope = frozenset(principal.allowed_site_ids)

    await ws_manager.connect(
        websocket,
        site_id=clean_site,
        since_ts=since_ts,
        since_id=since_id,
        allowed_site_ids=allowed_scope,
    )
    try:
        while True:
            raw = await websocket.receive_text()
            if raw and raw.strip().lower() in ("ping", '{"type":"ping"}'):
                await websocket.send_json({"type": "pong", "ts": time.time()})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket, site_id=clean_site)
    except Exception:
        ws_manager.disconnect(websocket, site_id=clean_site)
