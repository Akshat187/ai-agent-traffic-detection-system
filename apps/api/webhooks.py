"""
Durable Outbox Queue, Exponential Backoff Retries, and Worker Dispatcher for Webhooks.

Guarantees:
  - Outgoing webhook events are persisted into ``webhook_deliveries`` BEFORE
    network delivery, surviving API crashes or restarts.
  - Deterministic ``event_id`` deduplication avoids duplicate enqueues and enables
    idempotent downstream consumers (sent in JSON body and ``X-SentinelTrace-Event-Id``).
  - Atomic compare-and-swap row claiming prevents double delivery across multiple workers,
    and stale ``delivering`` locks are automatically recovered after worker timeouts.
  - Failures retry with capped exponential backoff up to ``max_attempts``, then
    transition to ``failed`` for dashboard inspection and manual replay.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, or_, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

import packages.database.db as db_module
from apps.api.config import settings
from apps.api.observability import metrics_registry
from apps.api.security import deliver_safe_webhook, redact_url_for_log
from packages.database.models import SiteRecord, WebhookDelivery, WebhookDeliveryAttempt
from packages.database.schemas import WebhookAttemptSummary, WebhookDeliverySummary

logger = logging.getLogger("sentineltrace.webhooks")

_WORKER_ID = f"wh_worker_{os.getpid()}_{secrets.token_hex(4)}"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def compute_webhook_backoff_seconds(
    attempt_number: int,
    *,
    base_seconds: Optional[float] = None,
    max_seconds: Optional[float] = None,
) -> float:
    """Computes capped exponential backoff delay in seconds after a failed attempt."""
    base = float(base_seconds if base_seconds is not None else settings.WEBHOOK_BASE_BACKOFF_SECONDS)
    cap = float(max_seconds if max_seconds is not None else settings.WEBHOOK_MAX_BACKOFF_SECONDS)
    exponent = max(0, int(attempt_number) - 1)
    return min(cap, max(0.1, base * (2 ** exponent)))


def build_webhook_event_id(
    site_id: str,
    session_id: Optional[str],
    seq: Optional[int],
    event_type: str = "session.high_risk",
) -> str:
    """
    Generates a stable deterministic event_id per (event_type, site_id, session_id, seq)
    for session alerts, and a unique random id for explicit test pings.
    """
    if event_type == "webhook.test" or not session_id:
        return f"wh_test_{secrets.token_hex(10)}"
    raw = f"{event_type}|{site_id}|{session_id}|{seq or 0}".encode("utf-8")
    return f"wh_{hashlib.sha256(raw).hexdigest()[:24]}"


def serialize_webhook_attempt(att: WebhookDeliveryAttempt) -> WebhookAttemptSummary:
    """Serializes an individual webhook delivery attempt audit record."""
    return WebhookAttemptSummary(
        id=int(att.id),
        attempt_number=int(att.attempt_number or 1),
        worker_id=att.worker_id,
        success=bool(att.success),
        http_status=att.http_status,
        error_code=att.error_code,
        error_message=att.error_message,
        response_snippet=att.response_snippet,
        duration_ms=float(att.duration_ms or 0.0),
        started_at=att.started_at.isoformat() if att.started_at else "",
        finished_at=att.finished_at.isoformat() if att.finished_at else "",
    )


def serialize_webhook_delivery(
    row: WebhookDelivery,
    site_name: Optional[str] = None,
    attempts: Optional[List[WebhookDeliveryAttempt]] = None,
) -> WebhookDeliverySummary:
    """Serializes a WebhookDelivery row while never exposing unredacted URL credentials."""
    attempt_rows = attempts if attempts is not None else (getattr(row, "attempts", None) or [])
    return WebhookDeliverySummary(
        id=int(row.id),
        event_id=row.event_id,
        site_id=row.site_id,
        site_name=site_name,
        session_id=row.session_id,
        target_url=row.target_url_redacted or redact_url_for_log(row.target_url),
        event_type=row.event_type or "session.high_risk",
        status=row.status or "pending",
        attempt_count=int(row.attempt_count or 0),
        max_attempts=int(row.max_attempts or settings.WEBHOOK_MAX_ATTEMPTS),
        last_http_status=row.last_http_status,
        last_error=row.last_error,
        response_snippet=row.response_snippet,
        next_attempt_at=row.next_attempt_at.isoformat() if row.next_attempt_at else None,
        last_attempt_at=row.last_attempt_at.isoformat() if row.last_attempt_at else None,
        delivered_at=row.delivered_at.isoformat() if row.delivered_at else None,
        created_at=row.created_at.isoformat() if row.created_at else "",
        attempts=[serialize_webhook_attempt(a) for a in attempt_rows],
    )


def enqueue_webhook_delivery(
    db: Session,
    *,
    site_id: str,
    session_id: Optional[str],
    webhook_url: str,
    payload: Dict[str, Any],
    event_id: Optional[str] = None,
    event_type: str = "session.high_risk",
    seq: Optional[int] = None,
    max_attempts: Optional[int] = None,
    now: Optional[datetime] = None,
) -> tuple[Optional[WebhookDelivery], bool]:
    """
    Persists an outgoing webhook event cleanly BEFORE HTTP delivery.
    Returns ``(delivery_row, created_new)``. Duplicate ``event_id`` calls return the
    existing record with ``created_new=False`` and never duplicate queued deliveries.
    """
    resolved_event_id = event_id or build_webhook_event_id(
        site_id, session_id, seq, event_type=event_type
    )
    existing = (
        db.query(WebhookDelivery)
        .filter(WebhookDelivery.event_id == resolved_event_id)
        .first()
    )
    if existing is not None:
        return existing, False

    ts = now or _utcnow()
    redacted = redact_url_for_log(webhook_url)
    body_payload = {
        **dict(payload),
        "event_id": resolved_event_id,
        "event_type": event_type,
    }
    row = WebhookDelivery(
        event_id=resolved_event_id,
        site_id=site_id,
        session_id=session_id,
        target_url=webhook_url,
        target_url_redacted=redacted,
        event_type=event_type,
        payload=body_payload,
        status="pending",
        attempt_count=0,
        max_attempts=max(1, int(max_attempts or settings.WEBHOOK_MAX_ATTEMPTS)),
        next_attempt_at=ts,
        created_at=ts,
        updated_at=ts,
    )
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
        return row, True
    except IntegrityError:
        existing = (
            db.query(WebhookDelivery)
            .filter(WebhookDelivery.event_id == resolved_event_id)
            .first()
        )
        return existing, False


def _claim_delivery(db: Session, delivery_id: int, now: datetime) -> bool:
    """Atomically claims one due delivery across competing worker processes."""
    res = db.execute(
        update(WebhookDelivery)
        .where(
            WebhookDelivery.id == delivery_id,
            WebhookDelivery.status.in_(("pending", "retrying")),
            or_(WebhookDelivery.next_attempt_at.is_(None), WebhookDelivery.next_attempt_at <= now),
        )
        .values(
            status="delivering",
            locked_by=_WORKER_ID,
            locked_at=now,
            updated_at=now,
        )
    )
    db.commit()
    return (res.rowcount or 0) == 1


def recover_stale_deliveries(
    db: Session,
    *,
    now: Optional[datetime] = None,
    lock_timeout_seconds: Optional[float] = None,
) -> int:
    """Reclaims rows left stuck in ``delivering`` after a crashed/restarted worker."""
    current = now or _utcnow()
    timeout_sec = float(
        lock_timeout_seconds
        if lock_timeout_seconds is not None
        else settings.WEBHOOK_LOCK_TIMEOUT_SECONDS
    )
    stale_before = current - timedelta(seconds=max(5.0, timeout_sec))
    has_stale = (
        db.query(WebhookDelivery.id)
        .filter(
            WebhookDelivery.status == "delivering",
            or_(WebhookDelivery.locked_at.is_(None), WebhookDelivery.locked_at <= stale_before),
        )
        .first()
    )
    if not has_stale:
        return 0
    res = db.execute(
        update(WebhookDelivery)
        .where(
            WebhookDelivery.status == "delivering",
            or_(WebhookDelivery.locked_at.is_(None), WebhookDelivery.locked_at <= stale_before),
        )
        .values(
            status="retrying",
            locked_by=None,
            locked_at=None,
            next_attempt_at=current,
            updated_at=current,
        )
    )
    db.commit()
    recovered = int(res.rowcount or 0)
    if recovered > 0:
        logger.warning("webhook_recovered_stale_deliveries count=%d", recovered)
    return recovered


def _execute_claimed_delivery(
    delivery_id: int,
    *,
    now: Optional[datetime] = None,
    base_backoff_seconds: Optional[float] = None,
    max_backoff_seconds: Optional[float] = None,
) -> Optional[WebhookDelivery]:
    """Dispatches a claimed row outside any DB write lock and persists attempt outcome."""
    db = db_module.SessionLocal()
    try:
        row = db.query(WebhookDelivery).filter(WebhookDelivery.id == delivery_id).first()
        if not row:
            return None
        if row.status != "delivering" or row.locked_by != _WORKER_ID:
            # Fencing: our claim expired and another worker reclaimed (or
            # finished) this delivery. Never deliver or overwrite its state.
            logger.warning(
                "webhook_delivery_fenced delivery_id=%d status=%s locked_by=%s",
                delivery_id, row.status, row.locked_by,
            )
            return row
        site = db.query(SiteRecord).filter(SiteRecord.site_id == row.site_id).first()
        secret_key = (site.api_key_hash or "") if site else ""
        target_url = row.target_url
        event_id = row.event_id
        payload = dict(row.payload or {})
        max_logged_attempt = (
            db.query(func.max(WebhookDeliveryAttempt.attempt_number))
            .filter(WebhookDeliveryAttempt.delivery_id == delivery_id)
            .scalar()
            or 0
        )
        attempt_number = max(int(row.attempt_count or 0) + 1, int(max_logged_attempt) + 1)
    finally:
        db.close()

    started_at = now or _utcnow()
    t0 = time.perf_counter()
    try:
        attempt_res = deliver_safe_webhook(
            target_url,
            secret_key,
            payload,
            event_id=event_id,
            delivery_id=delivery_id,
            attempt=attempt_number,
        )
    except Exception as exc:
        # An unexpected dispatcher error must still count as an attempt
        # and reschedule/fail the row; otherwise it stays `delivering`
        # until stale recovery and poisons every subsequent sweep.
        from apps.api.security import WebhookAttemptResult

        logger.exception("webhook_delivery_unexpected_error delivery_id=%d", delivery_id)
        attempt_res = WebhookAttemptResult(
            success=False,
            retryable=True,
            error_code=type(exc).__name__,
            error_message=f"{type(exc).__name__}: {exc}"[:300],
        )
    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    finish_now = now or _utcnow()

    db2 = db_module.SessionLocal()
    try:
        row = db2.query(WebhookDelivery).filter(WebhookDelivery.id == delivery_id).first()
        if not row:
            return None
        if row.status != "delivering" or row.locked_by != _WORKER_ID:
            logger.warning(
                "webhook_delivery_fenced_after_attempt delivery_id=%d status=%s locked_by=%s",
                delivery_id, row.status, row.locked_by,
            )
            return row

        attempt_error = None
        if not attempt_res.success:
            attempt_error = (
                attempt_res.error_message
                or attempt_res.error_code
                or (f"HTTP {attempt_res.status_code}" if attempt_res.status_code else "Delivery failed")
            )

        db2.add(
            WebhookDeliveryAttempt(
                delivery_id=delivery_id,
                attempt_number=attempt_number,
                worker_id=_WORKER_ID,
                started_at=started_at,
                finished_at=finish_now,
                duration_ms=duration_ms,
                success=bool(attempt_res.success),
                http_status=attempt_res.status_code,
                error_code=attempt_res.error_code,
                error_message=attempt_error,
                response_snippet=attempt_res.response_snippet,
            )
        )

        row.attempt_count = int(row.attempt_count or 0) + 1
        row.last_attempt_at = finish_now
        row.last_http_status = attempt_res.status_code
        row.response_snippet = attempt_res.response_snippet
        row.locked_by = None
        row.locked_at = None
        row.updated_at = finish_now

        if attempt_res.success:
            row.status = "delivered"
            row.delivered_at = finish_now
            row.next_attempt_at = None
            row.last_error = None
        else:
            row.last_error = attempt_error
            max_attempts = max(1, int(row.max_attempts or settings.WEBHOOK_MAX_ATTEMPTS))
            if (not attempt_res.retryable) or (row.attempt_count >= max_attempts):
                row.status = "failed"
                row.next_attempt_at = None
            else:
                delay_sec = compute_webhook_backoff_seconds(
                    row.attempt_count,
                    base_seconds=base_backoff_seconds,
                    max_seconds=max_backoff_seconds,
                )
                row.status = "retrying"
                row.next_attempt_at = finish_now + timedelta(seconds=delay_sec)

        db2.commit()
        metrics_registry.record_webhook_delivery(
            row.status,
            duration_ms=duration_ms,
            retried=(attempt_number > 1),
        )
        metrics_registry.flush_if_due(min_interval=0.1)
        refreshed = (
            db2.query(WebhookDelivery)
            .options(selectinload(WebhookDelivery.attempts))
            .filter(WebhookDelivery.id == delivery_id)
            .first()
        )
        return refreshed or row
    finally:
        db2.close()


def dispatch_specific_delivery(
    delivery_id: Optional[int],
    *,
    now: Optional[datetime] = None,
    base_backoff_seconds: Optional[float] = None,
    max_backoff_seconds: Optional[float] = None,
) -> Optional[WebhookDelivery]:
    """Claims and executes a specific delivery ID immediately (safe for BackgroundTasks/tests)."""
    if delivery_id is None:
        return None
    current = now or _utcnow()
    db = db_module.SessionLocal()
    try:
        claimed = _claim_delivery(db, delivery_id, current)
    finally:
        db.close()

    if not claimed:
        # Another worker (dispatcher loop) may have claimed this row first.
        # Wait boundedly for its attempt to finish so callers (BackgroundTasks)
        # observe a completed attempt, not a race. Exactly-once is preserved
        # by the atomic claim; this only waits, never re-dispatches.
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            db_wait = db_module.SessionLocal()
            try:
                row = db_wait.query(WebhookDelivery).filter(
                    WebhookDelivery.id == delivery_id).first()
                if row is None or row.status != "delivering":
                    return row
            finally:
                db_wait.close()
            time.sleep(0.05)
        return None
    try:
        return _execute_claimed_delivery(
            delivery_id,
            now=now,
            base_backoff_seconds=base_backoff_seconds,
            max_backoff_seconds=max_backoff_seconds,
        )
    except Exception:
        # BackgroundTask/manual-retry callers must not crash on a single
        # delivery; stale-lock recovery will reschedule the row.
        logger.exception("webhook_dispatch_specific_failed delivery_id=%d", delivery_id)
        return None


def process_due_webhook_deliveries(
    *,
    batch_size: Optional[int] = None,
    now: Optional[datetime] = None,
    recover_stale: bool = True,
    lock_timeout_seconds: Optional[float] = None,
    base_backoff_seconds: Optional[float] = None,
    max_backoff_seconds: Optional[float] = None,
) -> int:
    """Sweeps stale locks and dispatches up to ``batch_size`` due webhook deliveries."""
    current = now or _utcnow()
    cap = max(1, int(batch_size or settings.WEBHOOK_DISPATCH_BATCH_SIZE))

    db = db_module.SessionLocal()
    try:
        if recover_stale:
            recover_stale_deliveries(db, now=current, lock_timeout_seconds=lock_timeout_seconds)

        due_ids = [
            r[0]
            for r in (
                db.query(WebhookDelivery.id)
                .filter(
                    WebhookDelivery.status.in_(("pending", "retrying")),
                    or_(WebhookDelivery.next_attempt_at.is_(None), WebhookDelivery.next_attempt_at <= current),
                )
                .order_by(WebhookDelivery.next_attempt_at.asc(), WebhookDelivery.id.asc())
                .limit(cap)
                .all()
            )
        ]
    finally:
        db.close()

    processed = 0
    for delivery_id in due_ids:
        db_claim = db_module.SessionLocal()
        try:
            claimed = _claim_delivery(db_claim, delivery_id, current)
        finally:
            db_claim.close()
        if not claimed:
            continue
        try:
            _execute_claimed_delivery(
                delivery_id,
                now=now,
                base_backoff_seconds=base_backoff_seconds,
                max_backoff_seconds=max_backoff_seconds,
            )
        except Exception:
            # One poison delivery must not abort the rest of the batch.
            logger.exception("webhook_delivery_batch_item_failed delivery_id=%d", delivery_id)
            continue
        processed += 1
    return processed


def requeue_webhook_delivery(db: Session, delivery_id: int) -> Optional[WebhookDelivery]:
    """Resets a failed/completed delivery so an admin can trigger immediate replay.

    Queued or in-flight deliveries (pending/retrying/delivering) are never
    reset: clearing a live worker's lock would cause duplicate sends.
    The transition is an atomic compare-and-swap so a worker claiming the
    row concurrently cannot be raced. Returns the unchanged row when the
    delivery is queued/in-flight, and None when it does not exist.
    """
    now = _utcnow()
    res = db.execute(
        update(WebhookDelivery)
        .where(
            WebhookDelivery.id == delivery_id,
            WebhookDelivery.status.notin_(("pending", "retrying", "delivering")),
        )
        .values(
            status="pending",
            attempt_count=0,
            next_attempt_at=now,
            last_error=None,
            locked_by=None,
            locked_at=None,
            updated_at=now,
        )
    )
    db.commit()
    row = db.query(WebhookDelivery).filter(WebhookDelivery.id == delivery_id).first()
    if row is not None and (res.rowcount or 0) == 0:
        logger.warning(
            "webhook_requeue_refused_in_flight delivery_id=%d status=%s",
            delivery_id, row.status,
        )
    return row


def summarize_webhook_counts(
    db: Session,
    *,
    site_id: Optional[str] = None,
    allowed_site_ids: Optional[frozenset[str]] = None,
) -> Dict[str, int]:
    """Returns counts grouped by status for dashboard & /readyz monitoring."""
    counts = {"pending": 0, "retrying": 0, "delivering": 0, "delivered": 0, "failed": 0}
    q = db.query(WebhookDelivery.status, func.count(WebhookDelivery.id))
    if site_id and site_id != "ALL":
        q = q.filter(WebhookDelivery.site_id == site_id)
    elif allowed_site_ids is not None:
        if not allowed_site_ids:
            return counts
        q = q.filter(WebhookDelivery.site_id.in_(tuple(allowed_site_ids)))
    for st, cnt in q.group_by(WebhookDelivery.status).all():
        if st in counts:
            counts[st] = int(cnt or 0)
    return counts


def notify_webhook_dispatcher() -> None:
    """No-op hook retained for callers; retry scheduling is handled cleanly by dispatcher poll."""
    return None


async def run_webhook_dispatcher_loop(stop_event: asyncio.Event) -> None:
    """Background async loop polling due retries and recovering queued events on restart."""
    poll_interval = max(0.5, float(settings.WEBHOOK_WORKER_POLL_SECONDS))

    try:
        await asyncio.to_thread(process_due_webhook_deliveries, recover_stale=True)
    except Exception:
        logger.exception("webhook_startup_recovery_error")

    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=poll_interval)
            break
        except asyncio.TimeoutError:
            pass
        if stop_event.is_set():
            break
        try:
            await asyncio.to_thread(process_due_webhook_deliveries, recover_stale=True)
        except Exception:
            logger.exception("webhook_dispatcher_loop_error")
