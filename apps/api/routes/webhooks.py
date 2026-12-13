"""
Admin REST Endpoints for Webhook Delivery History and Manual Retry.
"""

from __future__ import annotations

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session, selectinload

from apps.api.auth import (
    AdminPrincipal,
    assert_site_access,
    extract_client_ip,
    filter_site_scope,
    record_audit_log,
    require_permission,
)
from apps.api.webhooks import (
    dispatch_specific_delivery,
    requeue_webhook_delivery,
    serialize_webhook_attempt,
    serialize_webhook_delivery,
    summarize_webhook_counts,
)
from packages.database.db import get_db
from packages.database.models import SiteRecord, WebhookDelivery
from packages.database.schemas import (
    WebhookAttemptListResponse,
    WebhookDeliveryListResponse,
    WebhookDeliverySummary,
    WebhookRetryResponse,
)

router = APIRouter(prefix="/api/v1/webhooks", tags=["Webhooks"])


@router.get("/deliveries", response_model=WebhookDeliveryListResponse)
def list_webhook_deliveries(
    site_id: Optional[str] = Query(None, description="Filter deliveries by site_id or ALL"),
    status: Optional[str] = Query(None, description="Filter by delivery status (pending, retrying, delivering, delivered, failed)"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    admin: AdminPrincipal = Depends(require_permission("webhooks.manage")),
    db: Session = Depends(get_db),
):
    """Returns durable outgoing webhook queue state, status counts, and per-attempt history."""
    query = db.query(WebhookDelivery).options(selectinload(WebhookDelivery.attempts))
    query = filter_site_scope(query, WebhookDelivery.site_id, admin, site_id)
    if status and status != "ALL":
        query = query.filter(WebhookDelivery.status == status)

    total = int(query.count())
    rows = (
        query.order_by(WebhookDelivery.created_at.desc(), WebhookDelivery.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    row_site_ids = sorted({r.site_id for r in rows if r.site_id})
    site_names = (
        dict(
            db.query(SiteRecord.site_id, SiteRecord.name)
            .filter(SiteRecord.site_id.in_(row_site_ids))
            .all()
        )
        if row_site_ids
        else {}
    )
    counts = summarize_webhook_counts(
        db,
        site_id=site_id,
        allowed_site_ids=None if admin.all_sites_access else admin.allowed_site_ids,
    )
    return WebhookDeliveryListResponse(
        deliveries=[serialize_webhook_delivery(r, site_name=site_names.get(r.site_id)) for r in rows],
        total=total,
        counts=counts,
    )


@router.get("/deliveries/{delivery_id}", response_model=WebhookDeliverySummary)
def get_webhook_delivery(
    delivery_id: int,
    admin: AdminPrincipal = Depends(require_permission("webhooks.manage")),
    db: Session = Depends(get_db),
):
    """Retrieves a single webhook delivery and all recorded attempt entries."""
    row = (
        db.query(WebhookDelivery)
        .options(selectinload(WebhookDelivery.attempts))
        .filter(WebhookDelivery.id == delivery_id)
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail=f"Webhook delivery {delivery_id} not found.")
    assert_site_access(admin, row.site_id)
    site = db.query(SiteRecord).filter(SiteRecord.site_id == row.site_id).first()
    return serialize_webhook_delivery(row, site_name=site.name if site else None)


@router.get("/deliveries/{delivery_id}/attempts", response_model=WebhookAttemptListResponse)
def list_webhook_delivery_attempts(
    delivery_id: int,
    admin: AdminPrincipal = Depends(require_permission("webhooks.manage")),
    db: Session = Depends(get_db),
):
    """Lists every recorded delivery attempt for a webhook event."""
    row = (
        db.query(WebhookDelivery)
        .options(selectinload(WebhookDelivery.attempts))
        .filter(WebhookDelivery.id == delivery_id)
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail=f"Webhook delivery {delivery_id} not found.")
    assert_site_access(admin, row.site_id)
    return WebhookAttemptListResponse(
        delivery_id=int(row.id),
        event_id=row.event_id,
        attempts=[serialize_webhook_attempt(a) for a in (row.attempts or [])],
    )


@router.post("/deliveries/{delivery_id}/retry", response_model=WebhookRetryResponse)
def retry_webhook_delivery(
    delivery_id: int,
    request: Request,
    admin: AdminPrincipal = Depends(require_permission("webhooks.manage")),
    db: Session = Depends(get_db),
):
    """Resets attempt counter for a delivery and executes an immediate retry."""
    existing = db.query(WebhookDelivery).filter(WebhookDelivery.id == delivery_id).first()
    if not existing:
        raise HTTPException(status_code=404, detail=f"Webhook delivery {delivery_id} not found.")
    assert_site_access(admin, existing.site_id)
    if existing.status in ("pending", "retrying", "delivering"):
        raise HTTPException(
            status_code=409,
            detail=f"Webhook delivery {delivery_id} is already {existing.status}; retry is only available for failed or delivered deliveries.",
        )
    row = requeue_webhook_delivery(db, delivery_id)
    if not row:
        raise HTTPException(status_code=404, detail=f"Webhook delivery {delivery_id} not found.")

    record_audit_log(
        db,
        actor=admin.username,
        actor_user_id=admin.user_id,
        auth_method=admin.auth_method,
        action="webhook.retry",
        target_type="webhook_delivery",
        target_id=str(delivery_id),
        details={"event_id": row.event_id, "site_id": row.site_id},
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        commit=True,
    )

    updated = dispatch_specific_delivery(row.id) or row
    db.expire_all()
    refreshed = (
        db.query(WebhookDelivery)
        .options(selectinload(WebhookDelivery.attempts))
        .populate_existing()
        .filter(WebhookDelivery.id == updated.id)
        .first()
        or updated
    )
    site = db.query(SiteRecord).filter(SiteRecord.site_id == refreshed.site_id).first()
    return WebhookRetryResponse(
        status=refreshed.status,
        delivery=serialize_webhook_delivery(refreshed, site_name=site.name if site else None),
    )
