"""
Admin REST Endpoints for Webhook Delivery History and Manual Retry.
"""

from __future__ import annotations

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from apps.api.auth import AdminPrincipal, extract_client_ip, record_audit_log, require_admin
from apps.api.webhooks import (
    dispatch_specific_delivery,
    requeue_webhook_delivery,
    serialize_webhook_delivery,
    summarize_webhook_counts,
)
from packages.database.db import get_db
from packages.database.models import SiteRecord, WebhookDelivery
from packages.database.schemas import WebhookDeliveryListResponse, WebhookRetryResponse

router = APIRouter(prefix="/api/v1/webhooks", tags=["Webhooks"])


@router.get("/deliveries", response_model=WebhookDeliveryListResponse)
def list_webhook_deliveries(
    site_id: Optional[str] = Query(None, description="Filter deliveries by site_id or ALL"),
    status: Optional[str] = Query(None, description="Filter by delivery status (pending, retrying, delivering, delivered, failed)"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    _admin: AdminPrincipal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Returns durable outgoing webhook queue state, status counts, and attempt history."""
    query = db.query(WebhookDelivery)
    if site_id and site_id != "ALL":
        query = query.filter(WebhookDelivery.site_id == site_id)
    if status and status != "ALL":
        query = query.filter(WebhookDelivery.status == status)

    total = int(query.count())
    rows = (
        query.order_by(WebhookDelivery.created_at.desc(), WebhookDelivery.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    site_names = dict(db.query(SiteRecord.site_id, SiteRecord.name).all())
    counts = summarize_webhook_counts(db, site_id=site_id)
    return WebhookDeliveryListResponse(
        deliveries=[serialize_webhook_delivery(r, site_name=site_names.get(r.site_id)) for r in rows],
        total=total,
        counts=counts,
    )


@router.post("/deliveries/{delivery_id}/retry", response_model=WebhookRetryResponse)
def retry_webhook_delivery(
    delivery_id: int,
    request: Request,
    admin: AdminPrincipal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Resets attempt counter for a delivery and executes an immediate retry."""
    row = requeue_webhook_delivery(db, delivery_id)
    if not row:
        raise HTTPException(status_code=404, detail=f"Webhook delivery {delivery_id} not found.")

    record_audit_log(
        db,
        actor=admin.username,
        auth_method=admin.auth_method,
        action="webhook.retry",
        target_type="webhook_delivery",
        target_id=str(delivery_id),
        details={"event_id": row.event_id, "site_id": row.site_id},
        client_ip=extract_client_ip(request),
        commit=True,
    )

    updated = dispatch_specific_delivery(row.id) or row
    site = db.query(SiteRecord).filter(SiteRecord.site_id == updated.site_id).first()
    return WebhookRetryResponse(
        status=updated.status,
        delivery=serialize_webhook_delivery(updated, site_name=site.name if site else None),
    )
