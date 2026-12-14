"""
Site Management and Registration Endpoints for WebSense SDK.
Allows multi-site isolation, CORS verification, and telemetry segregation.
"""

import html
import time
import uuid
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session
from sqlalchemy import func

from apps.api.auth import (
    AdminPrincipal,
    assert_site_access,
    extract_client_ip,
    filter_site_scope,
    generate_site_api_key,
    hash_site_api_key,
    mask_site_api_key,
    record_audit_log,
    require_permission,
)
from apps.api.config import settings
from apps.api.security import (
    WebhookValidationError,
    clear_ingest_origin_cache,
    resolve_bool_setting,
    resolve_public_origin,
    validate_allowed_origins,
    validate_webhook_url,
)
from apps.api.webhooks import (
    dispatch_specific_delivery,
    enqueue_webhook_delivery,
    serialize_webhook_delivery,
)
from packages.database.db import get_db
from packages.database.models import SiteRecord, SessionRecord, UserSiteAccess
from packages.database.schemas import (
    SiteCreateRequest,
    SiteListResponse,
    SiteResponse,
    SiteUpdateRequest,
    WebhookDeliverySummary,
)

router = APIRouter(prefix="/api/v1/sites", tags=["Sites"])


def _resolve_public_origin(request: Optional[Request] = None) -> str:
    """Resolves the deployed SentinelTrace origin used for customer embed snippets.

    Same trust rules as account links (see security.resolve_public_origin):
    PUBLIC_BASE_URL wins, else a validated rightmost forwarded host under
    TRUST_PROXY_HEADERS, else a local/test Host. An untrusted or malformed
    Host yields the placeholder instead of a poisoned copy-paste snippet.
    """
    origin = resolve_public_origin(
        request,
        public_base_url=settings.PUBLIC_BASE_URL,
        trust_proxy_headers=settings.TRUST_PROXY_HEADERS,
    )
    return origin or "https://your-sentineltrace-origin"


def build_embed_snippet(site_id: str, origin: str, task: str = "general") -> str:
    """Builds a copy-pasteable hosted <script> tag for a registered site."""
    safe_origin = html.escape(origin.rstrip("/"), quote=True)
    safe_site_id = html.escape(site_id, quote=True)
    safe_task = html.escape(task or "general", quote=True)
    return (
        f'<script src="{safe_origin}/sentinel.js" '
        f'data-site-id="{safe_site_id}" '
        f'data-task="{safe_task}" async></script>'
    )


def _site_to_response(
    site: SiteRecord,
    total_sessions: int,
    origin: str,
    *,
    plaintext_api_key: Optional[str] = None,
    include_admin_secrets: bool = True,
) -> SiteResponse:
    """
    Converts a SiteRecord ORM row into a SiteResponse with an embed snippet.
    Plaintext api_key is returned ONLY at creation or rotation time; read endpoints
    expose only a non-reversible masked preview (and hide webhook/key previews from read-only roles).
    """
    preview = None
    if include_admin_secrets:
        preview = site.api_key_prefix or (
            mask_site_api_key(site.api_key) if site.api_key else "ws_live_••••••••••••"
        )
    return SiteResponse(
        site_id=site.site_id,
        name=site.name,
        allowed_origins=site.allowed_origins,
        api_key=plaintext_api_key,
        api_key_preview=preview,
        webhook_url=site.webhook_url if include_admin_secrets else None,
        risk_threshold=site.risk_threshold if site.risk_threshold is not None else 80,
        enforcement_mode=site.enforcement_mode or "monitor",
        is_active=site.is_active,
        created_at=site.created_at.isoformat() if site.created_at else "",
        total_sessions=total_sessions,
        embed_snippet=build_embed_snippet(site.site_id, origin),
    )


@router.post("", response_model=SiteResponse, status_code=status.HTTP_201_CREATED)
def register_site(
    payload: SiteCreateRequest,
    request: Request,
    admin: AdminPrincipal = Depends(require_permission("sites.create")),
    db: Session = Depends(get_db),
):
    """
    Registers a new site for the WebSense embeddable SDK.
    Generates a unique site_id, stores a SHA-256 hashed API key, and returns
    the plaintext secret ONCE alongside the hosted <script> embed snippet.
    """
    try:
        validated_origins = validate_allowed_origins(payload.allowed_origins)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    validated_webhook: Optional[str] = None
    if payload.webhook_url and payload.webhook_url.strip():
        try:
            target = validate_webhook_url(
                payload.webhook_url,
                allow_http=resolve_bool_setting("ALLOW_INSECURE_WEBHOOKS", settings.ALLOW_INSECURE_WEBHOOKS),
                allow_private=resolve_bool_setting("ALLOW_PRIVATE_WEBHOOKS", settings.ALLOW_PRIVATE_WEBHOOKS),
                resolve_dns=True,
                require_dns_resolution=False,
            )
            validated_webhook = target.normalized_url
        except WebhookValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc))

    site_id = f"site_{uuid.uuid4().hex[:12]}"
    raw_api_key = generate_site_api_key()
    key_prefix = mask_site_api_key(raw_api_key)

    site = SiteRecord(
        site_id=site_id,
        name=payload.name,
        allowed_origins=validated_origins,
        api_key=None,
        api_key_hash=hash_site_api_key(raw_api_key),
        api_key_prefix=key_prefix,
        webhook_url=validated_webhook,
        risk_threshold=payload.risk_threshold,
        enforcement_mode=payload.enforcement_mode,
        is_active=True,
        created_by_user_id=admin.user_id,
    )
    db.add(site)
    db.flush()
    if admin.user_id and not admin.all_sites_access:
        db.add(
            UserSiteAccess(
                user_id=admin.user_id,
                site_id=site_id,
                granted_by_user_id=admin.user_id,
            )
        )
    record_audit_log(
        db,
        actor=admin.username,
        actor_user_id=admin.user_id,
        auth_method=admin.auth_method,
        action="site.create",
        target_type="site",
        target_id=site_id,
        details={
            "name": payload.name,
            "allowed_origins": validated_origins,
            "enforcement_mode": payload.enforcement_mode,
            "api_key_prefix": key_prefix,
        },
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    clear_ingest_origin_cache()
    db.refresh(site)

    origin = _resolve_public_origin(request)
    return _site_to_response(site, total_sessions=0, origin=origin, plaintext_api_key=raw_api_key)


@router.get("", response_model=SiteListResponse)
def list_sites(
    request: Request,
    admin: AdminPrincipal = Depends(require_permission("sites.read")),
    db: Session = Depends(get_db),
):
    """
    Lists registered sites accessible to the current user with session counts and embed snippets.
    """
    site_query = filter_site_scope(db.query(SiteRecord), SiteRecord.site_id, admin)
    sites = site_query.order_by(SiteRecord.created_at.desc()).all()
    scoped_ids = [s.site_id for s in sites]
    counts = (
        dict(
            db.query(SessionRecord.site_id, func.count(SessionRecord.session_id))
            .filter(SessionRecord.site_id.in_(scoped_ids))
            .group_by(SessionRecord.site_id)
            .all()
        )
        if scoped_ids
        else {}
    )
    origin = _resolve_public_origin(request)
    show_admin_meta = admin.has_permission("sites.update") or admin.has_permission("sites.keys.rotate") or admin.has_permission("webhooks.manage")
    results = [
        _site_to_response(
            s,
            total_sessions=int(counts.get(s.site_id, 0)),
            origin=origin,
            include_admin_secrets=show_admin_meta,
        )
        for s in sites
    ]
    return SiteListResponse(sites=results)


@router.get("/{site_id}", response_model=SiteResponse)
def get_site(
    site_id: str,
    request: Request,
    admin: AdminPrincipal = Depends(require_permission("sites.read")),
    db: Session = Depends(get_db),
):
    """
    Retrieves details and embed snippet for an authorized site (never returns secret key).
    """
    site = db.query(SiteRecord).filter(SiteRecord.site_id == site_id).first()
    if not site:
        raise HTTPException(status_code=404, detail=f"Site '{site_id}' not found")
    assert_site_access(admin, site.site_id)

    count = db.query(func.count(SessionRecord.session_id)).filter(SessionRecord.site_id == site.site_id).scalar() or 0
    origin = _resolve_public_origin(request)
    show_admin_meta = admin.has_permission("sites.update") or admin.has_permission("sites.keys.rotate") or admin.has_permission("webhooks.manage")
    return _site_to_response(site, total_sessions=int(count), origin=origin, include_admin_secrets=show_admin_meta)


@router.patch("/{site_id}", response_model=SiteResponse)
def update_site(
    site_id: str,
    payload: SiteUpdateRequest,
    request: Request,
    admin: AdminPrincipal = Depends(require_permission("sites.update")),
    db: Session = Depends(get_db),
):
    """Updates allowed origins, enforcement policy, or activation status for an authorized site."""
    site = db.query(SiteRecord).filter(SiteRecord.site_id == site_id).first()
    if not site:
        raise HTTPException(status_code=404, detail=f"Site '{site_id}' not found")
    assert_site_access(admin, site.site_id)

    changed: dict = {}
    if payload.name is not None:
        site.name = payload.name
        changed["name"] = payload.name
    if payload.allowed_origins is not None:
        try:
            site.allowed_origins = validate_allowed_origins(payload.allowed_origins)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        changed["allowed_origins"] = site.allowed_origins
    if payload.webhook_url is not None:
        raw_wh = payload.webhook_url.strip()
        if not raw_wh:
            site.webhook_url = None
        else:
            try:
                target = validate_webhook_url(
                    raw_wh,
                    allow_http=resolve_bool_setting("ALLOW_INSECURE_WEBHOOKS", settings.ALLOW_INSECURE_WEBHOOKS),
                    allow_private=resolve_bool_setting("ALLOW_PRIVATE_WEBHOOKS", settings.ALLOW_PRIVATE_WEBHOOKS),
                    resolve_dns=True,
                    require_dns_resolution=False,
                )
                site.webhook_url = target.normalized_url
            except WebhookValidationError as exc:
                raise HTTPException(status_code=422, detail=str(exc))
        changed["webhook_url_set"] = bool(site.webhook_url)
    if payload.risk_threshold is not None:
        site.risk_threshold = payload.risk_threshold
        changed["risk_threshold"] = payload.risk_threshold
    if payload.enforcement_mode is not None:
        site.enforcement_mode = payload.enforcement_mode
        changed["enforcement_mode"] = payload.enforcement_mode
    if payload.is_active is not None:
        site.is_active = payload.is_active
        changed["is_active"] = payload.is_active

    record_audit_log(
        db,
        actor=admin.username,
        actor_user_id=admin.user_id,
        auth_method=admin.auth_method,
        action="site.update",
        target_type="site",
        target_id=site_id,
        details=changed,
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    clear_ingest_origin_cache()
    db.refresh(site)

    count = db.query(func.count(SessionRecord.session_id)).filter(SessionRecord.site_id == site.site_id).scalar() or 0
    origin = _resolve_public_origin(request)
    return _site_to_response(site, total_sessions=int(count), origin=origin)


@router.post("/{site_id}/rotate-key", response_model=SiteResponse)
def rotate_site_key(
    site_id: str,
    request: Request,
    admin: AdminPrincipal = Depends(require_permission("sites.keys.rotate")),
    db: Session = Depends(get_db),
):
    """
    Rotates the server-to-server API key for an authorized site, invalidating the old key
    immediately and returning the new plaintext key once.
    """
    site = db.query(SiteRecord).filter(SiteRecord.site_id == site_id).first()
    if not site:
        raise HTTPException(status_code=404, detail=f"Site '{site_id}' not found")
    assert_site_access(admin, site.site_id)

    new_raw_key = generate_site_api_key()
    new_prefix = mask_site_api_key(new_raw_key)
    site.api_key = None
    site.api_key_hash = hash_site_api_key(new_raw_key)
    site.api_key_prefix = new_prefix

    record_audit_log(
        db,
        actor=admin.username,
        actor_user_id=admin.user_id,
        auth_method=admin.auth_method,
        action="site.rotate_key",
        target_type="site",
        target_id=site_id,
        details={"api_key_prefix": new_prefix},
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    clear_ingest_origin_cache()
    db.refresh(site)

    count = db.query(func.count(SessionRecord.session_id)).filter(SessionRecord.site_id == site.site_id).scalar() or 0
    origin = _resolve_public_origin(request)
    return _site_to_response(site, total_sessions=int(count), origin=origin, plaintext_api_key=new_raw_key)


@router.delete("/{site_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_site(
    site_id: str,
    request: Request,
    admin: AdminPrincipal = Depends(require_permission("sites.delete")),
    db: Session = Depends(get_db),
):
    """Deletes a non-default registered site and its associated telemetry."""
    if site_id in (settings.DEFAULT_SITE_ID, settings.EXTENSION_SITE_ID):
        raise HTTPException(status_code=400, detail="Default platform sites cannot be deleted.")
    site = db.query(SiteRecord).filter(SiteRecord.site_id == site_id).first()
    if not site:
        raise HTTPException(status_code=404, detail=f"Site '{site_id}' not found")
    assert_site_access(admin, site.site_id)

    site_name = site.name
    db.delete(site)
    record_audit_log(
        db,
        actor=admin.username,
        actor_user_id=admin.user_id,
        auth_method=admin.auth_method,
        action="site.delete",
        target_type="site",
        target_id=site_id,
        details={"name": site_name},
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    clear_ingest_origin_cache()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{site_id}/webhook/test", response_model=WebhookDeliverySummary)
def test_site_webhook(
    site_id: str,
    request: Request,
    admin: AdminPrincipal = Depends(require_permission("webhooks.manage")),
    db: Session = Depends(get_db),
):
    """Enqueues and immediately dispatches a signed webhook.test connectivity event."""
    site = db.query(SiteRecord).filter(SiteRecord.site_id == site_id).first()
    if not site:
        raise HTTPException(status_code=404, detail=f"Site '{site_id}' not found")
    assert_site_access(admin, site.site_id)
    if not site.webhook_url:
        raise HTTPException(status_code=400, detail=f"Site '{site_id}' does not have a webhook_url configured.")

    test_payload = {
        "site_id": site.site_id,
        "site_name": site.name,
        "message": "SentinelTrace webhook connectivity test",
        "timestamp": time.time(),
    }
    delivery, _ = enqueue_webhook_delivery(
        db,
        site_id=site.site_id,
        session_id=None,
        webhook_url=site.webhook_url,
        payload=test_payload,
        event_type="webhook.test",
    )
    record_audit_log(
        db,
        actor=admin.username,
        actor_user_id=admin.user_id,
        auth_method=admin.auth_method,
        action="site.webhook.test",
        target_type="site",
        target_id=site.site_id,
        details={"event_id": delivery.event_id if delivery else None},
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    clear_ingest_origin_cache()

    updated = dispatch_specific_delivery(delivery.id if delivery else None) or delivery
    return serialize_webhook_delivery(updated, site_name=site.name)
