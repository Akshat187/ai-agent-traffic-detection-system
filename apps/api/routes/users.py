"""
Team Management, Email Invitations, Role & Permission Management,
Website Access Assignment, and User Lifecycle Endpoints.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload

from apps.api.auth import (
    AdminPrincipal,
    _invite_limiter,
    assert_site_access,
    extract_client_ip,
    generate_opaque_token,
    hash_opaque_token,
    normalize_email,
    record_audit_log,
    require_any_permission,
    require_permission,
    revoke_all_user_sessions,
)
from apps.api.config import settings
from apps.api.mailer import send_auth_email
from apps.api.security import resolve_public_origin
from packages.database.db import get_db
from packages.database.models import (
    AdminAuditLog,
    PermissionRecord,
    RolePermissionRecord,
    RoleRecord,
    SiteRecord,
    UserInvitation,
    UserRecord,
    UserSession,
    UserSiteAccess,
)
from packages.database.rbac_seed import (
    ALL_PERMISSION_IDS,
    ROLE_IDS,
    ROLE_SUPER_ADMIN,
    ensure_default_rbac_seeded,
)
from packages.database.schemas import (
    InvitationSummaryResponse,
    InviteUserRequest,
    RolePermissionsUpdateRequest,
    UserSummaryResponse,
    UserUpdateRequest,
)

users_router = APIRouter(prefix="/api/v1/users", tags=["Team & Users"])
roles_router = APIRouter(prefix="/api/v1/roles", tags=["Roles & Permissions"])


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _public_origin(request: Request) -> str:
    # Shared resolver: PUBLIC_BASE_URL wins; otherwise only a validated
    # rightmost X-Forwarded-Host/Proto (under TRUST_PROXY_HEADERS, which
    # requires an overwriting/appending proxy -- see security.py) or a
    # local/test Host may mint account links. Anything else fails closed
    # instead of building reset/invite links on an attacker host.
    origin = resolve_public_origin(
        request,
        public_base_url=settings.PUBLIC_BASE_URL,
        trust_proxy_headers=settings.TRUST_PROXY_HEADERS,
    )
    if origin is None:
        raise HTTPException(
            status_code=503,
            detail="PUBLIC_BASE_URL must be configured to send account links.",
        )
    return origin


def _serialize_user(
    u: UserRecord, *, viewer: Optional[AdminPrincipal] = None
) -> UserSummaryResponse:
    role_obj = u.role
    role_name = role_obj.name if role_obj else "viewer"
    is_super = role_name == ROLE_SUPER_ADMIN
    raw_sites = sorted(sa.site_id for sa in (u.site_access or []))
    if (
        viewer is not None
        and not viewer.is_super_admin
        and not viewer.all_sites_access
        and u.id != viewer.user_id
    ):
        allowed = set(viewer.allowed_site_ids)
        raw_sites = [sid for sid in raw_sites if sid in allowed]
    visible_ip = (
        u.last_login_ip
        if (viewer is None or viewer.is_super_admin or u.id == viewer.user_id)
        else None
    )
    return UserSummaryResponse(
        id=u.id,
        email=u.email,
        username=u.username,
        full_name=u.full_name or "",
        role=role_name,
        role_display_name=role_obj.display_name if role_obj else "Viewer",
        hierarchy_rank=int(role_obj.hierarchy_rank) if role_obj else 25,
        status=u.status or "active",
        all_sites_access=True if is_super else bool(u.all_sites_access),
        site_ids=raw_sites,
        can_invite_users=True if is_super else bool(u.can_invite_users),
        is_system_owner=bool(u.is_system_owner),
        mfa_enabled=bool(u.mfa_enabled),
        mfa_required=True if is_super else bool(u.mfa_required),
        last_login_at=u.last_login_at.isoformat() if u.last_login_at else None,
        last_login_ip=visible_ip,
        created_at=u.created_at.isoformat() if u.created_at else "",
    )


def _assert_user_mutation_allowed(
    principal: AdminPrincipal, user: UserRecord
) -> None:
    """Enforces hierarchy rank and multi-tenant site isolation before user mutations."""
    if principal.is_super_admin or user.id == principal.user_id:
        return
    target_role = user.role.name if user.role else "viewer"
    target_rank = int(user.role.hierarchy_rank) if user.role else 25
    if target_role == ROLE_SUPER_ADMIN or target_rank >= int(principal.hierarchy_rank):
        raise HTTPException(
            status_code=403,
            detail="Cannot modify a user with equal or higher role.",
        )
    if not principal.all_sites_access:
        if user.all_sites_access:
            raise HTTPException(
                status_code=403,
                detail="Cannot modify an all-sites user from a site-scoped account.",
            )
        target_sites = {sa.site_id for sa in (user.site_access or [])}
        actor_sites = set(principal.allowed_site_ids)
        if target_sites and not target_sites.issubset(actor_sites):
            raise HTTPException(
                status_code=403,
                detail="Cannot modify a user outside your website scope.",
            )
        if not target_sites and user.invited_by_user_id != principal.user_id:
            raise HTTPException(
                status_code=403,
                detail="Access denied for this user record.",
            )


def _serialize_invitation(inv: UserInvitation) -> InvitationSummaryResponse:
    now = _utcnow()
    eff_status = inv.status
    if eff_status == "pending" and inv.expires_at and inv.expires_at <= now:
        eff_status = "expired"
    return InvitationSummaryResponse(
        id=inv.id,
        email=inv.email,
        full_name=inv.full_name or "",
        role=inv.role.name if inv.role else "viewer",
        site_ids=list(inv.site_ids or []),
        all_sites_access=bool(inv.all_sites_access),
        can_invite_users=bool(inv.can_invite_users),
        status=eff_status,
        expires_at=inv.expires_at.isoformat() if inv.expires_at else "",
        accepted_at=inv.accepted_at.isoformat() if inv.accepted_at else None,
        created_at=inv.created_at.isoformat() if inv.created_at else "",
        invited_by_user_id=inv.invited_by_user_id,
    )


def _assert_can_manage_target(principal, user) -> None:
    """Non-Super-Admins may not mutate equal/higher-ranked users (any field)."""
    if principal.is_super_admin or principal.user_id == user.id:
        return
    target_rank = int(user.role.hierarchy_rank) if user.role else 0
    if target_rank >= int(principal.hierarchy_rank):
        raise HTTPException(
            status_code=403,
            detail="Cannot modify a user with equal or higher role.",
        )


def _count_active_super_admins(
    db: Session, *, exclude_user_id: Optional[str] = None
) -> int:
    q = db.query(UserRecord).filter(
        UserRecord.role_id == ROLE_IDS[ROLE_SUPER_ADMIN],
        UserRecord.status == "active",
    )
    if exclude_user_id:
        q = q.filter(UserRecord.id != exclude_user_id)
    return int(q.count())


@users_router.get("", response_model=List[UserSummaryResponse])
def list_users(
    search: Optional[str] = Query(None),
    role: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    principal: AdminPrincipal = Depends(
        require_any_permission("users.read", "users.manage", "users.invite")
    ),
    db: Session = Depends(get_db),
):
    """Lists team members filtered by search/role/status, scoped for non-Super-Admin managers."""
    ensure_default_rbac_seeded(db)
    query = db.query(UserRecord).options(
        joinedload(UserRecord.role), joinedload(UserRecord.site_access)
    )

    if role and role != "ALL":
        r_obj = db.query(RoleRecord).filter(RoleRecord.name == role.strip()).first()
        if not r_obj:
            return []
        query = query.filter(UserRecord.role_id == r_obj.id)

    if status_filter and status_filter != "ALL":
        query = query.filter(UserRecord.status == status_filter.strip().lower())

    rows = query.order_by(UserRecord.created_at.desc()).all()

    if not principal.is_super_admin:
        scoped: List[UserRecord] = []
        for u in rows:
            u_role = u.role.name if u.role else "viewer"
            if u_role == ROLE_SUPER_ADMIN:
                continue
            u_sites = {sa.site_id for sa in (u.site_access or [])}
            if (
                u.id == principal.user_id
                or (principal.user_id and u.invited_by_user_id == principal.user_id)
                or bool(u_sites & set(principal.allowed_site_ids))
            ):
                scoped.append(u)
        rows = scoped

    if search and search.strip():
        needle = search.strip().lower()
        rows = [
            u
            for u in rows
            if needle in (u.email or "").lower()
            or needle in (u.username or "").lower()
            or needle in (u.full_name or "").lower()
        ]

    return [_serialize_user(u, viewer=principal) for u in rows]


@users_router.get("/invitations", response_model=List[InvitationSummaryResponse])
def list_invitations(
    principal: AdminPrincipal = Depends(
        require_any_permission("users.read", "users.invite", "users.manage")
    ),
    db: Session = Depends(get_db),
):
    """Lists team invitations (Super Admin sees all; Admin sees invitations they issued)."""
    q = db.query(UserInvitation).options(joinedload(UserInvitation.role))
    if not principal.is_super_admin:
        if not principal.user_id:
            return []
        q = q.filter(UserInvitation.invited_by_user_id == principal.user_id)
    rows = q.order_by(UserInvitation.created_at.desc()).limit(100).all()
    return [_serialize_invitation(inv) for inv in rows]


@users_router.post("/invite", status_code=status.HTTP_201_CREATED)
def invite_user(
    payload: InviteUserRequest,
    request: Request,
    principal: AdminPrincipal = Depends(require_permission("users.invite")),
    db: Session = Depends(get_db),
):
    """Issues a single-use hashed email invitation with strict privilege-escalation guards."""
    # Resolve the link origin BEFORE any DB write (RBAC seed, superseding
    # prior invitations, committing the new one): a misconfigured
    # deployment returns 503 atomically, with no pending invitation whose
    # raw token was lost and no prior invitation revoked.
    public_origin = _public_origin(request)
    ensure_default_rbac_seeded(db)
    client_ip = extract_client_ip(request)
    rate_key = f"inv:{principal.user_id or client_ip}"
    if _invite_limiter.is_limited(rate_key, settings.AUTH_INVITE_MAX_ATTEMPTS):
        raise HTTPException(
            status_code=429,
            detail="Invitation rate limit exceeded. Please try again later.",
        )
    _invite_limiter.hit(rate_key, settings.AUTH_INVITE_MAX_ATTEMPTS)

    try:
        email_clean = normalize_email(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    if db.query(UserRecord.id).filter(UserRecord.email == email_clean).first():
        raise HTTPException(
            status_code=409, detail="A user with this email address already exists."
        )

    target_role = db.query(RoleRecord).filter(RoleRecord.name == payload.role).first()
    if not target_role:
        raise HTTPException(status_code=422, detail=f"Unknown role '{payload.role}'.")

    # Anti-privilege-escalation checks
    if not principal.is_super_admin:
        if target_role.name == ROLE_SUPER_ADMIN or int(
            target_role.hierarchy_rank
        ) >= int(principal.hierarchy_rank):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You cannot invite users with a role equal to or higher than your own.",
            )
        if payload.all_sites_access or payload.can_invite_users:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only Super Admin can grant all-sites access or user invitation privileges.",
            )
        if not payload.site_ids:
            raise HTTPException(
                status_code=422,
                detail="Assign at least one website you manage to the invited user.",
            )

    requested_sites = sorted(
        {s.strip() for s in (payload.site_ids or []) if s and s.strip()}
    )
    if requested_sites:
        for sid in requested_sites:
            assert_site_access(principal, sid)
        existing_sites = {
            r[0]
            for r in db.query(SiteRecord.site_id)
            .filter(SiteRecord.site_id.in_(requested_sites))
            .all()
        }
        missing = [s for s in requested_sites if s not in existing_sites]
        if missing:
            raise HTTPException(
                status_code=422, detail=f"Unknown site_id(s): {', '.join(missing)}"
            )

    is_target_super = target_role.name == ROLE_SUPER_ADMIN
    all_sites = True if is_target_super else bool(payload.all_sites_access)
    can_invite = (
        True
        if is_target_super
        else (bool(payload.can_invite_users) and target_role.name == "admin")
    )

    now = _utcnow()
    # Revoke superseded pending invitations for this email from the same
    # issuer only (Super Admin may supersede anyone's): a lower-privileged
    # inviter must not cancel a Super Admin's invitation.
    supersede = db.query(UserInvitation).filter(
        UserInvitation.email == email_clean,
        UserInvitation.status == "pending",
    )
    if not principal.is_super_admin:
        supersede = supersede.filter(
            UserInvitation.invited_by_user_id == principal.user_id
        )
    supersede.update({UserInvitation.status: "revoked"}, synchronize_session=False)

    raw_token = generate_opaque_token()
    ttl_hours = max(1, int(settings.INVITE_TOKEN_TTL_HOURS))
    inv = UserInvitation(
        id=f"inv_{uuid.uuid4().hex[:16]}",
        email=email_clean,
        full_name=(payload.full_name or "").strip()[:128],
        role_id=target_role.id,
        site_ids=[] if all_sites else requested_sites,
        all_sites_access=all_sites,
        can_invite_users=can_invite,
        token_hash=hash_opaque_token(raw_token),
        invited_by_user_id=principal.user_id,
        status="pending",
        expires_at=now + timedelta(hours=ttl_hours),
        created_at=now,
    )
    db.add(inv)
    record_audit_log(
        db,
        actor=principal.username,
        actor_user_id=principal.user_id,
        auth_method=principal.auth_method,
        action="user.invited",
        target_type="user_invitation",
        target_id=inv.id,
        details={
            "email": email_clean,
            "role": target_role.name,
            "site_ids": inv.site_ids,
            "all_sites_access": all_sites,
            "can_invite_users": can_invite,
        },
        client_ip=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    db.refresh(inv)

    invite_url = f"{public_origin}/invite?token={raw_token}"
    mail_res = send_auth_email(
        to_email=email_clean,
        subject="You have been invited to SentinelTrace",
        text_body=(
            f"Hello {inv.full_name or email_clean},\n\n"
            f"You have been invited to join SentinelTrace as {target_role.display_name}.\n"
            f"Accept your invitation within {ttl_hours} hours:\n{invite_url}\n"
        ),
        metadata={"kind": "user_invite", "invite_url": invite_url, "token": raw_token},
    )

    resp_payload: Dict[str, Any] = {
        "invitation": _serialize_invitation(inv).model_dump(),
        "email_delivery": mail_res,
    }
    if not mail_res.get("delivered"):
        resp_payload["invite_url"] = invite_url
    return resp_payload


@users_router.post("/invitations/{invitation_id}/revoke")
def revoke_invitation(
    invitation_id: str,
    request: Request,
    principal: AdminPrincipal = Depends(
        require_any_permission("users.manage", "users.invite")
    ),
    db: Session = Depends(get_db),
):
    """Revokes a pending user invitation immediately."""
    inv = db.query(UserInvitation).filter(UserInvitation.id == invitation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Invitation not found.")
    if not principal.is_super_admin and (
        not principal.user_id or inv.invited_by_user_id != principal.user_id
    ):
        raise HTTPException(
            status_code=403, detail="You can only revoke invitations you issued."
        )
    if inv.status != "pending":
        raise HTTPException(
            status_code=400, detail=f"Invitation is already {inv.status}."
        )

    inv.status = "revoked"
    record_audit_log(
        db,
        actor=principal.username,
        actor_user_id=principal.user_id,
        auth_method=principal.auth_method,
        action="user.invite.revoked",
        target_type="user_invitation",
        target_id=inv.id,
        details={"email": inv.email},
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return {"revoked": True, "invitation_id": inv.id}


@users_router.get("/{user_id}", response_model=UserSummaryResponse)
def get_user_detail(
    user_id: str,
    principal: AdminPrincipal = Depends(
        require_any_permission("users.read", "users.manage", "users.invite")
    ),
    db: Session = Depends(get_db),
):
    """Fetches a single user's profile, role, and website assignments."""
    user = (
        db.query(UserRecord)
        .options(joinedload(UserRecord.role), joinedload(UserRecord.site_access))
        .filter(UserRecord.id == user_id)
        .first()
    )
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if not principal.is_super_admin:
        if (user.role and user.role.name == ROLE_SUPER_ADMIN) or (
            user.id != principal.user_id
            and user.invited_by_user_id != principal.user_id
            and not (
                {sa.site_id for sa in user.site_access}
                & set(principal.allowed_site_ids)
            )
        ):
            raise HTTPException(
                status_code=403, detail="Access denied for this user record."
            )
    return _serialize_user(user, viewer=principal)


@users_router.get("/{user_id}/activity")
def get_user_activity(
    user_id: str,
    event_type: Optional[str] = Query(None),
    limit: int = Query(30, ge=1, le=100),
    principal: AdminPrincipal = Depends(
        require_any_permission("users.read", "users.manage")
    ),
    db: Session = Depends(get_db),
):
    """Returns audit activity timeline and active device sessions for a user drawer."""
    user = (
        db.query(UserRecord)
        .options(joinedload(UserRecord.role), joinedload(UserRecord.site_access))
        .filter(UserRecord.id == user_id)
        .first()
    )
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if not principal.is_super_admin and user.id != principal.user_id:
        raise HTTPException(
            status_code=403,
            detail="Only Super Admin can inspect other users' security timelines.",
        )

    q = db.query(AdminAuditLog).filter(
        or_(
            AdminAuditLog.actor_user_id == user.id,
            AdminAuditLog.target_user_id == user.id,
        )
    )
    if event_type and event_type != "ALL":
        q = q.filter(AdminAuditLog.action.like(f"%{event_type.strip()}%"))
    events = q.order_by(AdminAuditLog.id.desc()).limit(limit).all()

    now = _utcnow()
    active_sessions = (
        db.query(UserSession)
        .filter(
            UserSession.user_id == user.id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
            UserSession.is_mfa_pending.is_(False),
        )
        .order_by(UserSession.last_seen_at.desc())
        .all()
    )

    return {
        "user": _serialize_user(user, viewer=principal).model_dump(),
        "active_sessions": [
            {
                "session_id": s.session_id,
                "device_label": s.device_label,
                "ip_address": s.ip_address,
                "mfa_verified": bool(s.mfa_verified),
                "last_seen_at": s.last_seen_at.isoformat() if s.last_seen_at else "",
            }
            for s in active_sessions
        ],
        "events": [
            {
                "id": ev.id,
                "action": ev.action,
                "actor": ev.actor,
                "status": getattr(ev, "status", "success") or "success",
                "details": ev.details or {},
                "client_ip": ev.client_ip,
                "user_agent": getattr(ev, "user_agent", None),
                "created_at": ev.created_at.isoformat() if ev.created_at else "",
            }
            for ev in events
        ],
    }


@users_router.patch("/{user_id}", response_model=UserSummaryResponse)
def update_user(
    user_id: str,
    payload: UserUpdateRequest,
    request: Request,
    principal: AdminPrincipal = Depends(require_permission("users.manage")),
    db: Session = Depends(get_db),
):
    """Updates a user's role, website access, invite permission, or account status."""
    ensure_default_rbac_seeded(db)
    user = (
        db.query(UserRecord)
        .options(joinedload(UserRecord.role), joinedload(UserRecord.site_access))
        .filter(UserRecord.id == user_id)
        .first()
    )
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    current_role = user.role.name if user.role else "viewer"
    is_self = principal.user_id == user.id
    _assert_user_mutation_allowed(principal, user)
    changed: Dict[str, Any] = {}
    should_revoke_sessions = False

    if user.is_system_owner:
        if payload.role is not None and payload.role != ROLE_SUPER_ADMIN:
            raise HTTPException(
                status_code=403,
                detail="System owner Super Admin role cannot be downgraded.",
            )
        if payload.status is not None and payload.status != "active":
            raise HTTPException(
                status_code=403,
                detail="System owner Super Admin cannot be deactivated.",
            )

    if is_self:
        if payload.role is not None and payload.role != current_role:
            raise HTTPException(
                status_code=400, detail="You cannot modify your own role."
            )
        if payload.status is not None and payload.status != "active":
            raise HTTPException(
                status_code=400, detail="You cannot deactivate your own account."
            )

    _assert_can_manage_target(principal, user)

    if payload.full_name is not None:
        cleaned = payload.full_name.strip()
        if not cleaned:
            raise HTTPException(status_code=422, detail="full_name cannot be empty.")
        user.full_name = cleaned
        changed["full_name"] = cleaned

    if payload.role is not None and payload.role != current_role:
        new_role = db.query(RoleRecord).filter(RoleRecord.name == payload.role).first()
        if not new_role:
            raise HTTPException(
                status_code=422, detail=f"Unknown role '{payload.role}'."
            )
        if not principal.is_super_admin:
            if new_role.name == ROLE_SUPER_ADMIN or int(new_role.hierarchy_rank) >= int(
                principal.hierarchy_rank
            ):
                raise HTTPException(
                    status_code=403,
                    detail="Cannot assign a role equal to or above your own.",
                )
            if current_role == ROLE_SUPER_ADMIN or (
                user.role
                and int(user.role.hierarchy_rank) >= int(principal.hierarchy_rank)
            ):
                raise HTTPException(
                    status_code=403,
                    detail="Cannot modify a user with equal or higher role.",
                )
        if current_role == ROLE_SUPER_ADMIN and new_role.name != ROLE_SUPER_ADMIN:
            if _count_active_super_admins(db, exclude_user_id=user.id) < 1:
                raise HTTPException(
                    status_code=409, detail="Cannot demote the last active Super Admin."
                )

        user.role_id = new_role.id
        changed["role"] = {"from": current_role, "to": new_role.name}
        current_role = new_role.name
        should_revoke_sessions = True
        if new_role.name == ROLE_SUPER_ADMIN:
            user.all_sites_access = True
            user.can_invite_users = True
            user.mfa_required = True
        else:
            user.mfa_required = False

    if payload.status is not None and payload.status != user.status:
        if current_role == ROLE_SUPER_ADMIN and payload.status != "active":
            if _count_active_super_admins(db, exclude_user_id=user.id) < 1:
                raise HTTPException(
                    status_code=409,
                    detail="Cannot deactivate the last active Super Admin.",
                )
        changed["status"] = {"from": user.status, "to": payload.status}
        user.status = payload.status
        if payload.status != "active":
            should_revoke_sessions = True

    if payload.all_sites_access is not None and current_role != ROLE_SUPER_ADMIN:
        if not principal.is_super_admin:
            raise HTTPException(
                status_code=403, detail="Only Super Admin can change all-sites access."
            )
        user.all_sites_access = bool(payload.all_sites_access)
        changed["all_sites_access"] = user.all_sites_access

    if payload.can_invite_users is not None and current_role != ROLE_SUPER_ADMIN:
        if not principal.is_super_admin:
            raise HTTPException(
                status_code=403,
                detail="Only Super Admin can grant invitation privileges.",
            )
        user.can_invite_users = bool(payload.can_invite_users)
        changed["can_invite_users"] = user.can_invite_users

    if payload.site_ids is not None and current_role != ROLE_SUPER_ADMIN:
        clean_sites = sorted({s.strip() for s in payload.site_ids if s and s.strip()})
        if clean_sites:
            for sid in clean_sites:
                assert_site_access(principal, sid)
            existing_sites = {
                r[0]
                for r in db.query(SiteRecord.site_id)
                .filter(SiteRecord.site_id.in_(clean_sites))
                .all()
            }
            missing = [s for s in clean_sites if s not in existing_sites]
            if missing:
                raise HTTPException(
                    status_code=422, detail=f"Unknown site_id(s): {', '.join(missing)}"
                )

        old_sites = {sa.site_id for sa in (user.site_access or [])}
        new_sites = set(clean_sites)
        if old_sites - new_sites:
            should_revoke_sessions = True
        existing_by_site = {sa.site_id: sa for sa in list(user.site_access or [])}
        for sid, sa_obj in existing_by_site.items():
            if sid not in new_sites:
                user.site_access.remove(sa_obj)
                db.delete(sa_obj)
        now = _utcnow()
        for sid in clean_sites:
            if sid not in existing_by_site:
                db.add(
                    UserSiteAccess(
                        user_id=user.id,
                        site_id=sid,
                        granted_by_user_id=principal.user_id,
                        created_at=now,
                    )
                )
        changed["site_ids"] = clean_sites

    user.updated_at = _utcnow()
    if should_revoke_sessions:
        revoked = revoke_all_user_sessions(
            db, user, reason="account_updated_or_deactivated"
        )
        changed["revoked_sessions"] = revoked

    action_name = (
        "user.deactivated"
        if (payload.status and payload.status != "active")
        else "user.updated"
    )
    record_audit_log(
        db,
        actor=principal.username,
        actor_user_id=principal.user_id,
        auth_method=principal.auth_method,
        action=action_name,
        target_type="user",
        target_id=user.id,
        target_user_id=user.id,
        details=changed,
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    db.expire(user)
    refreshed = (
        db.query(UserRecord)
        .options(joinedload(UserRecord.role), joinedload(UserRecord.site_access))
        .filter(UserRecord.id == user.id)
        .first()
    )
    return _serialize_user(refreshed or user, viewer=principal)


@users_router.post("/{user_id}/deactivate", response_model=UserSummaryResponse)
def deactivate_user(
    user_id: str,
    request: Request,
    principal: AdminPrincipal = Depends(require_permission("users.manage")),
    db: Session = Depends(get_db),
):
    """Deactivates a user account and immediately revokes all active sessions."""
    return update_user(
        user_id=user_id,
        payload=UserUpdateRequest(status="deactivated"),
        request=request,
        principal=principal,
        db=db,
    )


@users_router.post("/{user_id}/revoke-sessions")
def revoke_user_sessions_endpoint(
    user_id: str,
    request: Request,
    principal: AdminPrincipal = Depends(require_permission("users.manage")),
    db: Session = Depends(get_db),
):
    """Immediately revokes every active session across all devices for ``user_id``."""
    user = (
        db.query(UserRecord)
        .options(joinedload(UserRecord.role), joinedload(UserRecord.site_access))
        .filter(UserRecord.id == user_id)
        .first()
    )
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    _assert_user_mutation_allowed(principal, user)
    _assert_can_manage_target(principal, user)
    count = revoke_all_user_sessions(db, user, reason="admin_revoked_sessions")
    record_audit_log(
        db,
        actor=principal.username,
        actor_user_id=principal.user_id,
        auth_method=principal.auth_method,
        action="user.sessions.revoked",
        target_type="user",
        target_id=user.id,
        target_user_id=user.id,
        details={"revoked_count": count},
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return {"revoked": True, "user_id": user.id, "revoked_count": count}


@roles_router.get("")
def list_roles_and_permissions(
    principal: AdminPrincipal = Depends(
        require_any_permission(
            "users.read", "users.invite", "users.manage", "roles.manage"
        )
    ),
    db: Session = Depends(get_db),
):
    """Returns RBAC roles, grouped permissions catalog, and current grant matrix."""
    ensure_default_rbac_seeded(db)
    roles = (
        db.query(RoleRecord)
        .options(joinedload(RoleRecord.role_permissions))
        .order_by(RoleRecord.hierarchy_rank.desc())
        .all()
    )
    perms = (
        db.query(PermissionRecord)
        .order_by(PermissionRecord.category.asc(), PermissionRecord.id.asc())
        .all()
    )

    return {
        "roles": [
            {
                "id": r.id,
                "name": r.name,
                "display_name": r.display_name,
                "description": r.description,
                "hierarchy_rank": int(r.hierarchy_rank),
                "is_system": bool(r.is_system),
                "assignable": principal.is_super_admin
                or int(r.hierarchy_rank) < int(principal.hierarchy_rank),
                "permissions": {
                    rp.permission_id: bool(rp.granted)
                    for rp in (r.role_permissions or [])
                },
            }
            for r in roles
        ],
        "permissions": [
            {
                "id": p.id,
                "category": p.category,
                "display_name": p.display_name,
                "description": p.description,
            }
            for p in perms
        ],
    }


@roles_router.patch("/{role_id}/permissions")
def update_role_permissions(
    role_id: str,
    payload: RolePermissionsUpdateRequest,
    request: Request,
    principal: AdminPrincipal = Depends(require_permission("roles.manage")),
    db: Session = Depends(get_db),
):
    """Updates role permission toggles (Super Admin only; Super Admin role remains locked full-access)."""
    if not principal.is_super_admin:
        # A delegated roles.manage holder must not grant their own role
        # every permission (self-escalation).
        raise HTTPException(status_code=403, detail="Only Super Admin can change role permissions.")
    ensure_default_rbac_seeded(db)
    role = (
        db.query(RoleRecord)
        .filter(or_(RoleRecord.id == role_id, RoleRecord.name == role_id))
        .first()
    )
    if not role:
        raise HTTPException(status_code=404, detail="Role not found.")
    if role.name == ROLE_SUPER_ADMIN:
        raise HTTPException(
            status_code=400,
            detail="Super Admin permissions are mandatory and cannot be disabled.",
        )

    unknown = [k for k in payload.permissions if k not in ALL_PERMISSION_IDS]
    if unknown:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown permission key(s): {', '.join(sorted(unknown))}",
        )

    now = _utcnow()
    existing_map = {
        rp.permission_id: rp
        for rp in db.query(RolePermissionRecord)
        .filter(RolePermissionRecord.role_id == role.id)
        .all()
    }
    changed: Dict[str, bool] = {}
    for perm_id, granted in payload.permissions.items():
        if perm_id in existing_map:
            if bool(existing_map[perm_id].granted) != bool(granted):
                existing_map[perm_id].granted = bool(granted)
                existing_map[perm_id].updated_at = now
                changed[perm_id] = bool(granted)
        else:
            db.add(
                RolePermissionRecord(
                    role_id=role.id,
                    permission_id=perm_id,
                    granted=bool(granted),
                    updated_at=now,
                )
            )
            changed[perm_id] = bool(granted)

    record_audit_log(
        db,
        actor=principal.username,
        actor_user_id=principal.user_id,
        auth_method=principal.auth_method,
        action="role.permissions.updated",
        target_type="role",
        target_id=role.name,
        details={"changed": changed},
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return {
        "role": role.name,
        "role_id": role.id,
        "permissions": {
            rp.permission_id: bool(rp.granted)
            for rp in db.query(RolePermissionRecord)
            .filter(RolePermissionRecord.role_id == role.id)
            .all()
        },
    }
