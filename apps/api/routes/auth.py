"""
Multi-User Authentication, MFA, Profile, Password Reset, Invitation Acceptance,
Device Sessions, and Scoped Audit Log Endpoints.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from apps.api.auth import (
    ADMIN_COOKIE_NAME,
    AdminPrincipal,
    _env_login_max_attempts,
    _env_session_ttl,
    _invite_limiter,
    _login_account_limiter,
    _login_failure_limiter,
    _mfa_verify_limiter,
    _password_reset_limiter,
    _signup_limiter,
    _strict_super_admin_mfa,
    admin_auth_configured,
    authenticate_connection,
    authenticate_user_credentials,
    build_principal_from_user,
    build_totp_uri,
    consume_recovery_code,
    create_user_session,
    encrypt_mfa_secret,
    extract_client_ip,
    generate_mfa_secret,
    generate_opaque_token,
    generate_recovery_codes,
    generate_site_api_key,
    hash_opaque_token,
    hash_site_api_key,
    hash_password,
    is_cookie_secure,
    mask_site_api_key,
    normalize_email,
    password_login_configured,
    record_audit_log,
    require_admin,
    require_mfa_session_or_full,
    require_permission,
    session_signing_configured,
    revoke_all_user_sessions,
    revoke_session_token,
    revoke_user_session,
    validate_password_strength,
    verify_password,
    verify_raw_totp_secret,
    verify_totp_code,
)
from apps.api.config import settings
from apps.api.mailer import send_auth_email
from apps.api.security import resolve_public_origin, validate_allowed_origins
from packages.database.db import get_db
from packages.database.models import (
    AdminAuditLog,
    PasswordResetToken,
    RoleRecord,
    SiteRecord,
    UserInvitation,
    UserRecord,
    UserSession,
    UserSiteAccess,
)
from packages.database.rbac_seed import (
    ROLE_IDS,
    ROLE_SUPER_ADMIN,
    ROLE_VIEWER,
    ensure_default_rbac_seeded,
)
from packages.database.schemas import (
    AcceptInviteRequest,
    AuditLogEntryResponse,
    AuditLogListResponse,
    ForgotPasswordRequest,
    MfaConfirmRequest,
    MfaDisableRequest,
    MfaVerifyRequest,
    PasswordChangeRequest,
    PublicSignupRequest,
    ProfileUpdateRequest,
    ResetPasswordRequest,
    UserSessionSummaryResponse,
)

auth_router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])
audit_router = APIRouter(prefix="/api/v1/audit-logs", tags=["Audit Logs"])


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


def _set_session_cookie(
    resp: JSONResponse, request: Request, token: str, ttl: int
) -> None:
    resp.set_cookie(
        key=ADMIN_COOKIE_NAME,
        value=token,
        max_age=ttl,
        httponly=True,
        samesite="lax",
        secure=is_cookie_secure(request),
        path="/",
    )


class AdminLoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=255)
    password: str = Field(..., min_length=1, max_length=256)


_RESERVED_USERNAMES = frozenset(
    {"admin", "administrator", "super_admin", "superadmin", "root", "system",
     "sentineltrace", "support", "security"}
)
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")


@auth_router.post("/signup", status_code=status.HTTP_201_CREATED)
def public_signup(
    payload: PublicSignupRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Creates a public self-service account.

    Security contract: the role is always ``viewer`` (read-only), the
    account gets access to exactly one newly created site (its own), it
    cannot invite users and never has all-sites access. Role/scope fields
    in the request are rejected by the schema. Duplicate email/username
    and pending-invitation conflicts return one generic message.
    """
    if not settings.PUBLIC_SIGNUP_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public sign-up is disabled on this server.",
        )
    if not session_signing_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured on this server.",
        )

    client_ip = extract_client_ip(request)
    try:
        email = normalize_email(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    # Rate-limit before any expensive hashing / existence checks, per IP
    # and per target email, so sign-up cannot be used for mass account
    # creation or fast account enumeration.
    ip_key = f"ip:{client_ip}"
    email_key = f"email:{email}"
    if _signup_limiter.is_limited(
        ip_key, settings.AUTH_SIGNUP_MAX_ATTEMPTS
    ) or _signup_limiter.is_limited(email_key, settings.AUTH_SIGNUP_MAX_ATTEMPTS):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many sign-up attempts. Please wait and try again.",
        )
    _signup_limiter.hit(ip_key, settings.AUTH_SIGNUP_MAX_ATTEMPTS)
    _signup_limiter.hit(email_key, settings.AUTH_SIGNUP_MAX_ATTEMPTS)

    full_name = " ".join(payload.full_name.split())
    website_name = " ".join(payload.website_name.split())
    if not full_name or not website_name:
        raise HTTPException(status_code=422, detail="Name and website name are required.")

    username = (payload.username or "").strip() or None
    if username is not None:
        if not _USERNAME_RE.match(username):
            raise HTTPException(
                status_code=422,
                detail="Username must be 3-64 characters using letters, numbers, '.', '_' or '-'.",
            )
        if username.lower() in _RESERVED_USERNAMES:
            raise HTTPException(status_code=422, detail="That username is reserved.")

    try:
        validate_password_strength(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if payload.password.lower() in (email, (username or "").lower()):
        raise HTTPException(
            status_code=422, detail="Password must not match your email or username."
        )

    try:
        allowed_origins = validate_allowed_origins(payload.website_origin)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if any(
        not origin.startswith(("https://", "http://"))
        for origin in allowed_origins.split(",")
    ):
        raise HTTPException(
            status_code=422,
            detail="Website origin must be an explicit http:// or https:// origin.",
        )

    ensure_default_rbac_seeded(db)
    conflict = (
        db.query(UserRecord.id)
        .filter(
            or_(
                func.lower(UserRecord.email) == email,
                func.lower(UserRecord.username) == (username or "").lower()
                if username
                else func.lower(UserRecord.email) == email,
            )
        )
        .first()
    )
    pending_invite = (
        db.query(UserInvitation.id)
        .filter(
            func.lower(UserInvitation.email) == email,
            UserInvitation.status == "pending",
            UserInvitation.expires_at > _utcnow(),
        )
        .first()
    )
    if conflict or pending_invite:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email or username already exists. Try signing in.",
        )

    now = _utcnow()
    user = UserRecord(
        id=f"usr_{uuid.uuid4().hex[:16]}",
        email=email,
        username=username,
        full_name=full_name,
        password_hash=hash_password(payload.password),
        role_id=ROLE_IDS[ROLE_VIEWER],
        status="active",
        all_sites_access=False,
        can_invite_users=False,
        is_system_owner=False,
        is_env_bootstrapped=False,
        mfa_enabled=False,
        mfa_required=False,
        token_version=1,
        password_changed_at=now,
        invited_by_user_id=None,
        created_at=now,
        updated_at=now,
        last_login_at=now,
        last_login_ip=client_ip[:64] if client_ip else None,
    )
    site_id = f"site_{uuid.uuid4().hex[:12]}"
    raw_site_key = generate_site_api_key()
    site = SiteRecord(
        site_id=site_id,
        name=website_name,
        allowed_origins=allowed_origins,
        api_key=None,
        api_key_hash=hash_site_api_key(raw_site_key),
        api_key_prefix=mask_site_api_key(raw_site_key),
        webhook_url=None,
        risk_threshold=80,
        enforcement_mode="monitor",
        is_active=True,
        created_by_user_id=user.id,
        created_at=now,
    )
    try:
        db.add(user)
        db.add(site)
        db.flush()
        db.add(
            UserSiteAccess(
                user_id=user.id,
                site_id=site_id,
                granted_by_user_id=user.id,
                created_at=now,
            )
        )
        ttl = _env_session_ttl()
        sess_row, session_token, exp_ts = create_user_session(
            db, user, request, ttl_seconds=ttl,
            mfa_verified=False, is_mfa_pending=False,
        )
        record_audit_log(
            db,
            actor=user.username or user.email,
            actor_user_id=user.id,
            auth_method="public_signup",
            action="user.signup.created",
            target_type="user",
            target_id=user.id,
            target_user_id=user.id,
            details={"role": ROLE_VIEWER, "site_id": site_id},
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent"),
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email or username already exists. Try signing in.",
        )

    origin = resolve_public_origin(
        request,
        public_base_url=settings.PUBLIC_BASE_URL,
        trust_proxy_headers=settings.TRUST_PROXY_HEADERS,
    ) or "https://your-sentineltrace-origin"
    resp = JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content={
            "created": True,
            "authenticated": True,
            "user_id": user.id,
            "email": user.email,
            "username": user.username,
            "full_name": user.full_name,
            "role": ROLE_VIEWER,
            "site_id": site_id,
            "site_name": website_name,
            "embed_snippet": (
                f'<script src="{origin.rstrip("/")}/sentinel.js" '
                f'data-site-id="{site_id}" data-task="general" async></script>'
            ),
            "expires_at": exp_ts,
        },
    )
    _set_session_cookie(resp, request, session_token, ttl)
    return resp


@auth_router.post("/login")
def admin_login(
    payload: AdminLoginRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Authenticates a user by username or email and sets a signed HttpOnly session cookie."""
    client_ip = extract_client_ip(request)
    user_agent = request.headers.get("user-agent")
    identifier = payload.username.strip()

    if not admin_auth_configured() or not password_login_configured():
        record_audit_log(
            db,
            actor=identifier or "unknown",
            auth_method="login_form",
            action="admin.login.unconfigured",
            target_type="auth",
            details={"reason": "admin_password_not_configured"},
            client_ip=client_ip,
            status_value="failure",
            user_agent=user_agent,
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured on this server.",
        )

    max_attempts = _env_login_max_attempts()
    acct_key = f"acct:{identifier.lower()}"
    if _login_failure_limiter.is_limited(client_ip, max_attempts) or (
        identifier
        and _login_account_limiter.is_limited(acct_key, max(max_attempts * 2, 10))
    ):
        record_audit_log(
            db,
            actor=identifier or "unknown",
            auth_method="login_form",
            action="admin.login.rate_limited",
            target_type="auth",
            details={"client_ip": client_ip},
            client_ip=client_ip,
            status_value="failure",
            user_agent=user_agent,
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please wait a few minutes and try again.",
        )

    user, reason = authenticate_user_credentials(db, identifier, payload.password)
    if user is None:
        _login_failure_limiter.record_failure(client_ip)
        if identifier:
            _login_account_limiter.record_failure(acct_key)
        record_audit_log(
            db,
            actor=identifier or "unknown",
            auth_method="login_form",
            action="admin.login.failed",
            target_type="auth",
            details={"reason": reason},
            client_ip=client_ip,
            status_value="failure",
            user_agent=user_agent,
            commit=True,
        )
        try:
            from apps.api.observability import metrics_registry

            metrics_registry.record_auth_failure("login_invalid_credentials")
        except Exception:
            pass
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username, email, or password.",
        )

    _login_failure_limiter.clear(client_ip)
    _login_account_limiter.clear(acct_key)

    role_name = user.role.name if user.role else "viewer"
    if user.mfa_enabled:
        mfa_ttl = max(120, int(settings.MFA_CHALLENGE_TTL_SECONDS))
        sess_row, token, exp_ts = create_user_session(
            db,
            user,
            request,
            ttl_seconds=mfa_ttl,
            mfa_verified=False,
            is_mfa_pending=True,
        )
        record_audit_log(
            db,
            actor=user.username or user.email,
            actor_user_id=user.id,
            auth_method="login_form",
            action="admin.login.mfa_challenge",
            target_type="user_session",
            target_id=sess_row.session_id,
            target_user_id=user.id,
            details={"device_label": sess_row.device_label},
            client_ip=client_ip,
            user_agent=user_agent,
        )
        db.commit()
        resp = JSONResponse(
            content={
                "authenticated": False,
                "mfa_required": True,
                "username": user.username or user.email,
                "email": user.email,
                "role": role_name,
                "auth_method": "cookie",
                "expires_at": exp_ts,
            }
        )
        _set_session_cookie(resp, request, token, mfa_ttl)
        return resp

    ttl = _env_session_ttl()
    sess_row, token, exp_ts = create_user_session(
        db,
        user,
        request,
        ttl_seconds=ttl,
        mfa_verified=False,
        is_mfa_pending=False,
    )
    user.last_login_at = _utcnow()
    user.last_login_ip = client_ip[:64] if client_ip else None
    user.updated_at = _utcnow()

    principal = build_principal_from_user(
        db,
        user,
        auth_method="cookie",
        session_id=sess_row.session_id,
        mfa_verified=False,
        is_mfa_pending=False,
    )

    record_audit_log(
        db,
        actor=principal.username,
        actor_user_id=user.id,
        auth_method="login_form",
        action="admin.login.success",
        target_type="auth",
        target_id=sess_row.session_id,
        target_user_id=user.id,
        details={
            "ttl_seconds": ttl,
            "role": role_name,
            "device_label": sess_row.device_label,
        },
        client_ip=client_ip,
        user_agent=user_agent,
    )
    db.commit()

    resp = JSONResponse(
        content={
            "authenticated": True,
            "user_id": user.id,
            "username": principal.username,
            "email": user.email,
            "full_name": user.full_name,
            "role": principal.role,
            "permissions": sorted(principal.permissions),
            "all_sites_access": principal.all_sites_access,
            "allowed_site_ids": sorted(principal.allowed_site_ids),
            "mfa_setup_required": principal.mfa_setup_required,
            "mfa_enforced": _strict_super_admin_mfa(),
            "auth_method": "cookie",
            "expires_at": exp_ts,
        }
    )
    _set_session_cookie(resp, request, token, ttl)
    return resp


@auth_router.post("/mfa/verify")
def verify_mfa_login(
    payload: MfaVerifyRequest,
    request: Request,
    principal: AdminPrincipal = Depends(require_mfa_session_or_full),
    db: Session = Depends(get_db),
):
    """Completes MFA challenge using a 6-digit TOTP code or one-time recovery code."""
    if not principal.user_id:
        raise HTTPException(
            status_code=400, detail="MFA challenge is only available for user sessions."
        )

    client_ip = extract_client_ip(request)
    user_agent = request.headers.get("user-agent")
    limit_key = f"{principal.user_id}:{client_ip}"
    if _mfa_verify_limiter.is_limited(limit_key, settings.MFA_VERIFY_MAX_ATTEMPTS):
        raise HTTPException(
            status_code=429,
            detail="Too many invalid MFA attempts. Please try again shortly.",
        )

    user = (
        db.query(UserRecord)
        .options(joinedload(UserRecord.role), joinedload(UserRecord.site_access))
        .filter(UserRecord.id == principal.user_id)
        .first()
    )
    if not user or user.status != "active" or not user.mfa_enabled:
        raise HTTPException(status_code=401, detail="MFA session is no longer valid.")

    ok, matched_step = verify_totp_code(user, payload.code)
    used_recovery = False
    if not ok:
        used_recovery = consume_recovery_code(user, payload.code)
        ok = used_recovery

    if not ok:
        _mfa_verify_limiter.record_failure(limit_key)
        record_audit_log(
            db,
            actor=principal.username,
            actor_user_id=user.id,
            auth_method="cookie",
            action="auth.mfa.failed",
            target_type="user",
            target_id=user.id,
            target_user_id=user.id,
            client_ip=client_ip,
            status_value="failure",
            user_agent=user_agent,
            commit=True,
        )
        try:
            from apps.api.observability import metrics_registry

            metrics_registry.record_auth_failure("mfa_invalid_code")
        except Exception:
            pass
        raise HTTPException(
            status_code=401, detail="Invalid authenticator or recovery code."
        )

    _mfa_verify_limiter.clear(limit_key)
    if matched_step is not None:
        user.mfa_last_used_step = matched_step

    if principal.session_id:
        old_sess = (
            db.query(UserSession)
            .filter(UserSession.session_id == principal.session_id)
            .first()
        )
        if old_sess:
            revoke_user_session(db, old_sess, reason="mfa_upgraded")

    ttl = _env_session_ttl()
    new_sess, token, exp_ts = create_user_session(
        db,
        user,
        request,
        ttl_seconds=ttl,
        mfa_verified=True,
        is_mfa_pending=False,
    )
    user.last_login_at = _utcnow()
    user.last_login_ip = client_ip[:64] if client_ip else None
    user.updated_at = _utcnow()

    full_principal = build_principal_from_user(
        db,
        user,
        auth_method="cookie",
        session_id=new_sess.session_id,
        mfa_verified=True,
        is_mfa_pending=False,
    )

    record_audit_log(
        db,
        actor=full_principal.username,
        actor_user_id=user.id,
        auth_method="cookie",
        action="auth.mfa.verified",
        target_type="user_session",
        target_id=new_sess.session_id,
        target_user_id=user.id,
        details={
            "used_recovery_code": used_recovery,
            "device_label": new_sess.device_label,
        },
        client_ip=client_ip,
        user_agent=user_agent,
    )
    db.commit()

    resp = JSONResponse(
        content={
            "authenticated": True,
            "mfa_verified": True,
            "used_recovery_code": used_recovery,
            "remaining_recovery_codes": len(user.mfa_recovery_codes_hash or []),
            "username": full_principal.username,
            "role": full_principal.role,
            "expires_at": exp_ts,
        }
    )
    _set_session_cookie(resp, request, token, ttl)
    return resp


@auth_router.post("/mfa/setup")
def initiate_mfa_setup(
    principal: AdminPrincipal = Depends(require_mfa_session_or_full),
    db: Session = Depends(get_db),
):
    """Generates a new encrypted TOTP secret and provisioning URI for MFA enrollment."""
    if not principal.user_id:
        raise HTTPException(
            status_code=400,
            detail="MFA setup is only supported for interactive user accounts.",
        )
    if principal.is_mfa_pending:
        raise HTTPException(
            status_code=403, detail="Complete your pending MFA challenge first."
        )

    user = db.query(UserRecord).filter(UserRecord.id == principal.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="MFA is already enabled on this account. Disable existing MFA before re-enrolling.",
        )

    secret = generate_mfa_secret()
    user.mfa_secret_encrypted = encrypt_mfa_secret(secret)
    user.updated_at = _utcnow()
    db.commit()

    account_label = user.email or user.username or user.id
    return {
        "secret": secret,
        "otpauth_uri": build_totp_uri(secret, account_label),
        "mfa_enabled": bool(user.mfa_enabled),
        "mfa_required": bool(user.mfa_required or principal.is_super_admin),
    }


@auth_router.post("/mfa/confirm")
def confirm_mfa_setup(
    payload: MfaConfirmRequest,
    request: Request,
    principal: AdminPrincipal = Depends(require_mfa_session_or_full),
    db: Session = Depends(get_db),
):
    """Confirms initial TOTP enrollment with a live 6-digit code and returns recovery codes once."""
    if not principal.user_id:
        raise HTTPException(
            status_code=400,
            detail="MFA setup is only supported for interactive user accounts.",
        )
    if principal.is_mfa_pending:
        raise HTTPException(
            status_code=403, detail="Complete your pending MFA challenge first."
        )

    user = db.query(UserRecord).filter(UserRecord.id == principal.user_id).first()
    if not user or not user.mfa_secret_encrypted:
        raise HTTPException(
            status_code=400, detail="Initiate MFA setup before confirming."
        )

    from apps.api.auth import decrypt_mfa_secret

    try:
        secret = decrypt_mfa_secret(user.mfa_secret_encrypted)
    except ValueError:
        raise HTTPException(
            status_code=400, detail="MFA setup secret is invalid; please restart setup."
        )

    matched_step = verify_raw_totp_secret(secret, payload.code)
    if matched_step is None:
        raise HTTPException(
            status_code=400, detail="Invalid 6-digit verification code."
        )

    plain_codes, hashed_codes = generate_recovery_codes(8)
    user.mfa_enabled = True
    user.mfa_last_used_step = matched_step
    user.mfa_recovery_codes_hash = hashed_codes
    user.updated_at = _utcnow()

    if principal.session_id:
        sess = (
            db.query(UserSession)
            .filter(UserSession.session_id == principal.session_id)
            .first()
        )
        if sess:
            sess.mfa_verified = True

    record_audit_log(
        db,
        actor=principal.username,
        actor_user_id=user.id,
        auth_method=principal.auth_method,
        action="auth.mfa.enabled",
        target_type="user",
        target_id=user.id,
        target_user_id=user.id,
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()

    return {
        "mfa_enabled": True,
        "recovery_codes": plain_codes,
    }


@auth_router.post("/mfa/disable")
def disable_mfa(
    payload: MfaDisableRequest,
    request: Request,
    principal: AdminPrincipal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Disables MFA for non-Super-Admin accounts after verifying password and TOTP."""
    if not principal.user_id:
        raise HTTPException(
            status_code=400, detail="MFA is only available on user accounts."
        )
    if principal.is_super_admin or principal.mfa_required:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="MFA is mandatory for Super Admin accounts and cannot be disabled.",
        )

    user = db.query(UserRecord).filter(UserRecord.id == principal.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    ok_pw, _ = verify_password(payload.current_password, user.password_hash)
    if not ok_pw:
        raise HTTPException(status_code=401, detail="Current password is incorrect.")

    if user.mfa_enabled:
        if not payload.code:
            raise HTTPException(
                status_code=400, detail="A current MFA or recovery code is required."
            )
        ok_code, _ = verify_totp_code(user, payload.code)
        if not ok_code and not consume_recovery_code(user, payload.code):
            raise HTTPException(status_code=401, detail="Invalid MFA or recovery code.")

    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    user.mfa_recovery_codes_hash = None
    user.mfa_last_used_step = None
    user.updated_at = _utcnow()

    record_audit_log(
        db,
        actor=principal.username,
        actor_user_id=user.id,
        auth_method=principal.auth_method,
        action="auth.mfa.disabled",
        target_type="user",
        target_id=user.id,
        target_user_id=user.id,
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return {"mfa_enabled": False}


@auth_router.post("/mfa/recovery-codes/regenerate")
def regenerate_recovery_codes(
    payload: MfaDisableRequest,
    request: Request,
    principal: AdminPrincipal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Generates a fresh set of 8 one-time recovery codes (invalidating prior codes)."""
    if not principal.user_id:
        raise HTTPException(
            status_code=400, detail="MFA is only available on user accounts."
        )
    user = db.query(UserRecord).filter(UserRecord.id == principal.user_id).first()
    if not user or not user.mfa_enabled:
        raise HTTPException(
            status_code=400, detail="Enable MFA before generating recovery codes."
        )

    ok_pw, _ = verify_password(payload.current_password, user.password_hash)
    if not ok_pw:
        raise HTTPException(status_code=401, detail="Current password is incorrect.")

    plain_codes, hashed_codes = generate_recovery_codes(8)
    user.mfa_recovery_codes_hash = hashed_codes
    user.updated_at = _utcnow()

    record_audit_log(
        db,
        actor=principal.username,
        actor_user_id=user.id,
        auth_method=principal.auth_method,
        action="auth.mfa.recovery_regenerated",
        target_type="user",
        target_id=user.id,
        target_user_id=user.id,
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return {"recovery_codes": plain_codes}


@auth_router.post("/logout")
def admin_logout(request: Request, db: Session = Depends(get_db)):
    """Clears the session cookie, revokes the token nonce and UserSession, and logs logout."""
    principal = authenticate_connection(request, db=db, allow_mfa_pending=True)
    raw_cookie = request.cookies.get(ADMIN_COOKIE_NAME)
    if raw_cookie:
        revoke_session_token(raw_cookie, db=db, reason="logout")
    if principal:
        record_audit_log(
            db,
            actor=principal.username,
            actor_user_id=principal.user_id,
            auth_method=principal.auth_method,
            action="admin.logout",
            target_type="auth",
            target_id=principal.session_id,
            target_user_id=principal.user_id,
            client_ip=extract_client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
    db.commit()

    resp = JSONResponse(content={"authenticated": False, "logged_out": True})
    resp.delete_cookie(
        key=ADMIN_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=is_cookie_secure(request),
    )
    return resp


@auth_router.get("/me")
def admin_me(
    principal: AdminPrincipal = Depends(require_mfa_session_or_full),
):
    """Returns identity, role, permissions, MFA state, and site scope for the current caller."""
    return {
        "authenticated": not principal.is_mfa_pending,
        "mfa_pending": principal.is_mfa_pending,
        "user_id": principal.user_id,
        "username": principal.username,
        "email": principal.email,
        "full_name": principal.full_name,
        "role": principal.role,
        "hierarchy_rank": principal.hierarchy_rank,
        "permissions": (
            sorted(principal.permissions) if not principal.is_mfa_pending else []
        ),
        "all_sites_access": principal.all_sites_access,
        "allowed_site_ids": sorted(principal.allowed_site_ids),
        "can_invite_users": principal.can_invite_users,
        "mfa_enabled": principal.mfa_enabled,
        "mfa_required": principal.mfa_required,
        "mfa_verified": principal.mfa_verified,
        "mfa_setup_required": principal.mfa_setup_required,
        "mfa_enforced": _strict_super_admin_mfa(),
        "is_system_owner": principal.is_system_owner,
        "session_id": principal.session_id,
        "auth_method": principal.auth_method,
    }


@auth_router.patch("/profile")
def update_profile(
    payload: ProfileUpdateRequest,
    request: Request,
    principal: AdminPrincipal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Updates the signed-in user's display name or username."""
    if not principal.user_id:
        raise HTTPException(
            status_code=400,
            detail="API key service principals do not have a mutable profile.",
        )

    user = db.query(UserRecord).filter(UserRecord.id == principal.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    changed: Dict[str, Any] = {}
    if payload.full_name is not None:
        cleaned_name = payload.full_name.strip()
        if not cleaned_name:
            raise HTTPException(status_code=422, detail="full_name cannot be empty.")
        user.full_name = cleaned_name
        changed["full_name"] = cleaned_name

    if payload.username is not None:
        cleaned_uname = payload.username.strip()
        if len(cleaned_uname) < 2:
            raise HTTPException(
                status_code=422, detail="username must be at least 2 characters."
            )
        conflict = (
            db.query(UserRecord.id)
            .filter(UserRecord.username == cleaned_uname, UserRecord.id != user.id)
            .first()
        )
        if conflict:
            raise HTTPException(status_code=409, detail="Username is already taken.")
        user.username = cleaned_uname
        changed["username"] = cleaned_uname

    user.updated_at = _utcnow()
    record_audit_log(
        db,
        actor=user.username or user.email,
        actor_user_id=user.id,
        auth_method=principal.auth_method,
        action="auth.profile.updated",
        target_type="user",
        target_id=user.id,
        target_user_id=user.id,
        details=changed,
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return {
        "user_id": user.id,
        "email": user.email,
        "username": user.username,
        "full_name": user.full_name,
    }


@auth_router.post("/change-password")
def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    principal: AdminPrincipal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Verifies current password, sets new Argon2id hash, and optionally revokes other sessions."""
    if not principal.user_id:
        raise HTTPException(
            status_code=400,
            detail="API key principals cannot change passwords via this endpoint.",
        )

    user = db.query(UserRecord).filter(UserRecord.id == principal.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    # Verify current password (including env-bootstrapped case before first rotation)
    ok_current, _ = verify_password(payload.current_password, user.password_hash)
    if not ok_current and user.is_env_bootstrapped and user.password_changed_at is None:
        from apps.api.auth import verify_admin_credentials

        ok_current = verify_admin_credentials(
            user.username or "", payload.current_password
        )
    if not ok_current:
        raise HTTPException(status_code=401, detail="Current password is incorrect.")

    try:
        validate_password_strength(payload.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    if payload.new_password == payload.current_password:
        raise HTTPException(
            status_code=422, detail="New password must differ from current password."
        )

    now = _utcnow()
    user.password_hash = hash_password(payload.new_password)
    user.password_changed_at = now
    user.updated_at = now

    revoked_count = 0
    if payload.revoke_other_sessions:
        revoked_count = revoke_all_user_sessions(
            db,
            user,
            reason="password_changed",
            except_session_id=principal.session_id,
        )

    record_audit_log(
        db,
        actor=user.username or user.email,
        actor_user_id=user.id,
        auth_method=principal.auth_method,
        action="auth.password.changed",
        target_type="user",
        target_id=user.id,
        target_user_id=user.id,
        details={"revoked_other_sessions": revoked_count},
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()

    # Re-issue current session cookie with updated token_version if token_version bumped
    if payload.revoke_other_sessions and principal.session_id:
        from apps.api.auth import create_session_token

        curr_sess = (
            db.query(UserSession)
            .filter(UserSession.session_id == principal.session_id)
            .first()
        )
        if curr_sess and curr_sess.revoked_at is None:
            ttl = max(300, int((curr_sess.expires_at - now).total_seconds()))
            new_tok, _ = create_session_token(
                user.username or user.email,
                ttl_seconds=ttl,
                user_id=user.id,
                session_id=curr_sess.session_id,
                token_version=int(user.token_version),
                nonce=curr_sess.token_nonce,
                mfa_verified=bool(curr_sess.mfa_verified),
                is_mfa_pending=False,
            )
            resp = JSONResponse(
                content={
                    "password_changed": True,
                    "revoked_other_sessions": revoked_count,
                }
            )
            _set_session_cookie(resp, request, new_tok, ttl)
            return resp

    return {"password_changed": True, "revoked_other_sessions": revoked_count}


@auth_router.post("/forgot-password")
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Issues a single-use hashed password reset token with uniform response to prevent enumeration."""
    # Resolve the link origin BEFORE the user lookup and any DB write: in a
    # misconfigured deployment (no PUBLIC_BASE_URL, untrusted Host) existing
    # and nonexistent emails get the identical 503, prior reset tokens stay
    # valid, and no token is committed-then-discarded.
    public_origin = _public_origin(request)
    client_ip = extract_client_ip(request)
    try:
        email_clean = normalize_email(payload.email)
    except ValueError:
        raise HTTPException(
            status_code=422, detail="Please enter a valid email address."
        )

    if _password_reset_limiter.is_limited(
        client_ip, settings.AUTH_RESET_MAX_ATTEMPTS
    ) or _password_reset_limiter.is_limited(
        f"email:{email_clean}", settings.AUTH_RESET_MAX_ATTEMPTS
    ):
        raise HTTPException(
            status_code=429,
            detail="Too many password reset requests. Please try again later.",
        )

    _password_reset_limiter.hit(client_ip, settings.AUTH_RESET_MAX_ATTEMPTS)
    _password_reset_limiter.hit(
        f"email:{email_clean}", settings.AUTH_RESET_MAX_ATTEMPTS
    )

    user = (
        db.query(UserRecord)
        .filter(UserRecord.email == email_clean, UserRecord.status == "active")
        .first()
    )
    if user is not None:
        now = _utcnow()
        # Invalidate prior unused reset tokens for this user
        db.query(PasswordResetToken).filter(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used_at.is_(None),
        ).update({PasswordResetToken.used_at: now}, synchronize_session=False)

        raw_token = generate_opaque_token()
        ttl_mins = max(5, int(settings.PASSWORD_RESET_TOKEN_TTL_MINUTES))
        tok_row = PasswordResetToken(
            id=f"prt_{uuid.uuid4().hex[:16]}",
            user_id=user.id,
            token_hash=hash_opaque_token(raw_token),
            expires_at=now + timedelta(minutes=ttl_mins),
            requested_ip=client_ip[:64] if client_ip else None,
            created_at=now,
        )
        db.add(tok_row)
        record_audit_log(
            db,
            actor=user.username or user.email,
            actor_user_id=user.id,
            auth_method="public_reset",
            action="auth.password_reset.requested",
            target_type="user",
            target_id=user.id,
            target_user_id=user.id,
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent"),
        )
        db.commit()

        reset_url = f"{public_origin}/reset-password?token={raw_token}"
        send_auth_email(
            to_email=user.email,
            subject="SentinelTrace Password Reset",
            text_body=(
                f"A password reset was requested for your SentinelTrace account.\n\n"
                f"Use this one-time link within {ttl_mins} minutes:\n{reset_url}\n\n"
                f"If you did not request this reset, you can safely ignore this message."
            ),
            metadata={
                "kind": "password_reset",
                "reset_url": reset_url,
                "token": raw_token,
            },
        )

    return {
        "accepted": True,
        "message": "If an active account matches that email, password reset instructions have been sent.",
    }


@auth_router.post("/reset-password")
def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Consumes a valid single-use reset token atomically, updates password, and revokes all sessions."""
    client_ip = extract_client_ip(request)
    if _password_reset_limiter.is_limited(
        f"confirm:{client_ip}", settings.AUTH_RESET_MAX_ATTEMPTS * 2
    ):
        raise HTTPException(status_code=429, detail="Too many password reset attempts.")
    _password_reset_limiter.hit(
        f"confirm:{client_ip}", settings.AUTH_RESET_MAX_ATTEMPTS * 2
    )

    try:
        validate_password_strength(payload.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    tok_hash = hash_opaque_token(payload.token.strip())
    now = _utcnow()
    tok_row = (
        db.query(PasswordResetToken)
        .filter(PasswordResetToken.token_hash == tok_hash)
        .first()
    )
    if tok_row is None:
        raise HTTPException(
            status_code=400, detail="Invalid or expired password reset token."
        )
    if tok_row.used_at is not None:
        raise HTTPException(
            status_code=410, detail="Password reset token has already been used."
        )
    if tok_row.expires_at <= now:
        raise HTTPException(status_code=410, detail="Password reset token has expired.")

    # Atomic single-use claim
    claimed = (
        db.query(PasswordResetToken)
        .filter(
            PasswordResetToken.id == tok_row.id,
            PasswordResetToken.used_at.is_(None),
            PasswordResetToken.expires_at > now,
        )
        .update({PasswordResetToken.used_at: now}, synchronize_session=False)
    )
    if claimed != 1:
        db.rollback()
        raise HTTPException(
            status_code=410,
            detail="Password reset token has already been used or expired.",
        )

    user = db.query(UserRecord).filter(UserRecord.id == tok_row.user_id).first()
    if not user or user.status != "active":
        db.rollback()
        raise HTTPException(status_code=400, detail="Account is not active.")

    user.password_hash = hash_password(payload.new_password)
    user.password_changed_at = now
    user.updated_at = now
    revoked_count = revoke_all_user_sessions(db, user, reason="password_reset")

    record_audit_log(
        db,
        actor=user.username or user.email,
        actor_user_id=user.id,
        auth_method="public_reset",
        action="auth.password_reset.completed",
        target_type="user",
        target_id=user.id,
        target_user_id=user.id,
        details={"revoked_sessions": revoked_count},
        client_ip=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return {"reset": True, "revoked_sessions": revoked_count}


@auth_router.get("/invitations/{token}")
def inspect_invitation(token: str, db: Session = Depends(get_db)):
    """Validates an invitation token without consuming it so the onboarding UI can render metadata."""
    inv = (
        db.query(UserInvitation)
        .options(joinedload(UserInvitation.role))
        .filter(UserInvitation.token_hash == hash_opaque_token(token.strip()))
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Invitation token not found.")

    now = _utcnow()
    if inv.status == "accepted":
        raise HTTPException(
            status_code=410, detail="This invitation has already been accepted."
        )
    if inv.status == "revoked":
        raise HTTPException(status_code=410, detail="This invitation has been revoked.")
    if inv.status == "expired" or inv.expires_at <= now:
        if inv.status == "pending":
            inv.status = "expired"
            db.commit()
        raise HTTPException(status_code=410, detail="This invitation has expired.")

    return {
        "valid": True,
        "email": inv.email,
        "full_name": inv.full_name,
        "role": inv.role.name if inv.role else "viewer",
        "role_display_name": inv.role.display_name if inv.role else "Viewer",
        "expires_at": inv.expires_at.isoformat(),
    }


@auth_router.post("/accept-invite", status_code=status.HTTP_201_CREATED)
def accept_invitation(
    payload: AcceptInviteRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Activates a new user account from a valid single-use email invitation token."""
    client_ip = extract_client_ip(request)
    if _invite_limiter.is_limited(
        f"accept:{client_ip}", settings.AUTH_INVITE_MAX_ATTEMPTS
    ):
        raise HTTPException(
            status_code=429, detail="Too many invitation activation attempts."
        )
    _invite_limiter.hit(f"accept:{client_ip}", settings.AUTH_INVITE_MAX_ATTEMPTS)

    try:
        validate_password_strength(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    tok_hash = hash_opaque_token(payload.token.strip())
    inv = (
        db.query(UserInvitation)
        .options(joinedload(UserInvitation.role))
        .filter(UserInvitation.token_hash == tok_hash)
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Invalid invitation token.")

    now = _utcnow()
    if inv.status == "accepted":
        raise HTTPException(status_code=410, detail="Invitation has already been used.")
    if inv.status == "revoked":
        raise HTTPException(status_code=410, detail="Invitation has been revoked.")
    if inv.status == "expired" or inv.expires_at <= now:
        if inv.status == "pending":
            inv.status = "expired"
            db.commit()
        raise HTTPException(status_code=410, detail="Invitation has expired.")

    existing_user = (
        db.query(UserRecord.id).filter(UserRecord.email == inv.email).first()
    )
    if existing_user:
        raise HTTPException(
            status_code=409, detail="An account with this email already exists."
        )

    cleaned_username = None
    if payload.username and payload.username.strip():
        cleaned_username = payload.username.strip()
        if (
            db.query(UserRecord.id)
            .filter(UserRecord.username == cleaned_username)
            .first()
        ):
            raise HTTPException(
                status_code=409, detail="That username is already in use."
            )

    # Atomic single-use claim on invitation
    claimed = (
        db.query(UserInvitation)
        .filter(
            UserInvitation.id == inv.id,
            UserInvitation.status == "pending",
            UserInvitation.expires_at > now,
        )
        .update(
            {
                UserInvitation.status: "accepted",
                UserInvitation.accepted_at: now,
            },
            synchronize_session=False,
        )
    )
    if claimed != 1:
        db.rollback()
        raise HTTPException(
            status_code=410, detail="Invitation is no longer available."
        )

    role_obj = (
        inv.role or db.query(RoleRecord).filter(RoleRecord.id == inv.role_id).first()
    )
    role_name = role_obj.name if role_obj else "viewer"
    is_super = role_name == ROLE_SUPER_ADMIN
    full_name = (payload.full_name or inv.full_name or inv.email.split("@")[0]).strip()

    user = UserRecord(
        id=f"usr_{uuid.uuid4().hex[:16]}",
        email=inv.email,
        username=cleaned_username,
        full_name=full_name,
        password_hash=hash_password(payload.password),
        role_id=inv.role_id,
        status="active",
        all_sites_access=True if is_super else bool(inv.all_sites_access),
        can_invite_users=True if is_super else bool(inv.can_invite_users),
        is_system_owner=False,
        is_env_bootstrapped=False,
        mfa_enabled=False,
        mfa_required=is_super,
        token_version=1,
        password_changed_at=now,
        invited_by_user_id=inv.invited_by_user_id,
        created_at=now,
        updated_at=now,
    )
    db.add(user)
    db.flush()

    valid_site_ids = (
        set(
            r[0]
            for r in db.query(SiteRecord.site_id)
            .filter(SiteRecord.site_id.in_(list(inv.site_ids or [])))
            .all()
        )
        if inv.site_ids
        else set()
    )
    for sid in sorted(valid_site_ids):
        db.add(
            UserSiteAccess(
                user_id=user.id,
                site_id=sid,
                granted_by_user_id=inv.invited_by_user_id,
                created_at=now,
            )
        )

    inv_row = db.query(UserInvitation).filter(UserInvitation.id == inv.id).first()
    if inv_row:
        inv_row.accepted_user_id = user.id

    user.last_login_at = now
    user.last_login_ip = client_ip[:64] if client_ip else None
    ttl = _env_session_ttl()
    sess_row, session_token, exp_ts = create_user_session(
        db,
        user,
        request,
        ttl_seconds=ttl,
        mfa_verified=False,
        is_mfa_pending=False,
    )

    record_audit_log(
        db,
        actor=user.username or user.email,
        actor_user_id=user.id,
        auth_method="invite_accept",
        action="user.invite.accepted",
        target_type="user",
        target_id=user.id,
        target_user_id=user.id,
        details={
            "role": role_name,
            "site_ids": sorted(valid_site_ids),
            "invitation_id": inv.id,
            "session_id": sess_row.session_id,
        },
        client_ip=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()

    resp = JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content={
            "activated": True,
            "authenticated": True,
            "user_id": user.id,
            "email": user.email,
            "username": user.username,
            "full_name": user.full_name,
            "role": role_name,
            "mfa_required": bool(user.mfa_required),
            "expires_at": exp_ts,
        },
    )
    _set_session_cookie(resp, request, session_token, ttl)
    return resp


@auth_router.get("/sessions", response_model=List[UserSessionSummaryResponse])
def list_my_sessions(
    principal: AdminPrincipal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Lists active device sessions for the currently signed-in user."""
    if not principal.user_id:
        return []
    now = _utcnow()
    rows = (
        db.query(UserSession)
        .filter(
            UserSession.user_id == principal.user_id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
            UserSession.is_mfa_pending.is_(False),
        )
        .order_by(UserSession.last_seen_at.desc())
        .all()
    )
    return [
        UserSessionSummaryResponse(
            session_id=r.session_id,
            device_label=r.device_label or "Unknown Device",
            ip_address=r.ip_address,
            mfa_verified=bool(r.mfa_verified),
            is_current=(r.session_id == principal.session_id),
            created_at=r.created_at.isoformat() if r.created_at else "",
            last_seen_at=r.last_seen_at.isoformat() if r.last_seen_at else "",
            expires_at=r.expires_at.isoformat() if r.expires_at else "",
        )
        for r in rows
    ]


@auth_router.delete("/sessions/{session_id}")
def revoke_my_session(
    session_id: str,
    request: Request,
    principal: AdminPrincipal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Revokes a specific active device session belonging to the current user."""
    if not principal.user_id:
        raise HTTPException(
            status_code=400,
            detail="Only cookie-authenticated user sessions can be revoked here.",
        )
    row = (
        db.query(UserSession)
        .filter(
            UserSession.session_id == session_id,
            UserSession.user_id == principal.user_id,
        )
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Session not found.")

    revoke_user_session(db, row, reason="user_revoked_device")
    record_audit_log(
        db,
        actor=principal.username,
        actor_user_id=principal.user_id,
        auth_method=principal.auth_method,
        action="auth.session.revoked",
        target_type="user_session",
        target_id=session_id,
        target_user_id=principal.user_id,
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return {"revoked": True, "session_id": session_id}


@auth_router.post("/sessions/revoke-others")
def revoke_other_sessions(
    request: Request,
    principal: AdminPrincipal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Revokes all other active sessions for the signed-in user across devices."""
    if not principal.user_id:
        return {"revoked_count": 0}
    user = db.query(UserRecord).filter(UserRecord.id == principal.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    now = _utcnow()
    count = revoke_all_user_sessions(
        db,
        user,
        reason="user_revoked_other_devices",
        except_session_id=principal.session_id,
    )
    record_audit_log(
        db,
        actor=principal.username,
        actor_user_id=principal.user_id,
        auth_method=principal.auth_method,
        action="auth.sessions.revoked_others",
        target_type="user",
        target_id=user.id,
        target_user_id=user.id,
        details={"revoked_count": count},
        client_ip=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()

    if principal.session_id:
        from apps.api.auth import create_session_token

        curr_sess = (
            db.query(UserSession)
            .filter(UserSession.session_id == principal.session_id)
            .first()
        )
        if curr_sess and curr_sess.revoked_at is None:
            ttl = max(300, int((curr_sess.expires_at - now).total_seconds()))
            new_tok, _ = create_session_token(
                user.username or user.email,
                ttl_seconds=ttl,
                user_id=user.id,
                session_id=curr_sess.session_id,
                token_version=int(user.token_version),
                nonce=curr_sess.token_nonce,
                mfa_verified=bool(curr_sess.mfa_verified),
                is_mfa_pending=False,
            )
            resp = JSONResponse(content={"revoked_count": count})
            _set_session_cookie(resp, request, new_tok, ttl)
            return resp

    return {"revoked_count": count}


@audit_router.get("", response_model=AuditLogListResponse)
def list_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    action: Optional[str] = Query(None),
    principal: AdminPrincipal = Depends(require_permission("audit.read")),
    db: Session = Depends(get_db),
):
    """Returns paginated security audit log entries scoped by RBAC permissions and site access."""
    query = db.query(AdminAuditLog)
    if action:
        query = query.filter(AdminAuditLog.action == action.strip())

    if not (principal.is_super_admin or principal.all_sites_access):
        allowed_sites = tuple(principal.allowed_site_ids)
        conditions = []
        if principal.user_id:
            conditions.append(AdminAuditLog.actor_user_id == principal.user_id)
            conditions.append(AdminAuditLog.target_user_id == principal.user_id)
        if allowed_sites:
            conditions.append(
                (AdminAuditLog.target_type == "site")
                & (AdminAuditLog.target_id.in_(allowed_sites))
            )
        query = (
            query.filter(or_(*conditions))
            if conditions
            else query.filter(AdminAuditLog.id == -1)
        )

    total = query.count()
    rows = query.order_by(AdminAuditLog.id.desc()).offset(offset).limit(limit).all()
    logs = [
        AuditLogEntryResponse(
            id=r.id,
            actor=r.actor,
            auth_method=r.auth_method,
            action=r.action,
            target_type=r.target_type,
            target_id=r.target_id,
            details=r.details or {},
            client_ip=r.client_ip,
            created_at=r.created_at.isoformat() if r.created_at else "",
        )
        for r in rows
    ]
    return AuditLogListResponse(logs=logs, total=int(total))
