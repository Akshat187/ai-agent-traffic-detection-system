"""
Multi-User Authentication, MFA, Profile, Password Reset, Invitation Acceptance,
Device Sessions, and Scoped Audit Log Endpoints.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import uuid
from urllib.parse import urlparse
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
import httpx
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
from apps.api.mailer import email_delivery_configured, send_auth_email
from apps.api.security import (
    ownership_dns_name,
    ownership_file_url,
    ownership_meta_tag,
    ownership_txt_value,
    resolve_public_origin,
    validate_allowed_origins,
)
from packages.database.db import get_db
from packages.database.models import (
    AdminAuditLog,
    EmailVerificationToken,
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


logger = logging.getLogger(__name__)

_RESERVED_USERNAMES = frozenset(
    {"admin", "administrator", "super_admin", "superadmin", "root", "system",
     "sentineltrace", "support", "security"}
)
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")
SIGNUP_TERMS_VERSION = "2026-12-15"
_PENDING_EMAIL_STATUS = "pending_email_verification"


def signup_protection_state() -> Dict[str, Any]:
    """Effective public sign-up protections.

    Production is fail-closed: email verification, CAPTCHA and DNS site
    ownership are required even if an operator sets a relax flag. Outside
    production, email verification/ownership may be explicitly relaxed for
    local demos, and CAPTCHA is enforced whenever it is configured.
    """
    production = settings.APP_ENV in ("production", "prod")
    captcha_configured = bool(
        settings.SIGNUP_CAPTCHA_PROVIDER == "turnstile"
        and settings.SIGNUP_CAPTCHA_SITE_KEY
        and settings.SIGNUP_CAPTCHA_SECRET_KEY
    )
    require_email = True if production else bool(
        settings.SIGNUP_REQUIRE_EMAIL_VERIFICATION
    )
    require_ownership = True if production else bool(
        settings.SIGNUP_REQUIRE_SITE_OWNERSHIP
    )
    captcha_required = production or captcha_configured
    unavailable_reason = None
    if settings.PUBLIC_SIGNUP_ENABLED:
        if require_email and not email_delivery_configured():
            unavailable_reason = (
                "Public sign-up is temporarily unavailable because email "
                "verification delivery is not configured."
            )
        elif captcha_required and not captcha_configured:
            unavailable_reason = (
                "Public sign-up is temporarily unavailable because CAPTCHA "
                "is not configured."
            )
    return {
        "production": production,
        "require_email_verification": require_email,
        "require_site_ownership": require_ownership,
        "captcha_required": captcha_required,
        "captcha_configured": captcha_configured,
        "captcha_provider": settings.SIGNUP_CAPTCHA_PROVIDER if captcha_configured else "",
        "captcha_site_key": settings.SIGNUP_CAPTCHA_SITE_KEY if captcha_configured else "",
        "available": bool(settings.PUBLIC_SIGNUP_ENABLED and not unavailable_reason),
        "unavailable_reason": unavailable_reason,
    }


def _verify_signup_captcha(token: Optional[str], client_ip: str) -> bool:
    """Verify a Turnstile token server-side; every failure is closed."""
    if not token:
        logger.warning("signup captcha rejected: missing token")
        return False
    data = {
        "secret": settings.SIGNUP_CAPTCHA_SECRET_KEY.strip().strip("\"'"),
        "response": token,
    }
    # remoteip is optional. Behind Railway's proxy the socket peer is a
    # private proxy address, not the visitor; sending that can make
    # Cloudflare reject an otherwise valid token, so only send a
    # globally routable visitor IP.
    try:
        if ipaddress.ip_address(client_ip).is_global:
            data["remoteip"] = client_ip
    except ValueError:
        pass
    try:
        with httpx.Client(follow_redirects=False, timeout=5.0, trust_env=False) as client:
            resp = client.post(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                data=data,
            )
        if resp.status_code != 200:
            logger.warning("signup captcha siteverify HTTP %s", resp.status_code)
            return False
        body = resp.json()
        if body.get("success") is not True:
            # Error codes only (e.g. invalid-input-secret = secret does not
            # match the site key); never log the secret or token.
            logger.warning(
                "signup captcha rejected: error-codes=%s hostname=%s",
                body.get("error-codes"),
                body.get("hostname"),
            )
            return False
        return True
    except Exception:
        logger.exception("signup captcha siteverify request failed")
        return False


def _validate_signup_website_origin(raw_origin: str, *, production: bool) -> tuple[str, bool]:
    """One explicit website origin; returns (origin, is_local)."""
    if "," in (raw_origin or ""):
        raise HTTPException(
            status_code=422,
            detail="Enter one website address only, for example https://example.com.",
        )
    try:
        origin = validate_allowed_origins(raw_origin)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    parsed = urlparse(origin)
    host = (parsed.hostname or "").lower().rstrip(".")
    is_local = host in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme not in ("https", "http"):
        raise HTTPException(
            status_code=422,
            detail="Website origin must be an explicit https:// origin.",
        )
    if parsed.scheme == "http" and not is_local:
        raise HTTPException(
            status_code=422,
            detail="Website origin must use https:// (http:// is allowed only for localhost development).",
        )
    if production and is_local:
        raise HTTPException(
            status_code=422,
            detail="Localhost websites cannot be registered in production.",
        )
    if not is_local:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None:
            raise HTTPException(
                status_code=422,
                detail="Register a domain name, not an IP address, so ownership can be verified by DNS.",
            )
        if "." not in host or host.endswith(
            (".local", ".internal", ".invalid", ".test", ".example", ".home", ".lan")
        ):
            raise HTTPException(
                status_code=422,
                detail="Website origin must be a public domain name.",
            )
        if production and (
            host in ("example.com", "example.org", "example.net")
            or host.endswith((".example.com", ".example.org", ".example.net"))
        ):
            raise HTTPException(
                status_code=422,
                detail="Example domains cannot be registered in production.",
            )
    platform_origins = {
        (settings.PUBLIC_BASE_URL or "").strip().rstrip("/").lower(),
        *(
            item.strip().rstrip("/").lower()
            for item in (settings.DEFAULT_SITE_ALLOWED_ORIGINS or "").split(",")
            if item.strip()
        ),
    }
    if origin.lower() in platform_origins:
        raise HTTPException(
            status_code=422,
            detail="That website is the SentinelTrace platform itself and cannot be claimed as a customer site.",
        )
    return origin, is_local


def _ownership_instructions(site: SiteRecord, raw_token: Optional[str]) -> Dict[str, Any]:
    dns_name = ownership_dns_name(site.allowed_origins)
    return {
        "ownership_status": site.ownership_status,
        "ownership_dns_name": dns_name,
        "ownership_dns_type": "TXT" if dns_name else None,
        "ownership_dns_value": ownership_txt_value(raw_token) if raw_token and dns_name else None,
        "ownership_file_url": ownership_file_url(site.allowed_origins),
        "ownership_file_value": ownership_txt_value(raw_token) if raw_token else None,
        "ownership_meta_tag": ownership_meta_tag(raw_token) if raw_token else None,
        "ownership_note": (
            "Add the DNS TXT record, verification file, or homepage meta tag, then use Verify ownership in the "
            "dashboard. Telemetry stays blocked until ownership is verified."
            if site.ownership_status == "pending"
            else None
        ),
    }


def _issue_email_verification(
    db: Session, user: UserRecord, request: Request
) -> tuple[str, int]:
    now = _utcnow()
    db.query(EmailVerificationToken).filter(
        EmailVerificationToken.user_id == user.id,
        EmailVerificationToken.used_at.is_(None),
    ).update({EmailVerificationToken.used_at: now}, synchronize_session=False)
    raw_token = generate_opaque_token()
    ttl_hours = max(1, int(settings.SIGNUP_EMAIL_VERIFICATION_TTL_HOURS))
    db.add(
        EmailVerificationToken(
            id=f"evt_{uuid.uuid4().hex[:16]}",
            user_id=user.id,
            token_hash=hash_opaque_token(raw_token),
            expires_at=now + timedelta(hours=ttl_hours),
            requested_ip=extract_client_ip(request)[:64],
            created_at=now,
        )
    )
    return raw_token, ttl_hours


def _send_email_verification(
    email: str, public_origin: str, raw_token: str, ttl_hours: int
) -> Dict[str, Any]:
    verify_url = f"{public_origin}/verify-email?token={raw_token}"
    return send_auth_email(
        to_email=email,
        subject="Verify your SentinelTrace account",
        text_body=(
            "Welcome to SentinelTrace.\n\n"
            f"Verify your email address within {ttl_hours} hours:\n{verify_url}\n\n"
            "After verification, sign in and complete DNS ownership "
            "verification for your website before telemetry is accepted.\n\n"
            "If you did not create this account, ignore this message."
        ),
        metadata={
            "kind": "email_verification",
            "verify_url": verify_url,
            "token": raw_token,
        },
    )


class VerifyEmailRequest(BaseModel):
    token: str = Field(..., min_length=10, max_length=512)


class ResendVerificationRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)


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
    are rejected by the schema. In production the account stays pending
    until email verification, CAPTCHA must pass, and the site stays
    inactive until DNS ownership proof succeeds.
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
    protections = signup_protection_state()
    if protections["unavailable_reason"]:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=protections["unavailable_reason"],
        )

    client_ip = extract_client_ip(request)
    try:
        email = normalize_email(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    # Rate-limit per IP and per target email (default 5 per sliding
    # hour), so sign-up cannot be used for mass account creation or
    # fast account enumeration. Only attempts that pass CAPTCHA count:
    # a CAPTCHA/config failure must not burn a real user's quota.
    # Behind a proxy without TRUST_PROXY_HEADERS the socket IP is the
    # shared private proxy address, so a non-global IP is not used as
    # a bucket (it would rate-limit every visitor together); the
    # per-email bucket and CAPTCHA still apply.
    try:
        ip_is_global = ipaddress.ip_address(client_ip).is_global
    except ValueError:
        ip_is_global = False
    ip_key = f"ip:{client_ip}" if ip_is_global else None
    email_key = f"email:{email}"

    def _rate_limited() -> HTTPException:
        return HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                "Too many sign-up attempts. Please wait up to an hour "
                "and try again."
            ),
            headers={"Retry-After": "3600"},
        )

    if _signup_limiter.is_limited(
        email_key, settings.AUTH_SIGNUP_MAX_ATTEMPTS
    ) or (
        ip_key
        and _signup_limiter.is_limited(ip_key, settings.AUTH_SIGNUP_MAX_ATTEMPTS)
    ):
        raise _rate_limited()

    if (payload.company_website or "").strip():
        # Honeypot filled: answer like a pending registration, create nothing.
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "created": False,
                "accepted": True,
                "authenticated": False,
                "verification_required": True,
                "message": "Check your email to verify your account.",
            },
        )
    if not payload.accept_terms:
        raise HTTPException(
            status_code=422,
            detail="You must accept the Terms and Privacy Policy to create an account.",
        )
    if protections["captcha_required"] and not _verify_signup_captcha(
        payload.captcha_token, client_ip
    ):
        raise HTTPException(
            status_code=400,
            detail="CAPTCHA verification failed. Please try again.",
        )

    # CAPTCHA passed (or not required): now count this attempt.
    # hit() atomically checks-and-records, closing the race between
    # the is_limited pre-check above and here.
    if not _signup_limiter.hit(email_key, settings.AUTH_SIGNUP_MAX_ATTEMPTS):
        raise _rate_limited()
    if ip_key and not _signup_limiter.hit(
        ip_key, settings.AUTH_SIGNUP_MAX_ATTEMPTS
    ):
        raise _rate_limited()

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

    allowed_origin, is_local_origin = _validate_signup_website_origin(
        payload.website_origin, production=bool(protections["production"])
    )
    require_email = bool(protections["require_email_verification"])
    require_ownership = bool(protections["require_site_ownership"]) and not is_local_origin
    public_origin = _public_origin(request) if require_email else None

    ensure_default_rbac_seeded(db)
    existing_email_user = (
        db.query(UserRecord)
        .filter(func.lower(UserRecord.email) == email)
        .first()
    )
    if (
        existing_email_user is not None
        and existing_email_user.status == _PENDING_EMAIL_STATUS
        and require_email
        and public_origin
    ):
        # A pending registration must not lock the real mailbox owner out:
        # resend verification and answer generically.
        raw_token, ttl_hours = _issue_email_verification(
            db, existing_email_user, request
        )
        record_audit_log(
            db,
            actor=existing_email_user.username or existing_email_user.email,
            actor_user_id=existing_email_user.id,
            auth_method="public_signup",
            action="user.signup.verification_resent",
            target_type="user",
            target_id=existing_email_user.id,
            target_user_id=existing_email_user.id,
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent"),
        )
        db.commit()
        mail_result = _send_email_verification(
            email, public_origin, raw_token, ttl_hours
        )
        delivered = bool(mail_result.get("delivered") or mail_result.get("captured"))
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "created": False,
                "accepted": True,
                "authenticated": False,
                "verification_required": True,
                "email_delivery": mail_result.get("transport"),
                "email_delivered": delivered,
                "message": (
                    "Check your email to verify your account."
                    if delivered
                    else (
                        "Your account is waiting for email verification, "
                        "but the verification email could not be sent "
                        "(email delivery error). Wait a minute, then use "
                        "'Resend email'. Do not create a second account."
                    )
                ),
            },
        )

    # Say exactly which identifier is taken: the old combined
    # "email or username" message left users guessing which one to
    # change. (Sign-up already revealed existence; this only names
    # the field the user themselves just submitted.)
    if existing_email_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "An account with this email already exists. "
                "Try signing in, or use a different email."
            ),
        )
    if username and (
        db.query(UserRecord.id)
        .filter(func.lower(UserRecord.username) == username.lower())
        .first()
        is not None
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "That username is already taken. "
                "Choose a different username."
            ),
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
    if pending_invite:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "An invitation for this email is already pending. "
                "Use the invitation link in your email instead of "
                "creating a new account."
            ),
        )

    now = _utcnow()
    user = UserRecord(
        id=f"usr_{uuid.uuid4().hex[:16]}",
        email=email,
        username=username,
        full_name=full_name,
        password_hash=hash_password(payload.password),
        role_id=ROLE_IDS[ROLE_VIEWER],
        status=_PENDING_EMAIL_STATUS if require_email else "active",
        all_sites_access=False,
        can_invite_users=False,
        is_system_owner=False,
        is_env_bootstrapped=False,
        mfa_enabled=False,
        mfa_required=False,
        token_version=1,
        password_changed_at=now,
        invited_by_user_id=None,
        email_verified_at=None,
        terms_accepted_at=now,
        terms_version=SIGNUP_TERMS_VERSION,
        created_at=now,
        updated_at=now,
        last_login_at=None if require_email else now,
        last_login_ip=client_ip[:64] if client_ip else None,
    )
    site_id = f"site_{uuid.uuid4().hex[:12]}"
    raw_site_key = generate_site_api_key()
    raw_ownership_token = generate_opaque_token() if require_ownership else None
    site = SiteRecord(
        site_id=site_id,
        name=website_name,
        allowed_origins=allowed_origin,
        api_key=None,
        api_key_hash=hash_site_api_key(raw_site_key),
        api_key_prefix=mask_site_api_key(raw_site_key),
        webhook_url=None,
        risk_threshold=80,
        enforcement_mode="monitor",
        is_active=not require_ownership,
        created_by_user_id=user.id,
        ownership_status=(
            "pending" if require_ownership
            else "not_required_local" if is_local_origin
            else "not_required"
        ),
        ownership_verified_at=None,
        ownership_token_hash=(
            hash_opaque_token(raw_ownership_token) if raw_ownership_token else None
        ),
        ownership_token_created_at=now if raw_ownership_token else None,
        created_at=now,
    )
    session_token = None
    ttl = _env_session_ttl()
    exp_ts = None
    verification_token = None
    verification_ttl_hours = None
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
        if require_email:
            verification_token, verification_ttl_hours = _issue_email_verification(
                db, user, request
            )
        else:
            _sess_row, session_token, exp_ts = create_user_session(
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
            details={
                "role": ROLE_VIEWER,
                "site_id": site_id,
                "email_verification_required": require_email,
                "ownership_status": site.ownership_status,
                "terms_version": SIGNUP_TERMS_VERSION,
            },
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent"),
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "An account with this email or username already exists. "
                "Try signing in, or change the email/username."
            ),
        )
    except HTTPException:
        db.rollback()
        raise
    except Exception:
        # Exact error goes to server logs only; user gets a clear
        # reason instead of a bare 500 / "Could not create account."
        db.rollback()
        logger.exception("signup account creation failed")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Account could not be created because of a server/"
                "database error. Nothing was saved. Please wait a "
                "minute and try again."
            ),
        )

    if require_email:
        mail_result = _send_email_verification(
            email,
            public_origin or "",
            verification_token or "",
            int(verification_ttl_hours or 24),
        )
        delivered = bool(mail_result.get("delivered") or mail_result.get("captured"))
        return JSONResponse(
            status_code=status.HTTP_201_CREATED,
            content={
                "created": True,
                "authenticated": False,
                "verification_required": True,
                "email": user.email,
                "role": ROLE_VIEWER,
                "site_name": website_name,
                "ownership_status": site.ownership_status,
                "email_delivery": mail_result.get("transport"),
                "email_delivered": delivered,
                "message": (
                    (
                        "Check your email to verify your account. After "
                        "verification, complete DNS ownership verification "
                        "for your website in the dashboard."
                    )
                    if delivered
                    else (
                        "Account created, but the verification email "
                        "could not be sent (email delivery error). "
                        "Wait a minute, then use 'Resend email' below. "
                        "Do not create a second account."
                    )
                ),
            },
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
            "verification_required": False,
            "user_id": user.id,
            "email": user.email,
            "username": user.username,
            "full_name": user.full_name,
            "role": ROLE_VIEWER,
            "site_id": site_id,
            "site_name": website_name,
            "embed_snippet": (
                f'<script src="{origin.rstrip("/")}/sentinel.js?v=1.4.1" '
                f'data-site-id="{site_id}" data-task="general" '
                'data-require-consent="true" async></script>'
            ),
            **_ownership_instructions(site, raw_ownership_token),
            "expires_at": exp_ts,
        },
    )
    if session_token:
        _set_session_cookie(resp, request, session_token, ttl)
    return resp


@auth_router.post("/verify-email")
def verify_email(
    payload: VerifyEmailRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Consume a single-use email-verification token and sign the user in."""
    client_ip = extract_client_ip(request)
    verify_key = f"verify:{client_ip}"
    max_attempts = max(5, settings.AUTH_SIGNUP_MAX_ATTEMPTS * 2)
    if _signup_limiter.is_limited(verify_key, max_attempts):
        raise HTTPException(
            status_code=429, detail="Too many verification attempts. Please wait."
        )
    _signup_limiter.hit(verify_key, max_attempts)

    now = _utcnow()
    token_row = (
        db.query(EmailVerificationToken)
        .filter(EmailVerificationToken.token_hash == hash_opaque_token(payload.token.strip()))
        .first()
    )
    if token_row is None:
        raise HTTPException(status_code=400, detail="Invalid or expired verification link.")
    if token_row.used_at is not None:
        raise HTTPException(status_code=410, detail="This verification link has already been used.")
    if token_row.expires_at <= now:
        raise HTTPException(status_code=410, detail="This verification link has expired. Request a new one.")

    claimed = (
        db.query(EmailVerificationToken)
        .filter(
            EmailVerificationToken.id == token_row.id,
            EmailVerificationToken.used_at.is_(None),
            EmailVerificationToken.expires_at > now,
        )
        .update({EmailVerificationToken.used_at: now}, synchronize_session=False)
    )
    if claimed != 1:
        db.rollback()
        raise HTTPException(status_code=410, detail="This verification link has already been used or expired.")

    user = db.query(UserRecord).filter(UserRecord.id == token_row.user_id).first()
    if user is None or user.status != _PENDING_EMAIL_STATUS:
        db.rollback()
        raise HTTPException(status_code=400, detail="This account cannot be verified.")
    user.status = "active"
    user.email_verified_at = now
    user.last_login_at = now
    user.last_login_ip = client_ip[:64] if client_ip else None
    user.updated_at = now
    db.query(EmailVerificationToken).filter(
        EmailVerificationToken.user_id == user.id,
        EmailVerificationToken.used_at.is_(None),
    ).update({EmailVerificationToken.used_at: now}, synchronize_session=False)

    site = (
        db.query(SiteRecord)
        .filter(SiteRecord.created_by_user_id == user.id)
        .order_by(SiteRecord.created_at.asc())
        .first()
    )
    raw_ownership_token = None
    if site is not None and site.ownership_status == "pending":
        # Rotate so the value returned now is the only live ownership token.
        raw_ownership_token = generate_opaque_token()
        site.ownership_token_hash = hash_opaque_token(raw_ownership_token)
        site.ownership_token_created_at = now

    ttl = _env_session_ttl()
    _sess_row, session_token, exp_ts = create_user_session(
        db, user, request, ttl_seconds=ttl,
        mfa_verified=False, is_mfa_pending=False,
    )
    record_audit_log(
        db,
        actor=user.username or user.email,
        actor_user_id=user.id,
        auth_method="public_signup",
        action="user.signup.email_verified",
        target_type="user",
        target_id=user.id,
        target_user_id=user.id,
        details={"site_id": site.site_id if site else None},
        client_ip=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()

    origin = resolve_public_origin(
        request,
        public_base_url=settings.PUBLIC_BASE_URL,
        trust_proxy_headers=settings.TRUST_PROXY_HEADERS,
    ) or "https://your-sentineltrace-origin"
    content: Dict[str, Any] = {
        "verified": True,
        "authenticated": True,
        "user_id": user.id,
        "email": user.email,
        "role": ROLE_VIEWER,
        "expires_at": exp_ts,
    }
    if site is not None:
        content.update(
            {
                "site_id": site.site_id,
                "site_name": site.name,
                "embed_snippet": (
                    f'<script src="{origin.rstrip("/")}/sentinel.js?v=1.4.1" '
                    f'data-site-id="{site.site_id}" data-task="general" '
                    'data-require-consent="true" async></script>'
                ),
                **_ownership_instructions(site, raw_ownership_token),
            }
        )
    resp = JSONResponse(content=content)
    _set_session_cookie(resp, request, session_token, ttl)
    return resp


@auth_router.post("/resend-verification")
def resend_verification(
    payload: ResendVerificationRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Resend email verification with a uniform, non-enumerating response."""
    public_origin = _public_origin(request)
    client_ip = extract_client_ip(request)
    try:
        email = normalize_email(payload.email)
    except ValueError:
        raise HTTPException(status_code=422, detail="Please enter a valid email address.")
    if _signup_limiter.is_limited(
        f"resend-ip:{client_ip}", settings.AUTH_SIGNUP_MAX_ATTEMPTS
    ) or _signup_limiter.is_limited(
        f"resend-email:{email}", settings.AUTH_SIGNUP_MAX_ATTEMPTS
    ):
        raise HTTPException(
            status_code=429, detail="Too many verification requests. Please wait."
        )
    _signup_limiter.hit(f"resend-ip:{client_ip}", settings.AUTH_SIGNUP_MAX_ATTEMPTS)
    _signup_limiter.hit(f"resend-email:{email}", settings.AUTH_SIGNUP_MAX_ATTEMPTS)

    user = (
        db.query(UserRecord)
        .filter(
            func.lower(UserRecord.email) == email,
            UserRecord.status == _PENDING_EMAIL_STATUS,
        )
        .first()
    )
    if user is not None and email_delivery_configured():
        raw_token, ttl_hours = _issue_email_verification(db, user, request)
        record_audit_log(
            db,
            actor=user.username or user.email,
            actor_user_id=user.id,
            auth_method="public_signup",
            action="user.signup.verification_resent",
            target_type="user",
            target_id=user.id,
            target_user_id=user.id,
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent"),
        )
        db.commit()
        _send_email_verification(email, public_origin, raw_token, ttl_hours)
    return {
        "accepted": True,
        "message": "If that email has a pending SentinelTrace account, a verification link has been sent.",
    }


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
    db: Session = Depends(get_db),
):
    """Returns identity, role, permissions, MFA state, and site scope for the current caller."""
    user_row = (
        db.query(UserRecord).filter(UserRecord.id == principal.user_id).first()
        if principal.user_id
        else None
    )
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
        "email_verified": bool(user_row and user_row.email_verified_at),
        "terms_version": user_row.terms_version if user_row else None,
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

    if payload.username is not None and payload.username.strip() != (user.username or ""):
        cleaned_uname = payload.username.strip()
        if not _USERNAME_RE.match(cleaned_uname):
            raise HTTPException(
                status_code=422,
                detail="Username must be 3-64 characters using letters, numbers, '.', '_' or '-'.",
            )
        if cleaned_uname.lower() in _RESERVED_USERNAMES:
            raise HTTPException(status_code=422, detail="That username is reserved.")
        conflict = (
            db.query(UserRecord.id)
            .filter(
                func.lower(UserRecord.username) == cleaned_uname.lower(),
                UserRecord.id != user.id,
            )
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
