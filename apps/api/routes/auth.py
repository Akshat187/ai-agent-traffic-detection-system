"""
Admin Authentication and Security Audit Log Endpoints.
"""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from apps.api.auth import (
    ADMIN_COOKIE_NAME,
    AdminPrincipal,
    _env_login_max_attempts,
    _env_session_ttl,
    _login_failure_limiter,
    admin_auth_configured,
    authenticate_connection,
    create_session_token,
    extract_client_ip,
    is_cookie_secure,
    password_login_configured,
    record_audit_log,
    require_admin,
    revoke_session_token,
    verify_admin_credentials,
)
from packages.database.db import get_db
from packages.database.models import AdminAuditLog
from packages.database.schemas import AuditLogEntryResponse, AuditLogListResponse

auth_router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])
audit_router = APIRouter(prefix="/api/v1/audit-logs", tags=["Audit Logs"])


class AdminLoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)


@auth_router.post("/login")
def admin_login(
    payload: AdminLoginRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Authenticates an admin user and sets a signed HttpOnly session cookie."""
    client_ip = extract_client_ip(request)
    if not admin_auth_configured() or not password_login_configured():
        record_audit_log(
            db,
            actor=payload.username.strip() or "unknown",
            auth_method="login_form",
            action="admin.login.unconfigured",
            target_type="auth",
            details={"reason": "admin_password_not_configured"},
            client_ip=client_ip,
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin password authentication is not configured on this server.",
        )

    max_attempts = _env_login_max_attempts()
    if _login_failure_limiter.is_limited(client_ip, max_attempts):
        record_audit_log(
            db,
            actor=payload.username.strip() or "unknown",
            auth_method="login_form",
            action="admin.login.rate_limited",
            target_type="auth",
            details={"client_ip": client_ip},
            client_ip=client_ip,
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please wait a few minutes and try again.",
        )

    if not verify_admin_credentials(payload.username, payload.password):
        _login_failure_limiter.record_failure(client_ip)
        record_audit_log(
            db,
            actor=payload.username.strip() or "unknown",
            auth_method="login_form",
            action="admin.login.failed",
            target_type="auth",
            details={"reason": "invalid_credentials"},
            client_ip=client_ip,
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid administrator username or password.",
        )

    _login_failure_limiter.clear(client_ip)
    ttl = _env_session_ttl()
    token, exp_ts = create_session_token(payload.username.strip(), ttl_seconds=ttl)

    record_audit_log(
        db,
        actor=payload.username.strip(),
        auth_method="login_form",
        action="admin.login.success",
        target_type="auth",
        details={"ttl_seconds": ttl},
        client_ip=client_ip,
        commit=True,
    )

    resp = JSONResponse(
        content={
            "authenticated": True,
            "username": payload.username.strip(),
            "auth_method": "cookie",
            "expires_at": exp_ts,
        }
    )
    resp.set_cookie(
        key=ADMIN_COOKIE_NAME,
        value=token,
        max_age=ttl,
        httponly=True,
        samesite="lax",
        secure=is_cookie_secure(request),
        path="/",
    )
    return resp


@auth_router.post("/logout")
def admin_logout(request: Request, db: Session = Depends(get_db)):
    """Clears the admin session cookie, revokes the token nonce, and logs logout if authenticated."""
    principal = authenticate_connection(request)
    if principal:
        revoke_session_token(request.cookies.get(ADMIN_COOKIE_NAME))
        record_audit_log(
            db,
            actor=principal.username,
            auth_method=principal.auth_method,
            action="admin.logout",
            target_type="auth",
            client_ip=extract_client_ip(request),
            commit=True,
        )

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
def admin_me(admin: AdminPrincipal = Depends(require_admin)):
    """Returns identity metadata for the currently authenticated administrator."""
    return {
        "authenticated": True,
        "username": admin.username,
        "auth_method": admin.auth_method,
    }


@audit_router.get("", response_model=AuditLogListResponse)
def list_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    action: Optional[str] = Query(None),
    _admin: AdminPrincipal = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Returns paginated administrative audit log entries."""
    query = db.query(AdminAuditLog)
    if action:
        query = query.filter(AdminAuditLog.action == action.strip())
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
