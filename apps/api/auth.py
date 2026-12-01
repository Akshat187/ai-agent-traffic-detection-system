"""
Admin Authentication, Signed Session Cookies, Site API Key Hashing, and Audit Logging.

Security model:
- Fail-closed: admin authentication requires either ADMIN_PASSWORD / ADMIN_PASSWORD_HASH
  or ADMIN_API_KEY in environment configuration. No hardcoded fallback credentials exist.
- Programmatic callers authenticate via ``Authorization: Bearer <ADMIN_API_KEY>`` or
  ``X-Admin-Key: <ADMIN_API_KEY>``.
- Dashboard browser sessions authenticate via an HMAC-SHA256 signed ``HttpOnly``,
  ``SameSite=Lax`` cookie (``st_admin_session``) minted by ``POST /api/v1/auth/login``.
- Per-site API keys are stored hashed (SHA-256) with a short masked display prefix.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, Optional
from urllib.parse import quote

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from starlette.requests import HTTPConnection

from packages.database.db import SessionLocal
from packages.database.models import AdminAuditLog, SiteRecord

logger = logging.getLogger("websense.security")

ADMIN_COOKIE_NAME = "st_admin_session"
LEGACY_DEFAULT_SITE_KEYS = frozenset(
    {
        "ws_live_meridian_default_key_2026",
        "ws_live_chrome_ext_default_key",
    }
)

_SECRET_DETAIL_SUBSTRINGS = ("password", "api_key", "secret", "token", "cookie")
_ALLOWED_SECRET_META_KEYS = frozenset({"api_key_prefix", "token_type", "auth_method"})


@dataclass(frozen=True)
class AdminPrincipal:
    username: str
    auth_method: str  # "api_key" | "cookie"


class AdminLoginRedirectException(Exception):
    """Raised when an unauthenticated browser requests a protected HTML page."""

    def __init__(self, next_path: str = "/dashboard") -> None:
        self.next_path = next_path or "/dashboard"


class _FailureRateLimiter:
    """Tracks failed admin login attempts per IP over a sliding window."""

    def __init__(self, window_sec: float = 300.0) -> None:
        self.window_sec = window_sec
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def is_limited(self, key: str, max_attempts: int) -> bool:
        if max_attempts <= 0:
            return False
        now = time.monotonic()
        cutoff = now - self.window_sec
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            return len(q) >= max_attempts

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_sec
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            q.append(now)

    def clear(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)

    def reset_all(self) -> None:
        with self._lock:
            self._hits.clear()


_login_failure_limiter = _FailureRateLimiter(window_sec=300.0)
_revoked_cookie_nonces: Dict[str, int] = {}
_revoked_nonces_lock = threading.Lock()


# ─── Site API Key Helpers ────────────────────────────────────────────────────

def generate_site_api_key() -> str:
    """Generates a high-entropy per-site API key."""
    return f"ws_live_{secrets.token_urlsafe(24)}"


def hash_site_api_key(raw_key: str) -> str:
    """Returns deterministic SHA-256 hex digest of a site API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def mask_site_api_key(raw_key: Optional[str]) -> str:
    """Formats a non-reversible masked preview of a site API key."""
    if not raw_key:
        return "ws_live_••••••••••••"
    if len(raw_key) <= 14:
        return f"{raw_key[:4]}••••"
    return f"{raw_key[:10]}••••{raw_key[-4:]}"


def verify_site_key_against_record(bearer_token: str, site: SiteRecord) -> bool:
    """Constant-time verification of a bearer token against a SiteRecord."""
    if not bearer_token or not site:
        return False
    if site.api_key_hash:
        candidate_hash = hash_site_api_key(bearer_token)
        return hmac.compare_digest(candidate_hash, site.api_key_hash)
    if site.api_key:
        return hmac.compare_digest(bearer_token, site.api_key)
    return False


# ─── Password & Session Token Helpers ────────────────────────────────────────

def hash_admin_password(password: str, iterations: int = 200_000) -> str:
    """Creates a salted PBKDF2-SHA256 hash suitable for ADMIN_PASSWORD_HASH."""
    salt = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${dk.hex()}"


def verify_pbkdf2_password(password: str, encoded_hash: str) -> bool:
    """Verifies a plaintext password against a PBKDF2-SHA256 encoded string."""
    try:
        scheme, iter_str, salt_hex, digest_hex = encoded_hash.strip().split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        if iterations < 10_000:
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            iterations,
        )
        return hmac.compare_digest(dk.hex(), digest_hex)
    except Exception:
        return False


def _env_admin_username() -> str:
    return (os.getenv("ADMIN_USERNAME", "admin") or "admin").strip()


def _env_admin_password() -> str:
    return os.getenv("ADMIN_PASSWORD", "")


def _env_admin_password_hash() -> str:
    return os.getenv("ADMIN_PASSWORD_HASH", "").strip()


def _env_admin_api_key() -> str:
    return os.getenv("ADMIN_API_KEY", "").strip()


def _env_session_ttl() -> int:
    try:
        val = int(os.getenv("ADMIN_SESSION_TTL_SECONDS", "43200"))
        return max(300, val)
    except ValueError:
        return 43200


def _env_login_max_attempts() -> int:
    try:
        return int(os.getenv("ADMIN_LOGIN_MAX_ATTEMPTS", "10"))
    except ValueError:
        return 10


def password_login_configured() -> bool:
    """True when admin username + password (raw or PBKDF2 hash) are configured."""
    return bool(_env_admin_password_hash() or _env_admin_password())


def admin_auth_configured() -> bool:
    """True when at least one admin credential mechanism is configured."""
    return bool(_env_admin_api_key() or password_login_configured())


def _session_signing_secret() -> Optional[bytes]:
    """
    Returns HMAC signing key for admin session cookies, or None if auth is unconfigured.
    """
    if not admin_auth_configured():
        return None
    explicit = os.getenv("ADMIN_SESSION_SECRET", "").strip()
    if explicit:
        return explicit.encode("utf-8")
    material = "|".join(
        [
            "websense-admin-cookie-v1",
            _env_admin_api_key(),
            _env_admin_password_hash(),
            _env_admin_password(),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).digest()


def verify_admin_credentials(username: str, password: str) -> bool:
    """Constant-time verification of admin username and password."""
    if not password_login_configured() or not username or not password:
        return False
    expected_user = _env_admin_username()
    user_ok = hmac.compare_digest(username.strip(), expected_user)

    pw_hash = _env_admin_password_hash()
    if pw_hash:
        pw_ok = verify_pbkdf2_password(password, pw_hash)
    else:
        expected_pw = _env_admin_password()
        pw_ok = bool(expected_pw) and hmac.compare_digest(password, expected_pw)

    return user_ok and pw_ok


def create_session_token(username: str, ttl_seconds: Optional[int] = None) -> tuple[str, int]:
    """Creates a signed HMAC-SHA256 admin session cookie token and returns (token, exp_ts)."""
    secret = _session_signing_secret()
    if not secret:
        raise RuntimeError("Admin authentication is not configured.")
    ttl = ttl_seconds if ttl_seconds is not None else _env_session_ttl()
    now = int(time.time())
    exp = now + max(60, ttl)
    payload = {
        "sub": username,
        "iat": now,
        "exp": exp,
        "nonce": secrets.token_hex(8),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}", exp


def _is_nonce_revoked(nonce: Optional[str]) -> bool:
    if not nonce:
        return False
    now = int(time.time())
    with _revoked_nonces_lock:
        expired = [k for k, exp_ts in _revoked_cookie_nonces.items() if exp_ts <= now]
        for k in expired:
            _revoked_cookie_nonces.pop(k, None)
        return nonce in _revoked_cookie_nonces


def revoke_session_token(token: Optional[str]) -> None:
    """Revokes a valid admin session cookie token nonce immediately until expiration."""
    payload = verify_session_token(token)
    if not payload:
        return
    nonce = payload.get("nonce")
    exp_ts = int(payload.get("exp", 0))
    if not nonce:
        return
    now = int(time.time())
    with _revoked_nonces_lock:
        expired = [k for k, ts in _revoked_cookie_nonces.items() if ts <= now]
        for k in expired:
            _revoked_cookie_nonces.pop(k, None)
        _revoked_cookie_nonces[str(nonce)] = exp_ts


def verify_session_token(token: Optional[str]) -> Optional[Dict[str, Any]]:
    """Verifies cookie signature, expiration, revocation state, and server auth readiness."""
    if not token or "." not in token:
        return None
    secret = _session_signing_secret()
    if not secret:
        return None
    try:
        b64, sig = token.split(".", 1)
        expected_sig = hmac.new(secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        if int(payload.get("exp", 0)) <= int(time.time()):
            return None
        if not payload.get("sub"):
            return None
        if _is_nonce_revoked(payload.get("nonce")):
            return None
        return payload
    except Exception:
        return None


def _extract_unique_session_cookie(conn: HTTPConnection) -> Optional[str]:
    """
    Reads ADMIN_COOKIE_NAME while rejecting ambiguous duplicate cookie headers
    (protects against cookie-tossing / conflicting jar entries).
    """
    raw_headers = conn.headers.getlist("cookie") if hasattr(conn.headers, "getlist") else []
    if raw_headers:
        matched: list[str] = []
        for hdr in raw_headers:
            for part in hdr.split(";"):
                segment = part.strip()
                if not segment or "=" not in segment:
                    continue
                name, value = segment.split("=", 1)
                if name.strip() == ADMIN_COOKIE_NAME:
                    matched.append(value.strip().strip('"'))
        if len(set(matched)) > 1:
            return None
        if matched:
            return matched[0]
    return conn.cookies.get(ADMIN_COOKIE_NAME)


def is_cookie_secure(request: Request) -> bool:
    """Determines whether the Set-Cookie Secure attribute should be enabled."""
    if os.getenv("COOKIE_SECURE", "").lower() in ("true", "1"):
        return True
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if proto == "https":
        return True
    return str(request.url.scheme).lower() == "https"


def extract_client_ip(conn: HTTPConnection) -> str:
    """Extracts client IP respecting TRUST_PROXY_HEADERS configuration."""
    if os.getenv("TRUST_PROXY_HEADERS", "False").lower() in ("true", "1"):
        fwd = conn.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()
    return conn.client.host if conn.client else "unknown"


def authenticate_connection(conn: HTTPConnection) -> Optional[AdminPrincipal]:
    """
    Authenticates either an HTTP Request or a WebSocket connection.
    Checks API key headers first (Bearer / X-Admin-Key), then signed HttpOnly session cookie.
    """
    if not admin_auth_configured():
        return None

    # 1. Explicit header key (API clients / CI / scripts)
    x_admin_key = (conn.headers.get("x-admin-key") or "").strip()
    auth_header = (conn.headers.get("authorization") or "").strip()
    bearer_key = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    provided_key = x_admin_key or bearer_key

    if provided_key:
        expected_key = _env_admin_api_key()
        if expected_key and hmac.compare_digest(provided_key, expected_key):
            return AdminPrincipal(
                username=f"{_env_admin_username()}:api_key",
                auth_method="api_key",
            )
        # Explicit API key presented but invalid: do not fall back silently to cookie.
        return None

    # 2. Signed HttpOnly cookie (browser dashboard / WebSocket same-origin)
    cookie_token = _extract_unique_session_cookie(conn)
    payload = verify_session_token(cookie_token)
    if payload:
        return AdminPrincipal(username=str(payload["sub"]), auth_method="cookie")

    return None


def require_admin(request: Request) -> AdminPrincipal:
    """FastAPI dependency enforcing admin auth for management/read-sensitive APIs."""
    principal = authenticate_connection(request)
    if not principal:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return principal


def require_admin_page(request: Request) -> AdminPrincipal:
    """FastAPI dependency enforcing admin auth on browser HTML pages (redirects to /login)."""
    principal = authenticate_connection(request)
    if not principal:
        next_target = request.url.path or "/dashboard"
        if request.url.query:
            next_target = f"{next_target}?{request.url.query}"
        raise AdminLoginRedirectException(next_path=quote(next_target, safe="/?=&"))
    return principal


# ─── Audit Logging ───────────────────────────────────────────────────────────

def _sanitize_audit_details(details: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Strips secret-like fields so passwords/API keys are never written to audit logs."""
    if not details:
        return {}
    clean: Dict[str, Any] = {}
    for k, v in details.items():
        lk = str(k).lower()
        if k not in _ALLOWED_SECRET_META_KEYS and any(sub in lk for sub in _SECRET_DETAIL_SUBSTRINGS):
            clean[k] = "[REDACTED]"
        elif isinstance(v, dict):
            clean[k] = _sanitize_audit_details(v)
        else:
            clean[k] = v
    return clean


def record_audit_log(
    db: Optional[Session],
    *,
    actor: str,
    auth_method: str,
    action: str,
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    client_ip: Optional[str] = None,
    commit: bool = False,
) -> Optional[AdminAuditLog]:
    """Appends an immutable entry to admin_audit_logs (fails softly only if DB unavailable)."""
    owns_session = db is None
    session = db or SessionLocal()
    try:
        entry = AdminAuditLog(
            actor=(actor or "anonymous")[:128],
            auth_method=(auth_method or "unknown")[:32],
            action=action[:64],
            target_type=target_type[:64] if target_type else None,
            target_id=target_id[:128] if target_id else None,
            details=_sanitize_audit_details(details),
            client_ip=client_ip[:64] if client_ip else None,
        )
        session.add(entry)
        if commit or owns_session:
            session.commit()
            session.refresh(entry)
        return entry
    except Exception as exc:
        logger.warning("audit_log_write_failed action=%s err=%s", action, exc)
        if owns_session:
            session.rollback()
        return None
    finally:
        if owns_session:
            session.close()
