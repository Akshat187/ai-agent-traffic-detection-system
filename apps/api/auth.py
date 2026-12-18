"""
Multi-User Authentication, Argon2id Password Hashing, TOTP MFA, RBAC Authorization,
Multi-Device Sessions, Site API Key Hashing, and Security Audit Logging.

Security model:
- Fail-closed: authentication requires ADMIN_SESSION_SECRET or ADMIN_* environment secrets.
  No hardcoded fallback credentials exist.
- Programmatic callers may authenticate via ``Authorization: Bearer <ADMIN_API_KEY>`` or
  ``X-Admin-Key: <ADMIN_API_KEY>`` (mapped to a Super Admin service principal).
- Browser dashboard & API users authenticate via an HMAC-SHA256 signed ``HttpOnly``,
  ``SameSite=Lax`` cookie (``st_admin_session``) backed by revocable ``user_sessions``
  rows and cross-worker ``SharedNonceRevocationStore``.
- User passwords use Argon2id (transparently upgrading legacy PBKDF2-SHA256 hashes on login).
- Per-site SDK API keys are stored hashed (SHA-256) with a short masked display prefix.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, FrozenSet, List, Optional, Tuple
from urllib.parse import quote

import pyotp
from argon2 import PasswordHasher, Type as Argon2Type
from argon2.exceptions import InvalidHashError, VerifyMismatchError, VerificationError
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import or_, false as sql_false
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload
from starlette.requests import HTTPConnection

import packages.database.db as db_module
from apps.api.distributed import SharedSlidingWindowLimiter, shared_nonce_store
from packages.database.models import (
    AdminAuditLog,
    RolePermissionRecord,
    RoleRecord,
    SiteRecord,
    UserRecord,
    UserSession,
)
from packages.database.rbac_seed import (
    ALL_PERMISSION_IDS,
    ROLE_IDS,
    ROLE_SUPER_ADMIN,
    ensure_default_rbac_seeded,
)

logger = logging.getLogger("websense.security")

ADMIN_COOKIE_NAME = "st_admin_session"
LEGACY_DEFAULT_SITE_KEYS = frozenset(
    {
        "ws_live_meridian_default_key_2026",
        "ws_live_chrome_ext_default_key",
    }
)

_SECRET_DETAIL_SUBSTRINGS = (
    "password",
    "api_key",
    "secret",
    "token",
    "cookie",
    "recovery_code",
)
_ALLOWED_SECRET_META_KEYS = frozenset({"api_key_prefix", "token_type", "auth_method"})
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

_ARGON2_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Argon2Type.ID,
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


@dataclass(frozen=True)
class AdminPrincipal:
    username: str
    auth_method: str  # "api_key" | "cookie"
    user_id: Optional[str] = None
    email: Optional[str] = None
    full_name: str = ""
    role: str = ROLE_SUPER_ADMIN
    hierarchy_rank: int = 100
    permissions: FrozenSet[str] = ALL_PERMISSION_IDS
    all_sites_access: bool = True
    allowed_site_ids: FrozenSet[str] = frozenset()
    can_invite_users: bool = True
    session_id: Optional[str] = None
    mfa_enabled: bool = False
    mfa_required: bool = False
    mfa_verified: bool = False
    is_mfa_pending: bool = False
    mfa_setup_required: bool = False
    is_system_owner: bool = False

    @property
    def is_super_admin(self) -> bool:
        return self.role == ROLE_SUPER_ADMIN

    def has_permission(self, permission_id: str) -> bool:
        if self.is_super_admin:
            return True
        if permission_id == "users.invite":
            return ("users.invite" in self.permissions) and self.can_invite_users
        if permission_id == "users.read":
            return ("users.read" in self.permissions) or (
                self.role == "admin" and self.can_invite_users
            )
        return permission_id in self.permissions

    def can_access_site(self, site_id: Optional[str]) -> bool:
        if self.all_sites_access or self.is_super_admin:
            return True
        if not site_id or site_id == "ALL":
            return False
        return site_id in self.allowed_site_ids


class AdminLoginRedirectException(Exception):
    """Raised when an unauthenticated browser requests a protected HTML page."""

    def __init__(
        self, next_path: str = "/dashboard", *, mfa_pending: bool = False
    ) -> None:
        self.next_path = next_path or "/dashboard"
        self.mfa_pending = mfa_pending


_login_failure_limiter = SharedSlidingWindowLimiter(
    namespace="admin_login_fail",
    window_sec=300.0,
    mirror_to_db=True,
)
_login_account_limiter = SharedSlidingWindowLimiter(
    namespace="auth_account_fail",
    window_sec=300.0,
    mirror_to_db=True,
)
_password_reset_limiter = SharedSlidingWindowLimiter(
    namespace="auth_pwd_reset",
    window_sec=900.0,
    mirror_to_db=True,
)
_invite_limiter = SharedSlidingWindowLimiter(
    namespace="auth_invite",
    window_sec=3600.0,
    mirror_to_db=True,
)
# Namespace bumped to v2: v1 counted CAPTCHA failures and used the
# shared private proxy IP as a bucket, so its recorded hits would
# keep blocking real users for up to an hour after the fix deploys.
_signup_limiter = SharedSlidingWindowLimiter(
    namespace="auth_signup_v2",
    window_sec=3600.0,
    mirror_to_db=True,
)
_mfa_verify_limiter = SharedSlidingWindowLimiter(
    namespace="auth_mfa_verify",
    window_sec=300.0,
    mirror_to_db=True,
)


# ─── Site API Key Helpers ────────────────────────────────────────────────────


def generate_site_api_key() -> str:
    """Generates a high-entropy per-site API key."""
    return f"st_live_{secrets.token_urlsafe(24)}"


def hash_site_api_key(raw_key: str) -> str:
    """Returns deterministic SHA-256 hex digest of a site API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def mask_site_api_key(raw_key: Optional[str]) -> str:
    """Formats a non-reversible masked preview of a site API key."""
    if not raw_key:
        return "st_live_••••••••••••"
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


# ─── Password, Email, Token & MFA Helpers ────────────────────────────────────


def normalize_email(raw_email: str) -> str:
    cleaned = (raw_email or "").strip().lower()
    if not cleaned or len(cleaned) > 255 or not _EMAIL_RE.match(cleaned):
        raise ValueError("A valid email address is required.")
    return cleaned


def validate_password_strength(password: str) -> None:
    if not password or len(password) < 10:
        raise ValueError("Password must be at least 10 characters long.")
    if len(password) > 256:
        raise ValueError("Password must be 256 characters or fewer.")
    if not password.strip():
        raise ValueError("Password cannot be blank.")
    has_letter = any(ch.isalpha() for ch in password)
    has_non_letter = any(not ch.isalpha() for ch in password)
    if not (has_letter and has_non_letter):
        raise ValueError(
            "Password must combine letters with at least one number or symbol."
        )


def hash_password(password: str) -> str:
    """Hashes a password using Argon2id."""
    return _ARGON2_HASHER.hash(password)


def verify_password(password: str, stored_hash: Optional[str]) -> Tuple[bool, bool]:
    """
    Verifies a password against an Argon2id or legacy PBKDF2-SHA256 hash.
    Returns ``(is_valid, needs_rehash)``.
    """
    if not password or not stored_hash:
        return False, False
    encoded = stored_hash.strip()
    if encoded.startswith("$argon2"):
        try:
            _ARGON2_HASHER.verify(encoded, password)
            return True, _ARGON2_HASHER.check_needs_rehash(encoded)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False, False
        except Exception:
            return False, False
    if encoded.startswith("pbkdf2_sha256$"):
        ok = verify_pbkdf2_password(password, encoded)
        return ok, ok
    return False, False


def hash_admin_password(password: str, iterations: int = 200_000) -> str:
    """Creates a salted PBKDF2-SHA256 hash suitable for ADMIN_PASSWORD_HASH."""
    salt = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations
    )
    return f"pbkdf2_sha256${iterations}${salt}${dk.hex()}"


def verify_pbkdf2_password(password: str, encoded_hash: str) -> bool:
    """Verifies a plaintext password against a PBKDF2-SHA256 encoded string."""
    try:
        scheme, iter_str, salt_hex, digest_hex = encoded_hash.strip().split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        if iterations < 10_000 or iterations > 2_000_000:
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


def generate_opaque_token() -> str:
    return secrets.token_urlsafe(32)


def hash_opaque_token(raw_token: str) -> str:
    return hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()


def parse_device_label(user_agent: Optional[str]) -> str:
    ua = (user_agent or "").strip()
    if not ua:
        return "API / Unknown Client"
    lu = ua.lower()
    if "edg/" in lu:
        browser = "Edge"
    elif "chrome/" in lu and "chromium" not in lu:
        browser = "Chrome"
    elif "firefox/" in lu:
        browser = "Firefox"
    elif "safari/" in lu and "chrome/" not in lu:
        browser = "Safari"
    elif "httpx" in lu or "python" in lu or "curl" in lu:
        browser = "API Client"
    else:
        browser = "Browser"

    if "windows" in lu:
        os_name = "Windows"
    elif "mac os" in lu or "macintosh" in lu:
        os_name = "macOS"
    elif "android" in lu:
        os_name = "Android"
    elif "iphone" in lu or "ipad" in lu:
        os_name = "iOS"
    elif "linux" in lu:
        os_name = "Linux"
    else:
        os_name = "Unknown OS"
    return f"{browser} on {os_name}"


# ─── Environment Helpers ─────────────────────────────────────────────────────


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


_TRUSTED_ENV_VARS = (
    "APP_ENV",
    "ENVIRONMENT",
    "RAILWAY_ENVIRONMENT",
    "RAILWAY_ENVIRONMENT_NAME",
)
_PRODUCTION_ENV_VALUES = frozenset({"production", "prod"})


def _is_production_environment() -> bool:
    """
    Inspects all trusted runtime environment indicators independently.
    If any indicator identifies production, production security rules apply
    and conflicting development/non-production variables cannot override them.
    """
    for env_var in _TRUSTED_ENV_VARS:
        val = (os.getenv(env_var) or "").strip().lower()
        if val in _PRODUCTION_ENV_VALUES:
            return True
    return False


def _strict_super_admin_mfa() -> bool:
    if _is_production_environment():
        return True
    return os.getenv("ENFORCE_SUPER_ADMIN_MFA", "false").strip().lower() in (
        "true",
        "1",
        "yes",
        "on",
    )


def _env_password_configured() -> bool:
    return bool(_env_admin_password_hash() or _env_admin_password())


def _session_signing_secret() -> Optional[bytes]:
    """
    Returns HMAC signing key for session cookies, or None if auth is completely unconfigured.
    """
    explicit = (os.getenv("ADMIN_SESSION_SECRET", "").strip()
                or os.getenv("JWT_SECRET", "").strip())
    if explicit:
        return explicit.encode("utf-8")
    api_key = _env_admin_api_key()
    pw_hash = _env_admin_password_hash()
    pw_raw = _env_admin_password()
    if not (api_key or pw_hash or pw_raw):
        return None
    material = "|".join(["websense-admin-cookie-v1", api_key, pw_hash, pw_raw])
    return hashlib.sha256(material.encode("utf-8")).digest()


def _has_active_db_password_users() -> bool:
    db = db_module.SessionLocal()
    try:
        q = db.query(UserRecord.id).filter(UserRecord.status == "active")
        if not _env_password_configured():
            q = q.filter(
                or_(
                    UserRecord.is_env_bootstrapped.is_(False),
                    UserRecord.password_changed_at.isnot(None),
                )
            )
        return q.first() is not None
    except Exception:
        return False
    finally:
        db.close()


def session_signing_configured() -> bool:
    """True when session cookies can be signed (fail-closed otherwise)."""
    return _session_signing_secret() is not None


def password_login_configured() -> bool:
    """True when either env admin password OR active DB user accounts (with signing secret) exist."""
    if _env_password_configured():
        return True
    if not (os.getenv("ADMIN_SESSION_SECRET", "").strip()
            or os.getenv("JWT_SECRET", "").strip()):
        return False
    return _has_active_db_password_users()


def admin_auth_configured() -> bool:
    """True when at least one credential mechanism and signing secret are configured."""
    if _session_signing_secret() is None:
        return False
    return bool(_env_admin_api_key() or password_login_configured())


# ─── MFA Encryption, Verification & Recovery Codes ───────────────────────────


def _mfa_fernet() -> Fernet:
    explicit = os.getenv("MFA_ENCRYPTION_KEY", "").strip()
    if explicit:
        try:
            return Fernet(explicit.encode("utf-8"))
        except Exception:
            ikm = explicit.encode("utf-8")
    else:
        secret = _session_signing_secret()
        if not secret:
            raise RuntimeError("Session/MFA encryption key material is not configured.")
        ikm = secret
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"sentineltrace-mfa-salt-v1",
        info=b"sentineltrace-totp-secret-encryption",
    )
    derived = base64.urlsafe_b64encode(hkdf.derive(ikm))
    return Fernet(derived)


def encrypt_mfa_secret(secret: str) -> str:
    return _mfa_fernet().encrypt(secret.encode("utf-8")).decode("ascii")


def decrypt_mfa_secret(encrypted: str) -> str:
    try:
        return _mfa_fernet().decrypt(encrypted.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Unable to decrypt MFA secret.") from exc


def generate_mfa_secret() -> str:
    return pyotp.random_base32()


def build_totp_uri(
    secret: str, account_name: str, issuer: str = "SentinelTrace"
) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=account_name, issuer_name=issuer)


def verify_raw_totp_secret(secret: str, code: str) -> Optional[int]:
    cleaned = re.sub(r"[\s\-]", "", code or "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return None
    totp = pyotp.TOTP(secret)
    now_dt = datetime.now(timezone.utc)
    for offset in (-1, 0, 1):
        check_dt = now_dt + timedelta(seconds=offset * 30)
        if hmac.compare_digest(totp.at(check_dt), cleaned):
            return int(check_dt.timestamp() // 30)
    return None


def verify_totp_code(user: UserRecord, code: str) -> Tuple[bool, Optional[int]]:
    if not user.mfa_secret_encrypted:
        return False, None
    try:
        secret = decrypt_mfa_secret(user.mfa_secret_encrypted)
    except ValueError:
        return False, None
    step = verify_raw_totp_secret(secret, code)
    if step is None:
        return False, None
    if user.mfa_last_used_step is not None and step <= int(user.mfa_last_used_step):
        return False, None
    return True, step


def generate_recovery_codes(count: int = 8) -> Tuple[List[str], List[str]]:
    plain: List[str] = []
    hashed: List[str] = []
    for _ in range(count):
        raw = f"{secrets.token_hex(3).upper()}-{secrets.token_hex(3).upper()}"
        plain.append(raw)
        hashed.append(hash_password(raw))
    return plain, hashed


def consume_recovery_code(user: UserRecord, code: str) -> bool:
    normalized = (code or "").strip().upper()
    if not normalized or not isinstance(user.mfa_recovery_codes_hash, list):
        return False
    remaining = list(user.mfa_recovery_codes_hash)
    for idx, h in enumerate(remaining):
        ok, _ = verify_password(normalized, str(h))
        if ok:
            remaining.pop(idx)
            user.mfa_recovery_codes_hash = remaining
            return True
    return False


# ─── Legacy Env Credentials & User Bootstrap ─────────────────────────────────


def verify_admin_credentials(username: str, password: str) -> bool:
    """Constant-time verification against environment admin credentials."""
    if not _env_password_configured() or not username or not password:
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


def ensure_env_super_admin(db: Session) -> Optional[UserRecord]:
    """
    Idempotently creates the initial Super Admin record from environment configuration
    when no Super Admin exists yet. Never inserts hardcoded default passwords.
    """
    ensure_default_rbac_seeded(db)
    if not _env_password_configured():
        return None

    env_user = _env_admin_username()
    existing = (
        db.query(UserRecord)
        .filter(
            or_(
                UserRecord.username == env_user,
                UserRecord.is_env_bootstrapped.is_(True),
            )
        )
        .first()
    )
    if existing is not None:
        return existing

    any_super = (
        db.query(UserRecord)
        .filter(UserRecord.role_id == ROLE_IDS[ROLE_SUPER_ADMIN])
        .first()
    )
    if any_super is not None:
        return any_super

    env_email = os.getenv("ADMIN_EMAIL", "").strip().lower()
    if not env_email or not _EMAIL_RE.match(env_email):
        env_email = (
            env_user.lower()
            if _EMAIL_RE.match(env_user)
            else f"{env_user.lower()}@sentineltrace.local"
        )

    pw_hash = _env_admin_password_hash()
    stored_hash = pw_hash if pw_hash else hash_password(_env_admin_password())

    now = _utcnow()
    user = UserRecord(
        id=f"usr_{uuid.uuid4().hex[:16]}",
        email=env_email,
        username=env_user,
        full_name="Platform Super Admin",
        password_hash=stored_hash,
        role_id=ROLE_IDS[ROLE_SUPER_ADMIN],
        status="active",
        all_sites_access=True,
        can_invite_users=True,
        is_system_owner=True,
        is_env_bootstrapped=True,
        mfa_enabled=False,
        mfa_required=True,
        token_version=1,
        created_at=now,
        updated_at=now,
    )
    try:
        with db.begin_nested():
            db.add(user)
            db.flush()
        return user
    except IntegrityError:
        return (
            db.query(UserRecord)
            .filter(or_(UserRecord.username == env_user, UserRecord.email == env_email))
            .first()
        )


def authenticate_user_credentials(
    db: Session,
    identifier: str,
    password: str,
) -> Tuple[Optional[UserRecord], str]:
    """
    Authenticates a user by email or username against DB password hash (or env bootstrap
    credentials prior to in-app password rotation). Transparently upgrades PBKDF2 hashes
    to Argon2id on successful login. Returns ``(user_or_none, reason_code)``.
    """
    if _session_signing_secret() is None or not password_login_configured():
        return None, "unconfigured"

    ident = (identifier or "").strip()
    if not ident or not password:
        return None, "missing_credentials"

    ensure_default_rbac_seeded(db)
    ident_lower = ident.lower()
    user = (
        db.query(UserRecord)
        .options(joinedload(UserRecord.role), joinedload(UserRecord.site_access))
        .filter(or_(UserRecord.email == ident_lower, UserRecord.username == ident))
        .first()
    )

    if (
        user is None
        and _env_password_configured()
        and hmac.compare_digest(ident, _env_admin_username())
    ):
        user = ensure_env_super_admin(db)
        if user is not None:
            db.commit()
            user = (
                db.query(UserRecord)
                .options(
                    joinedload(UserRecord.role), joinedload(UserRecord.site_access)
                )
                .filter(UserRecord.id == user.id)
                .first()
            )

    if user is None:
        return None, "invalid_credentials"

    if user.status != "active":
        return None, f"account_{user.status}"

    # Preserve env-configured credentials during migration until user rotates password in-app
    if (
        user.is_env_bootstrapped
        and user.password_changed_at is None
        and _env_password_configured()
        and hmac.compare_digest(user.username or "", _env_admin_username())
    ):
        env_ok = verify_admin_credentials(ident, password)
        if not env_ok:
            return None, "invalid_credentials"
        if (
            not user.password_hash.startswith("$argon2")
            or not verify_password(password, user.password_hash)[0]
        ):
            user.password_hash = hash_password(password)
            user.updated_at = _utcnow()
        return user, "ok"

    valid, needs_rehash = verify_password(password, user.password_hash)
    if not valid:
        return None, "invalid_credentials"

    if needs_rehash:
        user.password_hash = hash_password(password)
        user.updated_at = _utcnow()

    return user, "ok"


# ─── Session Tokens, Cookies & Revocation ────────────────────────────────────


def create_session_token(
    username: str,
    ttl_seconds: Optional[int] = None,
    *,
    user_id: Optional[str] = None,
    session_id: Optional[str] = None,
    token_version: int = 1,
    nonce: Optional[str] = None,
    mfa_verified: bool = False,
    is_mfa_pending: bool = False,
) -> tuple[str, int]:
    """Creates a signed HMAC-SHA256 session cookie token and returns ``(token, exp_ts)``."""
    secret = _session_signing_secret()
    if not secret:
        raise RuntimeError("Authentication signing secret is not configured.")
    ttl = ttl_seconds if ttl_seconds is not None else _env_session_ttl()
    now = int(time.time())
    exp = now + max(60, ttl)
    payload: Dict[str, Any] = {
        "sub": username,
        "iat": now,
        "exp": exp,
        "nonce": nonce or secrets.token_hex(8),
        "ver": int(token_version),
    }
    if user_id:
        payload["uid"] = user_id
    if session_id:
        payload["sid"] = session_id
    if mfa_verified:
        payload["mfa"] = 1
    if is_mfa_pending:
        payload["mfa_pending"] = 1

    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}", exp


def create_user_session(
    db: Session,
    user: UserRecord,
    request: Request,
    *,
    ttl_seconds: Optional[int] = None,
    mfa_verified: bool = False,
    is_mfa_pending: bool = False,
) -> Tuple[UserSession, str, int]:
    """Persists a multi-device UserSession row and mints its signed session cookie."""
    ttl = ttl_seconds if ttl_seconds is not None else _env_session_ttl()
    now_dt = _utcnow()
    expires_dt = now_dt + timedelta(seconds=max(60, ttl))
    session_id = f"ses_{secrets.token_hex(12)}"
    nonce = secrets.token_hex(10)
    ua = (request.headers.get("user-agent") or "")[:512]
    ip = extract_client_ip(request)[:64]

    row = UserSession(
        session_id=session_id,
        user_id=user.id,
        token_nonce=nonce,
        token_version=int(user.token_version or 1),
        mfa_verified=bool(mfa_verified),
        is_mfa_pending=bool(is_mfa_pending),
        device_label=parse_device_label(ua),
        user_agent=ua or None,
        ip_address=ip or None,
        created_at=now_dt,
        last_seen_at=now_dt,
        expires_at=expires_dt,
    )
    db.add(row)
    db.flush()

    subject = user.username or user.email
    token, exp_ts = create_session_token(
        subject,
        ttl_seconds=ttl,
        user_id=user.id,
        session_id=session_id,
        token_version=int(user.token_version or 1),
        nonce=nonce,
        mfa_verified=mfa_verified,
        is_mfa_pending=is_mfa_pending,
    )
    return row, token, exp_ts


def _is_nonce_revoked(nonce: Optional[str]) -> bool:
    return shared_nonce_store.is_revoked(nonce)


def revoke_session_token(
    token: Optional[str], db: Optional[Session] = None, *, reason: str = "logout"
) -> None:
    """Revokes a valid session cookie token nonce and associated UserSession row across workers."""
    payload = verify_session_token(token)
    if not payload:
        return
    nonce = payload.get("nonce")
    exp_ts = int(payload.get("exp", 0))
    if nonce:
        shared_nonce_store.revoke(str(nonce), exp_ts)

    sid = payload.get("sid")
    if sid:
        owns = db is None
        sess_db = db or db_module.SessionLocal()
        try:
            row = (
                sess_db.query(UserSession)
                .filter(UserSession.session_id == str(sid))
                .first()
            )
            if row and row.revoked_at is None:
                row.revoked_at = _utcnow()
                row.revoked_reason = reason[:64]
                if owns:
                    sess_db.commit()
        except Exception:
            if owns:
                sess_db.rollback()
        finally:
            if owns:
                sess_db.close()


def revoke_user_session(
    db: Session, session_row: UserSession, *, reason: str = "revoked"
) -> None:
    if session_row.revoked_at is None:
        session_row.revoked_at = _utcnow()
        session_row.revoked_reason = reason[:64]
    exp_ts = (
        int(session_row.expires_at.replace(tzinfo=timezone.utc).timestamp())
        if session_row.expires_at
        else int(time.time()) + 3600
    )
    shared_nonce_store.revoke(session_row.token_nonce, exp_ts)


def revoke_all_user_sessions(
    db: Session,
    user: UserRecord,
    *,
    reason: str = "security_revocation",
    except_session_id: Optional[str] = None,
) -> int:
    user.token_version = int(user.token_version or 1) + 1
    user.updated_at = _utcnow()
    rows = (
        db.query(UserSession)
        .filter(
            UserSession.user_id == user.id,
            UserSession.revoked_at.is_(None),
        )
        .all()
    )
    count = 0
    for r in rows:
        if except_session_id and r.session_id == except_session_id:
            r.token_version = user.token_version
            continue
        revoke_user_session(db, r, reason=reason)
        count += 1
    return count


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
        payload = json.loads(
            base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        )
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
    raw_headers = (
        conn.headers.getlist("cookie") if hasattr(conn.headers, "getlist") else []
    )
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
            # Right-most entry is what the nearest trusted proxy saw;
            # left-most is client-supplied and spoofable.
            return fwd.split(",")[-1].strip()
    return conn.client.host if conn.client else "unknown"


# ─── Principal Resolution & RBAC Dependencies ────────────────────────────────


def _role_permissions_for(db: Session, role_id: str) -> FrozenSet[str]:
    rows = (
        db.query(RolePermissionRecord.permission_id)
        .filter(
            RolePermissionRecord.role_id == role_id,
            RolePermissionRecord.granted.is_(True),
        )
        .all()
    )
    return frozenset(str(r[0]) for r in rows)


def build_principal_from_user(
    db: Session,
    user: UserRecord,
    *,
    auth_method: str = "cookie",
    session_id: Optional[str] = None,
    mfa_verified: bool = False,
    is_mfa_pending: bool = False,
) -> AdminPrincipal:
    role = (
        user.role or db.query(RoleRecord).filter(RoleRecord.id == user.role_id).first()
    )
    role_name = role.name if role else "viewer"
    rank = int(role.hierarchy_rank) if role else 25
    is_super = role_name == ROLE_SUPER_ADMIN

    perms = ALL_PERMISSION_IDS if is_super else _role_permissions_for(db, user.role_id)
    site_ids = frozenset(sa.site_id for sa in (user.site_access or []))
    all_sites = True if is_super else bool(user.all_sites_access)
    mfa_req = True if is_super else bool(user.mfa_required)
    setup_needed = bool(mfa_req and not user.mfa_enabled)

    return AdminPrincipal(
        username=user.username or user.email,
        auth_method=auth_method,
        user_id=user.id,
        email=user.email,
        full_name=user.full_name or "",
        role=role_name,
        hierarchy_rank=rank,
        permissions=perms,
        all_sites_access=all_sites,
        allowed_site_ids=site_ids,
        can_invite_users=True if is_super else bool(user.can_invite_users),
        session_id=session_id,
        mfa_enabled=bool(user.mfa_enabled),
        mfa_required=mfa_req,
        mfa_verified=bool(mfa_verified),
        is_mfa_pending=bool(is_mfa_pending),
        mfa_setup_required=setup_needed,
        is_system_owner=bool(user.is_system_owner),
    )


def authenticate_connection(
    conn: HTTPConnection,
    db: Optional[Session] = None,
    *,
    allow_mfa_pending: bool = False,
) -> Optional[AdminPrincipal]:
    """
    Authenticates either an HTTP Request or a WebSocket connection.
    Checks API key headers first (Bearer / X-Admin-Key), then signed HttpOnly session cookie
    backed by ``user_sessions`` + ``users``.
    """
    if not admin_auth_configured():
        return None

    # 1. Explicit header key (programmatic API clients / CI / extension)
    x_admin_key = (conn.headers.get("x-admin-key") or "").strip()
    auth_header = (conn.headers.get("authorization") or "").strip()
    bearer_key = (
        auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    )
    provided_key = x_admin_key or bearer_key

    if provided_key:
        expected_key = _env_admin_api_key()
        if expected_key and hmac.compare_digest(provided_key, expected_key):
            return AdminPrincipal(
                username=f"{_env_admin_username()}:api_key",
                auth_method="api_key",
                role=ROLE_SUPER_ADMIN,
                hierarchy_rank=100,
                permissions=ALL_PERMISSION_IDS,
                all_sites_access=True,
                can_invite_users=True,
                mfa_verified=True,
            )
        return None

    # 2. Signed HttpOnly cookie backed by UserSession + UserRecord
    cookie_token = _extract_unique_session_cookie(conn)
    payload = verify_session_token(cookie_token)
    if not payload:
        return None

    sid = payload.get("sid")
    uid = payload.get("uid")
    if not sid or not uid:
        # Reject tokens without server-side session binding when RBAC is active
        return None

    owns = db is None
    sess_db = db or db_module.SessionLocal()
    try:
        sess_row = (
            sess_db.query(UserSession)
            .filter(UserSession.session_id == str(sid))
            .first()
        )
        now = _utcnow()
        if (
            sess_row is None
            or sess_row.user_id != str(uid)
            or sess_row.revoked_at is not None
            or (sess_row.expires_at and sess_row.expires_at <= now)
        ):
            return None

        user = (
            sess_db.query(UserRecord)
            .options(joinedload(UserRecord.role), joinedload(UserRecord.site_access))
            .filter(UserRecord.id == str(uid))
            .first()
        )
        if user is None or user.status != "active":
            return None

        token_ver = int(payload.get("ver", 1))
        if (
            int(user.token_version or 1) != token_ver
            or int(sess_row.token_version or 1) != token_ver
        ):
            return None

        if sess_row.is_mfa_pending and not allow_mfa_pending:
            return None

        # Best-effort throttled last_seen_at update
        if (
            sess_row.last_seen_at is None
            or (now - sess_row.last_seen_at).total_seconds() >= 60
        ):
            try:
                sess_row.last_seen_at = now
                sess_db.commit()
            except Exception:
                sess_db.rollback()

        return build_principal_from_user(
            sess_db,
            user,
            auth_method="cookie",
            session_id=sess_row.session_id,
            mfa_verified=bool(sess_row.mfa_verified),
            is_mfa_pending=bool(sess_row.is_mfa_pending),
        )
    finally:
        if owns:
            sess_db.close()


def _record_auth_failure_metric(reason: str) -> None:
    try:
        from apps.api.observability import metrics_registry

        metrics_registry.record_auth_failure(reason)
    except Exception:
        pass


def require_admin(request: Request) -> AdminPrincipal:
    """FastAPI dependency enforcing authenticated user/admin access."""
    principal = authenticate_connection(request, allow_mfa_pending=True)
    if not principal:
        _record_auth_failure_metric("admin_unauthenticated")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if principal.is_mfa_pending:
        _record_auth_failure_metric("mfa_verification_required")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Multi-factor authentication verification required.",
        )
    if (
        principal.mfa_setup_required
        and _strict_super_admin_mfa()
        and principal.auth_method == "cookie"
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Super Admin accounts must complete MFA enrollment before accessing platform endpoints.",
        )
    return principal


def require_mfa_session_or_full(request: Request) -> AdminPrincipal:
    """Allows either a fully authenticated user or an mfa_pending session (for /auth/mfa/verify, /me, /logout)."""
    principal = authenticate_connection(request, allow_mfa_pending=True)
    if not principal:
        _record_auth_failure_metric("mfa_session_unauthenticated")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return principal


def require_permission(permission_id: str):
    """FastAPI dependency factory enforcing both authentication and an RBAC permission."""

    def _dep(principal: AdminPrincipal = Depends(require_admin)) -> AdminPrincipal:
        if not principal.has_permission(permission_id):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission: {permission_id}",
            )
        return principal

    return _dep


def require_any_permission(*permission_ids: str):
    """FastAPI dependency factory enforcing at least one of the given RBAC permissions."""

    def _dep(principal: AdminPrincipal = Depends(require_admin)) -> AdminPrincipal:
        if not any(principal.has_permission(pid) for pid in permission_ids):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this action.",
            )
        return principal

    return _dep


def assert_site_access(principal: AdminPrincipal, site_id: Optional[str]) -> None:
    """Raises 403 Forbidden if a site-scoped principal cannot access ``site_id``."""
    if principal.all_sites_access or principal.is_super_admin:
        return
    if not site_id or site_id == "ALL":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-site global scope requires all-sites access.",
        )
    if not principal.can_access_site(site_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied for the requested website.",
        )


def filter_site_scope(
    query: Any,
    site_col: Any,
    principal: AdminPrincipal,
    requested_site_id: Optional[str] = None,
) -> Any:
    """
    Applies tenant/website isolation to a SQLAlchemy query.
    Rejects explicit unauthorized ``requested_site_id`` with 403; when ``ALL`` or omitted
    is passed by a site-scoped user, narrows results strictly to ``principal.allowed_site_ids``.
    """
    clean_site = (requested_site_id or "").strip()
    if clean_site and clean_site != "ALL":
        assert_site_access(principal, clean_site)
        return query.filter(site_col == clean_site)

    if principal.all_sites_access or principal.is_super_admin:
        return query
    if not principal.allowed_site_ids:
        return query.filter(sql_false())
    return query.filter(site_col.in_(tuple(principal.allowed_site_ids)))


def require_admin_page(request: Request) -> AdminPrincipal:
    """FastAPI dependency enforcing auth on browser HTML pages (redirects to /login)."""
    principal = authenticate_connection(request, allow_mfa_pending=True)
    if not principal:
        next_target = request.url.path or "/dashboard"
        if request.url.query:
            next_target = f"{next_target}?{request.url.query}"
        raise AdminLoginRedirectException(next_path=quote(next_target, safe="/?=&"))
    if principal.is_mfa_pending:
        next_target = request.url.path or "/dashboard"
        raise AdminLoginRedirectException(
            next_path=quote(next_target, safe="/?=&"), mfa_pending=True
        )
    return principal


# ─── Audit Logging ───────────────────────────────────────────────────────────


def _sanitize_audit_details(details: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Strips secret-like fields so passwords/API keys/tokens are never written to audit logs."""
    if not details:
        return {}
    clean: Dict[str, Any] = {}
    for k, v in details.items():
        lk = str(k).lower()
        if k not in _ALLOWED_SECRET_META_KEYS and any(
            sub in lk for sub in _SECRET_DETAIL_SUBSTRINGS
        ):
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
    actor_user_id: Optional[str] = None,
    target_user_id: Optional[str] = None,
    status_value: str = "success",
    user_agent: Optional[str] = None,
    commit: bool = False,
) -> Optional[AdminAuditLog]:
    """Appends an immutable entry to admin_audit_logs (fails softly only if DB unavailable)."""
    owns_session = db is None
    session = db or db_module.SessionLocal()
    try:
        entry = AdminAuditLog(
            actor=(actor or "anonymous")[:128],
            actor_user_id=actor_user_id[:64] if actor_user_id else None,
            auth_method=(auth_method or "unknown")[:32],
            action=action[:64],
            target_type=target_type[:64] if target_type else None,
            target_id=target_id[:128] if target_id else None,
            target_user_id=target_user_id[:64] if target_user_id else None,
            status=(status_value or "success")[:16],
            details=_sanitize_audit_details(details),
            client_ip=client_ip[:64] if client_ip else None,
            user_agent=user_agent[:256] if user_agent else None,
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
