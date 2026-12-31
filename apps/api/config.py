"""
WebSense Platform Configuration.
Behavioral Intelligence for the Modern Web.
"""

import base64
import binascii
import ipaddress
import math
import os
import re
from collections import Counter
from urllib.parse import urlparse

from pydantic import BaseModel

from apps.api.security import resolve_bool_setting, resolve_default_site_allowed_origins
from packages.version import APP_VERSION, MODEL_VERSION, FEATURE_SCHEMA_VERSION


def _default_cors_origins() -> list[str]:
    """Builds allowed CORS origins without defaulting to wildcard '*'."""
    raw = os.getenv("CORS_ORIGINS", "").strip()
    if raw:
        return [
            origin.strip().rstrip("/") for origin in raw.split(",") if origin.strip()
        ]
    pub = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if not pub:
        domain = os.getenv("RAILWAY_PUBLIC_DOMAIN", "").strip().rstrip("/")
        if domain:
            pub = domain if domain.startswith("https://") else f"https://{domain}"
    if pub:
        return [pub]
    return ["http://localhost:8000", "http://127.0.0.1:8000"]


def _env_int(name: str, default: int) -> int:
    """Parse an int env var without crashing import on invalid values.

    Invalid/empty values fall back to ``default`` so importing settings (and
    therefore the deployment checker CLI) never raises; the deployment
    validator reports the invalid value as an error instead.
    """
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    """Float counterpart of :func:`_env_int`; non-finite values fall back."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if math.isfinite(value) else default


def _env_bool_strict(name: str) -> bool:
    """App boolean semantics for DEBUG/COOKIE_SECURE/TRUST_PROXY_HEADERS:
    only ``true``/``1`` are true (``yes``/``on`` are false)."""
    return os.getenv(name, "").strip().lower() in ("true", "1")


def _resolve_effective_app_env() -> str:
    """Resolves runtime environment giving strict precedence to any production indicator."""
    first_non_empty = ""
    for env_var in (
        "APP_ENV",
        "ENVIRONMENT",
        "RAILWAY_ENVIRONMENT",
        "RAILWAY_ENVIRONMENT_NAME",
    ):
        val = (os.getenv(env_var) or "").strip().lower()
        if val in {"production", "prod"}:
            return "production"
        if val and not first_non_empty:
            first_non_empty = val
    return first_non_empty or "development"


def _resolve_require_persistent_spool() -> bool:
    raw = os.getenv("REQUIRE_PERSISTENT_SPOOL")
    if raw is not None and raw.strip() != "":
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    return _resolve_effective_app_env() in {"production", "prod"}


class Settings(BaseModel):
    APP_NAME: str = "SentinelTrace — Behavioral Analysis for the Modern Web"
    APP_VERSION: str = APP_VERSION
    APP_ENV: str = _resolve_effective_app_env()
    DEBUG: bool = _env_bool_strict("DEBUG")
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./sentineltrace.db")
    REDIS_URL: str = os.getenv("REDIS_URL", "").strip()
    CORS_ORIGINS: list[str] = _default_cors_origins()

    # Admin Authentication & Session Security (fail-closed if unconfigured)
    ADMIN_USERNAME: str = os.getenv("ADMIN_USERNAME", "admin").strip()
    ADMIN_PASSWORD: str = os.getenv("ADMIN_PASSWORD", "")
    ADMIN_PASSWORD_HASH: str = os.getenv("ADMIN_PASSWORD_HASH", "")
    ADMIN_API_KEY: str = os.getenv("ADMIN_API_KEY", "")
    ADMIN_SESSION_SECRET: str = os.getenv("ADMIN_SESSION_SECRET", "")
    ADMIN_SESSION_TTL_SECONDS: int = _env_int("ADMIN_SESSION_TTL_SECONDS", 43200)  # 12h
    ADMIN_LOGIN_MAX_ATTEMPTS: int = _env_int("ADMIN_LOGIN_MAX_ATTEMPTS", 10)
    COOKIE_SECURE: bool = _env_bool_strict("COOKIE_SECURE")

    # Multi-User RBAC, Invitations, Password Resets, MFA & Email
    INVITE_TOKEN_TTL_HOURS: int = _env_int("INVITE_TOKEN_TTL_HOURS", 72)
    PASSWORD_RESET_TOKEN_TTL_MINUTES: int = _env_int("PASSWORD_RESET_TOKEN_TTL_MINUTES", 30)
    MFA_CHALLENGE_TTL_SECONDS: int = _env_int("MFA_CHALLENGE_TTL_SECONDS", 300)
    MFA_ENCRYPTION_KEY: str = os.getenv("MFA_ENCRYPTION_KEY", "").strip()
    ENFORCE_SUPER_ADMIN_MFA: bool = resolve_bool_setting(
        "ENFORCE_SUPER_ADMIN_MFA", False
    )
    AUTH_RESET_MAX_ATTEMPTS: int = _env_int("AUTH_RESET_MAX_ATTEMPTS", 5)
    AUTH_INVITE_MAX_ATTEMPTS: int = _env_int("AUTH_INVITE_MAX_ATTEMPTS", 20)
    # Public self-service sign-up (viewer role + own site only). Operators
    # can disable it without a code change; attempts are rate-limited per
    # IP and per email address.
    PUBLIC_SIGNUP_ENABLED: bool = resolve_bool_setting("PUBLIC_SIGNUP_ENABLED", True)
    AUTH_SIGNUP_MAX_ATTEMPTS: int = _env_int("AUTH_SIGNUP_MAX_ATTEMPTS", 5)
    # Public sign-up is fail-closed in production: email verification,
    # CAPTCHA and DNS site-ownership proof are all required there even if
    # an operator tries to switch one off. Outside production an operator
    # may explicitly relax email verification / ownership for local demos;
    # CAPTCHA is enforced whenever it is configured.
    SIGNUP_REQUIRE_EMAIL_VERIFICATION: bool = resolve_bool_setting(
        "SIGNUP_REQUIRE_EMAIL_VERIFICATION", True
    )
    SIGNUP_REQUIRE_SITE_OWNERSHIP: bool = resolve_bool_setting(
        "SIGNUP_REQUIRE_SITE_OWNERSHIP", True
    )
    SIGNUP_EMAIL_VERIFICATION_TTL_HOURS: int = _env_int(
        "SIGNUP_EMAIL_VERIFICATION_TTL_HOURS", 24
    )
    SIGNUP_CAPTCHA_PROVIDER: str = os.getenv("SIGNUP_CAPTCHA_PROVIDER", "").strip().lower()
    SIGNUP_CAPTCHA_SITE_KEY: str = os.getenv("SIGNUP_CAPTCHA_SITE_KEY", "").strip().strip("\"'")
    SIGNUP_CAPTCHA_SECRET_KEY: str = os.getenv("SIGNUP_CAPTCHA_SECRET_KEY", "").strip().strip("\"'")
    MFA_VERIFY_MAX_ATTEMPTS: int = _env_int("MFA_VERIFY_MAX_ATTEMPTS", 5)

    SMTP_HOST: str = os.getenv("SMTP_HOST", "").strip()
    SMTP_PORT: int = _env_int("SMTP_PORT", 587)
    SMTP_USERNAME: str = os.getenv("SMTP_USERNAME", "").strip()
    SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "")
    SMTP_FROM_EMAIL: str = (
        os.getenv("SMTP_FROM_EMAIL", "noreply@sentineltrace.local").strip()
        or "noreply@sentineltrace.local"
    )
    SMTP_USE_TLS: bool = resolve_bool_setting("SMTP_USE_TLS", True)
    SMTP_FROM_NAME: str = os.getenv("SMTP_FROM_NAME", "SentinelTrace").strip()
    # Brevo HTTPS API key (xkeysib-...). Preferred over SMTP: hosts such as
    # Railway Free/Trial/Hobby block outbound SMTP ports, HTTPS is not.
    BREVO_API_KEY: str = os.getenv("BREVO_API_KEY", "").strip().strip('"\'')
    SMTP_USE_SSL: bool = resolve_bool_setting("SMTP_USE_SSL", False)
    DEFAULT_SITE_ALLOWED_ORIGINS: str = resolve_default_site_allowed_origins(
        os.getenv("DEFAULT_SITE_ALLOWED_ORIGINS", ""),
        os.getenv("PUBLIC_BASE_URL", ""),
    )
    # No wildcard default: chrome-extension://* would trust every installed
    # extension. Set to chrome-extension://<your-extension-id> to enable
    # the extension site; empty leaves it inactive. When set, this policy
    # is authoritative at startup: it replaces any existing wildcard row
    # and ID rotation updates the extension row. Wildcard tokens in the
    # value are stripped and never activate the site.
    EXTENSION_ALLOWED_ORIGINS: str = os.getenv("EXTENSION_ALLOWED_ORIGINS", "").strip()
    # Anonymous ingest (no site_id, no API key) bypasses per-site origin
    # policy; opt in explicitly only for legacy collectors.
    ALLOW_ANONYMOUS_INGEST: bool = resolve_bool_setting("ALLOW_ANONYMOUS_INGEST", False)
    MAX_REQUEST_BODY_BYTES: int = _env_int("MAX_REQUEST_BODY_BYTES", 4 * 1024 * 1024)

    # Demo seeding & analytics separation (safe production defaults: both disabled)
    ENABLE_DEMO_SEED: bool = resolve_bool_setting("ENABLE_DEMO_SEED", False)
    DEMO_MODE: bool = resolve_bool_setting("DEMO_MODE", False)

    # Webhook outbound SSRF safeguards & reliable delivery queue
    ALLOW_PRIVATE_WEBHOOKS: bool = resolve_bool_setting("ALLOW_PRIVATE_WEBHOOKS", False)
    ALLOW_INSECURE_WEBHOOKS: bool = resolve_bool_setting(
        "ALLOW_INSECURE_WEBHOOKS", False
    )
    WEBHOOK_MAX_ATTEMPTS: int = _env_int("WEBHOOK_MAX_ATTEMPTS", 5)
    WEBHOOK_BASE_BACKOFF_SECONDS: float = _env_float("WEBHOOK_BASE_BACKOFF_SECONDS", 5.0)
    WEBHOOK_MAX_BACKOFF_SECONDS: float = _env_float("WEBHOOK_MAX_BACKOFF_SECONDS", 900.0)
    WEBHOOK_WORKER_POLL_SECONDS: float = _env_float("WEBHOOK_WORKER_POLL_SECONDS", 2.0)
    WEBHOOK_LOCK_TIMEOUT_SECONDS: float = _env_float("WEBHOOK_LOCK_TIMEOUT_SECONDS", 60.0)
    WEBHOOK_DISPATCH_BATCH_SIZE: int = _env_int("WEBHOOK_DISPATCH_BATCH_SIZE", 20)

    # Durable Real-Time WebSocket Event Log, Cursor Catch-Up, ACKs & Retention
    REALTIME_EVENT_RETENTION_HOURS: int = _env_int("REALTIME_EVENT_RETENTION_HOURS", 24)
    REALTIME_MIN_RECOVERY_HOURS: int = _env_int("REALTIME_MIN_RECOVERY_HOURS", 24)
    WS_ACTIVE_RECOVERY_WINDOW_HOURS: int = _env_int("WS_ACTIVE_RECOVERY_WINDOW_HOURS", 72)
    REALTIME_PRUNE_INTERVAL_SECONDS: float = _env_float("REALTIME_PRUNE_INTERVAL_SECONDS", 60.0)
    REALTIME_PRUNE_BATCH_SIZE: int = _env_int("REALTIME_PRUNE_BATCH_SIZE", 500)
    WS_CATCHUP_PAGE_SIZE: int = _env_int("WS_CATCHUP_PAGE_SIZE", 100)
    WS_ACK_TIMEOUT_SECONDS: float = _env_float("WS_ACK_TIMEOUT_SECONDS", 10.0)
    WS_MAX_RETRY_ATTEMPTS: int = _env_int("WS_MAX_RETRY_ATTEMPTS", 5)
    WS_DB_POLL_INTERVAL_SECONDS: float = _env_float("WS_DB_POLL_INTERVAL_SECONDS", 0.5)
    WS_DB_SPOOL_DIR: str = os.getenv("WS_DB_SPOOL_DIR", "").strip()
    WS_DB_SPOOL_MAX_SIZE: int = _env_int("WS_DB_SPOOL_MAX_SIZE", 2048)
    REQUIRE_PERSISTENT_SPOOL: bool = _resolve_require_persistent_spool()

    # PR #6: Production Observability Security, Thresholds & Operational Alerting
    METRICS_AUTH_TOKEN: str = os.getenv("METRICS_AUTH_TOKEN", "").strip()
    METRICS_ALLOW_ADMIN_AUTH: bool = (
        os.getenv("METRICS_ALLOW_ADMIN_AUTH", "true").strip().lower()
        in {"1", "true", "yes", "on"}
    )
    METRICS_ALLOWED_CIDRS: str = os.getenv("METRICS_ALLOWED_CIDRS", "").strip()
    PROTECT_READYZ: bool = (
        os.getenv("PROTECT_READYZ", "false").strip().lower()
        in {"1", "true", "yes", "on"}
    )
    REQUIRE_ACTIVE_WORKER: bool = (
        os.getenv("REQUIRE_ACTIVE_WORKER", "false").strip().lower()
        in {"1", "true", "yes", "on"}
    )
    MIN_REQUIRED_WORKERS: int = _env_int("MIN_REQUIRED_WORKERS", 1)

    WORKER_HEARTBEAT_WARNING_SECONDS: float = _env_float("WORKER_HEARTBEAT_WARNING_SECONDS", 30.0)
    WORKER_HEARTBEAT_CRITICAL_SECONDS: float = _env_float("WORKER_HEARTBEAT_CRITICAL_SECONDS", 45.0)
    WORKER_RECORD_RETENTION_SECONDS: float = _env_float("WORKER_RECORD_RETENTION_SECONDS", 3600.0)

    SPOOL_WARN_PCT: float = _env_float("SPOOL_WARN_PCT", 70.0)
    SPOOL_CRITICAL_PCT: float = _env_float("SPOOL_CRITICAL_PCT", 90.0)

    WS_DELIVERY_LAG_WARN_SECONDS: float = _env_float("WS_DELIVERY_LAG_WARN_SECONDS", 5.0)
    WS_DELIVERY_LAG_CRITICAL_SECONDS: float = _env_float("WS_DELIVERY_LAG_CRITICAL_SECONDS", 15.0)
    WS_ACTIVE_CONSUMER_WINDOW_SECONDS: int = _env_int("WS_ACTIVE_CONSUMER_WINDOW_SECONDS", 3600)

    API_ERROR_RATE_WARN_PCT: float = _env_float("API_ERROR_RATE_WARN_PCT", 5.0)
    API_ERROR_RATE_CRITICAL_PCT: float = _env_float("API_ERROR_RATE_CRITICAL_PCT", 15.0)
    API_ERROR_RATE_MIN_REQUESTS: int = _env_int("API_ERROR_RATE_MIN_REQUESTS", 20)
    AUTH_FAILURE_ALERT_THRESHOLD: int = _env_int("AUTH_FAILURE_ALERT_THRESHOLD", 10)
    AUTH_FAILURE_ALERT_WINDOW_SECONDS: int = _env_int("AUTH_FAILURE_ALERT_WINDOW_SECONDS", 300)
    ALERT_DEDUP_WINDOW_SECONDS: int = _env_int("ALERT_DEDUP_WINDOW_SECONDS", 300)
    OPERATIONAL_ALERT_WEBHOOK_URL: str = os.getenv(
        "OPERATIONAL_ALERT_WEBHOOK_URL", ""
    ).strip()
    OPERATIONAL_ALERT_WEBHOOK_SECRET: str = os.getenv(
        "OPERATIONAL_ALERT_WEBHOOK_SECRET", ""
    ).strip()

    # Model & Schema Versioning (single source: packages/version.py)
    MODEL_VERSION: str = MODEL_VERSION
    FEATURE_SCHEMA_VERSION: str = FEATURE_SCHEMA_VERSION
    MODEL_PATH: str = os.getenv("MODEL_PATH", "")
    THRESHOLDS_PATH: str = os.getenv("THRESHOLDS_PATH", "")

    # Optional detection heuristic feature flags (disabled by default until validated on real-human cohorts)
    ENABLE_GHOST_CURSOR_HEURISTIC: bool = resolve_bool_setting(
        "ENABLE_GHOST_CURSOR_HEURISTIC", False
    )

    # Option A Shadow-Only Prevention Gate (observe/log only; never blocks or modifies outcomes)
    SHADOW_GATE_ENABLED: bool = resolve_bool_setting("SHADOW_GATE_ENABLED", True)
    SHADOW_GATE_POLICY_VERSION: str = (
        os.getenv("SHADOW_GATE_POLICY_VERSION", "shadow_policy_v1").strip()
        or "shadow_policy_v1"
    )
    SHADOW_GATE_TIMEOUT_MS: int = _env_int("SHADOW_GATE_TIMEOUT_MS", 250)
    SHADOW_GATE_MAX_REQUESTS_PER_IP_PER_MIN: int = _env_int(
        "SHADOW_GATE_MAX_REQUESTS_PER_IP_PER_MIN", 600
    )
    # Dedicated HMAC secret for signed shadow decision tokens. No fallback to
    # any session/admin secret: unset/short => tokens are not issued/redeemed.
    SHADOW_GATE_TOKEN_SECRET: str = os.getenv("SHADOW_GATE_TOKEN_SECRET", "").strip()
    SHADOW_GATE_TOKEN_TTL_SEC: int = _env_int("SHADOW_GATE_TOKEN_TTL_SEC", 300)

    # Classification thresholds
    CONFIDENCE_THRESHOLD: float = 60.0  # Below this → UNCERTAIN
    STRAIGHTNESS_AUTOMATION_THRESHOLD: float = 0.95
    KEY_CV_UNIFORMITY_THRESHOLD: float = 0.05
    REPLAY_SIMILARITY_THRESHOLD: float = 0.94
    ANOMALY_OUTLIER_THRESHOLD: float = 0.0

    # Agentic behavior thresholds
    PLANNING_PAUSE_THRESHOLD_MS: float = (
        800.0  # Pauses > 800ms = deliberate planning pause
    )
    MIN_PLANNING_PAUSES_FOR_AGENTIC: int = (
        2  # Min planning pauses to register agency signal
    )
    NAV_SEGMENT_AGENTIC_THRESHOLD: int = (
        3  # Min distinct cursor segments for agentic signature
    )
    ADAPTATION_SCORE_THRESHOLD: float = (
        0.4  # Adaptation ratio for agentic classification
    )

    # Signal hierarchy weights (behavioral > environmental)
    BEHAVIORAL_SIGNAL_WEIGHT: float = 0.75
    ENVIRONMENTAL_SIGNAL_WEIGHT: float = 0.25

    # Valid domain values (used for input validation).
    # VALID_TASKS: everything the ingest API accepts (unknown values → 422).
    # WORKFLOW_TASKS: tasks that have Layer-5 workflow rules. For any other task
    # Layer 5 is reported as "not_applicable", never as "valid".
    VALID_TASKS: list = ["general", "shopping", "travel", "forum", "custom"]
    WORKFLOW_TASKS: list = ["shopping", "travel", "forum"]
    # Actor classes: HUMAN, TRADITIONAL_AUTOMATION, AGENTIC_AI, UNCERTAIN
    VALID_LABELS: list = ["HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI", "UNCERTAIN"]
    VALID_DATA_SOURCES: list = [
        "real",
        "synthetic_demo",
        "synthetic_test",
        "synthetic_simulated_agent",
        "synthetic_automation",  # renamed from synthetic_bot
        "synthetic_bot",  # legacy alias — accepted but mapped on write
    ]

    # Minimum labeled sessions per class required before running real experiments
    MIN_EXPERIMENT_SAMPLES_PER_CLASS: int = 6

    # Default sites provisioned at startup. Sites are never auto-created on ingest.
    DEFAULT_SITE_ID: str = "site_meridian_prod"
    EXTENSION_SITE_ID: str = "site_chrome_extension"

    # Ground-Truth Integrity & Consented Study Verification Settings
    STUDY_SITE_ID: str = (
        os.getenv("STUDY_SITE_ID", "site_meridian_prod").strip() or "site_meridian_prod"
    )
    CONSENT_FORM_VERSION: str = (
        os.getenv("CONSENT_FORM_VERSION", "study_consent_v1.0").strip()
        or "study_consent_v1.0"
    )
    STUDY_MIN_EVENTS: int = _env_int("STUDY_MIN_EVENTS", 10)
    STUDY_MIN_DURATION_MS: float = _env_float("STUDY_MIN_DURATION_MS", 2000.0)

    # Ingest limits
    # Per-session throttle: a page visit normally sends one chunk every 5 s.
    INGEST_MAX_CHUNKS_PER_SESSION_PER_MIN: int = _env_int(
        "INGEST_MAX_CHUNKS_PER_SESSION_PER_MIN", 60)
    # Coarse per-IP abuse guard (many tabs behind one NAT must still fit).
    INGEST_MAX_REQUESTS_PER_IP_PER_MIN: int = _env_int(
        "INGEST_MAX_REQUESTS_PER_IP_PER_MIN", 1200)
    # Hard cap on stored chunks per page visit (protects the merge step).
    INGEST_MAX_CHUNKS_PER_SESSION: int = _env_int("INGEST_MAX_CHUNKS_PER_SESSION", 2000)
    STUDY_MAX_REQUESTS_PER_IP_PER_MIN: int = _env_int(
        "STUDY_MAX_REQUESTS_PER_IP_PER_MIN", 60)
    # Interactive API docs (/docs, /redoc, /openapi.json) are disabled in
    # production unless explicitly enabled; they also need CDN assets the
    # HTML CSP blocks, so they never rendered correctly there anyway.
    ENABLE_API_DOCS: bool = resolve_bool_setting("ENABLE_API_DOCS", False)
    # Only trust X-Forwarded-* when running behind a known reverse proxy
    # that OVERWRITES or APPENDS to those headers (the rightmost entry is
    # trusted, as with X-Forwarded-For) and the app port is not directly
    # reachable. A pass-through proxy forwarding client-supplied
    # X-Forwarded-Host/Proto unchanged must NOT enable this; forwarded
    # host/proto are strictly validated, but a syntactically valid
    # attacker host passed through unchanged would still be trusted.
    TRUST_PROXY_HEADERS: bool = _env_bool_strict("TRUST_PROXY_HEADERS")

    # Canonical public origin for password-reset/invite links and embed
    # snippets. Required on any non-local deployment unless
    # TRUST_PROXY_HEADERS is safely enabled (see above): without it,
    # account-link requests on a non-local Host fail closed with 503
    # (before any token is created/invalidated) rather than minting
    # links from an attacker-controlled Host header.
    PUBLIC_BASE_URL: str = (
        os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
        or (
            "https://" + os.getenv("RAILWAY_PUBLIC_DOMAIN", "").strip().rstrip("/")
            if os.getenv("RAILWAY_PUBLIC_DOMAIN", "").strip()
            and not os.getenv("RAILWAY_PUBLIC_DOMAIN", "").strip().startswith("https://")
            else os.getenv("RAILWAY_PUBLIC_DOMAIN", "").strip().rstrip("/")
        )
    )

    # External Agent configuration (optional — app works without these)
    AGENT_PROVIDER: str = os.getenv("AGENT_PROVIDER", "")
    AGENT_MODEL: str = os.getenv("AGENT_MODEL", "")
    AGENT_API_KEY: str = os.getenv("AGENT_API_KEY", "")


_PLACEHOLDER_MARKERS = (
    "change-me", "changeme", "change_me", "replace-me", "replace_me",
    "replace-with", "your-", "your_", "placeholder", "dev-secret",
    "test-secret", "example", "dummy", "sample-secret", "todo", "xxx",
    "insert-", "enter-", "set-me", "default-secret", "insecure-secret",
    "<", ">", "${",
)
_COMMON_SECRET_WORDS = (
    "password", "passwd", "letmein", "qwerty", "admin123", "administrator",
    "sentineltrace", "websense", "secret123", "123456", "12345678",
    "87654321", "iloveyou", "welcome1", "monkey", "dragon", "football",
)
# name -> (caster, minimum, maximum). Ports are 1..65535; every value must be
# finite and positive. Upper bounds catch unit mistakes / absurd values that
# would break workers, retention, or rate limiting in production.
_NUMERIC_ENV = {
    "ADMIN_SESSION_TTL_SECONDS": (int, 60, 30 * 24 * 3600),
    "ADMIN_LOGIN_MAX_ATTEMPTS": (int, 1, 100),
    "INVITE_TOKEN_TTL_HOURS": (int, 1, 30 * 24),
    "PASSWORD_RESET_TOKEN_TTL_MINUTES": (int, 1, 24 * 60),
    "MFA_CHALLENGE_TTL_SECONDS": (int, 30, 3600),
    "SMTP_PORT": (int, 1, 65535),
    "WEBHOOK_MAX_ATTEMPTS": (int, 1, 20),
    "WEBHOOK_BASE_BACKOFF_SECONDS": (float, 0.001, 86400.0),
    "WEBHOOK_MAX_BACKOFF_SECONDS": (float, 0.001, 86400.0),
    "WEBHOOK_WORKER_POLL_SECONDS": (float, 0.01, 3600.0),
    "WEBHOOK_LOCK_TIMEOUT_SECONDS": (float, 1.0, 86400.0),
    "WEBHOOK_DISPATCH_BATCH_SIZE": (int, 1, 10000),
    "REALTIME_EVENT_RETENTION_HOURS": (int, 1, 365 * 24),
    "REALTIME_PRUNE_INTERVAL_SECONDS": (float, 0.1, 86400.0),
    "REALTIME_PRUNE_BATCH_SIZE": (int, 1, 100000),
    "WS_CATCHUP_PAGE_SIZE": (int, 1, 10000),
    "WS_ACK_TIMEOUT_SECONDS": (float, 0.1, 600.0),
    "WS_MAX_RETRY_ATTEMPTS": (int, 1, 20),
    "WS_DB_POLL_INTERVAL_SECONDS": (float, 0.01, 60.0),
    "WS_DB_SPOOL_MAX_SIZE": (int, 1, 10000000),
    "STUDY_MIN_EVENTS": (int, 1, 100000),
    "STUDY_MIN_DURATION_MS": (float, 0.001, 86400000.0),
    "INGEST_MAX_CHUNKS_PER_SESSION_PER_MIN": (int, 1, 1000000),
    "INGEST_MAX_REQUESTS_PER_IP_PER_MIN": (int, 1, 10000000),
    "INGEST_MAX_CHUNKS_PER_SESSION": (int, 1, 1000000),
    "AUTH_RESET_MAX_ATTEMPTS": (int, 1, 100),
    "AUTH_INVITE_MAX_ATTEMPTS": (int, 1, 1000),
    "AUTH_SIGNUP_MAX_ATTEMPTS": (int, 1, 1000),
    "SIGNUP_EMAIL_VERIFICATION_TTL_HOURS": (int, 1, 168),
    "MFA_VERIFY_MAX_ATTEMPTS": (int, 1, 100),
    "PORT": (int, 1, 65535),
    "TELEMETRY_RETENTION_DAYS": (int, 1, 3650),
    # Main (PR #5/#6) observability / spool / alerting numerics.
    "REALTIME_MIN_RECOVERY_HOURS": (int, 1, 365 * 24),
    "WS_ACTIVE_RECOVERY_WINDOW_HOURS": (int, 1, 365 * 24),
    "MIN_REQUIRED_WORKERS": (int, 1, 1000),
    "WORKER_HEARTBEAT_WARNING_SECONDS": (float, 0.1, 86400.0),
    "WORKER_HEARTBEAT_CRITICAL_SECONDS": (float, 0.1, 86400.0),
    "WORKER_RECORD_RETENTION_SECONDS": (float, 1.0, 30 * 86400.0),
    "SPOOL_WARN_PCT": (float, 0.1, 100.0),
    "SPOOL_CRITICAL_PCT": (float, 0.1, 100.0),
    "WS_DELIVERY_LAG_WARN_SECONDS": (float, 0.001, 86400.0),
    "WS_DELIVERY_LAG_CRITICAL_SECONDS": (float, 0.001, 86400.0),
    "WS_ACTIVE_CONSUMER_WINDOW_SECONDS": (int, 1, 30 * 86400),
    "API_ERROR_RATE_WARN_PCT": (float, 0.001, 100.0),
    "API_ERROR_RATE_CRITICAL_PCT": (float, 0.001, 100.0),
    "API_ERROR_RATE_MIN_REQUESTS": (int, 1, 1000000),
    "AUTH_FAILURE_ALERT_THRESHOLD": (int, 1, 100000),
    "AUTH_FAILURE_ALERT_WINDOW_SECONDS": (int, 1, 86400),
    "ALERT_DEDUP_WINDOW_SECONDS": (int, 1, 30 * 86400),
    "MAX_REQUEST_BODY_BYTES": (int, 1024, 1024 * 1024 * 1024),
    "STUDY_MAX_REQUESTS_PER_IP_PER_MIN": (int, 1, 1000000),
    "DB_POOL_SIZE": (int, 1, 100),
    "DB_POOL_MAX_OVERFLOW": (int, 0, 200),
    "DB_POOL_RECYCLE_SECONDS": (int, 60, 86400),
    "DB_POOL_TIMEOUT_SECONDS": (int, 1, 600),
}
# Flags the app reads through resolve_bool_setting / mailer / auth helpers,
# which honour true/1/yes/on.
_RESOLVE_BOOL_FLAGS = (
    "ENABLE_DEMO_SEED", "DEMO_MODE", "ALLOW_PRIVATE_WEBHOOKS",
    "ALLOW_INSECURE_WEBHOOKS", "ALLOW_ANONYMOUS_INGEST",
    "ENFORCE_SUPER_ADMIN_MFA", "SMTP_USE_TLS", "SMTP_USE_SSL", "ENABLE_API_DOCS",
    "PUBLIC_SIGNUP_ENABLED", "SIGNUP_REQUIRE_EMAIL_VERIFICATION",
    "SIGNUP_REQUIRE_SITE_OWNERSHIP",
    "METRICS_ALLOW_ADMIN_AUTH", "PROTECT_READYZ", "REQUIRE_ACTIVE_WORKER",
    "REQUIRE_PERSISTENT_SPOOL",
)
# Flags the app reads with strict true/1 semantics only.
_STRICT_BOOL_FLAGS = ("DEBUG", "COOKIE_SECURE", "TRUST_PROXY_HEADERS")
_OTHER_SECRET_ENV = (
    "AGENT_API_KEY", "LLM_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
    "METRICS_AUTH_TOKEN", "OPERATIONAL_ALERT_WEBHOOK_SECRET",
    "GEMINI_API_KEY", "GOOGLE_API_KEY", "MODEL_API_KEY", "BREVO_API_KEY",
)
_PRODUCTION_NAMES = frozenset({"production", "prod"})
_EXTENSION_ORIGIN_RE = re.compile(r"^chrome-extension://[a-p]{32}$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _truthy(value: str) -> bool:
    """resolve_bool_setting semantics: true/1/yes/on."""
    return value.strip().lower() in ("true", "1", "yes", "on")


def _strict_truthy(value: str) -> bool:
    """App semantics for DEBUG/COOKIE_SECURE/TRUST_PROXY_HEADERS: true/1."""
    return value.strip().lower() in ("true", "1")


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def _shannon_entropy_per_char(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_repeated_pattern(value: str) -> bool:
    for period in range(1, len(value) // 2 + 1):
        if len(value) % period == 0 and value == value[:period] * (len(value) // period):
            return True
    return False


def _weak_secret_reason(value: str, *, min_length: int, min_distinct: int) -> str | None:
    """Return a value-free reason a secret is weak, or None if acceptable."""
    if _is_placeholder(value):
        return "looks like a placeholder value"
    if len(value) < min_length:
        return f"must be at least {min_length} characters in production"
    lowered = value.lower()
    if any(word in lowered for word in _COMMON_SECRET_WORDS):
        return "contains a common/guessable word"
    if len(set(value)) < min_distinct or _is_repeated_pattern(value):
        return "is repeated/low-entropy; use a randomly generated value"
    if _shannon_entropy_per_char(value) < 2.8:
        return "is low-entropy; use a randomly generated value"
    return None


def _valid_password_hash(value: str) -> bool:
    """Recognize the hash formats apps.api.auth.verify_password accepts:
    Argon2 PHC strings and pbkdf2_sha256$iterations$salt_hex$digest_hex,
    with parameters/salt/digest sizes that are not trivially weak."""
    value = value.strip()
    if value.startswith("$argon2"):
        parts = value.split("$")
        # ['', 'argon2id', 'v=19', 'm=..,t=..,p=..', salt_b64, hash_b64]
        # (the v= segment is optional in PHC encoding)
        if len(parts) == 5:
            _, scheme, params, salt_b64, hash_b64 = parts
        elif len(parts) == 6:
            _, scheme, version, params, salt_b64, hash_b64 = parts
            if not re.fullmatch(r"v=\d+", version):
                return False
        else:
            return False
        if scheme not in ("argon2id", "argon2i", "argon2d"):
            return False
        parsed_params = {}
        for item in params.split(","):
            if "=" not in item:
                return False
            key, _, raw = item.partition("=")
            if key not in ("m", "t", "p") or not raw.isdigit():
                return False
            parsed_params[key] = int(raw)
        if set(parsed_params) != {"m", "t", "p"}:
            return False
        if parsed_params["m"] < 8192 or parsed_params["t"] < 1 or parsed_params["p"] < 1:
            return False
        try:
            salt = base64.b64decode(salt_b64 + "=" * (-len(salt_b64) % 4),
                                    validate=True)
            digest = base64.b64decode(hash_b64 + "=" * (-len(hash_b64) % 4),
                                      validate=True)
        except (binascii.Error, ValueError):
            return False
        return len(salt) >= 8 and len(digest) >= 16
    if value.startswith("pbkdf2_sha256$"):
        parts = value.split("$")
        if len(parts) != 4:
            return False
        _, iterations, salt_hex, digest_hex = parts
        if not iterations.isdigit() or int(iterations) < 100_000:
            return False
        if len(salt_hex) < 16 or len(salt_hex) % 2:
            return False
        if len(digest_hex) != 64:  # SHA-256 digest, hex encoded
            return False
        try:
            bytes.fromhex(salt_hex)
            bytes.fromhex(digest_hex)
        except ValueError:
            return False
        return True
    return False


def _valid_fernet_key(value: str) -> bool:
    try:
        return len(base64.urlsafe_b64decode(value.strip().encode("ascii"))) == 32
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return False


def _host_is_public(host: str) -> bool:
    """True for a public FQDN or public IP; false for local/reserved hosts."""
    if not host or host != host.lower() or not host.isascii():
        return False
    host = host[:-1] if host.endswith(".") else host
    if host in ("localhost",) or host.endswith(
            (".localhost", ".local", ".internal", ".example", ".invalid",
             ".test", ".home", ".lan", ".corp")):
        return False
    if host in ("example.com", "example.org", "example.net") or host.endswith(
            (".example.com", ".example.org", ".example.net")):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return bool(ip.is_global)
    if "." not in host or len(host) > 253:
        return False
    return all(_HOST_LABEL_RE.match(label) for label in host.split("."))


def _https_origin_problem(token: str) -> str | None:
    """Value-free reason a token is not an explicit public https origin."""
    if token.lower() == "null":
        return "must not contain the 'null' origin"
    if "*" in token:
        return "must not contain a wildcard"
    if any(ch.isspace() for ch in token) or "\\" in token:
        return "contains whitespace or backslashes"
    if _is_placeholder(token):
        return "looks like a placeholder value"
    if not token.startswith("https://"):
        return "must contain only explicit https:// origins"
    parsed = urlparse(token)
    if parsed.username or parsed.password:
        return "must not contain userinfo"
    if parsed.path or parsed.query or parsed.fragment:
        return "must contain origins only (no path, query, or fragment)"
    try:
        port = parsed.port
    except ValueError:
        return "contains an invalid port"
    if port is not None and not 1 <= port <= 65535:
        return "contains a port outside 1-65535"
    if not parsed.hostname or not _host_is_public(parsed.hostname):
        return "must name a public, non-localhost host"
    return None


def _validate_https_origins(name: str, raw: str, fail) -> None:
    tokens = [tok.strip() for tok in raw.split(",") if tok.strip()]
    if not tokens:
        fail(f"{name} must be set explicitly in production "
             "(comma-separated https:// origins; empty defaults are unsafe)")
        return
    for token in tokens:
        problem = _https_origin_problem(token)
        if problem:
            fail(f"{name} {problem}")
            return


def _infer_production(env: dict) -> bool:
    names = [env.get(key, "").strip().lower() for key in
             ("ENVIRONMENT", "APP_ENV", "RAILWAY_ENVIRONMENT",
              "RAILWAY_ENVIRONMENT_NAME")]
    # Any production marker in any variable wins (fail-closed).
    return any(name in _PRODUCTION_NAMES for name in names if name)


_CODE_STOPWORDS = frozenset({
    "TRUE", "FALSE", "PRODUCTION", "HTTPS", "HTTP", "MUST", "BE", "IN",
    "WHEN", "ONLY", "THE", "A", "AN", "IS", "ARE", "OR", "AND", "TO",
    "OF", "FOR", "WITH", "WITHOUT", "SET", "EXPLICITLY",
})


def _config_error_code(message: str) -> str:
    """Stable, value-free code for a validation message.

    Messages never embed env values; codes additionally drop words that
    commonly ARE env values (true/false/production/https) so platform
    log redaction cannot mask the code line.
    """
    tokens = [t for t in re.split(r"[^A-Z0-9]+", message.upper())
              if t and t not in _CODE_STOPWORDS]
    return "CFG_" + "_".join(tokens[:6])


def validate_deployment_config(env=None, *, production=None) -> dict:
    """Validate deployment env without echoing secret or origin values.

    Production is inferred from ENVIRONMENT/APP_ENV (empty ENVIRONMENT falls
    through to APP_ENV) or a RAILWAY_ENVIRONMENT production marker; callers
    may force it with ``production=True`` (the CLI does by default). Returns
    {"ok", "production", "errors", "warnings"}. In production, unsafe or
    missing configuration is an error; outside production the same findings
    are warnings, except invalid/out-of-range numerics, which are always
    errors because they break the process regardless of environment.
    """
    env = dict(os.environ if env is None else env)
    if production is None:
        production = _infer_production(env)
    errors: list[str] = []
    warnings: list[str] = []

    def fail(msg: str) -> None:
        (errors if production else warnings).append(msg)

    # --- numerics: finite, in range, always errors -------------------------
    numeric_values: dict[str, float] = {}
    for name, (caster, minimum, maximum) in _NUMERIC_ENV.items():
        raw = env.get(name, "").strip()
        if not raw:
            continue
        try:
            value = caster(raw)
        except ValueError:
            errors.append(f"{name} is not a valid {caster.__name__}")
            continue
        if isinstance(value, float) and not math.isfinite(value):
            errors.append(f"{name} must be a finite number")
            continue
        if not minimum <= value <= maximum:
            errors.append(f"{name} must be between {minimum} and {maximum}")
            continue
        numeric_values[name] = value
    base_backoff = numeric_values.get("WEBHOOK_BASE_BACKOFF_SECONDS")
    max_backoff = numeric_values.get("WEBHOOK_MAX_BACKOFF_SECONDS")
    if base_backoff is not None and max_backoff is not None and base_backoff > max_backoff:
        errors.append(
            "WEBHOOK_BASE_BACKOFF_SECONDS must not exceed "
            "WEBHOOK_MAX_BACKOFF_SECONDS")

    # --- boolean flags, matching each flag's app semantics -----------------
    for name in _STRICT_BOOL_FLAGS + _RESOLVE_BOOL_FLAGS:
        raw = env.get(name, "").strip().lower()
        if not raw:
            continue
        if name in _STRICT_BOOL_FLAGS:
            if raw not in ("true", "false", "1", "0"):
                fail(f"{name} must be true/false (the app only honours "
                     "true/1 as true; yes/on would silently mean false)")
        elif raw not in ("true", "false", "1", "0", "yes", "no", "on", "off"):
            fail(f"{name} must be a boolean value (true/false)")

    if _strict_truthy(env.get("DEBUG", "")):
        fail("DEBUG must be false in production")
    for flag in ("ENABLE_DEMO_SEED", "DEMO_MODE", "ALLOW_PRIVATE_WEBHOOKS",
                 "ALLOW_INSECURE_WEBHOOKS", "ALLOW_ANONYMOUS_INGEST"):
        if _truthy(env.get(flag, "")):
            fail(f"{flag} must be false in production")
    if not _truthy(env.get("ENFORCE_SUPER_ADMIN_MFA", "")):
        fail("ENFORCE_SUPER_ADMIN_MFA must be true in production")
    if _strict_truthy(env.get("TRUST_PROXY_HEADERS", "")):
        # Legitimate behind a trusted proxy (e.g. Railway) that strips
        # client-supplied X-Forwarded-For; dangerous if directly exposed.
        warnings.append(
            "TRUST_PROXY_HEADERS is true: only enable it behind a trusted "
            "proxy that overwrites X-Forwarded-For")
    if not _strict_truthy(env.get("COOKIE_SECURE", "")):
        fail("COOKIE_SECURE must be true in production (HTTPS deployment; "
             "the app only honours true/1)")

    # --- admin credentials: password-or-valid-hash AND api key -------------
    password = env.get("ADMIN_PASSWORD", "")
    password_hash = env.get("ADMIN_PASSWORD_HASH", "").strip()
    api_key = env.get("ADMIN_API_KEY", "").strip()
    if password:
        reason = _weak_secret_reason(password, min_length=16, min_distinct=8)
        if reason is None and not (
                any(ch.isalpha() for ch in password)
                and any(not ch.isalpha() for ch in password)):
            reason = "must combine letters with a number or symbol"
        if reason:
            fail(f"ADMIN_PASSWORD {reason}")
    if password_hash:
        if _is_placeholder(password_hash):
            fail("ADMIN_PASSWORD_HASH looks like a placeholder value")
        elif not _valid_password_hash(password_hash):
            fail("ADMIN_PASSWORD_HASH is not a recognized Argon2 or "
                 "pbkdf2_sha256 hash with adequate parameters")
    if not password and not password_hash:
        fail("ADMIN_PASSWORD or ADMIN_PASSWORD_HASH must be configured "
             "in production")
    if not api_key:
        fail("ADMIN_API_KEY must be configured in production "
             "(in addition to the admin password/hash)")
    else:
        reason = _weak_secret_reason(api_key, min_length=32, min_distinct=12)
        if reason:
            fail(f"ADMIN_API_KEY {reason}")

    session_secret = (env.get("ADMIN_SESSION_SECRET", "").strip()
                      or env.get("JWT_SECRET", "").strip())
    if not session_secret:
        fail("ADMIN_SESSION_SECRET must be set explicitly in production "
             "(or JWT_SECRET as its fallback)")
    else:
        reason = _weak_secret_reason(
            session_secret, min_length=32, min_distinct=12)
        if reason:
            fail(f"ADMIN_SESSION_SECRET/JWT_SECRET {reason}")

    mfa_key = env.get("MFA_ENCRYPTION_KEY", "").strip()
    if mfa_key:
        if _is_placeholder(mfa_key):
            fail("MFA_ENCRYPTION_KEY looks like a placeholder value")
        elif not _valid_fernet_key(mfa_key):
            fail("MFA_ENCRYPTION_KEY must be a valid Fernet key "
                 "(urlsafe-base64-encoded 32 bytes)")
    elif production:
        warnings.append(
            "MFA_ENCRYPTION_KEY unset: MFA secrets are encrypted with a key "
            "derived from ADMIN_SESSION_SECRET")

    for name in _OTHER_SECRET_ENV:
        value = env.get(name, "").strip()
        if value and _is_placeholder(value):
            fail(f"{name} looks like a placeholder value")
    for name in ("DATABASE_URL", "REDIS_URL"):
        value = env.get(name, "").strip()
        if value and _is_placeholder(value):
            fail(f"{name} looks like a placeholder value")

    alert_url = env.get("OPERATIONAL_ALERT_WEBHOOK_URL", "").strip()
    alert_secret = env.get("OPERATIONAL_ALERT_WEBHOOK_SECRET", "").strip()
    if alert_url and not alert_secret:
        fail("OPERATIONAL_ALERT_WEBHOOK_SECRET must be set when "
             "OPERATIONAL_ALERT_WEBHOOK_URL is configured (alerts are "
             "HMAC-signed; unsigned delivery is refused at runtime)")
    if alert_secret and not alert_url:
        fail("OPERATIONAL_ALERT_WEBHOOK_URL must be set when "
             "OPERATIONAL_ALERT_WEBHOOK_SECRET is configured")

    username = env.get("ADMIN_USERNAME", "").strip()
    if production and username.lower() in ("", "admin", "administrator", "root"):
        warnings.append(
            "ADMIN_USERNAME is unset or a well-known default; set an "
            "explicit non-default admin username")

    # --- SMTP: TLS/SSL required when configured ----------------------------
    brevo_api_key = env.get("BREVO_API_KEY", "").strip().strip('"\'')
    if brevo_api_key and _is_placeholder(brevo_api_key):
        fail("BREVO_API_KEY looks like a placeholder value")
    if brevo_api_key:
        brevo_from = env.get("SMTP_FROM_EMAIL", "").strip()
        if brevo_from and (not _EMAIL_RE.match(brevo_from)
                           or not _host_is_public(
                               brevo_from.rsplit("@", 1)[-1])):
            fail("SMTP_FROM_EMAIL must be a valid address on a public "
                 "domain (verified Brevo sender) when BREVO_API_KEY is "
                 "configured in production")
    smtp_host = env.get("SMTP_HOST", "").strip()
    smtp_username = env.get("SMTP_USERNAME", "").strip()
    smtp_password = env.get("SMTP_PASSWORD", "")
    if smtp_password and _is_placeholder(smtp_password):
        fail("SMTP_PASSWORD looks like a placeholder value")
    if smtp_host:
        if any(ch.isspace() for ch in smtp_host) or "://" in smtp_host:
            fail("SMTP_HOST must be a bare hostname")
        # App/mailer defaults: SMTP_USE_TLS defaults true, SSL defaults false.
        use_tls = _truthy(env["SMTP_USE_TLS"]) if env.get("SMTP_USE_TLS", "").strip() else True
        use_ssl = _truthy(env.get("SMTP_USE_SSL", ""))
        if not use_tls and not use_ssl:
            fail("SMTP_USE_TLS or SMTP_USE_SSL must be true when SMTP_HOST "
                 "is configured in production")
        if smtp_username and not smtp_password:
            fail("SMTP_PASSWORD must be set when SMTP_USERNAME is configured")
        if smtp_password and not smtp_username:
            fail("SMTP_USERNAME must be set when SMTP_PASSWORD is configured")
        from_email = env.get("SMTP_FROM_EMAIL", "").strip()
        if from_email and (not _EMAIL_RE.match(from_email)
                           or not _host_is_public(from_email.rsplit("@", 1)[-1])):
            fail("SMTP_FROM_EMAIL must be a valid address on a public domain "
                 "when SMTP is configured in production")
    elif smtp_username or smtp_password:
        fail("SMTP_HOST must be set when SMTP credentials are configured")

    # --- public sign-up abuse controls -------------------------------------
    # Sign-up defaults on, so in production it must be protected or be
    # explicitly disabled. Runtime also fails closed if these are missing.
    signup_raw = env.get("PUBLIC_SIGNUP_ENABLED", "").strip()
    signup_enabled = _truthy(signup_raw) if signup_raw else True
    if signup_enabled:
        for flag in ("SIGNUP_REQUIRE_EMAIL_VERIFICATION",
                     "SIGNUP_REQUIRE_SITE_OWNERSHIP"):
            raw_flag = env.get(flag, "").strip()
            if raw_flag and not _truthy(raw_flag):
                fail(f"{flag} must be true in production when public "
                     "sign-up is enabled")
        if not smtp_host and not brevo_api_key:
            fail("SMTP_HOST or BREVO_API_KEY must be set in production when "
                 "public sign-up is enabled (email verification cannot be "
                 "delivered; note Railway Free/Trial/Hobby block outbound "
                 "SMTP ports, so BREVO_API_KEY HTTPS delivery is required "
                 "there)")
        from_email = env.get("SMTP_FROM_EMAIL", "").strip()
        if not from_email or not _EMAIL_RE.match(from_email) or not _host_is_public(from_email.rsplit("@", 1)[-1]):
            fail("SMTP_FROM_EMAIL must be a valid address on a public domain "
                 "in production when public sign-up is enabled")
        captcha_provider = env.get("SIGNUP_CAPTCHA_PROVIDER", "").strip().lower()
        captcha_site_key = env.get("SIGNUP_CAPTCHA_SITE_KEY", "").strip()
        captcha_secret = env.get("SIGNUP_CAPTCHA_SECRET_KEY", "").strip()
        if captcha_provider != "turnstile":
            fail("SIGNUP_CAPTCHA_PROVIDER must be turnstile in production "
                 "when public sign-up is enabled")
        if not captcha_site_key or _is_placeholder(captcha_site_key):
            fail("SIGNUP_CAPTCHA_SITE_KEY must be set in production when "
                 "public sign-up is enabled")
        if not captcha_secret or _is_placeholder(captcha_secret) or len(captcha_secret) < 20:
            fail("SIGNUP_CAPTCHA_SECRET_KEY must be set to a real secret in "
                 "production when public sign-up is enabled")

    # --- origins / public URL: explicit, https, non-local, no wildcard -----
    public = env.get("PUBLIC_BASE_URL", "").strip()
    if not public:
        # Railway injects RAILWAY_PUBLIC_DOMAIN for the generated domain;
        # deriving the canonical origin from it is platform-provided,
        # not user input, so it is safe and removes a manual step.
        domain = env.get("RAILWAY_PUBLIC_DOMAIN", "").strip().rstrip("/")
        if domain:
            public = domain if domain.startswith("https://") else f"https://{domain}"
    if not public:
        fail("PUBLIC_BASE_URL must be set explicitly in production "
             "(an https:// origin)")
    else:
        problem = _https_origin_problem(public)
        if problem:
            fail(f"PUBLIC_BASE_URL {problem}")
    _validate_https_origins("CORS_ORIGINS", env.get("CORS_ORIGINS", ""), fail)
    _validate_https_origins(
        "DEFAULT_SITE_ALLOWED_ORIGINS",
        env.get("DEFAULT_SITE_ALLOWED_ORIGINS", ""), fail)

    ext_tokens = [tok.strip() for tok in
                  env.get("EXTENSION_ALLOWED_ORIGINS", "").split(",")
                  if tok.strip()]
    if not ext_tokens:
        fail("EXTENSION_ALLOWED_ORIGINS must name explicit extension IDs "
             "in production (empty leaves the extension inactive; explicit IDs only)")
    elif any(not _EXTENSION_ORIGIN_RE.match(tok) for tok in ext_tokens):
        fail("EXTENSION_ALLOWED_ORIGINS must contain only "
             "chrome-extension://<32-char extension ID> origins "
             "(no wildcard or placeholder)")

    database_url = env.get("DATABASE_URL", "").strip()
    if production and database_url.startswith("sqlite"):
        warnings.append(
            "DATABASE_URL is SQLite in production: only acceptable on a "
            "persistent volume with scheduled backups (see docs/DEPLOYMENT.md)")
    if production:
        from urllib.parse import urlsplit as _urlsplit
        _db = env.get("DATABASE_URL", "").strip()
        if not _db:
            fail("DATABASE_URL must be set explicitly in production")
        else:
            _parts = _urlsplit(_db)
            if _parts.scheme not in ("postgresql", "postgresql+psycopg", "postgres", "sqlite", "sqlite+pysqlite") or (_parts.scheme.startswith("postgres") and not (_parts.hostname and _parts.path.strip("/"))):
                fail("DATABASE_URL must be a parseable postgresql:// URL with host and database in production")
        _redis = env.get("REDIS_URL", "").strip()
        if _redis:
            _rp = _urlsplit(_redis)
            if _rp.scheme not in ("redis", "rediss") or not _rp.hostname:
                fail("REDIS_URL must be a parseable redis:// or rediss:// URL in production")
        _spool = env.get("WS_DB_SPOOL_DIR", "").strip()
        if not _spool or not _spool.startswith("/") or _spool.startswith(("/tmp/", "/var/tmp/")) or _spool in ("/tmp", "/var/tmp"):
            fail("WS_DB_SPOOL_DIR must be an absolute persistent path (not system temp) in production")
        if _truthy(env.get("PROTECT_READYZ", "")):
            fail("PROTECT_READYZ must be false when the platform healthcheck probes /readyz unauthenticated")
    if production and not env.get("REDIS_URL", "").strip():
        warnings.append(
            "REDIS_URL unset: rate limits/replay state are per-process; "
            "run a single worker or configure Redis")
    # Dedupe (e.g. BREVO_API_KEY placeholder was reported twice) while
    # preserving order, and attach stable mask-proof codes. Platform log
    # redactors (Railway) mask any line containing an env-var *value*;
    # common values such as "true"/"false"/"production" appear in the
    # human messages, so whole error lines vanished from Railway logs.
    # Codes contain only variable names and fixed words, never values,
    # so they stay readable in redacted logs.
    errors = list(dict.fromkeys(errors))
    warnings = list(dict.fromkeys(warnings))
    return {"ok": not errors, "production": bool(production),
            "errors": errors, "warnings": warnings,
            "error_codes": [_config_error_code(m) for m in errors],
            "warning_codes": [_config_error_code(m) for m in warnings]}


settings = Settings()
