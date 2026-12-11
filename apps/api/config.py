"""
WebSense Platform Configuration.
Behavioral Intelligence for the Modern Web.
"""

import os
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
    if pub:
        return [pub]
    return ["http://localhost:8000", "http://127.0.0.1:8000"]


class Settings(BaseModel):
    APP_NAME: str = "WebSense — Behavioral Intelligence for the Modern Web"
    APP_VERSION: str = APP_VERSION
    DEBUG: bool = os.getenv("DEBUG", "False").lower() in ("true", "1")
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./sentineltrace.db")
    REDIS_URL: str = os.getenv("REDIS_URL", "").strip()
    CORS_ORIGINS: list[str] = _default_cors_origins()

    # Admin Authentication & Session Security (fail-closed if unconfigured)
    ADMIN_USERNAME: str = os.getenv("ADMIN_USERNAME", "admin").strip()
    ADMIN_PASSWORD: str = os.getenv("ADMIN_PASSWORD", "")
    ADMIN_PASSWORD_HASH: str = os.getenv("ADMIN_PASSWORD_HASH", "")
    ADMIN_API_KEY: str = os.getenv("ADMIN_API_KEY", "")
    ADMIN_SESSION_SECRET: str = os.getenv("ADMIN_SESSION_SECRET", "")
    ADMIN_SESSION_TTL_SECONDS: int = int(
        os.getenv("ADMIN_SESSION_TTL_SECONDS", "43200")
    )  # 12h
    ADMIN_LOGIN_MAX_ATTEMPTS: int = int(os.getenv("ADMIN_LOGIN_MAX_ATTEMPTS", "10"))
    COOKIE_SECURE: bool = os.getenv("COOKIE_SECURE", "").lower() in ("true", "1")

    # Multi-User RBAC, Invitations, Password Resets, MFA & Email
    INVITE_TOKEN_TTL_HOURS: int = int(os.getenv("INVITE_TOKEN_TTL_HOURS", "72"))
    PASSWORD_RESET_TOKEN_TTL_MINUTES: int = int(
        os.getenv("PASSWORD_RESET_TOKEN_TTL_MINUTES", "30")
    )
    MFA_CHALLENGE_TTL_SECONDS: int = int(os.getenv("MFA_CHALLENGE_TTL_SECONDS", "300"))
    MFA_ENCRYPTION_KEY: str = os.getenv("MFA_ENCRYPTION_KEY", "").strip()
    ENFORCE_SUPER_ADMIN_MFA: bool = resolve_bool_setting(
        "ENFORCE_SUPER_ADMIN_MFA", False
    )
    AUTH_RESET_MAX_ATTEMPTS: int = int(os.getenv("AUTH_RESET_MAX_ATTEMPTS", "5"))
    AUTH_INVITE_MAX_ATTEMPTS: int = int(os.getenv("AUTH_INVITE_MAX_ATTEMPTS", "20"))
    MFA_VERIFY_MAX_ATTEMPTS: int = int(os.getenv("MFA_VERIFY_MAX_ATTEMPTS", "5"))

    SMTP_HOST: str = os.getenv("SMTP_HOST", "").strip()
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USERNAME: str = os.getenv("SMTP_USERNAME", "").strip()
    SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "")
    SMTP_FROM_EMAIL: str = (
        os.getenv("SMTP_FROM_EMAIL", "noreply@sentineltrace.local").strip()
        or "noreply@sentineltrace.local"
    )
    SMTP_USE_TLS: bool = resolve_bool_setting("SMTP_USE_TLS", True)
    SMTP_USE_SSL: bool = resolve_bool_setting("SMTP_USE_SSL", False)
    DEFAULT_SITE_ALLOWED_ORIGINS: str = resolve_default_site_allowed_origins(
        os.getenv("DEFAULT_SITE_ALLOWED_ORIGINS", ""),
        os.getenv("PUBLIC_BASE_URL", ""),
    )
    EXTENSION_ALLOWED_ORIGINS: str = (
        os.getenv("EXTENSION_ALLOWED_ORIGINS", "chrome-extension://*").strip()
        or "chrome-extension://*"
    )

    # Demo seeding & analytics separation (safe production defaults: both disabled)
    ENABLE_DEMO_SEED: bool = resolve_bool_setting("ENABLE_DEMO_SEED", False)
    DEMO_MODE: bool = resolve_bool_setting("DEMO_MODE", False)

    # Webhook outbound SSRF safeguards & reliable delivery queue
    ALLOW_PRIVATE_WEBHOOKS: bool = resolve_bool_setting("ALLOW_PRIVATE_WEBHOOKS", False)
    ALLOW_INSECURE_WEBHOOKS: bool = resolve_bool_setting(
        "ALLOW_INSECURE_WEBHOOKS", False
    )
    WEBHOOK_MAX_ATTEMPTS: int = int(os.getenv("WEBHOOK_MAX_ATTEMPTS", "5"))
    WEBHOOK_BASE_BACKOFF_SECONDS: float = float(
        os.getenv("WEBHOOK_BASE_BACKOFF_SECONDS", "5.0")
    )
    WEBHOOK_MAX_BACKOFF_SECONDS: float = float(
        os.getenv("WEBHOOK_MAX_BACKOFF_SECONDS", "900.0")
    )
    WEBHOOK_WORKER_POLL_SECONDS: float = float(
        os.getenv("WEBHOOK_WORKER_POLL_SECONDS", "2.0")
    )
    WEBHOOK_LOCK_TIMEOUT_SECONDS: float = float(
        os.getenv("WEBHOOK_LOCK_TIMEOUT_SECONDS", "60.0")
    )
    WEBHOOK_DISPATCH_BATCH_SIZE: int = int(
        os.getenv("WEBHOOK_DISPATCH_BATCH_SIZE", "20")
    )

    # Durable Real-Time WebSocket Event Log, Cursor Catch-Up, ACKs & Retention
    REALTIME_EVENT_RETENTION_HOURS: int = int(
        os.getenv("REALTIME_EVENT_RETENTION_HOURS", "24")
    )
    REALTIME_PRUNE_INTERVAL_SECONDS: float = float(
        os.getenv("REALTIME_PRUNE_INTERVAL_SECONDS", "60.0")
    )
    REALTIME_PRUNE_BATCH_SIZE: int = int(os.getenv("REALTIME_PRUNE_BATCH_SIZE", "500"))
    WS_CATCHUP_PAGE_SIZE: int = int(os.getenv("WS_CATCHUP_PAGE_SIZE", "100"))
    WS_ACK_TIMEOUT_SECONDS: float = float(os.getenv("WS_ACK_TIMEOUT_SECONDS", "10.0"))
    WS_MAX_RETRY_ATTEMPTS: int = int(os.getenv("WS_MAX_RETRY_ATTEMPTS", "5"))
    WS_DB_POLL_INTERVAL_SECONDS: float = float(
        os.getenv("WS_DB_POLL_INTERVAL_SECONDS", "0.5")
    )
    WS_DB_SPOOL_DIR: str = os.getenv("WS_DB_SPOOL_DIR", "").strip()
    WS_DB_SPOOL_MAX_SIZE: int = int(os.getenv("WS_DB_SPOOL_MAX_SIZE", "2048"))

    # Model & Schema Versioning (single source: packages/version.py)
    MODEL_VERSION: str = MODEL_VERSION
    FEATURE_SCHEMA_VERSION: str = FEATURE_SCHEMA_VERSION
    MODEL_PATH: str = os.getenv("MODEL_PATH", "")
    THRESHOLDS_PATH: str = os.getenv("THRESHOLDS_PATH", "")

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
    STUDY_MIN_EVENTS: int = int(os.getenv("STUDY_MIN_EVENTS", "10"))
    STUDY_MIN_DURATION_MS: float = float(os.getenv("STUDY_MIN_DURATION_MS", "2000.0"))

    # Ingest limits
    # Per-session throttle: a page visit normally sends one chunk every 5 s.
    INGEST_MAX_CHUNKS_PER_SESSION_PER_MIN: int = int(
        os.getenv("INGEST_MAX_CHUNKS_PER_SESSION_PER_MIN", "60")
    )
    # Coarse per-IP abuse guard (many tabs behind one NAT must still fit).
    INGEST_MAX_REQUESTS_PER_IP_PER_MIN: int = int(
        os.getenv("INGEST_MAX_REQUESTS_PER_IP_PER_MIN", "1200")
    )
    # Hard cap on stored chunks per page visit (protects the merge step).
    INGEST_MAX_CHUNKS_PER_SESSION: int = int(
        os.getenv("INGEST_MAX_CHUNKS_PER_SESSION", "2000")
    )
    # Only trust X-Forwarded-For when running behind a known reverse proxy.
    TRUST_PROXY_HEADERS: bool = os.getenv("TRUST_PROXY_HEADERS", "False").lower() in (
        "true",
        "1",
    )

    # Public origin used in generated <script> embed snippets (optional; inferred from request if empty)
    PUBLIC_BASE_URL: str = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")

    # External Agent configuration (optional — app works without these)
    AGENT_PROVIDER: str = os.getenv("AGENT_PROVIDER", "")
    AGENT_MODEL: str = os.getenv("AGENT_MODEL", "")
    AGENT_API_KEY: str = os.getenv("AGENT_API_KEY", "")


_PLACEHOLDER_MARKERS = ("change-me", "changeme", "change_me", "example", "placeholder",
                        "dev-secret", "your-", "replace-me", "todo")
_NUMERIC_ENV = {
    "ADMIN_SESSION_TTL_SECONDS": int, "ADMIN_LOGIN_MAX_ATTEMPTS": int,
    "INVITE_TOKEN_TTL_HOURS": int, "PASSWORD_RESET_TOKEN_TTL_MINUTES": int,
    "MFA_CHALLENGE_TTL_SECONDS": int, "SMTP_PORT": int,
    "WEBHOOK_MAX_ATTEMPTS": int, "WEBHOOK_BASE_BACKOFF_SECONDS": float,
    "WEBHOOK_MAX_BACKOFF_SECONDS": float, "WEBHOOK_WORKER_POLL_SECONDS": float,
    "WEBHOOK_LOCK_TIMEOUT_SECONDS": float, "WEBHOOK_DISPATCH_BATCH_SIZE": int,
    "REALTIME_EVENT_RETENTION_HOURS": int, "REALTIME_PRUNE_INTERVAL_SECONDS": float,
    "REALTIME_PRUNE_BATCH_SIZE": int, "WS_CATCHUP_PAGE_SIZE": int,
    "WS_ACK_TIMEOUT_SECONDS": float, "WS_MAX_RETRY_ATTEMPTS": int,
    "WS_DB_POLL_INTERVAL_SECONDS": float, "WS_DB_SPOOL_MAX_SIZE": int,
    "STUDY_MIN_EVENTS": int, "STUDY_MIN_DURATION_MS": float,
    "INGEST_MAX_CHUNKS_PER_SESSION_PER_MIN": int,
    "INGEST_MAX_REQUESTS_PER_IP_PER_MIN": int, "INGEST_MAX_CHUNKS_PER_SESSION": int,
    "AUTH_RESET_MAX_ATTEMPTS": int, "AUTH_INVITE_MAX_ATTEMPTS": int,
    "MFA_VERIFY_MAX_ATTEMPTS": int, "PORT": int,
}


def _truthy(value: str) -> bool:
    return value.strip().lower() in ("true", "1", "yes", "on")


def validate_deployment_config(env=None, *, production=None) -> dict:
    """Validate deployment env without echoing secret values.

    Production is inferred from ENVIRONMENT/APP_ENV=production or a
    RAILWAY_ENVIRONMENT marker. Returns {"ok", "production", "errors",
    "warnings"}; errors are fail-fast conditions for a production deploy
    (unsafe defaults, placeholder secrets, invalid numerics).
    """
    env = dict(os.environ if env is None else env)
    if production is None:
        production = (
            env.get("ENVIRONMENT", env.get("APP_ENV", "")).strip().lower()
            in ("production", "prod")
            or bool(env.get("RAILWAY_ENVIRONMENT", "").strip())
        )
    errors: list[str] = []
    warnings: list[str] = []

    def fail(msg: str) -> None:
        (errors if production else warnings).append(msg)

    for name, caster in _NUMERIC_ENV.items():
        raw = env.get(name, "").strip()
        if not raw:
            continue
        try:
            value = caster(raw)
        except ValueError:
            errors.append(f"{name} is not a valid {caster.__name__}")
            continue
        if value <= 0:
            errors.append(f"{name} must be > 0")

    if _truthy(env.get("DEBUG", "")):
        fail("DEBUG must be false in production")
    for flag in ("ENABLE_DEMO_SEED", "DEMO_MODE", "ALLOW_PRIVATE_WEBHOOKS",
                 "ALLOW_INSECURE_WEBHOOKS"):
        if _truthy(env.get(flag, "")):
            fail(f"{flag} must be false in production")

    if not (env.get("ADMIN_PASSWORD", "") or env.get("ADMIN_PASSWORD_HASH", "")
            or env.get("ADMIN_API_KEY", "")):
        fail("no admin credential configured (ADMIN_PASSWORD, ADMIN_PASSWORD_HASH or ADMIN_API_KEY)")
    for name in ("ADMIN_PASSWORD", "ADMIN_API_KEY", "ADMIN_SESSION_SECRET",
                 "MFA_ENCRYPTION_KEY", "SMTP_PASSWORD"):
        value = env.get(name, "")
        if value and any(m in value.lower() for m in _PLACEHOLDER_MARKERS):
            fail(f"{name} looks like a placeholder value")
    secret = env.get("ADMIN_SESSION_SECRET", "")
    if production and len(secret) < 32:
        errors.append("ADMIN_SESSION_SECRET must be set explicitly (>=32 chars) in production")
    if production and not _truthy(env.get("COOKIE_SECURE", "")):
        errors.append("COOKIE_SECURE must be true in production (HTTPS deployment)")

    public = env.get("PUBLIC_BASE_URL", "").strip()
    if production and not public.startswith("https://"):
        errors.append("PUBLIC_BASE_URL must be an https:// origin in production")
    cors = [o.strip() for o in env.get("CORS_ORIGINS", "").split(",") if o.strip()]
    if "*" in cors:
        fail("CORS_ORIGINS must not contain '*'")
    if production and any("localhost" in o or "127.0.0.1" in o for o in cors):
        warnings.append("CORS_ORIGINS contains a localhost origin in production")
    ext = env.get("EXTENSION_ALLOWED_ORIGINS", "")
    if "*" in ext:
        fail("EXTENSION_ALLOWED_ORIGINS must name explicit extension IDs, not a wildcard")

    database_url = env.get("DATABASE_URL", "")
    if production and database_url.startswith("sqlite"):
        warnings.append(
            "DATABASE_URL is SQLite in production: only safe on a persistent "
            "volume with scheduled backups (see DEPLOYMENT.md)")
    if production and not env.get("REDIS_URL", "").strip():
        warnings.append(
            "REDIS_URL unset: rate limits/replay state are per-process; "
            "run a single worker or configure Redis")
    return {"ok": not errors, "production": bool(production),
            "errors": errors, "warnings": warnings}


settings = Settings()
