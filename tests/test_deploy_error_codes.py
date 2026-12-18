"""Railway Dockerfile deploy failure (17 Dec 2026): config-validation
error lines were masked in Railway logs because messages contain common
env values (true/false/production). Codes must stay readable, and the
known Railway variable set must validate except truly missing secrets."""
from apps.api.config import validate_deployment_config, _config_error_code

STRONG = "kX7mP2vR9tL4wQ8zN3bH6sD1fG5jK0pMvCxZaS4dF7gH2jK9mN3bV6cX8zL1qW5eR"

def railway_env(**over):
    env = {
        "APP_ENV": "production", "ENVIRONMENT": "production",
        "RAILWAY_PUBLIC_DOMAIN": "sentineltrace-api-production.up.railway.app",
        "DATABASE_URL": "postgresql://user:Zx9Qw8Er7Ty6@db.railway.internal:5432/railway",
        "REDIS_URL": "redis://default:Zx9Qw8Er7Ty6@redis.railway.internal:6379",
        "WS_DB_SPOOL_DIR": "/data/ws-spool", "BACKUP_DIR": "/data/backup-files",
        "PUBLIC_SIGNUP_ENABLED": "true",
        "BREVO_API_KEY": "xkeysib-Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lz",
        "SIGNUP_CAPTCHA_PROVIDER": "turnstile",
        "SIGNUP_CAPTCHA_SITE_KEY": "0x4AAAAAAZx9Qw8Er7Ty6Ui5",
        "SIGNUP_CAPTCHA_SECRET_KEY": "0x4AAAAAAZx9Qw8Er7Ty6Ui5Op4As3",
        "EXTENSION_ALLOWED_ORIGINS": "chrome-extension://pniljcaakjijdlipnbbfcnbcmlnlgcoa",
        "SMTP_HOST": "smtp-relay.brevo.com", "SMTP_PORT": "587",
        "SMTP_USERNAME": "c8d943001@smtp-brevo.com",
        "SMTP_PASSWORD": "Zx9Qw8Er7Ty6Ui5Op4",
        "SMTP_FROM_EMAIL": "owner@gmail.com", "SMTP_USE_TLS": "true",
        "ADMIN_USERNAME": "admin123", "ADMIN_PASSWORD": "Zx9Qw8Er7Ty6!Ui5Op4",
        "DEFAULT_SITE_ALLOWED_ORIGINS": "https://sentineltrace-api-production.up.railway.app",
        "ALLOW_ANONYMOUS_INGEST": "false", "PROTECT_READYZ": "false",
        "ENFORCE_SUPER_ADMIN_MFA": "true", "RAILWAY_RUN_UID": "0",
        "JWT_SECRET": STRONG,
    }
    env.update(over)
    return env

def test_known_railway_vars_only_admin_api_key_missing():
    result = validate_deployment_config(railway_env(), production=True)
    # PUBLIC_BASE_URL derives from RAILWAY_PUBLIC_DOMAIN and JWT_SECRET
    # covers the session secret; the rest must be set by the operator.
    assert result["error_codes"] == [
        "CFG_COOKIE_SECURE_DEPLOYMENT_APP_HONOURS_1",
        "CFG_ADMIN_API_KEY_CONFIGURED_ADDITION_ADMIN",
        "CFG_CORS_ORIGINS_COMMA_SEPARATED_ORIGINS_EMPTY",
    ]

def test_full_railway_env_passes():
    result = validate_deployment_config(
        railway_env(ADMIN_API_KEY=STRONG, COOKIE_SECURE="true", CORS_ORIGINS="https://sentineltrace-api-production.up.railway.app"), production=True)
    assert result["ok"], result["errors"]

def test_codes_never_contain_common_env_values():
    for msg in ["COOKIE_SECURE must be true in production",
                "ENFORCE_SUPER_ADMIN_MFA must be true in production",
                "PUBLIC_BASE_URL must be set explicitly in production (an https:// origin)"]:
        code = _config_error_code(msg)
        for value in ("TRUE", "FALSE", "PRODUCTION", "HTTPS"):
            assert value not in code.split("_")

def test_no_duplicate_errors():
    result = validate_deployment_config(
        railway_env(BREVO_API_KEY="placeholder-value", ADMIN_API_KEY=STRONG, COOKIE_SECURE="true", CORS_ORIGINS="https://sentineltrace-api-production.up.railway.app"),
        production=True)
    assert len(result["errors"]) == len(set(result["errors"]))

def test_cookie_secure_explicit_false_still_fails():
    result = validate_deployment_config(
        railway_env(ADMIN_API_KEY=STRONG, COOKIE_SECURE="false"), production=True)
    assert not result["ok"]
    assert any("COOKIE_SECURE" in e for e in result["errors"])
