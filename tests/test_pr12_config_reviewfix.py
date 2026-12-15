"""PR #12 review fixes P2-1..P2-5: dockerignore depth, production config
validator semantics, CLI/startup enforcement, numeric ranges.

These tests intentionally use a production env that satisfies the strict
rules (explicit https origins, explicit extension ID, strong non-repeated
secrets, MFA enforcement) rather than repeated-char fixtures.
"""
import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from apps.api.config import validate_deployment_config

ROOT = Path(__file__).resolve().parent.parent

GOOD_PROD = {
    "ENVIRONMENT": "production",
    "DEBUG": "false",
    "DATABASE_URL": "postgresql://sentinel:Db9!xQ7mZ2pL8vR4@db.sentineltrace.app:5432/sentineltrace",
    "REDIS_URL": "rediss://cache.sentineltrace.app:6379/0",
    "ADMIN_USERNAME": "ops-lead-7",
    "ADMIN_PASSWORD_HASH": (
        "pbkdf2_sha256$600000$"
        "3f9a1c7e5b2d8046a1f0c9e8b7d6a5f4$"
        "9c2e7a41b8d05f63a1c94e72d8b06f5a3c7e91d24b68f0a5c1e97d3b42f86a05"
    ),
    "ADMIN_API_KEY": "st-key-9fK2mQ7xR4pL8vN3bT6yH1sD5wZ0aC7e",
    "ADMIN_SESSION_SECRET": "sess-7Qm2xK9pR4vL8nT3bY6hF1sD5wZ0aC9eG",
    "COOKIE_SECURE": "true",
    "PUBLIC_BASE_URL": "https://detect.sentineltrace.app",
    "CORS_ORIGINS": "https://detect.sentineltrace.app",
    "DEFAULT_SITE_ALLOWED_ORIGINS": "https://app.sentineltrace.app",
    "EXTENSION_ALLOWED_ORIGINS": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
    "ENABLE_DEMO_SEED": "false",
    "DEMO_MODE": "false",
    "ALLOW_PRIVATE_WEBHOOKS": "false",
    "ALLOW_INSECURE_WEBHOOKS": "false",
    "ALLOW_ANONYMOUS_INGEST": "false",
    "ENFORCE_SUPER_ADMIN_MFA": "true",
    "TRUST_PROXY_HEADERS": "false",
    "PORT": "8000",
    "TELEMETRY_RETENTION_DAYS": "14",
    "WS_DB_SPOOL_DIR": "/data/spool",
    "PUBLIC_SIGNUP_ENABLED": "true",
    "SIGNUP_REQUIRE_EMAIL_VERIFICATION": "true",
    "SIGNUP_REQUIRE_SITE_OWNERSHIP": "true",
    "SMTP_HOST": "smtp.sentineltrace.app",
    "SMTP_USERNAME": "mailer",
    "SMTP_PASSWORD": "smtp-secret-7Qm2xK9pR4vL8nT3",
    "SMTP_FROM_EMAIL": "noreply@sentineltrace.app",
    "SMTP_USE_TLS": "true",
    "SMTP_USE_SSL": "false",
    "SIGNUP_CAPTCHA_PROVIDER": "turnstile",
    "SIGNUP_CAPTCHA_SITE_KEY": "turnstile-site-key-123",
    "SIGNUP_CAPTCHA_SECRET_KEY": "turnstile-secret-7Qm2xK9pR4vL8nT3bY6",
}


def good(**overrides):
    env = dict(GOOD_PROD)
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return env


def errors_for(**overrides):
    result = validate_deployment_config(good(**overrides))
    assert result["ok"] is False, result
    return " | ".join(result["errors"])


# ---------------------------------------------------------------- P2-1 ----
def _dockerignore_match(pattern: str, path: str) -> bool:
    """Approximate Docker matching: anchored at context root, ``*`` does not
    cross ``/``, ``**`` crosses directories, a matched directory excludes its
    contents."""
    regex = ""
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            regex += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            regex += ".*"
            i += 2
        elif pattern[i] == "*":
            regex += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            regex += "[^/]"
            i += 1
        elif pattern[i] == "[":
            end = pattern.index("]", i)
            regex += pattern[i:end + 1]
            i = end + 1
        else:
            regex += re.escape(pattern[i])
            i += 1
    if re.fullmatch(regex, path):
        return True
    parts = path.split("/")
    return any(re.fullmatch(regex, "/".join(parts[:n]))
               for n in range(1, len(parts)))


def _is_ignored(path: str) -> bool:
    ignored = False
    for line in (ROOT / ".dockerignore").read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        pattern = line[1:] if negated else line
        if _dockerignore_match(pattern, path):
            ignored = not negated
    return ignored


@pytest.mark.parametrize("path", [
    ".env", "apps/.env", "apps/api/.env.production", "sub/.envrc", ".envrc",
    "data/sentineltrace.db", "data/backups/b.db", "backups/b.db",
    "a/b/c.sqlite3", "a/b.sqlite", "a/x.db-wal", "a/x.db-shm",
    "a/x.db-journal", "a/x.pre_restore.bak",
    "certs/server.pem", "a/b/private.key", "a/b/cert.p12",
    "a/credentials.json", "credentials", "a/b/credentials-prod.txt",
    "a/dump.dump", "a/backup.tar", "a/backup.tar.gz", "a/backup.tgz",
    ".sentineltrace_spool/ws_spool_w_1_x.jsonl",
    "data/spool/ws_spool_w_2_y.jsonl", "a/.sentineltrace_spool/x.jsonl",
    "apps/api/__pycache__/config.cpython-312.pyc", "a/b/__pycache__/x.pyc",
    "a/b/module.pyc", ".venv/lib/python3.12/site-packages/x.py",
    "apps/.venv/bin/python", "a/venv/bin/python", "a/.venv-collectors/bin/x",
    ".git/config", "sub/.git/config", "a/b/.git/HEAD",
    "a/.pytest_cache/v/cache/nodeids", "a/debug.log",
])
def test_dockerignore_excludes_nested_secrets_and_state(path):
    assert _is_ignored(path), path


@pytest.mark.parametrize("path", [
    ".env.example", "apps/api/config.py", "scripts/check_deployment.py",
    "models/behavioral_v1.2.joblib", "data/dev/human/x.json",
    "docker/Dockerfile", "requirements.txt",
])
def test_dockerignore_keeps_runtime_files(path):
    assert not _is_ignored(path), path


# ---------------------------------------------------------------- P2-2 ----
def test_good_production_config_passes_without_echoing_secrets():
    result = validate_deployment_config(good())
    assert result["ok"] is True, result
    assert result["production"] is True
    assert result["errors"] == []
    for secret in (GOOD_PROD["ADMIN_API_KEY"], GOOD_PROD["ADMIN_SESSION_SECRET"],
                   GOOD_PROD["ADMIN_PASSWORD_HASH"]):
        assert secret not in str(result)


@pytest.mark.parametrize("value", [
    None, "", "chrome-extension://*", "*", "chrome-extension://<your-extension-id>",
    "chrome-extension://short", "chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    "chrome-extension://abcdefghijklmnopabcdefghijklmno",  # 31 chars
    "https://abcdefghijklmnopabcdefghijklmnop",
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop/path",
    "chrome-extension://abcdefghijklmnopabcdefghijklmnop,chrome-extension://*",
])
def test_extension_origins_must_be_explicit_valid_ids(value):
    assert "EXTENSION_ALLOWED_ORIGINS" in errors_for(EXTENSION_ALLOWED_ORIGINS=value)


def test_extension_origins_multiple_valid_ids_pass():
    result = validate_deployment_config(good(
        EXTENSION_ALLOWED_ORIGINS=(
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop,"
            "chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba")))
    assert result["ok"] is True, result


@pytest.mark.parametrize("var,value", [
    ("DEFAULT_SITE_ALLOWED_ORIGINS", None),
    ("DEFAULT_SITE_ALLOWED_ORIGINS", ""),
    ("DEFAULT_SITE_ALLOWED_ORIGINS", "*"),
    ("DEFAULT_SITE_ALLOWED_ORIGINS", "null"),
    ("DEFAULT_SITE_ALLOWED_ORIGINS", "http://app.sentineltrace.app"),
    ("DEFAULT_SITE_ALLOWED_ORIGINS", "https://localhost:8000"),
    ("DEFAULT_SITE_ALLOWED_ORIGINS", "https://127.0.0.1:8000"),
    ("DEFAULT_SITE_ALLOWED_ORIGINS", "https://*.sentineltrace.app"),
    ("DEFAULT_SITE_ALLOWED_ORIGINS", "*.sentineltrace.app"),
    ("DEFAULT_SITE_ALLOWED_ORIGINS", "https://app.sentineltrace.app/path"),
    ("DEFAULT_SITE_ALLOWED_ORIGINS", "https://user:pass@app.sentineltrace.app"),
    ("CORS_ORIGINS", None),
    ("CORS_ORIGINS", ""),
    ("CORS_ORIGINS", "*"),
    ("CORS_ORIGINS", "null"),
    ("CORS_ORIGINS", "http://detect.sentineltrace.app"),
    ("CORS_ORIGINS", "https://localhost"),
    ("CORS_ORIGINS", "https://*.sentineltrace.app"),
    ("CORS_ORIGINS", "https://detect.sentineltrace.app,http://evil.example.net"),
    ("PUBLIC_BASE_URL", None),
    ("PUBLIC_BASE_URL", ""),
    ("PUBLIC_BASE_URL", "https://"),
    ("PUBLIC_BASE_URL", "http://detect.sentineltrace.app"),
    ("PUBLIC_BASE_URL", "https://localhost:8000"),
    ("PUBLIC_BASE_URL", "https://127.0.0.1"),
    ("PUBLIC_BASE_URL", "https://10.0.0.5"),
    ("PUBLIC_BASE_URL", "https://detect.sentineltrace.app/path"),
    ("PUBLIC_BASE_URL", "https://detect.sentineltrace.app/?x=1"),
    ("PUBLIC_BASE_URL", "https://detect.sentineltrace.app/#frag"),
    ("PUBLIC_BASE_URL", "https://user:pass@detect.sentineltrace.app"),
    ("PUBLIC_BASE_URL", "https://detect.example.com"),
    ("PUBLIC_BASE_URL", "https://detect.sentineltrace.app:99999"),
    ("PUBLIC_BASE_URL", "https://detect.sentineltrace.app:abc"),
])
def test_https_origins_and_public_url_are_strict(var, value):
    assert var in errors_for(**{var: value})


# ---------------------------------------------------------------- P2-3 ----
@pytest.mark.parametrize("value", [None, "", "false", "0", "yes", "on", "enabled"])
def test_cookie_secure_uses_app_semantics_true_or_1_only(value):
    assert "COOKIE_SECURE" in errors_for(COOKIE_SECURE=value)


@pytest.mark.parametrize("value", ["true", "True", "1"])
def test_cookie_secure_accepted_values(value):
    assert validate_deployment_config(good(COOKIE_SECURE=value))["ok"] is True


@pytest.mark.parametrize("overrides,token", [
    ({"ADMIN_PASSWORD_HASH": None}, "ADMIN_PASSWORD"),         # api key alone
    ({"ADMIN_API_KEY": None}, "ADMIN_API_KEY"),                # hash alone
    ({"ADMIN_PASSWORD_HASH": None, "ADMIN_PASSWORD": "Tr7!qM9xK2pL8vN4b",
      "ADMIN_API_KEY": None}, "ADMIN_API_KEY"),                # password alone
    ({"ADMIN_PASSWORD_HASH": None, "ADMIN_PASSWORD": "password123"}, "ADMIN_PASSWORD"),
    ({"ADMIN_PASSWORD_HASH": None, "ADMIN_PASSWORD": "short1!"}, "ADMIN_PASSWORD"),
    ({"ADMIN_PASSWORD_HASH": None, "ADMIN_PASSWORD": "aaaaaaaaaaaaaaaaaaaa1"}, "ADMIN_PASSWORD"),
    ({"ADMIN_PASSWORD_HASH": None, "ADMIN_PASSWORD": "abcabcabcabcabcabcab1"}, "ADMIN_PASSWORD"),
    ({"ADMIN_PASSWORD_HASH": "change-me"}, "ADMIN_PASSWORD_HASH"),
    ({"ADMIN_PASSWORD_HASH": "not-a-recognized-hash"}, "ADMIN_PASSWORD_HASH"),
    ({"ADMIN_PASSWORD_HASH": "pbkdf2_sha256$600000$aa$bb"}, "ADMIN_PASSWORD_HASH"),
    ({"ADMIN_PASSWORD_HASH": "pbkdf2_sha256$1000$" + "ab" * 16 + "$" + "cd" * 32},
     "ADMIN_PASSWORD_HASH"),
    ({"ADMIN_PASSWORD_HASH": "pbkdf2_sha256$600000$zz" * 1 + "ab" * 15 + "$" + "cd" * 32},
     "ADMIN_PASSWORD_HASH"),
    ({"ADMIN_API_KEY": "x"}, "ADMIN_API_KEY"),
    ({"ADMIN_API_KEY": "k" * 40}, "ADMIN_API_KEY"),
    ({"ADMIN_API_KEY": "abcdabcdabcdabcdabcdabcdabcdabcd"}, "ADMIN_API_KEY"),
    ({"ADMIN_API_KEY": "change-me-please-this-is-long-enough"}, "ADMIN_API_KEY"),
    ({"ADMIN_SESSION_SECRET": None}, "ADMIN_SESSION_SECRET"),
    ({"ADMIN_SESSION_SECRET": "s" * 48}, "ADMIN_SESSION_SECRET"),
    ({"ADMIN_SESSION_SECRET": "short"}, "ADMIN_SESSION_SECRET"),
    ({"MFA_ENCRYPTION_KEY": "change-me"}, "MFA_ENCRYPTION_KEY"),
    ({"MFA_ENCRYPTION_KEY": "not-a-fernet-key"}, "MFA_ENCRYPTION_KEY"),
    ({"SMTP_HOST": "smtp.sentineltrace.app", "SMTP_USERNAME": "mailer",
      "SMTP_PASSWORD": "change-me", "SMTP_USE_TLS": "true",
      "SMTP_FROM_EMAIL": "noreply@sentineltrace.app"}, "SMTP_PASSWORD"),
    ({"AGENT_API_KEY": "your-agent-key-here"}, "AGENT_API_KEY"),
    ({"OPENAI_API_KEY": "placeholder-key"}, "OPENAI_API_KEY"),
])
def test_credentials_require_password_or_valid_hash_and_api_key(overrides, token):
    assert token in errors_for(**overrides)


def test_strong_plaintext_password_plus_api_key_passes():
    result = validate_deployment_config(good(
        ADMIN_PASSWORD_HASH=None, ADMIN_PASSWORD="Tr7!qM9xK2pL8vN4bZ"))
    assert result["ok"] is True, result


def test_argon2id_hash_format_recognized():
    salt = base64.b64encode(bytes(range(16))).decode().rstrip("=")
    digest = base64.b64encode(bytes(range(32))).decode().rstrip("=")
    result = validate_deployment_config(good(
        ADMIN_PASSWORD_HASH=f"$argon2id$v=19$m=65536,t=3,p=2${salt}${digest}"))
    assert result["ok"] is True, result


def test_valid_fernet_mfa_key_passes():
    key = base64.urlsafe_b64encode(bytes(range(32))).decode()
    result = validate_deployment_config(good(MFA_ENCRYPTION_KEY=key))
    assert result["ok"] is True, result


@pytest.mark.parametrize("var", [
    "DEBUG", "ENABLE_DEMO_SEED", "DEMO_MODE", "ALLOW_PRIVATE_WEBHOOKS",
    "ALLOW_INSECURE_WEBHOOKS", "ALLOW_ANONYMOUS_INGEST",
])
@pytest.mark.parametrize("value", ["true", "1", "yes", "on"])
def test_unsafe_flags_fail_in_production(var, value):
    assert var in errors_for(**{var: value})


@pytest.mark.parametrize("value", [None, "", "false", "0", "no", "off"])
def test_super_admin_mfa_enforcement_required_in_production(value):
    assert "ENFORCE_SUPER_ADMIN_MFA" in errors_for(ENFORCE_SUPER_ADMIN_MFA=value)


def test_smtp_configured_without_tls_or_ssl_fails():
    joined = errors_for(
        SMTP_HOST="smtp.sentineltrace.app", SMTP_USERNAME="mailer",
        SMTP_PASSWORD="Smtp9!xQ7mZ2pL8v", SMTP_USE_TLS="false",
        SMTP_USE_SSL="false", SMTP_FROM_EMAIL="noreply@sentineltrace.app")
    assert "SMTP_USE_TLS" in joined


@pytest.mark.parametrize("tls,ssl", [("true", "false"), ("false", "true"),
                                     (None, "false")])  # TLS defaults on in app
def test_smtp_with_tls_or_ssl_passes(tls, ssl):
    result = validate_deployment_config(good(
        SMTP_HOST="smtp.sentineltrace.app", SMTP_USERNAME="mailer",
        SMTP_PASSWORD="Smtp9!xQ7mZ2pL8v", SMTP_USE_TLS=tls, SMTP_USE_SSL=ssl,
        SMTP_FROM_EMAIL="noreply@sentineltrace.app"))
    assert result["ok"] is True, result


def test_trust_proxy_true_warns_but_ambiguous_value_fails():
    result = validate_deployment_config(good(TRUST_PROXY_HEADERS="true"))
    assert result["ok"] is True, result
    assert any("TRUST_PROXY_HEADERS" in w for w in result["warnings"])
    # App only honours true/1 for this flag; yes/on would silently mean false.
    assert "TRUST_PROXY_HEADERS" in errors_for(TRUST_PROXY_HEADERS="yes")


# ---------------------------------------------------------------- P2-5 ----
@pytest.mark.parametrize("var,value", [
    ("WEBHOOK_BASE_BACKOFF_SECONDS", "nan"),
    ("WEBHOOK_BASE_BACKOFF_SECONDS", "inf"),
    ("STUDY_MIN_DURATION_MS", "inf"),
    ("STUDY_MIN_DURATION_MS", "-inf"),
    ("WEBHOOK_MAX_ATTEMPTS", "lots"),
    ("WEBHOOK_MAX_ATTEMPTS", "0"),
    ("WEBHOOK_MAX_ATTEMPTS", "-3"),
    ("WEBHOOK_MAX_ATTEMPTS", "100000"),
    ("PORT", "0"), ("PORT", "65536"), ("PORT", "99999"), ("PORT", "abc"),
    ("SMTP_PORT", "0"), ("SMTP_PORT", "99999"),
    ("TELEMETRY_RETENTION_DAYS", "lots"),
    ("TELEMETRY_RETENTION_DAYS", "0"),
    ("TELEMETRY_RETENTION_DAYS", "-1"),
    ("TELEMETRY_RETENTION_DAYS", "100000"),
    ("ADMIN_SESSION_TTL_SECONDS", "-5"),
])
def test_numeric_env_finite_and_in_range(var, value):
    # Numeric errors are errors even without a production marker.
    result = validate_deployment_config({var: value})
    assert result["ok"] is False, result
    assert any(var in e for e in result["errors"]), result
    assert value not in " ".join(result["errors"]) or value in ("0", "-1", "-3", "-5")


def test_env_example_documents_retention_and_startup_opt_out():
    text = (ROOT / ".env.example").read_text()
    assert "TELEMETRY_RETENTION_DAYS=" in text
    assert "SENTINELTRACE_ALLOW_NONPRODUCTION_STARTUP=false" in text


# ---------------------------------------------------------------- P2-4 ----
def test_production_inference_empty_environment_falls_back_to_app_env():
    result = validate_deployment_config(good(ENVIRONMENT="", APP_ENV="production",
                                             DEBUG="true"))
    assert result["production"] is True
    assert result["ok"] is False


def test_production_inference_railway_only_when_production():
    dev = validate_deployment_config({"RAILWAY_ENVIRONMENT": "development"})
    assert dev["production"] is False
    prod = validate_deployment_config({"RAILWAY_ENVIRONMENT": "production"})
    assert prod["production"] is True
    assert prod["ok"] is False


def _run_cli(env, *args):
    clean = {"PATH": os.environ.get("PATH", "")}
    clean.update(env)
    return subprocess.run(
        [sys.executable, "scripts/check_deployment.py", *args],
        cwd=ROOT, env=clean, capture_output=True, text=True, timeout=60)


def test_cli_default_is_strict_without_environment():
    proc = _run_cli({})
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert json.loads(proc.stdout)["ok"] is False
    assert "Traceback" not in proc.stderr


def test_cli_good_production_env_exits_zero():
    proc = _run_cli(good())
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(proc.stdout)["ok"] is True


def test_cli_invalid_numeric_reported_without_crash_or_echo():
    proc = _run_cli({"ENVIRONMENT": "production",
                     "WEBHOOK_MAX_ATTEMPTS": "lots-and-lots"})
    assert proc.returncode == 1
    assert "Traceback" not in proc.stderr
    assert "lots-and-lots" not in proc.stdout + proc.stderr
    assert "WEBHOOK_MAX_ATTEMPTS" in proc.stdout


def test_cli_allow_nonproduction_requires_explicit_development():
    # No explicit environment: the flag must not silently downgrade the gate.
    assert _run_cli({}, "--allow-nonproduction").returncode == 1
    assert _run_cli({"ENVIRONMENT": "production"},
                    "--allow-nonproduction").returncode == 1
    proc = _run_cli({"ENVIRONMENT": "development"}, "--allow-nonproduction")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert json.loads(proc.stdout)["production"] is False


def test_config_import_survives_invalid_numeric_env():
    clean = {"PATH": os.environ.get("PATH", ""),
             "WEBHOOK_MAX_ATTEMPTS": "lots", "SMTP_PORT": "",
             "WEBHOOK_BASE_BACKOFF_SECONDS": "nan",
             "STUDY_MIN_DURATION_MS": "inf"}
    proc = subprocess.run(
        [sys.executable, "-c",
         "from apps.api.config import settings; "
         "print(settings.WEBHOOK_MAX_ATTEMPTS, settings.SMTP_PORT, "
         "settings.WEBHOOK_BASE_BACKOFF_SECONDS, settings.STUDY_MIN_DURATION_MS)"],
        cwd=ROOT, env=clean, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.strip() == "5 587 5.0 2000.0"


def test_dockerfile_runs_check_before_server_and_quotes_port():
    text = (ROOT / "docker/Dockerfile").read_text()
    cmd = next(line for line in text.splitlines() if line.startswith("CMD "))
    assert "scripts/check_deployment.py" in cmd
    assert cmd.index("check_deployment.py") < cmd.index("exec uvicorn")
    assert '--port \\"$port\\"' in text or '--port "$port"' in text
    assert "${PORT:-8000} --" not in text  # no unquoted expansion into args
    assert "*[!0-9]*" in text  # shell-side PORT digit validation


def test_compose_is_explicit_local_dev_loopback():
    text = (ROOT / "docker/docker-compose.yml").read_text()
    assert "127.0.0.1:8000:8000" in text
    assert "ENVIRONMENT=development" in text
    assert "SENTINELTRACE_ALLOW_NONPRODUCTION_STARTUP=true" in text
    assert "PORT=8000" in text
