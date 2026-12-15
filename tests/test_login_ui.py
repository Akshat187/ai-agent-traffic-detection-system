"""AccessGrid-inspired login page: design markers + preserved behaviour hooks."""

from pathlib import Path

LOGIN = (
    Path(__file__).resolve().parents[1]
    / "apps" / "web" / "templates" / "login.html"
).read_text(encoding="utf-8")


def test_login_light_centred_card_design():
    for marker in (
        "Welcome back",
        "border-left:1px dashed",
        'class="card"',
        'id="remember-me"',
        'href="/forgot-password"',
        'href="/privacy"',
        'href="/terms"',
        "prefers-reduced-motion:reduce",
    ):
        assert marker in LOGIN
    # No fake SSO providers.
    for provider in ("Okta", "Microsoft", "Google"):
        assert provider not in LOGIN


def test_login_preserves_auth_hooks():
    for marker in (
        'id="admin-login-form"',
        'id="login-username"',
        'id="login-password"',
        'id="toggle-pw-btn"',
        'aria-pressed="false"',
        'id="login-submit-btn"',
        'id="login-error"',
        'id="login-info"',
        'id="mfa-verify-form"',
        'id="mfa-code"',
        'id="mfa-back-btn"',
        "/api/v1/auth/login",
        "/api/v1/auth/mfa/verify",
        "{% if signup_enabled %}",
        'href="/signup"',
        'href="/verify-email"',
        "{% if not password_configured %}",
        "{% if mfa_pending %}",
    ):
        assert marker in LOGIN
