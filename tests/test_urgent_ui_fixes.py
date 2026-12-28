"""Urgent fixes: light-mode contrast, security-button feedback, signup link."""
import pathlib

CSS = pathlib.Path("apps/web/public/forest.css").read_text()
JS = pathlib.Path("apps/web/public/dashboard.js").read_text()
DASH = pathlib.Path("apps/web/templates/dashboard.html").read_text()


def test_light_mode_overrides_present():
    for token in ("html.light body", "html.light .soc-card",
                  'html.light [class*="text-slate-3"]',
                  "html.light input", "html.light table th",
                  'button[class*="bg-blue-6"]', 'button[class*="bg-emerald-6"]'):
        assert token in CSS, token


def test_security_forms_give_visible_feedback():
    assert 'id="change-password-form" class="space-y-3.5" novalidate' in DASH
    assert 'id="mfa-confirm-form" class="space-y-2.5 max-w-xs" novalidate' in DASH
    assert 'id="sessions-alert"' in DASH
    assert "Enter your current password first" in JS
    assert "grey 123456 is only an example" in JS
    assert "Could not load sessions" in JS
    assert "Sessions unavailable for API key principals" not in JS
    assert "Signed out ${data.revoked_count" in JS
    # listeners bound before async startup work, exactly once
    assert JS.index("bindAccountAndTeamListeners();\n  initTabs();") < JS.index("await fetchCurrentPrincipal();")
    assert "accountListenersBound" in JS
    assert "dashboard.js?v=20261227c" in DASH


def test_signup_invite_only_when_disabled(client, monkeypatch):
    from apps.api.config import settings
    monkeypatch.setattr(settings, "PUBLIC_SIGNUP_ENABLED", False)
    login = client.get("/login", follow_redirects=False)
    assert login.status_code == 200
    assert 'href="/signup"' in login.text and "Create an account" in login.text
    assert "Public sign-up is currently disabled" in login.text
    landing = client.get("/", follow_redirects=False)
    assert landing.status_code == 200
    assert 'href="/signup"' not in landing.text
    assert "Invite-only access" in landing.text
    signup = client.get("/signup", follow_redirects=False)
    assert signup.status_code == 200
    assert "Public sign-up is disabled" in signup.text
