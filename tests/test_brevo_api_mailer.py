"""Brevo HTTPS API email transport (Railway blocks outbound SMTP ports)."""

import httpx
import pytest

from apps.api import mailer
from apps.api.config import validate_deployment_config


class _FakeResponse:
    def __init__(self, status_code):
        self.status_code = status_code


class _FakeClient:
    calls = []
    status_code = 201
    raise_exc = None

    def __init__(self, **kwargs):
        self.kwargs = kwargs

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def post(self, url, json=None, headers=None):
        _FakeClient.calls.append(
            {"url": url, "json": json, "headers": headers}
        )
        if _FakeClient.raise_exc is not None:
            raise _FakeClient.raise_exc
        return _FakeResponse(_FakeClient.status_code)


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    _FakeClient.calls = []
    _FakeClient.status_code = 201
    _FakeClient.raise_exc = None
    monkeypatch.setattr(mailer.httpx, "Client", _FakeClient)
    monkeypatch.delenv("SMTP_HOST", raising=False)
    yield


def test_brevo_preferred_over_smtp_and_payload(monkeypatch):
    monkeypatch.setenv("BREVO_API_KEY", "xkeysib-test-key")
    monkeypatch.setenv("SMTP_HOST", "smtp-relay.brevo.com")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "sender@example.com")
    assert mailer.email_delivery_configured() is True
    result = mailer.send_auth_email(
        to_email="user@example.com",
        subject="Verify",
        text_body="link",
        html_body="<p>link</p>",
    )
    assert result == {"delivered": True, "transport": "brevo_api"}
    (call,) = _FakeClient.calls
    assert call["url"] == "https://api.brevo.com/v3/smtp/email"
    assert call["headers"]["api-key"] == "xkeysib-test-key"
    assert call["json"]["sender"] == {
        "name": "SentinelTrace",
        "email": "sender@example.com",
    }
    assert call["json"]["to"] == [{"email": "user@example.com"}]
    assert call["json"]["textContent"] == "link"
    assert call["json"]["htmlContent"] == "<p>link</p>"


def test_brevo_http_error_not_delivered(monkeypatch):
    monkeypatch.setenv("BREVO_API_KEY", "xkeysib-test-key")
    _FakeClient.status_code = 401
    result = mailer.send_auth_email(
        to_email="user@example.com", subject="Verify", text_body="link"
    )
    assert result["delivered"] is False
    assert result["transport"] == "brevo_api_error"
    assert result["error"] == "BrevoHTTP401"


def test_brevo_network_error_not_delivered(monkeypatch):
    monkeypatch.setenv("BREVO_API_KEY", "xkeysib-test-key")
    _FakeClient.raise_exc = httpx.ConnectTimeout("timed out")
    result = mailer.send_auth_email(
        to_email="user@example.com", subject="Verify", text_body="link"
    )
    assert result["delivered"] is False
    assert result["error"] == "ConnectTimeout"


def test_no_brevo_no_smtp_fallback_unchanged(monkeypatch):
    monkeypatch.delenv("BREVO_API_KEY", raising=False)
    assert mailer.email_delivery_configured() is False
    result = mailer.send_auth_email(
        to_email="user@example.com", subject="Verify", text_body="link"
    )
    assert result == {"delivered": False, "transport": "fallback_link"}
    assert _FakeClient.calls == []


def test_production_signup_accepts_brevo_without_smtp_host():
    result = validate_deployment_config(
        {
            "APP_ENV": "production",
            "PUBLIC_SIGNUP_ENABLED": "true",
            "BREVO_API_KEY": "xkeysib-real-looking-key-value",
            "SMTP_FROM_EMAIL": "sender@example.com",
            "SIGNUP_CAPTCHA_PROVIDER": "turnstile",
            "SIGNUP_CAPTCHA_SITE_KEY": "site-key-value",
            "SIGNUP_CAPTCHA_SECRET_KEY": "secret-key-value-123456",
        },
        production=True,
    )
    errors = "\n".join(result["errors"])
    assert "SMTP_HOST or BREVO_API_KEY" not in errors


def test_production_signup_still_requires_some_email_transport():
    result = validate_deployment_config(
        {"APP_ENV": "production", "PUBLIC_SIGNUP_ENABLED": "true"},
        production=True,
    )
    errors = "\n".join(result["errors"])
    assert "SMTP_HOST" in errors
    assert "BREVO_API_KEY" in errors
