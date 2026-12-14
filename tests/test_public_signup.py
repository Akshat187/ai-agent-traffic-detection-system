"""Public self-service sign-up: viewer role, own-site isolation, abuse limits."""

from __future__ import annotations

import secrets

import pytest
from fastapi.testclient import TestClient

from apps.api.auth import _signup_limiter
from apps.api.config import settings
from apps.api.main import app
from packages.database.models import AdminAuditLog, SiteRecord, UserRecord, UserSiteAccess


@pytest.fixture(autouse=True)
def _reset_signup_limiter():
    _signup_limiter.reset()
    yield
    _signup_limiter.reset()


def _client() -> TestClient:
    return TestClient(app, headers={"User-Agent": "pytest-signup/1.0"})


def _payload(uniq: str, **overrides) -> dict:
    payload = {
        "full_name": "Signup User",
        "username": f"signup_{uniq}",
        "email": f"signup_{uniq}@example.com",
        "password": f"Signup!{secrets.token_hex(6)}Aa1",
        "website_name": f"Signup Site {uniq}",
        "website_origin": f"https://signup-{uniq}.example.com",
    }
    payload.update(overrides)
    return payload


def test_signup_creates_viewer_with_only_own_site_and_session(db_session):
    uniq = secrets.token_hex(4)
    payload = _payload(uniq)
    client = _client()
    res = client.post("/api/v1/auth/signup", json=payload)
    assert res.status_code == 201, res.text
    data = res.json()
    assert data["role"] == "viewer"
    assert data["authenticated"] is True
    assert data["site_id"] in data["embed_snippet"]
    assert "api_key" not in res.text
    assert payload["password"] not in res.text
    assert "st_admin_session" in res.headers.get("set-cookie", "")

    user = db_session.query(UserRecord).filter(UserRecord.id == data["user_id"]).first()
    assert user is not None
    assert user.role.name == "viewer"
    assert user.all_sites_access is False
    assert user.can_invite_users is False
    assert user.is_system_owner is False
    assert user.is_env_bootstrapped is False
    assert user.password_hash.startswith("$argon2id$")

    access = (
        db_session.query(UserSiteAccess)
        .filter(UserSiteAccess.user_id == user.id)
        .all()
    )
    assert [row.site_id for row in access] == [data["site_id"]]
    site = db_session.query(SiteRecord).filter(SiteRecord.site_id == data["site_id"]).first()
    assert site is not None
    assert site.allowed_origins == payload["website_origin"]
    assert site.api_key is None and site.api_key_hash

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200, me.text
    assert me.json()["role"] == "viewer"
    assert me.json()["allowed_site_ids"] == [data["site_id"]]
    assert me.json()["all_sites_access"] is False

    sites = client.get("/api/v1/sites")
    assert sites.status_code == 200, sites.text
    assert [s["site_id"] for s in sites.json()["sites"]] == [data["site_id"]]
    # No access to the platform default site or admin surfaces.
    assert client.get(f"/api/v1/sites/{settings.DEFAULT_SITE_ID}").status_code in (403, 404)
    assert client.get("/api/v1/users").status_code == 403
    assert client.post(
        "/api/v1/sites",
        json={"name": "Nope", "allowed_origins": "https://nope.example.com"},
    ).status_code == 403
    assert client.post(
        "/api/v1/users/invite",
        json={"email": "x@example.com", "role": "viewer"},
    ).status_code == 403

    audit = (
        db_session.query(AdminAuditLog)
        .filter(
            AdminAuditLog.action == "user.signup.created",
            AdminAuditLog.target_id == user.id,
        )
        .first()
    )
    assert audit is not None

    # The new credentials also work through the normal login endpoint.
    fresh = _client()
    login = fresh.post(
        "/api/v1/auth/login",
        json={"username": payload["email"], "password": payload["password"]},
    )
    assert login.status_code == 200, login.text
    assert login.json()["role"] == "viewer"


def test_signup_rejects_privilege_escalation_fields():
    uniq = secrets.token_hex(4)
    for extra in (
        {"role": "super_admin"},
        {"all_sites_access": True},
        {"can_invite_users": True},
        {"site_ids": [settings.DEFAULT_SITE_ID]},
        {"is_system_owner": True},
    ):
        res = _client().post("/api/v1/auth/signup", json=_payload(uniq, **extra))
        assert res.status_code == 422, (extra, res.text)


def test_signup_validation_and_generic_duplicate():
    uniq = secrets.token_hex(4)
    payload = _payload(uniq)
    assert _client().post("/api/v1/auth/signup", json=payload).status_code == 201

    duplicate_email = _payload(secrets.token_hex(4), email=payload["email"].upper())
    res = _client().post("/api/v1/auth/signup", json=duplicate_email)
    assert res.status_code == 409
    assert "email or username" in res.json()["detail"]

    duplicate_username = _payload(
        secrets.token_hex(4), username=payload["username"].upper()
    )
    res = _client().post("/api/v1/auth/signup", json=duplicate_username)
    assert res.status_code == 409

    weak = _payload(secrets.token_hex(4), password="short1")
    assert _client().post("/api/v1/auth/signup", json=weak).status_code == 422

    bad_origin = _payload(secrets.token_hex(4), website_origin="*")
    assert _client().post("/api/v1/auth/signup", json=bad_origin).status_code == 422

    wildcard_origin = _payload(
        secrets.token_hex(4), website_origin="*.example.com"
    )
    assert _client().post("/api/v1/auth/signup", json=wildcard_origin).status_code == 422

    reserved = _payload(secrets.token_hex(4), username="admin")
    assert _client().post("/api/v1/auth/signup", json=reserved).status_code == 422

    bad_email = _payload(secrets.token_hex(4), email="not-an-email")
    assert _client().post("/api/v1/auth/signup", json=bad_email).status_code == 422


def test_signup_rate_limited_per_ip(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_SIGNUP_MAX_ATTEMPTS", 3)
    statuses = []
    for _ in range(4):
        res = _client().post(
            "/api/v1/auth/signup", json=_payload(secrets.token_hex(4))
        )
        statuses.append(res.status_code)
    assert statuses[:3] == [201, 201, 201]
    assert statuses[3] == 429


def test_signup_disabled_by_operator(monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_SIGNUP_ENABLED", False)
    res = _client().post("/api/v1/auth/signup", json=_payload(secrets.token_hex(4)))
    assert res.status_code == 403
    page = _client().get("/signup")
    assert page.status_code == 200
    assert "disabled" in page.text.lower()
    login = _client().get("/login")
    assert "/signup" not in login.text


def test_signup_page_and_login_link_headers():
    anon = _client()
    page = anon.get("/signup")
    assert page.status_code == 200
    assert page.headers.get("x-frame-options") == "DENY"
    assert "no-store" in page.headers.get("cache-control", "")
    for field_id in (
        "signup-full-name",
        "signup-email",
        "signup-website-name",
        "signup-website-origin",
        "signup-password",
        "signup-submit-btn",
    ):
        assert field_id in page.text
    login = anon.get("/login")
    assert 'href="/signup"' in login.text
    assert "Create an account" in login.text
