"""Public self-service sign-up: verification, ownership, isolation, abuse limits."""

from __future__ import annotations

import secrets

import pytest
from fastapi.testclient import TestClient

from apps.api.auth import _signup_limiter
from apps.api.config import settings, validate_deployment_config
from apps.api.mailer import set_test_mail_sink
from apps.api.main import app
from apps.api.routes import auth as auth_routes
from apps.api.routes import sites as site_routes
from packages.database.models import AdminAuditLog, SiteRecord, UserRecord, UserSiteAccess
from packages.generators.seed_data import generate_synthetic_session

SENT_MAIL: list[dict] = []


@pytest.fixture(autouse=True)
def _signup_test_env():
    _signup_limiter.reset()
    SENT_MAIL.clear()
    set_test_mail_sink(lambda msg: SENT_MAIL.append(msg))
    yield
    set_test_mail_sink(None)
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
        "accept_terms": True,
    }
    payload.update(overrides)
    return payload


def _signup_and_verify(client: TestClient, payload: dict) -> dict:
    res = client.post("/api/v1/auth/signup", json=payload)
    assert res.status_code == 201, res.text
    assert res.json()["verification_required"] is True
    token = SENT_MAIL[-1]["token"]
    verified = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert verified.status_code == 200, verified.text
    return verified.json()


def test_signup_requires_email_verification_then_ownership(db_session, monkeypatch):
    uniq = secrets.token_hex(4)
    payload = _payload(uniq)
    client = _client()
    res = client.post("/api/v1/auth/signup", json=payload)
    assert res.status_code == 201, res.text
    data = res.json()
    assert data["role"] == "viewer"
    assert data["authenticated"] is False
    assert data["verification_required"] is True
    assert "site_id" not in data
    assert "embed_snippet" not in data
    assert "api_key" not in res.text
    assert payload["password"] not in res.text
    assert "st_admin_session" not in res.headers.get("set-cookie", "")
    assert SENT_MAIL and SENT_MAIL[-1]["kind"] == "email_verification"

    user = db_session.query(UserRecord).filter(UserRecord.email == payload["email"]).first()
    assert user is not None
    assert user.status == "pending_email_verification"
    assert user.email_verified_at is None
    assert user.terms_accepted_at is not None
    assert user.terms_version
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
    assert len(access) == 1
    site = db_session.query(SiteRecord).filter(SiteRecord.site_id == access[0].site_id).first()
    assert site is not None
    assert site.allowed_origins == payload["website_origin"]
    assert site.api_key is None and site.api_key_hash
    assert site.api_key_prefix.startswith("st_live_")
    assert site.ownership_status == "pending"
    assert site.is_active is False

    # Pending accounts cannot sign in.
    login = _client().post(
        "/api/v1/auth/login",
        json={"username": payload["email"], "password": payload["password"]},
    )
    assert login.status_code == 401

    token = SENT_MAIL[-1]["token"]
    verified = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert verified.status_code == 200, verified.text
    vdata = verified.json()
    assert vdata["authenticated"] is True
    assert vdata["site_id"] == site.site_id
    assert vdata["site_id"] in vdata["embed_snippet"]
    assert 'data-require-consent="true"' in vdata["embed_snippet"]
    assert vdata["ownership_status"] == "pending"
    assert vdata["ownership_dns_name"] == f"_sentineltrace.signup-{uniq}.example.com"
    assert vdata["ownership_dns_value"].startswith("sentineltrace-site-verification=")
    assert "st_admin_session" in verified.headers.get("set-cookie", "")
    # Verification links are single-use.
    assert client.post("/api/v1/auth/verify-email", json={"token": token}).status_code == 410

    db_session.expire_all()
    user = db_session.query(UserRecord).filter(UserRecord.id == user.id).first()
    assert user.status == "active"
    assert user.email_verified_at is not None

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200, me.text
    assert me.json()["role"] == "viewer"
    assert me.json()["email_verified"] is True
    assert me.json()["allowed_site_ids"] == [site.site_id]
    assert me.json()["all_sites_access"] is False

    sites = client.get("/api/v1/sites")
    assert sites.status_code == 200, sites.text
    assert [s["site_id"] for s in sites.json()["sites"]] == [site.site_id]
    assert sites.json()["sites"][0]["ownership_status"] == "pending"
    assert sites.json()["sites"][0]["is_active"] is False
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

    # Telemetry is blocked until DNS ownership proof succeeds.
    telemetry = generate_synthetic_session(label="HUMAN", task="shopping", index=991001)
    telemetry["session_id"] = f"signup_pending_{uniq}"
    telemetry["site_id"] = site.site_id
    blocked = _client().post(
        "/api/v1/sessions",
        json=telemetry,
        headers={"Origin": payload["website_origin"]},
    )
    assert blocked.status_code == 403
    assert "ownership" in blocked.text.lower()

    monkeypatch.setattr(
        site_routes, "verify_site_ownership_dns", lambda origin, token_hash: True
    )
    owned = client.post(f"/api/v1/sites/{site.site_id}/verify-ownership")
    assert owned.status_code == 200, owned.text
    assert owned.json()["ownership_status"] == "verified"
    assert owned.json()["is_active"] is True

    audit = (
        db_session.query(AdminAuditLog)
        .filter(
            AdminAuditLog.action == "user.signup.created",
            AdminAuditLog.target_id == user.id,
        )
        .first()
    )
    assert audit is not None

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


def test_signup_validation_terms_honeypot_and_duplicates():
    uniq = secrets.token_hex(4)
    payload = _payload(uniq)
    client = _client()
    assert client.post("/api/v1/auth/signup", json=payload).status_code == 201

    # Re-registering a pending email resends verification generically
    # instead of locking the mailbox owner out or confirming the account.
    duplicate_pending = _payload(secrets.token_hex(4), email=payload["email"].upper())
    res = _client().post("/api/v1/auth/signup", json=duplicate_pending)
    assert res.status_code == 202
    assert res.json()["verification_required"] is True

    token = SENT_MAIL[-1]["token"]
    assert client.post("/api/v1/auth/verify-email", json={"token": token}).status_code == 200

    duplicate_email = _payload(secrets.token_hex(4), email=payload["email"].upper())
    res = _client().post("/api/v1/auth/signup", json=duplicate_email)
    assert res.status_code == 409
    assert "account with this email already exists" in res.json()["detail"]

    duplicate_username = _payload(
        secrets.token_hex(4), username=payload["username"].upper()
    )
    res = _client().post("/api/v1/auth/signup", json=duplicate_username)
    assert res.status_code == 409
    assert "username is already taken" in res.json()["detail"]

    _signup_limiter.reset()
    no_terms = _payload(secrets.token_hex(4), accept_terms=False)
    assert _client().post("/api/v1/auth/signup", json=no_terms).status_code == 422

    honeypot = _payload(secrets.token_hex(4), company_website="https://spam.example")
    res = _client().post("/api/v1/auth/signup", json=honeypot)
    assert res.status_code == 202
    assert res.json()["created"] is False

    weak = _payload(secrets.token_hex(4), password="short1")
    assert _client().post("/api/v1/auth/signup", json=weak).status_code == 422

    for origin in ("*", "*.example.com", "http://public.example.com", "https://8.8.8.8"):
        bad = _payload(secrets.token_hex(4), website_origin=origin)
        assert _client().post("/api/v1/auth/signup", json=bad).status_code == 422, origin

    _signup_limiter.reset()
    reserved = _payload(secrets.token_hex(4), username="admin")
    assert _client().post("/api/v1/auth/signup", json=reserved).status_code == 422

    bad_email = _payload(secrets.token_hex(4), email="not-an-email")
    assert _client().post("/api/v1/auth/signup", json=bad_email).status_code == 422


def test_signup_captcha_enforced_when_configured(monkeypatch):
    monkeypatch.setattr(settings, "SIGNUP_CAPTCHA_PROVIDER", "turnstile")
    monkeypatch.setattr(settings, "SIGNUP_CAPTCHA_SITE_KEY", "site-key")
    monkeypatch.setattr(settings, "SIGNUP_CAPTCHA_SECRET_KEY", "secret-key-value")
    monkeypatch.setattr(auth_routes, "_verify_signup_captcha", lambda token, ip: token == "good")
    bad = _client().post(
        "/api/v1/auth/signup",
        json=_payload(secrets.token_hex(4), captcha_token="bad"),
    )
    assert bad.status_code == 400
    good = _client().post(
        "/api/v1/auth/signup",
        json=_payload(secrets.token_hex(4), captcha_token="good"),
    )
    assert good.status_code == 201, good.text


def test_signup_production_fail_closed_without_protections(monkeypatch):
    monkeypatch.setattr(settings, "APP_ENV", "production")
    monkeypatch.setattr(settings, "SIGNUP_REQUIRE_EMAIL_VERIFICATION", False)
    monkeypatch.setattr(settings, "SIGNUP_REQUIRE_SITE_OWNERSHIP", False)
    monkeypatch.setattr(settings, "SIGNUP_CAPTCHA_PROVIDER", "")
    monkeypatch.setattr(settings, "SIGNUP_CAPTCHA_SITE_KEY", "")
    monkeypatch.setattr(settings, "SIGNUP_CAPTCHA_SECRET_KEY", "")
    state = auth_routes.signup_protection_state()
    assert state["require_email_verification"] is True
    assert state["require_site_ownership"] is True
    assert state["captcha_required"] is True
    assert state["available"] is False
    res = _client().post("/api/v1/auth/signup", json=_payload(secrets.token_hex(4)))
    assert res.status_code == 503


def test_production_config_requires_signup_protections():
    result = validate_deployment_config(
        {"APP_ENV": "production", "PUBLIC_SIGNUP_ENABLED": "true"},
        production=True,
    )
    errors = "\n".join(result["errors"])
    assert "SMTP_HOST" in errors
    assert "SIGNUP_CAPTCHA_PROVIDER" in errors
    assert "SIGNUP_CAPTCHA_SECRET_KEY" in errors


def test_signup_rate_limited_per_ip(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_SIGNUP_MAX_ATTEMPTS", 3)
    monkeypatch.setattr(auth_routes, "extract_client_ip", lambda request: "8.8.8.8")
    statuses = []
    for _ in range(4):
        res = _client().post(
            "/api/v1/auth/signup", json=_payload(secrets.token_hex(4))
        )
        statuses.append(res.status_code)
    assert statuses[:3] == [201, 201, 201]
    assert statuses[3] == 429


def test_signup_captcha_failures_do_not_burn_rate_limit(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_SIGNUP_MAX_ATTEMPTS", 3)
    monkeypatch.setattr(settings, "SIGNUP_CAPTCHA_PROVIDER", "turnstile")
    monkeypatch.setattr(settings, "SIGNUP_CAPTCHA_SITE_KEY", "site-key")
    monkeypatch.setattr(settings, "SIGNUP_CAPTCHA_SECRET_KEY", "secret-key-value")
    monkeypatch.setattr(
        auth_routes, "_verify_signup_captcha", lambda token, ip: token == "good"
    )
    payload = _payload(secrets.token_hex(4), captcha_token="bad")
    for _ in range(6):
        res = _client().post("/api/v1/auth/signup", json=payload)
        assert res.status_code == 400, res.text
    payload["captcha_token"] = "good"
    res = _client().post("/api/v1/auth/signup", json=payload)
    assert res.status_code == 201, res.text


def test_signup_private_proxy_ip_not_shared_bucket(monkeypatch):
    # Behind Railway's proxy the socket IP is private/shared; it must
    # not rate-limit unrelated visitors together.
    monkeypatch.setattr(settings, "AUTH_SIGNUP_MAX_ATTEMPTS", 3)
    monkeypatch.setattr(auth_routes, "extract_client_ip", lambda request: "10.0.0.5")
    statuses = [
        _client()
        .post("/api/v1/auth/signup", json=_payload(secrets.token_hex(4)))
        .status_code
        for _ in range(4)
    ]
    assert statuses == [201, 201, 201, 201]


def test_signup_disabled_by_operator(monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_SIGNUP_ENABLED", False)
    res = _client().post("/api/v1/auth/signup", json=_payload(secrets.token_hex(4)))
    assert res.status_code == 403
    page = _client().get("/signup")
    assert page.status_code == 200
    assert "disabled" in page.text.lower()
    login = _client().get("/login")
    # Link stays visible with an honest disabled explanation; account
    # creation itself remains blocked (403 above).
    assert "/signup" in login.text
    assert "Public sign-up is currently disabled" in login.text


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


def test_signup_viewer_tenant_isolation_across_surfaces(db_session):
    """A verified signup viewer cannot reach another tenant or admin tools."""
    from packages.database.models import SessionRecord

    client_a = _client()
    client_b = _client()
    verified_a = _signup_and_verify(client_a, _payload(secrets.token_hex(4)))
    verified_b = _signup_and_verify(client_b, _payload(secrets.token_hex(4)))
    site_a = verified_a["site_id"]
    site_b = verified_b["site_id"]
    assert site_a != site_b

    session_b = f"tenant_b_{secrets.token_hex(6)}"
    db_session.add(
        SessionRecord(
            session_id=session_b,
            site_id=site_b,
            visitor_id="visitor_tenant_b",
            task="general",
            data_source="realtime_sdk",
            is_synthetic=False,
            predicted_label="HUMAN",
            confidence=90.0,
            risk_score=10.0,
        )
    )
    db_session.commit()

    # Own site is visible; the other tenant is not listed or directly readable.
    assert [s["site_id"] for s in client_a.get("/api/v1/sites").json()["sites"]] == [site_a]
    blocked_gets = [
        f"/api/v1/sites/{site_b}",
        f"/api/v1/sessions?site_id={site_b}",
        f"/api/v1/sessions/{session_b}",
        f"/api/v1/sessions/{session_b}/history",
        f"/api/v1/stats/overview?site_id={site_b}",
        f"/api/v1/stats/feedback?site_id={site_b}",
        f"/api/v1/experiments/latest?site_id={site_b}",
        f"/api/v1/experiments/history?site_id={site_b}",
        f"/api/v1/realtime/events?site_id={site_b}",
        f"/api/v1/webhooks/deliveries?site_id={site_b}",
        "/api/v1/users",
        "/api/v1/users/invitations",
        "/api/v1/audit-logs",
        "/api/v1/model/config",
    ]
    for path in blocked_gets:
        response = client_a.get(path)
        assert response.status_code in (403, 404), (path, response.status_code, response.text)
        assert session_b not in response.text

    blocked_posts = [
        (f"/api/v1/sessions/{session_b}/feedback", {"analyst_label": "HUMAN"}),
        (f"/api/v1/experiments/run?site_id={site_b}", None),
        ("/api/v1/adversarial/simulate", {"attack_type": "webdriver_bot", "site_id": site_b}),
        ("/api/v1/model/config", {"straightness_threshold": 0.9}),
        ("/api/v1/model/retrain", None),
        (f"/api/v1/sites/{site_b}/ownership-token", None),
        (f"/api/v1/sites/{site_b}/verify-ownership", None),
        (f"/api/v1/sites/{site_b}/rotate-key", None),
        (f"/api/v1/sites/{site_b}/webhook/test", None),
        ("/api/v1/realtime/ack", {"event_id": "missing", "site_id": site_b}),
    ]
    for path, body in blocked_posts:
        response = client_a.post(path, json=body) if body is not None else client_a.post(path)
        assert response.status_code in (403, 404, 422), (
            path,
            response.status_code,
            response.text,
        )
        assert response.status_code != 200

    assert client_a.patch(
        f"/api/v1/sites/{site_b}", json={"name": "Hijacked"}
    ).status_code in (403, 404)
    assert client_a.delete(f"/api/v1/sites/{site_b}").status_code in (403, 404, 405)


def test_captcha_verify_omits_private_remoteip(monkeypatch):
    captured = {}

    class _Resp:
        status_code = 200

        def json(self):
            return {"success": True, "hostname": "sentineltrace-api-production.up.railway.app"}

    class _Client:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, data):
            captured.update(data)
            return _Resp()

    monkeypatch.setattr(settings, "SIGNUP_CAPTCHA_SECRET_KEY", '"secret-key-value"')
    monkeypatch.setattr(auth_routes.httpx, "Client", _Client)
    assert auth_routes._verify_signup_captcha("tok", "10.0.0.5") is True
    assert "remoteip" not in captured
    assert captured["secret"] == "secret-key-value"
    assert auth_routes._verify_signup_captcha("tok", "8.8.8.8") is True
    assert captured["remoteip"] == "8.8.8.8"


def test_captcha_verify_logs_error_codes(monkeypatch, caplog):
    class _Resp:
        status_code = 200

        def json(self):
            return {"success": False, "error-codes": ["invalid-input-secret"]}

    class _Client:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, data):
            return _Resp()

    monkeypatch.setattr(auth_routes.httpx, "Client", _Client)
    with caplog.at_level("WARNING"):
        assert auth_routes._verify_signup_captcha("tok", "8.8.8.8") is False
    assert "invalid-input-secret" in caplog.text


def test_signup_smtp_failure_is_clear_not_generic(monkeypatch):
    monkeypatch.setattr(
        auth_routes,
        "_send_email_verification",
        lambda *a, **k: {"delivered": False, "transport": "smtp_error"},
    )
    res = _client().post(
        "/api/v1/auth/signup", json=_payload(secrets.token_hex(4))
    )
    assert res.status_code == 201, res.text
    data = res.json()
    assert data["email_delivered"] is False
    assert "verification email could not be sent" in data["message"]
    assert "Resend email" in data["message"]


def test_signup_database_failure_is_clear_not_generic(monkeypatch):
    def _boom(*args, **kwargs):
        raise RuntimeError("simulated database failure")

    monkeypatch.setattr(auth_routes, "record_audit_log", _boom)
    res = _client().post(
        "/api/v1/auth/signup", json=_payload(secrets.token_hex(4))
    )
    assert res.status_code == 503, res.text
    assert "server/database error" in res.json()["detail"]
    assert "simulated database failure" not in res.text


def test_unhandled_api_error_returns_clear_json_detail(monkeypatch):
    def _boom():
        raise RuntimeError("simulated unexpected failure")

    monkeypatch.setattr(auth_routes, "signup_protection_state", _boom)
    client = TestClient(app, raise_server_exceptions=False)
    res = client.post(
        "/api/v1/auth/signup", json=_payload(secrets.token_hex(4))
    )
    assert res.status_code == 500, res.text
    assert "Server error" in res.json()["detail"]
    assert "simulated unexpected failure" not in res.text
