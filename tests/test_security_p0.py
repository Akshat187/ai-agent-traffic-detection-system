"""
P0 Security Hardening Regression Suite — WebSense SentinelTrace.

Verifies:
1. Unauthenticated access to /dashboard, /ws/sessions, and all admin APIs is rejected.
2. Public endpoints (/healthz, /readyz, /sentinel.js, /login, /visitor*) stay accessible.
3. Cookie login/logout lifecycle, wrong credentials (401), rate limiting (429), PBKDF2 hashes.
4. Fail-closed behavior when admin credentials are absent from env.
5. API key masking on read endpoints, one-time plaintext reveal on creation/rotation,
   constant-time revocation on rotate-key, and site PATCH/DELETE.
6. Startup rotation of legacy hardcoded default site API keys in DB.
7. Path-aware strict CORS separation (admin APIs disallow evil origins; customer SDK ingest works).
8. Immutable AdminAuditLog entries without plaintext secret leakage.
"""

import time
import pytest
from fastapi.testclient import TestClient

from apps.api.auth import (
    ADMIN_COOKIE_NAME,
    hash_admin_password,
    hash_site_api_key,
    verify_session_token,
)
from apps.api.main import app, _ensure_default_sites
from apps.api.config import settings
from packages.database.models import AdminAuditLog, SiteRecord
from packages.generators.seed_data import generate_synthetic_session
from tests.conftest import (
    TEST_ADMIN_API_KEY,
    TEST_ADMIN_HEADERS,
    TEST_ADMIN_PASSWORD,
    TEST_ADMIN_USERNAME,
)


def test_unauthenticated_dashboard_redirects_to_login():
    """Browser access to /dashboard without auth must redirect 302 -> /login."""
    with TestClient(app) as anon:
        res = anon.get("/dashboard", follow_redirects=False)
        assert res.status_code == 302
        assert "/login" in res.headers.get("location", "")

        # Signed-out visitors see the public landing page at / (no auth data);
        # signed-in users are redirected to /dashboard (see test_landing_ui).
        root_res = anon.get("/", follow_redirects=False)
        assert root_res.status_code == 200
        assert "shadow-mode gate before booking" in root_res.text


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("GET", "/api/v1/sites", None),
        ("POST", "/api/v1/sites", {"name": "Unauthorized Site", "allowed_origins": "*"}),
        ("GET", "/api/v1/sites/site_meridian_prod", None),
        ("PATCH", "/api/v1/sites/site_meridian_prod", {"name": "Mutated"}),
        ("POST", "/api/v1/sites/site_meridian_prod/rotate-key", None),
        ("DELETE", "/api/v1/sites/site_nonexistent", None),
        ("GET", "/api/v1/model/config", None),
        ("POST", "/api/v1/model/config", {"straightness_threshold": 0.91}),
        ("POST", "/api/v1/model/retrain", None),
        ("POST", "/api/v1/seed/demo", None),
        ("POST", "/api/v1/experiments/run", None),
        ("GET", "/api/v1/experiments/latest", None),
        ("GET", "/api/v1/experiments/history", None),
        ("POST", "/api/v1/adversarial/simulate", {"attack_type": "simple_bot"}),
        ("GET", "/api/v1/stats/overview", None),
        ("GET", "/api/v1/stats/feedback", None),
        ("GET", "/api/v1/sessions", None),
        ("GET", "/api/v1/sessions/nonexistent_id", None),
        ("GET", "/api/v1/sessions/nonexistent_id/timeline", None),
        ("GET", "/api/v1/sessions/nonexistent_id/history", None),
        ("GET", "/api/v1/sessions/nonexistent_id/feedback", None),
        ("POST", "/api/v1/sessions/nonexistent_id/feedback", {"is_correct": True}),
        ("GET", "/api/v1/auth/me", None),
        ("GET", "/api/v1/audit-logs", None),
    ],
)
def test_unauthenticated_admin_apis_return_401(client, method, path, body):
    """Every admin read and write API must fail with 401 when unauthenticated."""
    kwargs = {"json": body} if body is not None else {}
    res = client.request(method, path, **kwargs)
    assert res.status_code == 401, f"{method} {path} returned {res.status_code}, expected 401"


def test_unauthenticated_websocket_rejected(client):
    """WebSocket connections without admin credentials must close cleanly with 4401."""
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises((WebSocketDisconnect, Exception)):
        with client.websocket_connect("/ws/sessions?site_id=ALL") as ws:
            ws.receive_text()


def test_public_endpoints_remain_accessible(client):
    """Health, public SDK JS, login page, and Meridian visitor pages remain public."""
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 200
    assert client.get("/sentinel.js").status_code == 200
    assert client.get("/login").status_code == 200
    assert client.get("/visitor").status_code == 200
    assert client.get("/visitor/study").status_code == 200


def test_cookie_login_dashboard_and_logout_flow():
    """Valid admin login sets HttpOnly cookie, grants /dashboard + API access, and logout clears it."""
    with TestClient(app) as browser:
        # 1. Wrong password -> 401
        bad_login = browser.post(
            "/api/v1/auth/login",
            json={"username": TEST_ADMIN_USERNAME, "password": "wrong-password"},
        )
        assert bad_login.status_code == 401
        assert ADMIN_COOKIE_NAME not in browser.cookies

        # 2. Valid login -> 200 + signed HttpOnly cookie
        ok_login = browser.post(
            "/api/v1/auth/login",
            json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
        )
        assert ok_login.status_code == 200
        assert ok_login.json()["authenticated"] is True
        assert ADMIN_COOKIE_NAME in browser.cookies

        set_cookie_header = ok_login.headers.get("set-cookie", "").lower()
        assert "httponly" in set_cookie_header
        assert "samesite=lax" in set_cookie_header

        # 3. Protected HTML and API endpoints work with cookie
        valid_token = browser.cookies.get(ADMIN_COOKIE_NAME)
        assert valid_token
        dash = browser.get("/dashboard", follow_redirects=False)
        assert dash.status_code == 200
        assert "Sign Out" in dash.text

        me = browser.get("/api/v1/auth/me")
        assert me.status_code == 200
        assert me.json()["auth_method"] == "cookie"

        sites = browser.get("/api/v1/sites")
        assert sites.status_code == 200

        # 4. Duplicate/conflicting cookie header must be rejected (anti-tossing guard)
        dup_cookie_res = browser.get(
            "/api/v1/auth/me",
            headers={"Cookie": f"{ADMIN_COOKIE_NAME}=tampered.invalid_sig; {ADMIN_COOKIE_NAME}={valid_token}"},
        )
        assert dup_cookie_res.status_code == 401

        # 5. Tampered single cookie must be rejected
        browser.cookies.clear()
        browser.cookies.set(ADMIN_COOKIE_NAME, "tampered.invalid_sig")
        assert browser.get("/api/v1/auth/me").status_code == 401

        # 6. Restore valid cookie, then logout -> invalidates browser session & revokes token nonce
        browser.cookies.clear()
        ok_login2 = browser.post(
            "/api/v1/auth/login",
            json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
        )
        assert ok_login2.status_code == 200
        second_token = browser.cookies.get(ADMIN_COOKIE_NAME)
        out = browser.post("/api/v1/auth/logout")
        assert out.status_code == 200
        assert browser.get("/dashboard", follow_redirects=False).status_code == 302
        assert browser.get("/api/v1/auth/me").status_code == 401
        assert (
            browser.get(
                "/api/v1/auth/me",
                headers={"Cookie": f"{ADMIN_COOKIE_NAME}={second_token}"},
            ).status_code
            == 401
        )


def test_pbkdf2_password_hash_authentication(monkeypatch):
    """ADMIN_PASSWORD_HASH (PBKDF2-SHA256) supports login without plaintext ADMIN_PASSWORD."""
    pw = "HashAuth!StrongPassword99"
    pw_hash = hash_admin_password(pw, iterations=100_000)
    monkeypatch.setenv("ADMIN_PASSWORD", "")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", pw_hash)

    with TestClient(app) as browser:
        fail_res = browser.post(
            "/api/v1/auth/login",
            json={"username": TEST_ADMIN_USERNAME, "password": "incorrect"},
        )
        assert fail_res.status_code == 401

        ok_res = browser.post(
            "/api/v1/auth/login",
            json={"username": TEST_ADMIN_USERNAME, "password": pw},
        )
        assert ok_res.status_code == 200
        assert browser.get("/api/v1/sites").status_code == 200


def test_login_rate_limiting_protects_against_bruteforce(monkeypatch):
    """Repeated failed logins trigger HTTP 429 rate limiting."""
    monkeypatch.setenv("ADMIN_LOGIN_MAX_ATTEMPTS", "3")
    with TestClient(app) as browser:
        for _ in range(3):
            res = browser.post(
                "/api/v1/auth/login",
                json={"username": TEST_ADMIN_USERNAME, "password": "bad"},
            )
            assert res.status_code == 401

        blocked = browser.post(
            "/api/v1/auth/login",
            json={"username": TEST_ADMIN_USERNAME, "password": "bad"},
        )
        assert blocked.status_code == 429


def test_fail_closed_when_admin_credentials_unconfigured(monkeypatch):
    """When all admin env secrets are empty, login returns 503 and APIs reject all requests."""
    monkeypatch.setenv("ADMIN_PASSWORD", "")
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", "")
    monkeypatch.setenv("ADMIN_API_KEY", "")
    monkeypatch.setenv("ADMIN_SESSION_SECRET", "")

    with TestClient(app) as browser:
        assert browser.get("/api/v1/sites").status_code == 401
        assert browser.get("/api/v1/sites", headers=TEST_ADMIN_HEADERS).status_code == 401
        assert browser.get("/dashboard", follow_redirects=False).status_code == 302
        assert verify_session_token("anything.anything") is None
        login_res = browser.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "any"},
        )
        assert login_res.status_code == 503


def test_site_api_key_masking_rotation_update_and_delete(client, db_session):
    """
    Site creation returns api_key once; GET lists/details return masked previews only;
    rotate-key invalidates previous key immediately; PATCH/DELETE enforce lifecycle.
    """
    create_res = client.post(
        "/api/v1/sites",
        json={
            "name": "Rotation Security Site",
            "allowed_origins": "https://vault.example.com",
            "enforcement_mode": "block",
            "risk_threshold": 55,
        },
        headers=TEST_ADMIN_HEADERS,
    )
    assert create_res.status_code == 201
    created = create_res.json()
    site_id = created["site_id"]
    first_key = created["api_key"]
    assert first_key and first_key.startswith("st_live_")
    assert created["api_key_preview"] and "••••" in created["api_key_preview"]

    # Database must store SHA-256 hash only, never plaintext api_key
    db_row = db_session.query(SiteRecord).filter(SiteRecord.site_id == site_id).first()
    assert db_row is not None
    assert db_row.api_key is None
    assert db_row.api_key_hash == hash_site_api_key(first_key)

    # GET list & detail must NOT return plaintext key
    list_res = client.get("/api/v1/sites", headers=TEST_ADMIN_HEADERS)
    assert list_res.status_code == 200
    site_item = next(s for s in list_res.json()["sites"] if s["site_id"] == site_id)
    assert site_item["api_key"] is None
    assert site_item["api_key_preview"] == created["api_key_preview"]

    get_res = client.get(f"/api/v1/sites/{site_id}", headers=TEST_ADMIN_HEADERS)
    assert get_res.status_code == 200
    assert get_res.json()["api_key"] is None

    # Ingest with first_key succeeds before rotation
    payload1 = generate_synthetic_session("HUMAN", "shopping", index=5051)
    payload1["site_id"] = site_id
    r_before = client.post(
        "/api/v1/sessions",
        json=payload1,
        headers={"Authorization": f"Bearer {first_key}"},
    )
    assert r_before.status_code == 200

    # Rotate key -> returns new key once & invalidates first_key immediately
    rot_res = client.post(f"/api/v1/sites/{site_id}/rotate-key", headers=TEST_ADMIN_HEADERS)
    assert rot_res.status_code == 200
    rotated = rot_res.json()
    second_key = rotated["api_key"]
    assert second_key and second_key.startswith("st_live_")
    assert second_key != first_key
    assert client.get(f"/api/v1/sites/{site_id}", headers=TEST_ADMIN_HEADERS).json()["api_key"] is None

    payload2 = generate_synthetic_session("HUMAN", "shopping", index=5052)
    payload2["site_id"] = site_id
    r_old_key = client.post(
        "/api/v1/sessions",
        json=payload2,
        headers={"Authorization": f"Bearer {first_key}"},
    )
    assert r_old_key.status_code == 401

    r_new_key = client.post(
        "/api/v1/sessions",
        json=payload2,
        headers={"Authorization": f"Bearer {second_key}"},
    )
    assert r_new_key.status_code == 200

    # Update & Delete site
    patch_res = client.patch(
        f"/api/v1/sites/{site_id}",
        json={"enforcement_mode": "challenge", "risk_threshold": 65},
        headers=TEST_ADMIN_HEADERS,
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["enforcement_mode"] == "challenge"
    assert patch_res.json()["risk_threshold"] == 65

    del_res = client.delete(f"/api/v1/sites/{site_id}", headers=TEST_ADMIN_HEADERS)
    assert del_res.status_code == 204
    assert client.get(f"/api/v1/sites/{site_id}", headers=TEST_ADMIN_HEADERS).status_code == 404


def test_legacy_hardcoded_default_keys_rotated_on_startup(db_session):
    """Legacy predictable default keys in existing DB rows are rotated and hashed on startup."""
    meridian = db_session.query(SiteRecord).filter(SiteRecord.site_id == settings.DEFAULT_SITE_ID).first()
    assert meridian is not None
    meridian.api_key = "ws_live_meridian_default_key_2026"
    meridian.api_key_hash = hash_site_api_key("ws_live_meridian_default_key_2026")
    db_session.commit()

    _ensure_default_sites(db_session)
    db_session.refresh(meridian)

    assert meridian.api_key is None
    assert meridian.api_key_hash != hash_site_api_key("ws_live_meridian_default_key_2026")

    audit = (
        db_session.query(AdminAuditLog)
        .filter(
            AdminAuditLog.action == "site.key.legacy_rotated",
            AdminAuditLog.target_id == settings.DEFAULT_SITE_ID,
        )
        .order_by(AdminAuditLog.id.desc())
        .first()
    )
    assert audit is not None


def test_cors_blocks_unapproved_origins_and_allows_customer_sdk(client):
    """
    Admin APIs reject/omit CORS for unapproved origins and allow configured CORS_ORIGINS,
    while registered customer sites can preflight and post telemetry to POST /api/v1/sessions.
    """
    # 1. Admin endpoint rejects evil origin preflight
    evil_preflight = client.options(
        "/api/v1/sites",
        headers={
            "Origin": "https://evil-attacker.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert evil_preflight.status_code == 403
    assert "access-control-allow-origin" not in evil_preflight.headers

    # 2. Admin endpoint omits CORS header even with valid credentials if origin disallowed
    evil_get = client.get(
        "/api/v1/sites",
        headers={**TEST_ADMIN_HEADERS, "Origin": "https://evil-attacker.example"},
    )
    assert evil_get.status_code == 200
    assert "access-control-allow-origin" not in evil_get.headers

    # 3. Configured origin (http://localhost:8000) receives explicit CORS headers
    good_get = client.get(
        "/api/v1/sites",
        headers={**TEST_ADMIN_HEADERS, "Origin": "http://localhost:8000"},
    )
    assert good_get.status_code == 200
    assert good_get.headers.get("access-control-allow-origin") == "http://localhost:8000"
    assert good_get.headers.get("access-control-allow-credentials") == "true"

    # 4. Customer SDK origin preflight succeeds for registered SiteRecord
    site_res = client.post(
        "/api/v1/sites",
        json={"name": "CORS Store", "allowed_origins": "https://cors-customer.example"},
        headers=TEST_ADMIN_HEADERS,
    )
    site_id = site_res.json()["site_id"]
    sdk_opt = client.options(
        "/api/v1/sessions",
        headers={
            "Origin": "https://cors-customer.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert sdk_opt.status_code == 204
    assert sdk_opt.headers.get("access-control-allow-origin") == "https://cors-customer.example"
    assert "access-control-allow-credentials" not in sdk_opt.headers

    # Clean up test site
    client.delete(f"/api/v1/sites/{site_id}", headers=TEST_ADMIN_HEADERS)


def test_audit_log_captures_admin_mutations_without_leaking_secrets(client, db_session):
    """Admin mutations populate /api/v1/audit-logs and never record raw keys or passwords."""
    reg = client.post(
        "/api/v1/sites",
        json={"name": "Audited Site", "allowed_origins": "https://audited.example"},
        headers=TEST_ADMIN_HEADERS,
    )
    assert reg.status_code == 201
    site_id = reg.json()["site_id"]
    minted_key = reg.json()["api_key"]

    cfg = client.post(
        "/api/v1/model/config",
        json={"straightness_threshold": 0.93},
        headers=TEST_ADMIN_HEADERS,
    )
    assert cfg.status_code == 200

    logs_res = client.get("/api/v1/audit-logs?limit=50", headers=TEST_ADMIN_HEADERS)
    assert logs_res.status_code == 200
    logs = logs_res.json()["logs"]
    actions = [entry["action"] for entry in logs]
    assert "site.create" in actions
    assert "model.config.update" in actions

    serialized = str(logs)
    assert minted_key not in serialized
    assert TEST_ADMIN_PASSWORD not in serialized
    assert TEST_ADMIN_API_KEY not in serialized

    # Restore threshold and delete temporary test site
    client.post(
        "/api/v1/model/config",
        json={"straightness_threshold": 0.95},
        headers=TEST_ADMIN_HEADERS,
    )
    client.delete(f"/api/v1/sites/{site_id}", headers=TEST_ADMIN_HEADERS)
