"""RBAC / dashboard security checklist regressions.

Covers the manual checklist that previously had to be run by hand:
default (viewer) role after signup/invite, dashboard + API read access,
vertical privilege escalation, horizontal IDOR across users/sessions/
sites/webhooks, unverified-email bypass, WebSocket auth (unauthenticated,
cross-tenant, cross-origin/CSWSH, expired, post-logout reuse) and
session expiry/revocation.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from apps.api.auth import (
    _invite_limiter,
    _login_account_limiter,
    _login_failure_limiter,
    _mfa_verify_limiter,
    _password_reset_limiter,
    _signup_limiter,
)
from apps.api.main import app
from apps.api.mailer import set_test_mail_sink
from packages.database.models import UserSession, WebhookDelivery
from packages.generators.seed_data import generate_synthetic_session
from tests.conftest import TEST_ADMIN_PASSWORD, TEST_ADMIN_USERNAME

SENT_MAIL: list[dict] = []


@pytest.fixture(autouse=True)
def _mail_sink():
    # Shared DB-mirrored rate limiters must not leak counts from earlier
    # suites into these invite/signup/login flows (CI runs fast enough
    # for the hourly windows to still be hot).
    limiters = (
        _login_failure_limiter,
        _login_account_limiter,
        _password_reset_limiter,
        _invite_limiter,
        _signup_limiter,
        _mfa_verify_limiter,
    )
    for limiter in limiters:
        limiter.reset()
    SENT_MAIL.clear()
    set_test_mail_sink(lambda msg: SENT_MAIL.append(msg))
    yield
    set_test_mail_sink(None)
    for limiter in limiters:
        limiter.reset()


def _client(ua: str = "pytest-rbac-security") -> TestClient:
    return TestClient(app, headers={"User-Agent": ua})


def _super_admin() -> TestClient:
    c = _client("pytest-superadmin")
    res = c.post(
        "/api/v1/auth/login",
        json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
    )
    assert res.status_code == 200, res.text
    return c


def _site(sc: TestClient, name: str) -> tuple[dict, str]:
    uniq = secrets.token_hex(3)
    origin = f"https://{name}{uniq}.example.com"
    res = sc.post(
        "/api/v1/sites",
        json={
            "name": f"{name}{uniq}",
            "allowed_origins": origin,
            "task_type": "shopping",
            "enforcement_mode": "monitor",
            "risk_threshold": 80,
        },
    )
    assert res.status_code == 201, res.text
    return res.json(), origin


def _invite(sc: TestClient, role: str, site_ids: list[str], **kw):
    uniq = secrets.token_hex(4)
    email = f"{role}_{uniq}@example.com"
    password = f"Rbac!{secrets.token_hex(6)}Aa1"
    res = sc.post(
        "/api/v1/users/invite",
        json={
            "email": email,
            "full_name": role.title(),
            "role": role,
            "site_ids": site_ids,
            **kw,
        },
    )
    assert res.status_code == 201, res.text
    token = parse_qs(urlparse(res.json()["invite_url"]).query)["token"][0]
    member = _client(f"pytest-{role}")
    accept = member.post(
        "/api/v1/auth/accept-invite",
        json={"token": token, "full_name": role.title(), "password": password},
    )
    assert accept.status_code == 201, accept.text
    return member, password, accept.json()["user_id"], email


def test_viewer_cannot_escalate_or_touch_admin_surfaces(db_session):
    sc = _super_admin()
    site_a, _ = _site(sc, "alpha")
    site_b, origin_b = _site(sc, "beta")
    viewer, _pwd, viewer_id, _email = _invite(sc, "viewer", [site_a["site_id"]])
    analyst, _apwd, _aid, _aemail = _invite(sc, "analyst", [site_a["site_id"]])

    me = viewer.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["role"] == "viewer"
    assert set(me.json()["permissions"]) == {
        "sites.read",
        "sessions.read",
        "experiments.read",
    }
    assert viewer.get("/dashboard").status_code == 200

    forbidden = [
        ("GET", "/api/v1/users"),
        ("GET", f"/api/v1/users/{viewer_id}"),
        ("GET", "/api/v1/roles"),
        ("GET", "/api/v1/audit-logs"),
        ("GET", "/api/v1/model/config"),
        ("GET", "/api/v1/webhooks/deliveries"),
        ("GET", "/metrics"),
        ("GET", "/api/v1/observability/summary"),
        ("PATCH", f"/api/v1/users/{viewer_id}"),
        ("PATCH", "/api/v1/roles/role_viewer/permissions"),
        ("POST", "/api/v1/users/invite"),
        ("POST", "/api/v1/model/config"),
        ("POST", "/api/v1/model/retrain"),
        ("POST", "/api/v1/seed/demo"),
        ("POST", "/api/v1/adversarial/simulate"),
        ("POST", "/api/v1/experiments/run"),
        ("POST", "/api/v1/sites"),
        ("PATCH", f"/api/v1/sites/{site_a['site_id']}"),
        ("DELETE", f"/api/v1/sites/{site_a['site_id']}"),
        ("POST", f"/api/v1/sites/{site_a['site_id']}/rotate-key"),
        ("POST", f"/api/v1/sites/{site_a['site_id']}/webhook/test"),
        ("POST", "/api/v1/sessions/nope/feedback"),
        ("POST", "/api/v1/observability/alerts/x/acknowledge"),
    ]
    for method, url in forbidden:
        res = viewer.request(method, url, json={})
        assert res.status_code == 403, (method, url, res.status_code, res.text)

    # Mass-assignment attempts are rejected, never honoured.
    assert (
        viewer.patch(
            "/api/v1/auth/profile", json={"full_name": "V", "role": "super_admin"}
        ).status_code
        == 422
    )
    assert viewer.get("/api/v1/auth/me").json()["role"] == "viewer"

    # Horizontal IDOR: a real session on the other tenant's site.
    payload = generate_synthetic_session(label="HUMAN", task="shopping", index=777002)
    payload["site_id"] = site_b["site_id"]
    payload["is_synthetic"] = False
    payload["data_source"] = "realtime_sdk"
    sid = payload["session_id"]
    ingest = _client().post(
        "/api/v1/sessions",
        json=payload,
        headers={"Origin": origin_b, "Authorization": f"Bearer {site_b['api_key']}"},
    )
    assert ingest.status_code == 200, ingest.text
    for url in (
        f"/api/v1/sessions/{sid}",
        f"/api/v1/sessions/{sid}/timeline",
        f"/api/v1/sessions/{sid}/history",
        f"/api/v1/sessions/{sid}/feedback",
        f"/api/v1/sites/{site_b['site_id']}",
        f"/api/v1/sessions?site_id={site_b['site_id']}",
        f"/api/v1/stats/overview?site_id={site_b['site_id']}",
        f"/api/v1/sessions/export?site_id={site_b['site_id']}",
        f"/api/v1/realtime/events?site_id={site_b['site_id']}",
    ):
        assert viewer.get(url).status_code == 403, url
    assert site_b["site_id"] not in viewer.get("/api/v1/sessions?site_id=ALL").text

    # Cannot revoke another user's login session.
    analyst_sessions = analyst.get("/api/v1/auth/sessions").json()
    assert analyst_sessions
    assert (
        viewer.delete(
            f"/api/v1/auth/sessions/{analyst_sessions[0]['session_id']}"
        ).status_code
        == 404
    )
    assert analyst.get("/api/v1/auth/me").status_code == 200


def test_admin_cannot_escalate_beyond_rank_or_scope(db_session):
    sc = _super_admin()
    site_a, _ = _site(sc, "alpha")
    site_b, _ = _site(sc, "beta")
    viewer, _vp, viewer_id, _ve = _invite(sc, "viewer", [site_a["site_id"]])
    admin, _ap, admin_id, _ae = _invite(
        sc, "admin", [site_a["site_id"]], can_invite_users=True
    )

    assert (
        admin.post(
            "/api/v1/users/invite",
            json={"email": "s@example.com", "role": "super_admin", "site_ids": []},
        ).status_code
        == 403
    )
    assert (
        admin.post(
            "/api/v1/users/invite",
            json={
                "email": "s2@example.com",
                "role": "admin",
                "site_ids": [site_a["site_id"]],
            },
        ).status_code
        == 403
    )
    assert (
        admin.post(
            "/api/v1/users/invite",
            json={
                "email": "s3@example.com",
                "role": "analyst",
                "site_ids": [site_b["site_id"]],
            },
        ).status_code
        == 403
    )
    assert (
        admin.post(
            "/api/v1/users/invite",
            json={
                "email": "s4@example.com",
                "role": "viewer",
                "site_ids": [],
                "all_sites_access": True,
            },
        ).status_code
        == 403
    )
    assert (
        admin.patch(f"/api/v1/users/{admin_id}", json={"role": "super_admin"}).status_code
        == 403
    )
    assert (
        admin.patch(f"/api/v1/users/{viewer_id}", json={"role": "admin"}).status_code
        == 403
    )
    assert (
        admin.patch(
            "/api/v1/roles/role_admin/permissions",
            json={"permissions": {"users.manage": True}},
        ).status_code
        == 403
    )

    # Webhook delivery IDOR across tenants.
    row = WebhookDelivery(
        site_id=site_b["site_id"],
        event_id=f"evt_rbac_{secrets.token_hex(4)}",
        event_type="session.classified",
        target_url="https://hooks.example.com/x",
        target_url_redacted="https://hooks.example.com/x",
        status="failed",
        attempt_count=1,
        payload={},
    )
    db_session.add(row)
    db_session.commit()
    assert admin.get(f"/api/v1/webhooks/deliveries/{row.id}").status_code == 403
    assert admin.get(f"/api/v1/webhooks/deliveries/{row.id}/attempts").status_code == 403
    assert admin.post(f"/api/v1/webhooks/deliveries/{row.id}/retry").status_code == 403
    assert (
        admin.post(
            "/api/v1/realtime/ack", json={"site_id": site_b["site_id"], "ack_id": 1}
        ).status_code
        == 403
    )


def test_unverified_signup_and_anonymous_are_blocked_everywhere():
    anon = _client("anon")
    dash = anon.get("/dashboard", follow_redirects=False)
    assert dash.status_code == 302
    assert dash.headers["location"].startswith("/login?next=/dashboard")
    for url in (
        "/api/v1/auth/me",
        "/api/v1/users",
        "/api/v1/sessions",
        "/api/v1/sites",
        "/api/v1/stats/overview",
        "/metrics",
        "/api/v1/observability/summary",
        "/api/v1/audit-logs",
        "/api/v1/model/config",
    ):
        assert anon.get(url).status_code == 401, url
    assert (
        anon.get("/api/v1/users", headers={"Authorization": "Bearer wrong"}).status_code
        == 401
    )
    with pytest.raises(WebSocketDisconnect) as exc:
        with anon.websocket_connect("/ws/sessions?site_id=ALL"):
            pass
    assert exc.value.code == 4401

    uniq = secrets.token_hex(4)
    password = f"Signup!{secrets.token_hex(6)}Aa1"
    signup_client = _client("signup")
    res = signup_client.post(
        "/api/v1/auth/signup",
        json={
            "full_name": "Unverified User",
            "username": f"unverified_{uniq}",
            "email": f"unverified_{uniq}@example.com",
            "password": password,
            "website_name": "Unverified Site",
            "website_origin": f"https://unverified-{uniq}.example.com",
            "accept_terms": True,
        },
    )
    assert res.status_code == 201, res.text
    assert res.json()["role"] == "viewer"
    assert res.json()["authenticated"] is False
    # No session is issued and the pending account cannot sign in or
    # reach the dashboard/API/WS before email verification.
    assert "st_admin_session" not in res.headers.get("set-cookie", "")
    assert (
        _client()
        .post(
            "/api/v1/auth/login",
            json={"username": f"unverified_{uniq}@example.com", "password": password},
        )
        .status_code
        == 401
    )
    assert signup_client.get("/dashboard", follow_redirects=False).status_code == 302
    assert signup_client.get("/api/v1/auth/me").status_code == 401
    with pytest.raises(WebSocketDisconnect) as exc:
        with signup_client.websocket_connect("/ws/sessions?site_id=ALL"):
            pass
    assert exc.value.code == 4401


def test_websocket_origin_expiry_and_logout_reuse(db_session):
    sc = _super_admin()
    site_a, _ = _site(sc, "alpha")
    site_b, _ = _site(sc, "beta")
    viewer, password, viewer_id, email = _invite(sc, "viewer", [site_a["site_id"]])

    # Cross-tenant scope is refused.
    with pytest.raises(WebSocketDisconnect) as exc:
        with viewer.websocket_connect(f"/ws/sessions?site_id={site_b['site_id']}"):
            pass
    assert exc.value.code == 4403

    # CSWSH: a cookie-authenticated handshake from a foreign Origin is
    # refused even though the session itself is valid.
    with pytest.raises(WebSocketDisconnect) as exc:
        with viewer.websocket_connect(
            f"/ws/sessions?site_id={site_a['site_id']}",
            headers={"Origin": "https://evil.example.com"},
        ):
            pass
    assert exc.value.code == 4403

    # A loopback Origin does not ride a non-loopback host either.
    with pytest.raises(WebSocketDisconnect) as exc:
        with viewer.websocket_connect(
            f"/ws/sessions?site_id={site_a['site_id']}",
            headers={"Origin": "http://localhost"},
        ):
            pass
    assert exc.value.code == 4403

    # Same-origin and no-Origin (non-browser) handshakes still work.
    with viewer.websocket_connect(
        f"/ws/sessions?site_id={site_a['site_id']}",
        headers={"Origin": "http://testserver"},
    ):
        pass
    with viewer.websocket_connect(f"/ws/sessions?site_id={site_a['site_id']}"):
        pass

    # Expired server-side session: HTTP, dashboard and WS all refuse.
    db_session.expire_all()
    rows = (
        db_session.query(UserSession)
        .filter(UserSession.user_id == viewer_id, UserSession.revoked_at.is_(None))
        .all()
    )
    for row in rows:
        row.expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
            hours=1
        )
    db_session.commit()
    assert viewer.get("/api/v1/auth/me").status_code == 401
    assert viewer.get("/dashboard", follow_redirects=False).status_code == 302
    with pytest.raises(WebSocketDisconnect) as exc:
        with viewer.websocket_connect(f"/ws/sessions?site_id={site_a['site_id']}"):
            pass
    assert exc.value.code == 4401

    # Logout revokes the session; replaying the old cookie fails.
    fresh = _client("logout")
    assert (
        fresh.post(
            "/api/v1/auth/login", json={"username": email, "password": password}
        ).status_code
        == 200
    )
    cookie = fresh.cookies.get("st_admin_session")
    assert cookie
    assert fresh.post("/api/v1/auth/logout").status_code == 200
    replay = _client("replay")
    replay.cookies.set("st_admin_session", cookie)
    assert replay.get("/api/v1/auth/me").status_code == 401
    assert replay.get("/dashboard", follow_redirects=False).status_code == 302
    with pytest.raises(WebSocketDisconnect) as exc:
        with replay.websocket_connect("/ws/sessions?site_id=ALL"):
            pass
    assert exc.value.code == 4401
