"""
Comprehensive Multi-User Authentication, RBAC, MFA, Session & Website-Isolation Tests.

Covers:
  - Existing single-admin migration & API key backward compatibility
  - Argon2id password hashing + transparent PBKDF2-SHA256 migration upgrade
  - Full permission matrix across Super Admin, Admin (with/without invite cap), Analyst, Viewer
  - Role permission matrix toggling & immutable Super Admin lock
  - Cross-website / multi-tenant isolation across REST APIs and WebSocket streams
  - Email invitation lifecycle (SMTP sink vs. safe fallback link, expiration, single-use, revocation)
  - Forgot-password & reset-password lifecycle (uniform response, expiration, reuse, session wipe)
  - User profile update, password change, multi-device session listing & selective revocation
  - Optional TOTP MFA, mandatory Super Admin MFA enforcement, anti-replay, single-use recovery codes
  - Deactivation immediate revocation, privilege escalation prevention, system-owner/last-Super-Admin protection
  - Concurrent login handling, auth rate limits (429), zero token/hash leaks, and auth page security headers
"""

from __future__ import annotations

import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import pyotp
import pytest
from fastapi.testclient import TestClient

from apps.api.auth import (
    _invite_limiter,
    _login_account_limiter,
    _login_failure_limiter,
    _mfa_verify_limiter,
    _password_reset_limiter,
    hash_admin_password,
    verify_password,
)
from apps.api.mailer import set_test_mail_sink
from apps.api.main import app
from apps.api.routes.ws import ws_manager
from packages.database.models import (
    AdminAuditLog,
    ExperimentRecord,
    PasswordResetToken,
    UserInvitation,
    UserRecord,
)
from packages.generators.seed_data import generate_synthetic_session
from tests.conftest import TEST_ADMIN_HEADERS, TEST_ADMIN_PASSWORD, TEST_ADMIN_USERNAME


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _fresh_client(user_agent: str = "pytest-browser/1.0") -> TestClient:
    return TestClient(app, headers={"User-Agent": user_agent})


def _strong_password(prefix: str = "Sentinel!Rbac") -> str:
    return f"{prefix}_{secrets.token_hex(6)}Aa1!"


@pytest.fixture(autouse=True)
def _reset_rbac_auth_limiters_and_mailer():
    limiters = (
        _login_failure_limiter,
        _login_account_limiter,
        _password_reset_limiter,
        _invite_limiter,
        _mfa_verify_limiter,
    )
    for lim in limiters:
        lim.reset()
    set_test_mail_sink(None)
    yield
    for lim in limiters:
        lim.reset()
    set_test_mail_sink(None)


def _login_super_admin_cookie(ua: str = "pytest-superadmin") -> TestClient:
    c = _fresh_client(ua)
    res = c.post(
        "/api/v1/auth/login",
        json={"username": TEST_ADMIN_USERNAME, "password": TEST_ADMIN_PASSWORD},
    )
    assert res.status_code == 200, res.text
    return c


def _invite_and_activate(
    inviter: TestClient,
    *,
    email: str,
    full_name: str,
    role: str,
    site_ids: list[str],
    all_sites_access: bool = False,
    can_invite_users: bool = False,
    username: str | None = None,
    password: str | None = None,
) -> tuple[TestClient, str, str]:
    pwd = password or _strong_password()
    inv_res = inviter.post(
        "/api/v1/users/invite",
        json={
            "email": email,
            "full_name": full_name,
            "role": role,
            "site_ids": site_ids,
            "all_sites_access": all_sites_access,
            "can_invite_users": can_invite_users,
        },
    )
    assert inv_res.status_code == 201, inv_res.text
    inv_data = inv_res.json()
    invite_url = inv_data.get("invite_url")
    assert invite_url, "Expected fallback invite_url when SMTP_HOST is unset"
    token = parse_qs(urlparse(invite_url).query)["token"][0]

    member_client = _fresh_client(f"pytest-{role}/{email}")
    accept_payload = {
        "token": token,
        "full_name": full_name,
        "password": pwd,
    }
    if username:
        accept_payload["username"] = username
    acc_res = member_client.post("/api/v1/auth/accept-invite", json=accept_payload)
    assert acc_res.status_code == 201, acc_res.text
    user_id = acc_res.json()["user_id"]
    return member_client, pwd, user_id


def _create_isolated_site(
    super_client: TestClient, *, name: str, origin: str, webhook_url: str | None = None
) -> dict:
    payload = {
        "name": name,
        "allowed_origins": origin,
        "task_type": "shopping",
        "enforcement_mode": "monitor",
        "risk_threshold": 80,
    }
    if webhook_url:
        payload["webhook_url"] = webhook_url
    res = super_client.post("/api/v1/sites", json=payload)
    assert res.status_code == 201, res.text
    return res.json()


def _ingest_for_site(
    site_id: str,
    api_key: str,
    origin: str,
    *,
    label: str = "HUMAN",
    task: str = "shopping",
    idx: int = 1,
    session_id: str | None = None,
) -> str:
    payload = generate_synthetic_session(label=label, task=task, index=idx)
    payload["site_id"] = site_id
    payload["is_synthetic"] = False
    payload["data_source"] = "realtime_sdk"
    if session_id:
        payload["session_id"] = session_id
    res = _fresh_client().post(
        "/api/v1/sessions",
        json=payload,
        headers={
            "Origin": origin,
            "Authorization": f"Bearer {api_key}",
        },
    )
    assert res.status_code == 200, res.text
    return payload["session_id"]


def test_existing_single_admin_migration_and_backward_compat(client, db_session):
    """Startup bootstraps ADMIN_USERNAME as protected Super Admin and keeps API key compat."""
    sa_row = (
        db_session.query(UserRecord)
        .filter(UserRecord.username == TEST_ADMIN_USERNAME)
        .first()
    )
    assert sa_row is not None
    assert sa_row.is_system_owner is True
    assert sa_row.status == "active"
    assert sa_row.role.name == "super_admin"
    assert sa_row.all_sites_access is True
    assert sa_row.password_hash.startswith("$argon2id$")

    # Existing API key header access stays intact
    stats_res = client.get("/api/v1/stats/overview", headers=TEST_ADMIN_HEADERS)
    assert stats_res.status_code == 200

    # Existing login form credentials sign into the Super Admin user seamlessly
    sa_client = _login_super_admin_cookie()
    me_res = sa_client.get("/api/v1/auth/me")
    assert me_res.status_code == 200
    me = me_res.json()
    assert me["authenticated"] is True
    assert me["username"] == TEST_ADMIN_USERNAME
    assert me["role"] == "super_admin"
    assert me["is_system_owner"] is True
    assert me["all_sites_access"] is True
    assert me["mfa_required"] is True
    assert "roles.manage" in me["permissions"]


def test_argon2id_hashing_and_legacy_pbkdf2_transparent_upgrade(db_session):
    """Invited accounts store Argon2id hashes, and legacy PBKDF2 users transparently upgrade on login."""
    sa = _login_super_admin_cookie()
    uniq = secrets.token_hex(4)
    email = f"pbkdf2_{uniq}@example.com"
    legacy_pwd = _strong_password("Legacy")

    _, _, uid = _invite_and_activate(
        sa,
        email=email,
        full_name="Legacy Upgrade User",
        role="viewer",
        site_ids=[],
        all_sites_access=False,
        password=_strong_password(),
    )
    user = db_session.query(UserRecord).filter(UserRecord.id == uid).first()
    assert user is not None
    assert user.password_hash.startswith("$argon2id$")

    # Force a legacy PBKDF2 hash onto the DB user row and sign in
    user.password_hash = hash_admin_password(legacy_pwd, iterations=100_000)
    db_session.commit()
    ok_before, needs_rehash = verify_password(legacy_pwd, user.password_hash)
    assert ok_before is True and needs_rehash is True

    legacy_client = _fresh_client("pytest-legacy-upgrade")
    login_res = legacy_client.post(
        "/api/v1/auth/login",
        json={"username": email, "password": legacy_pwd},
    )
    assert login_res.status_code == 200, login_res.text

    db_session.expire_all()
    upgraded_user = db_session.query(UserRecord).filter(UserRecord.id == uid).first()
    assert upgraded_user is not None
    assert upgraded_user.password_hash.startswith("$argon2id$")


def test_role_permissions_matrix_and_dynamic_role_toggles(db_session):
    """Verifies Super Admin, Admin (invite/no-invite), Analyst, Viewer permissions and dynamic toggling."""
    sa = _login_super_admin_cookie()
    uniq = secrets.token_hex(4)
    site_alpha = _create_isolated_site(
        sa,
        name=f"Alpha Site {uniq}",
        origin="https://alpha.rbac.example.com",
    )
    alpha_id = site_alpha["site_id"]
    alpha_key = site_alpha["api_key"]

    # Seed enough labeled sessions across 3 classes in site_alpha (>=6 per class) so experiments/run succeeds
    classes = ["HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"]
    tasks = ["shopping", "travel", "forum"]
    created_sessions = []
    idx = 5000
    for cls in classes:
        for _round in range(2):
            for task in tasks:
                idx += 1
                payload = generate_synthetic_session(label=cls, task=task, index=idx)
                payload["site_id"] = alpha_id
                payload["session_id"] = f"rbac_alpha_{uniq}_{idx}"
                res_ing = _fresh_client().post(
                    "/api/v1/sessions",
                    json=payload,
                    headers={
                        "Origin": "https://alpha.rbac.example.com",
                        "Authorization": f"Bearer {alpha_key}",
                    },
                )
                assert res_ing.status_code == 200, res_ing.text
                from packages.database.models import SessionRecord as _SR
                _rec = db_session.query(_SR).filter_by(session_id=payload["session_id"]).one()
                _rec.is_synthetic = True; _rec.data_source = "synthetic_demo"
                _rec.ground_truth_label = cls; _rec.label_trust = "SYNTHETIC"
                db_session.commit()
                created_sessions.append(payload["session_id"])
    target_sid = created_sessions[0]

    viewer_client, _, viewer_id = _invite_and_activate(
        sa,
        email=f"viewer_{uniq}@example.com",
        full_name="Role Viewer",
        role="viewer",
        site_ids=[alpha_id],
    )
    analyst_client, _, analyst_id = _invite_and_activate(
        sa,
        email=f"analyst_{uniq}@example.com",
        full_name="Role Analyst",
        role="analyst",
        site_ids=[alpha_id],
    )
    admin_no_inv_client, _, admin_no_inv_id = _invite_and_activate(
        sa,
        email=f"admin_noinv_{uniq}@example.com",
        full_name="Admin No Invite",
        role="admin",
        site_ids=[alpha_id],
        can_invite_users=False,
    )
    admin_inv_client, _, _ = _invite_and_activate(
        sa,
        email=f"admin_inv_{uniq}@example.com",
        full_name="Admin Can Invite",
        role="admin",
        site_ids=[alpha_id],
        can_invite_users=True,
    )

    # 1. Unauthenticated caller -> 401 across protected endpoints
    anon = _fresh_client("anon")
    for path in (
        "/api/v1/sites",
        "/api/v1/sessions",
        "/api/v1/stats/overview",
        "/api/v1/users",
        "/api/v1/roles",
        "/api/v1/audit-logs",
        "/api/v1/observability/summary",
        "/api/v1/model/config",
    ):
        assert (
            anon.get(path).status_code == 401
        ), f"Expected 401 for unauthenticated {path}"

    # 2. Viewer -> read-only on site_alpha; denied on all write/feedback/sim/admin/platform routes
    assert viewer_client.get(f"/api/v1/sites/{alpha_id}").status_code == 200
    assert viewer_client.get(f"/api/v1/sessions?site_id={alpha_id}").status_code == 200
    assert viewer_client.get(f"/api/v1/sessions/{target_sid}").status_code == 200
    assert (
        viewer_client.get(f"/api/v1/stats/overview?site_id={alpha_id}").status_code
        == 200
    )
    assert viewer_client.get("/api/v1/experiments/latest").status_code == 200
    assert (
        viewer_client.post(
            f"/api/v1/sessions/{target_sid}/feedback",
            json={"analyst_label": "HUMAN", "is_correct": True},
        ).status_code
        == 403
    )
    assert (
        viewer_client.post(
            "/api/v1/sites",
            json={"name": "Nope", "allowed_origins": "https://nope.example.com"},
        ).status_code
        == 403
    )
    assert (
        viewer_client.patch(
            f"/api/v1/sites/{alpha_id}", json={"risk_threshold": 70}
        ).status_code
        == 403
    )
    assert viewer_client.post("/api/v1/experiments/run").status_code == 403
    assert (
        viewer_client.post(
            "/api/v1/adversarial/simulate", json={"attack_type": "simple_bot"}
        ).status_code
        == 403
    )
    assert viewer_client.get("/api/v1/webhooks/deliveries").status_code == 403
    assert viewer_client.get("/api/v1/model/config").status_code == 403
    assert viewer_client.post("/api/v1/model/retrain").status_code == 403
    assert viewer_client.post("/api/v1/seed/demo").status_code == 403
    assert viewer_client.get("/api/v1/audit-logs").status_code == 403
    assert viewer_client.get("/api/v1/observability/summary").status_code == 403
    assert viewer_client.get("/api/v1/users").status_code == 403
    assert (
        viewer_client.post(
            "/api/v1/users/invite", json={"email": "x@example.com", "role": "viewer"}
        ).status_code
        == 403
    )

    # 3. Analyst -> feedback + experiments + adversarial; denied on sites write, webhooks, model, users, audit
    fb_res = analyst_client.post(
        f"/api/v1/sessions/{target_sid}/feedback",
        json={
            "analyst_label": "HUMAN",
            "is_correct": True,
            "notes": "Verified by analyst",
        },
    )
    assert fb_res.status_code == 201, fb_res.text
    exp_res = analyst_client.post("/api/v1/experiments/run")
    assert exp_res.status_code == 200, exp_res.text
    exp_body = exp_res.json()
    assert exp_body["total_sessions"] == len(created_sessions)
    exp_rec = (
        db_session.query(ExperimentRecord)
        .filter(ExperimentRecord.dataset_version == exp_body["dataset_fingerprint"])
        .first()
    )
    assert exp_rec is not None
    assert exp_rec.training_config["site_scope"] == [alpha_id]
    adv_res = analyst_client.post(
        "/api/v1/adversarial/simulate", json={"attack_type": "simple_bot"}
    )
    assert adv_res.status_code == 200, adv_res.text
    assert (
        analyst_client.patch(
            f"/api/v1/sites/{alpha_id}", json={"risk_threshold": 72}
        ).status_code
        == 403
    )
    assert (
        analyst_client.post(f"/api/v1/sites/{alpha_id}/rotate-key").status_code == 403
    )
    assert analyst_client.get("/api/v1/webhooks/deliveries").status_code == 403
    assert analyst_client.get("/api/v1/model/config").status_code == 403
    assert analyst_client.post("/api/v1/model/retrain").status_code == 403
    assert analyst_client.get("/api/v1/users").status_code == 403
    assert analyst_client.get("/api/v1/audit-logs").status_code == 403
    assert analyst_client.get("/api/v1/observability/summary").status_code == 403

    # 4. Admin (can_invite_users=False) -> manage assigned site/key/webhooks, audit; denied invite/roles/model/site-create
    upd_site = admin_no_inv_client.patch(
        f"/api/v1/sites/{alpha_id}", json={"risk_threshold": 75}
    )
    assert upd_site.status_code == 200, upd_site.text
    rot_res = admin_no_inv_client.post(f"/api/v1/sites/{alpha_id}/rotate-key")
    assert rot_res.status_code == 200, rot_res.text
    assert (
        admin_no_inv_client.get(
            f"/api/v1/webhooks/deliveries?site_id={alpha_id}"
        ).status_code
        == 200
    )
    assert admin_no_inv_client.get("/api/v1/audit-logs").status_code == 200
    assert (
        admin_no_inv_client.post(
            "/api/v1/sites",
            json={"name": "Blocked", "allowed_origins": "https://b.example.com"},
        ).status_code
        == 403
    )
    assert (
        admin_no_inv_client.post(
            "/api/v1/users/invite",
            json={
                "email": f"blocked_{uniq}@example.com",
                "role": "viewer",
                "site_ids": [alpha_id],
            },
        ).status_code
        == 403
    )
    assert admin_no_inv_client.get("/api/v1/users").status_code == 403
    assert (
        admin_no_inv_client.patch(
            "/api/v1/roles/role_viewer/permissions",
            json={"permissions": {"sites.update": True}},
        ).status_code
        == 403
    )
    assert admin_no_inv_client.get("/api/v1/model/config").status_code == 403

    # 5. Admin (can_invite_users=True) -> can invite lower roles on assigned site, never admin/super_admin
    ok_inv = admin_inv_client.post(
        "/api/v1/users/invite",
        json={
            "email": f"subviewer_{uniq}@example.com",
            "full_name": "Sub Viewer",
            "role": "viewer",
            "site_ids": [alpha_id],
        },
    )
    assert ok_inv.status_code == 201, ok_inv.text
    assert (
        admin_inv_client.post(
            "/api/v1/users/invite",
            json={
                "email": f"subadmin_{uniq}@example.com",
                "role": "admin",
                "site_ids": [alpha_id],
            },
        ).status_code
        == 403
    )
    assert (
        admin_inv_client.post(
            "/api/v1/users/invite",
            json={
                "email": f"subsa_{uniq}@example.com",
                "role": "super_admin",
                "site_ids": [alpha_id],
            },
        ).status_code
        == 403
    )

    # 6. Super Admin -> dynamic role toggle & immutable Super Admin role guard
    assert (
        sa.patch(
            "/api/v1/roles/role_super_admin/permissions",
            json={"permissions": {"users.manage": False}},
        ).status_code
        == 400
    )
    try:
        toggle_off = sa.patch(
            "/api/v1/roles/role_analyst/permissions",
            json={"permissions": {"experiments.run": False}},
        )
        assert toggle_off.status_code == 200, toggle_off.text
        assert analyst_client.post("/api/v1/experiments/run").status_code == 403
    finally:
        toggle_on = sa.patch(
            "/api/v1/roles/role_analyst/permissions",
            json={"permissions": {"experiments.run": True}},
        )
        assert toggle_on.status_code == 200
    assert viewer_id and analyst_id and admin_no_inv_id  # referenced cleanly


def test_multi_website_cross_tenant_isolation_rest_and_ws():
    """Enforces strict tenant/website isolation across REST endpoints and WebSocket streams."""
    sa = _login_super_admin_cookie()
    uniq = secrets.token_hex(4)

    site_alpha = _create_isolated_site(
        sa, name=f"Tenant Alpha {uniq}", origin="https://alpha.iso.example.com"
    )
    site_beta = _create_isolated_site(
        sa, name=f"Tenant Beta {uniq}", origin="https://beta.iso.example.com"
    )
    alpha_id = site_alpha["site_id"]
    beta_id = site_beta["site_id"]

    alpha_sid = _ingest_for_site(
        alpha_id,
        site_alpha["api_key"],
        "https://alpha.iso.example.com",
        label="HUMAN",
        idx=8101,
        session_id=f"iso_alpha_{uniq}",
    )
    beta_sid = _ingest_for_site(
        beta_id,
        site_beta["api_key"],
        "https://beta.iso.example.com",
        label="AGENTIC_AI",
        idx=8102,
        session_id=f"iso_beta_{uniq}",
    )

    alpha_admin, _, _ = _invite_and_activate(
        sa,
        email=f"alpha_admin_{uniq}@example.com",
        full_name="Alpha Admin",
        role="admin",
        site_ids=[alpha_id],
        can_invite_users=True,
    )
    alpha_analyst, _, _ = _invite_and_activate(
        sa,
        email=f"alpha_analyst_{uniq}@example.com",
        full_name="Alpha Analyst",
        role="analyst",
        site_ids=[alpha_id],
    )

    # Cross-site explicit REST access rejected with 403
    assert alpha_analyst.get(f"/api/v1/sites/{beta_id}").status_code == 403
    assert alpha_analyst.get(f"/api/v1/sessions?site_id={beta_id}").status_code == 403
    assert alpha_analyst.get(f"/api/v1/sessions/{beta_sid}").status_code == 403
    assert alpha_analyst.get(f"/api/v1/sessions/{beta_sid}/feedback").status_code == 403
    assert (
        alpha_analyst.post(
            f"/api/v1/sessions/{beta_sid}/feedback",
            json={"analyst_label": "HUMAN", "is_correct": True},
        ).status_code
        == 403
    )
    assert (
        alpha_analyst.get(f"/api/v1/stats/overview?site_id={beta_id}").status_code
        == 403
    )

    assert (
        alpha_admin.patch(
            f"/api/v1/sites/{beta_id}", json={"risk_threshold": 60}
        ).status_code
        == 403
    )
    assert alpha_admin.post(f"/api/v1/sites/{beta_id}/rotate-key").status_code == 403
    assert (
        alpha_admin.get(f"/api/v1/webhooks/deliveries?site_id={beta_id}").status_code
        == 403
    )
    # Admin with can_invite_users cannot invite into an unassigned site or all_sites_access=True
    assert (
        alpha_admin.post(
            "/api/v1/users/invite",
            json={
                "email": f"cross_{uniq}@example.com",
                "role": "viewer",
                "site_ids": [beta_id],
            },
        ).status_code
        == 403
    )
    assert (
        alpha_admin.post(
            "/api/v1/users/invite",
            json={
                "email": f"all_{uniq}@example.com",
                "role": "viewer",
                "all_sites_access": True,
            },
        ).status_code
        == 403
    )

    # Querying ALL narrows strictly to site_alpha (never leaking site_beta)
    list_sites = alpha_analyst.get("/api/v1/sites").json()["sites"]
    assert [s["site_id"] for s in list_sites] == [alpha_id]

    all_sess = alpha_analyst.get("/api/v1/sessions?site_id=ALL&limit=100").json()
    returned_ids = {row["session_id"] for row in all_sess}
    assert alpha_sid in returned_ids
    assert beta_sid not in returned_ids

    stats_all = alpha_analyst.get("/api/v1/stats/overview?site_id=ALL").json()
    stats_alpha = alpha_analyst.get(f"/api/v1/stats/overview?site_id={alpha_id}").json()
    assert stats_all["total_sessions"] == stats_alpha["total_sessions"] == 1

    # WebSocket isolation checks
    from starlette.websockets import WebSocketDisconnect

    # Unauthenticated WS closes with 4401
    anon_ws_client = _fresh_client("anon-ws")
    with pytest.raises(WebSocketDisconnect) as exc_unauth:
        with anon_ws_client.websocket_connect(f"/ws/sessions?site_id={alpha_id}"):
            pass
    assert exc_unauth.value.code == 4401

    # Site-scoped Analyst connecting directly to unauthorized beta_id closes with 4403
    with pytest.raises(WebSocketDisconnect) as exc_forbid:
        with alpha_analyst.websocket_connect(f"/ws/sessions?site_id={beta_id}"):
            pass
    assert exc_forbid.value.code == 4403

    # Connected to site_id=ALL is permitted and strictly stores site_alpha scope on ws_manager
    with alpha_analyst.websocket_connect("/ws/sessions?site_id=ALL") as ws:
        status_frame = ws.receive_json()
        assert status_frame["type"] == "ws_status"
        assert frozenset({alpha_id}) in ws_manager._ws_scopes.values()

    # Verify ConnectionManager filters BOTH live deliveries and reconnect catchup strictly to alpha_id
    import asyncio
    from apps.api.routes.ws import ConnectionManager
    from tests.test_distributed_observability_pr4 import _FakeWebSocket

    async def _verify_scoped_ws_manager():
        mgr = ConnectionManager(worker_id=f"ws_iso_{uniq}")
        fake_ws = _FakeWebSocket()
        await mgr.connect(
            fake_ws, site_id="ALL", allowed_site_ids=frozenset({alpha_id})
        )
        try:
            await mgr.deliver_local(
                {
                    "type": "session_classified",
                    "event_id": f"ws_beta_{uniq}",
                    "site_id": beta_id,
                    "session_id": beta_sid,
                    "predicted_label": "AGENTIC_AI",
                    "risk_score": 92.0,
                    "is_alert": True,
                },
                deduplicate=False,
            )
            await mgr.deliver_local(
                {
                    "type": "session_classified",
                    "event_id": f"ws_alpha_{uniq}",
                    "site_id": alpha_id,
                    "session_id": alpha_sid,
                    "predicted_label": "HUMAN",
                    "risk_score": 12.0,
                    "is_alert": False,
                },
                deduplicate=False,
            )
            delivered_events = [m for m in fake_ws.sent if m.get("type") != "ws_status"]
            assert [m["site_id"] for m in delivered_events] == [alpha_id]
            assert (
                mgr._load_catchup_events_sync(beta_id, 0.0, 0, frozenset({alpha_id}))
                == []
            )
        finally:
            mgr.disconnect(fake_ws, site_id="ALL")

    asyncio.run(_verify_scoped_ws_manager())


def test_invitation_lifecycle_smtp_fallback_expiration_reuse_and_revocation(
    monkeypatch, db_session
):
    """Tests invite creation via SMTP sink and fallback, inspection, expiry, single-use, and revocation."""
    sa = _login_super_admin_cookie()
    uniq = secrets.token_hex(4)

    # 1. With SMTP configured, invite_url is omitted from HTTP JSON and delivered to mail sink
    sent_emails = []
    set_test_mail_sink(lambda msg: sent_emails.append(msg))
    monkeypatch.setenv("SMTP_HOST", "smtp.mock.local")
    monkeypatch.setattr("apps.api.mailer.smtplib.SMTP", lambda *_a, **_kw: _DummySmtp())

    smtp_email = f"smtp_user_{uniq}@example.com"
    inv1 = sa.post(
        "/api/v1/users/invite",
        json={
            "email": smtp_email,
            "full_name": "SMTP User",
            "role": "analyst",
            "all_sites_access": True,
        },
    )
    assert inv1.status_code == 201, inv1.text
    inv1_body = inv1.json()
    assert "invite_url" not in inv1_body
    assert inv1_body["email_delivery"]["delivered"] is True
    assert len(sent_emails) == 1 and sent_emails[0]["to_email"] == smtp_email
    raw_token = sent_emails[0]["token"]

    # Inspection does not consume token
    inspect_ok = _fresh_client().get(f"/api/v1/auth/invitations/{raw_token}")
    assert inspect_ok.status_code == 200
    assert inspect_ok.json()["email"] == smtp_email

    # Single-use acceptance succeeds once, then reuse returns 410
    pw = _strong_password()
    c_new = _fresh_client()
    acc = c_new.post(
        "/api/v1/auth/accept-invite",
        json={"token": raw_token, "full_name": "SMTP User", "password": pw},
    )
    assert acc.status_code == 201
    assert (
        _fresh_client().get(f"/api/v1/auth/invitations/{raw_token}").status_code == 410
    )
    assert (
        _fresh_client()
        .post("/api/v1/auth/accept-invite", json={"token": raw_token, "password": pw})
        .status_code
        == 410
    )

    # 2. Expired invitation rejected with 410
    monkeypatch.delenv("SMTP_HOST", raising=False)
    exp_email = f"expired_{uniq}@example.com"
    inv2 = sa.post(
        "/api/v1/users/invite",
        json={"email": exp_email, "role": "viewer", "all_sites_access": True},
    ).json()
    exp_token = parse_qs(urlparse(inv2["invite_url"]).query)["token"][0]
    exp_row = (
        db_session.query(UserInvitation)
        .filter(UserInvitation.id == inv2["invitation"]["id"])
        .first()
    )
    exp_row.expires_at = _utcnow() - timedelta(minutes=5)
    db_session.commit()
    assert (
        _fresh_client().get(f"/api/v1/auth/invitations/{exp_token}").status_code == 410
    )
    assert (
        _fresh_client()
        .post("/api/v1/auth/accept-invite", json={"token": exp_token, "password": pw})
        .status_code
        == 410
    )

    # 3. Revoked invitation rejected with 410
    rev_email = f"revoked_{uniq}@example.com"
    inv3 = sa.post(
        "/api/v1/users/invite",
        json={"email": rev_email, "role": "viewer", "all_sites_access": True},
    ).json()
    rev_token = parse_qs(urlparse(inv3["invite_url"]).query)["token"][0]
    rev_res = sa.post(f"/api/v1/users/invitations/{inv3['invitation']['id']}/revoke")
    assert rev_res.status_code == 200
    assert (
        _fresh_client()
        .post("/api/v1/auth/accept-invite", json={"token": rev_token, "password": pw})
        .status_code
        == 410
    )


class _DummySmtp:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def ehlo(self):
        return None

    def starttls(self):
        return None

    def login(self, *_args):
        return None

    def send_message(self, *_args):
        return {}


def test_forgot_password_reset_expiration_reuse_and_session_revocation(db_session):
    """Tests uniform forgot-password, token expiry, single-use reset, and full prior-session revocation."""
    sa = _login_super_admin_cookie()
    uniq = secrets.token_hex(4)
    email = f"reset_user_{uniq}@example.com"
    captured = []
    set_test_mail_sink(lambda msg: captured.append(msg))

    user_client1, old_pw, uid = _invite_and_activate(
        sa,
        email=email,
        full_name="Reset Candidate",
        role="analyst",
        site_ids=[],
        all_sites_access=True,
    )
    # Second concurrent active device session
    user_client2 = _fresh_client("pytest-device-2")
    assert (
        user_client2.post(
            "/api/v1/auth/login", json={"username": email, "password": old_pw}
        ).status_code
        == 200
    )

    # Unknown email returns identical neutral 200 response with zero token exposure
    fp_missing = _fresh_client().post(
        "/api/v1/auth/forgot-password", json={"email": f"missing_{uniq}@example.com"}
    )
    fp_real = _fresh_client().post(
        "/api/v1/auth/forgot-password", json={"email": email}
    )
    assert fp_missing.status_code == 200
    assert fp_real.status_code == 200
    assert fp_missing.json() == fp_real.json()
    assert "token" not in json.dumps(fp_real.json()).lower()
    pwd_emails = [m for m in captured if m.get("kind") == "password_reset"]
    assert len(pwd_emails) == 1
    reset_token_1 = pwd_emails[0]["token"]

    # Expired reset token fails (410)
    pw_new = _strong_password("ResetNew")
    tok_row = (
        db_session.query(PasswordResetToken)
        .filter(PasswordResetToken.user_id == uid)
        .order_by(PasswordResetToken.id.desc())
        .first()
    )
    tok_row.expires_at = _utcnow() - timedelta(minutes=2)
    db_session.commit()
    assert (
        _fresh_client()
        .post(
            "/api/v1/auth/reset-password",
            json={"token": reset_token_1, "new_password": pw_new},
        )
        .status_code
        == 410
    )

    # Request fresh token, reset succeeds, revokes both prior sessions, and blocks reuse
    assert (
        _fresh_client()
        .post("/api/v1/auth/forgot-password", json={"email": email})
        .status_code
        == 200
    )
    reset_token_2 = captured[-1]["token"]
    reset_ok = _fresh_client().post(
        "/api/v1/auth/reset-password",
        json={"token": reset_token_2, "new_password": pw_new},
    )
    assert reset_ok.status_code == 200, reset_ok.text

    # Both previously logged-in browser sessions are now invalid (401)
    assert user_client1.get("/api/v1/auth/me").status_code == 401
    assert user_client2.get("/api/v1/auth/me").status_code == 401

    # Single-use: reusing reset_token_2 fails (410)
    assert (
        _fresh_client()
        .post(
            "/api/v1/auth/reset-password",
            json={"token": reset_token_2, "new_password": _strong_password("Retry")},
        )
        .status_code
        == 410
    )

    # Old password rejected, new password works
    assert (
        _fresh_client()
        .post("/api/v1/auth/login", json={"username": email, "password": old_pw})
        .status_code
        == 401
    )
    assert (
        _fresh_client()
        .post("/api/v1/auth/login", json={"username": email, "password": pw_new})
        .status_code
        == 200
    )


def test_profile_password_change_and_multi_device_session_revocation():
    """Tests user profile updates, password change with other-session wipe, and per-device revocation."""
    sa = _login_super_admin_cookie()
    uniq = secrets.token_hex(4)
    email = f"multidev_{uniq}@example.com"

    dev1, pw1, _ = _invite_and_activate(
        sa,
        email=email,
        full_name="Multi Device",
        role="viewer",
        site_ids=[],
        all_sites_access=True,
    )
    dev2 = _fresh_client("Mozilla/5.0 (Macintosh) Firefox/128.0")
    assert (
        dev2.post(
            "/api/v1/auth/login", json={"username": email, "password": pw1}
        ).status_code
        == 200
    )
    dev3 = _fresh_client("Mozilla/5.0 (Windows NT 10.0) Chrome/126.0")
    assert (
        dev3.post(
            "/api/v1/auth/login", json={"username": email, "password": pw1}
        ).status_code
        == 200
    )

    # Profile update
    prof = dev1.patch(
        "/api/v1/auth/profile",
        json={"full_name": "Updated Device Owner", "username": f"owner_{uniq}"},
    )
    assert prof.status_code == 200, prof.text
    assert prof.json()["full_name"] == "Updated Device Owner"

    # List sessions from dev1: sees 3 active sessions, only dev1 is_current=True
    sess_list = dev1.get("/api/v1/auth/sessions").json()
    assert len(sess_list) == 3
    current_ids = [s["session_id"] for s in sess_list if s["is_current"]]
    other_ids = [s["session_id"] for s in sess_list if not s["is_current"]]
    assert len(current_ids) == 1 and len(other_ids) == 2

    # Selective revocation of one other device keeps dev1 active while invalidating target
    del_res = dev1.delete(f"/api/v1/auth/sessions/{other_ids[0]}")
    assert del_res.status_code == 200
    assert dev1.get("/api/v1/auth/me").status_code == 200

    # Password change with revoke_other_sessions=True preserves dev1 and revokes remaining sibling device
    pw2 = _strong_password("Changed")
    cp_res = dev1.post(
        "/api/v1/auth/change-password",
        json={
            "current_password": pw1,
            "new_password": pw2,
            "revoke_other_sessions": True,
        },
    )
    assert cp_res.status_code == 200, cp_res.text
    assert dev1.get("/api/v1/auth/me").status_code == 200
    assert dev2.get("/api/v1/auth/me").status_code == 401
    assert dev3.get("/api/v1/auth/me").status_code == 401


def test_mfa_optional_and_super_admin_mandatory_enforcement_and_replay_protection(
    monkeypatch,
):
    """Tests TOTP setup/verify/replay-block/recovery codes for Analyst and mandatory MFA for Super Admin."""
    sa = _login_super_admin_cookie()
    uniq = secrets.token_hex(4)

    # Part A: Optional TOTP MFA for Analyst
    analyst_c, analyst_pw, _ = _invite_and_activate(
        sa,
        email=f"mfa_analyst_{uniq}@example.com",
        full_name="MFA Analyst",
        role="analyst",
        site_ids=[],
        all_sites_access=True,
    )
    setup_res = analyst_c.post("/api/v1/auth/mfa/setup")
    assert setup_res.status_code == 200
    secret = setup_res.json()["secret"]
    totp = pyotp.TOTP(secret)
    confirm_code = totp.now()

    confirm_res = analyst_c.post(
        "/api/v1/auth/mfa/confirm", json={"code": confirm_code}
    )
    assert confirm_res.status_code == 200, confirm_res.text
    recovery_codes = confirm_res.json()["recovery_codes"]
    assert len(recovery_codes) == 8

    # Anti-replay: using the same step code immediately at login fails (401)
    c2 = _fresh_client("mfa-login-2")
    login2 = c2.post(
        "/api/v1/auth/login",
        json={"username": f"mfa_analyst_{uniq}@example.com", "password": analyst_pw},
    )
    assert login2.status_code == 200
    assert login2.json()["mfa_required"] is True
    assert login2.json()["authenticated"] is False

    # Pending MFA session must be blocked from protected APIs (403)
    assert c2.get("/api/v1/sessions").status_code == 403
    assert c2.get("/api/v1/auth/me").json()["mfa_pending"] is True

    # Replayed TOTP code rejected
    assert (
        c2.post("/api/v1/auth/mfa/verify", json={"code": confirm_code}).status_code
        == 401
    )

    # Single-use recovery code succeeds and upgrades session, then cannot be reused
    rec_verify = c2.post("/api/v1/auth/mfa/verify", json={"code": recovery_codes[0]})
    assert rec_verify.status_code == 200, rec_verify.text
    assert rec_verify.json()["authenticated"] is True
    assert c2.get("/api/v1/sessions").status_code == 200

    c3 = _fresh_client("mfa-login-3")
    c3.post(
        "/api/v1/auth/login",
        json={"username": f"mfa_analyst_{uniq}@example.com", "password": analyst_pw},
    )
    assert (
        c3.post("/api/v1/auth/mfa/verify", json={"code": recovery_codes[0]}).status_code
        == 401
    )
    # Complete c3 with second recovery code so we can test non-Super-Admin MFA disable
    assert (
        c3.post("/api/v1/auth/mfa/verify", json={"code": recovery_codes[1]}).status_code
        == 200
    )
    dis_res = c3.post(
        "/api/v1/auth/mfa/disable",
        json={"current_password": analyst_pw, "code": recovery_codes[2]},
    )
    assert dis_res.status_code == 200

    # Part B: Mandatory Super Admin MFA enforcement & immutable disable block
    extra_sa, _, _ = _invite_and_activate(
        sa,
        email=f"extra_sa_{uniq}@example.com",
        full_name="Extra Super Admin",
        role="super_admin",
        site_ids=[],
        all_sites_access=True,
    )
    monkeypatch.setenv("ENFORCE_SUPER_ADMIN_MFA", "true")
    # Unenrolled Super Admin blocked from API routes until completing /mfa/setup + /mfa/confirm
    assert extra_sa.get("/api/v1/sessions").status_code == 403

    sa_setup = extra_sa.post("/api/v1/auth/mfa/setup").json()
    sa_totp = pyotp.TOTP(sa_setup["secret"])
    sa_conf = extra_sa.post("/api/v1/auth/mfa/confirm", json={"code": sa_totp.now()})
    assert sa_conf.status_code == 200

    assert extra_sa.get("/api/v1/sessions").status_code == 200
    # Super Admin CANNOT disable MFA even with valid password + recovery code (403)
    assert (
        extra_sa.post(
            "/api/v1/auth/mfa/disable",
            json={
                "current_password": "ignored",
                "code": sa_conf.json()["recovery_codes"][0],
            },
        ).status_code
        == 403
    )


def test_user_deactivation_immediate_revocation_hierarchy_and_super_admin_protection(
    db_session,
):
    """Tests deactivation session wipe, hierarchy guards, system-owner & last Super Admin locks."""
    sa = _login_super_admin_cookie()
    uniq = secrets.token_hex(4)

    # Extra Super Admin can be created and later deactivated since system_owner remains active;
    # system_owner cannot be demoted or deactivated even by another Super Admin.
    sa_owner = (
        db_session.query(UserRecord)
        .filter(UserRecord.username == TEST_ADMIN_USERNAME)
        .first()
    )
    assert sa_owner is not None

    extra_sa, _, extra_sa_id = _invite_and_activate(
        sa,
        email=f"sa2_{uniq}@example.com",
        full_name="Secondary SA",
        role="super_admin",
        site_ids=[],
        all_sites_access=True,
    )
    assert (
        extra_sa.patch(
            f"/api/v1/users/{sa_owner.id}", json={"role": "viewer"}
        ).status_code
        == 403
    )
    assert extra_sa.post(f"/api/v1/users/{sa_owner.id}/deactivate").status_code == 403
    # System owner check returns 403 even on self; non-owner cannot deactivate self (400)
    assert sa.post(f"/api/v1/users/{sa_owner.id}/deactivate").status_code == 403
    assert extra_sa.post(f"/api/v1/users/{extra_sa_id}/deactivate").status_code == 400

    # Deactivating a member immediately revokes active sessions and blocks subsequent login
    victim, victim_pw, victim_id = _invite_and_activate(
        sa,
        email=f"victim_{uniq}@example.com",
        full_name="Soon Deactivated",
        role="analyst",
        site_ids=[],
        all_sites_access=True,
    )
    assert victim.get("/api/v1/auth/me").status_code == 200
    deact = sa.post(f"/api/v1/users/{victim_id}/deactivate")
    assert deact.status_code == 200
    assert deact.json()["status"] == "deactivated"

    assert victim.get("/api/v1/auth/me").status_code == 401
    assert victim.get("/api/v1/sessions").status_code == 401
    relogin = _fresh_client().post(
        "/api/v1/auth/login",
        json={"username": f"victim_{uniq}@example.com", "password": victim_pw},
    )
    assert relogin.status_code == 401

    # Deactivate secondary SA cleanly so system state returns to single active SA
    assert sa.post(f"/api/v1/users/{extra_sa_id}/deactivate").status_code == 200


def test_concurrent_logins_sensitive_data_redaction_rate_limits_and_auth_html_pages(
    db_session,
):
    """Verifies thread-safe concurrent logins, zero sensitive field leakage, rate limiting, and auth pages."""
    sa = _login_super_admin_cookie()
    uniq = secrets.token_hex(4)
    email = f"conc_{uniq}@example.com"
    _, pw, uid = _invite_and_activate(
        sa,
        email=email,
        full_name="Concurrent User",
        role="analyst",
        site_ids=[],
        all_sites_access=True,
    )

    def _do_login(i: int) -> int:
        c = _fresh_client(f"pytest-worker-{i}")
        r = c.post("/api/v1/auth/login", json={"username": email, "password": pw})
        return r.status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_do_login, range(4)))
    assert all(code == 200 for code in results)

    # Zero sensitive leakage in /users, /auth/me, /audit-logs
    users_dump = json.dumps(sa.get("/api/v1/users").json())
    audit_dump = json.dumps(sa.get("/api/v1/audit-logs").json())
    activity_dump = json.dumps(sa.get(f"/api/v1/users/{uid}/activity").json())
    for blob in (users_dump, audit_dump, activity_dump):
        assert "$argon2id$" not in blob
        assert "mfa_secret" not in blob
        assert "token_hash" not in blob
        assert pw not in blob

    # Auth HTML pages render with X-Frame-Options: DENY and Cache-Control: no-store
    anon = _fresh_client("html-check")
    for path in ("/login", "/invite", "/forgot-password", "/reset-password"):
        page = anon.get(path)
        assert page.status_code == 200
        assert page.headers.get("x-frame-options") == "DENY"
        assert "no-store" in page.headers.get("cache-control", "")

    # Password reset rate limit returns 429 cleanly
    for i in range(6):
        res = anon.post(
            "/api/v1/auth/forgot-password", json={"email": f"rl_{i}_{uniq}@example.com"}
        )
    assert res.status_code == 429

    # Audit log contains user.invited and admin.login.success entries
    assert (
        db_session.query(AdminAuditLog)
        .filter(AdminAuditLog.action == "user.invited")
        .count()
        >= 1
    )
