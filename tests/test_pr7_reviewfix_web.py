"""PR #7 review-fix regressions: blockers 1, 2 and 5 (web slice).

1. Extension wildcard retirement (case-insensitive, wildcard token anywhere
   in the comma list, env exact-ID replacement / rotation).
2. Forwarded host/proto poisoning (rightmost entry, strict validation).
5. PUBLIC_BASE_URL guard before commit / token invalidation.
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException, Request
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from apps.api.config import settings
from apps.api.main import _ensure_default_sites
from apps.api.routes.auth import _public_origin as auth_public_origin
from apps.api.routes.sites import _resolve_public_origin as sites_public_origin
from apps.api.routes.users import _public_origin as users_public_origin
from packages.database.models import (
    Base,
    PasswordResetToken,
    RoleRecord,
    SiteRecord,
    UserInvitation,
    UserRecord,
)
from tests.conftest import TEST_ADMIN_HEADERS

EXACT_ID = "chrome-extension://abcdefgh12345678"
NEW_ID = "chrome-extension://newextensionid9999"


# --------------------------------------------------------------------------
# Blocker 1: extension wildcard retirement / env replacement / rotation
# --------------------------------------------------------------------------

def _mem_db_with_extension(monkeypatch, existing_origins, *, env_policy=None,
                           existing_active=True):
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)
    monkeypatch.delenv("DEFAULT_SITE_ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("RAILWAY_ENVIRONMENT", raising=False)
    if env_policy is None:
        monkeypatch.delenv("EXTENSION_ALLOWED_ORIGINS", raising=False)
        monkeypatch.setattr(settings, "EXTENSION_ALLOWED_ORIGINS", "")
    else:
        monkeypatch.setenv("EXTENSION_ALLOWED_ORIGINS", env_policy)
        monkeypatch.setattr(settings, "EXTENSION_ALLOWED_ORIGINS", env_policy)
    engine = create_engine("sqlite:///:memory:",
                           connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    session.add(SiteRecord(site_id=settings.DEFAULT_SITE_ID, name="Default",
                           allowed_origins="https://default.example",
                           is_active=True))
    session.add(SiteRecord(site_id=settings.EXTENSION_SITE_ID, name="Ext",
                           allowed_origins=existing_origins,
                           is_active=existing_active))
    session.add(SiteRecord(site_id="site_customer_other", name="Other",
                           allowed_origins="*,https://customer.example",
                           is_active=True))
    session.commit()
    return session


def _ext_row(db):
    db.expire_all()
    return db.query(SiteRecord).filter_by(
        site_id=settings.EXTENSION_SITE_ID).first()


@pytest.mark.parametrize("existing", [
    "chrome-extension://*",
    "CHROME-EXTENSION://*",
    " Chrome-Extension://* ",
    "*",
    "chrome-extension://*,https://x.example",
    "https://x.example,chrome-extension://*",
    "https://x.example,*",
    "*,https://x.example",
    f"{EXACT_ID},CHROME-EXTENSION://*",
])
def test_extension_wildcard_anywhere_retired_without_env(monkeypatch, existing):
    db = _mem_db_with_extension(monkeypatch, existing)
    try:
        _ensure_default_sites(db)
        ext = _ext_row(db)
        assert ext.allowed_origins == ""
        assert ext.is_active is False
        # Customer legacy wildcard tokens are also retired; explicit
        # origins survive and the site stays active.
        other = db.query(SiteRecord).filter_by(
            site_id="site_customer_other").first()
        assert other.allowed_origins == "https://customer.example"
        assert other.is_active is True
    finally:
        db.close()


@pytest.mark.parametrize("existing", [
    "chrome-extension://*",
    "CHROME-EXTENSION://*",
    "*",
    "chrome-extension://*,https://x.example",
    "",
])
def test_env_exact_id_replaces_wildcard_row(monkeypatch, existing):
    db = _mem_db_with_extension(monkeypatch, existing, env_policy=EXACT_ID,
                                existing_active=False)
    try:
        _ensure_default_sites(db)
        ext = _ext_row(db)
        assert ext.allowed_origins == EXACT_ID
        assert ext.is_active is True
    finally:
        db.close()


def test_env_exact_id_rotation_updates_existing_row(monkeypatch):
    db = _mem_db_with_extension(monkeypatch, EXACT_ID, env_policy=NEW_ID,
                                existing_active=False)
    try:
        _ensure_default_sites(db)
        ext = _ext_row(db)
        assert ext.allowed_origins == NEW_ID
        assert ext.is_active is True
    finally:
        db.close()


def test_exact_id_preserved_without_env(monkeypatch):
    db = _mem_db_with_extension(monkeypatch, EXACT_ID)
    try:
        _ensure_default_sites(db)
        ext = _ext_row(db)
        assert ext.allowed_origins == EXACT_ID
        assert ext.is_active is True
    finally:
        db.close()


@pytest.mark.parametrize("env_policy,expected_origins,expected_active", [
    ("CHROME-EXTENSION://*", "", False),
    ("*", "", False),
    (f"{EXACT_ID},chrome-extension://*", EXACT_ID, True),
])
def test_env_wildcard_never_activates_extension(
        monkeypatch, env_policy, expected_origins, expected_active):
    db = _mem_db_with_extension(monkeypatch, EXACT_ID, env_policy=env_policy)
    try:
        _ensure_default_sites(db)
        ext = _ext_row(db)
        assert ext.allowed_origins == expected_origins
        assert ext.is_active is expected_active
    finally:
        db.close()


# --------------------------------------------------------------------------
# Blocker 2: forwarded host/proto
# --------------------------------------------------------------------------

def _request(headers=None, host="app.example.com", scheme="https"):
    raw = [(b"host", host.encode())]
    for name, value in (headers or {}).items():
        raw.append((name.lower().encode(), value.encode()))
    return Request({
        "type": "http", "method": "GET", "scheme": scheme,
        "server": (host, 443), "path": "/", "query_string": b"",
        "headers": raw, "client": ("127.0.0.1", 12345),
    })


@pytest.fixture
def trust_proxy(monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "")
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)


def test_forwarded_host_proto_rightmost_wins(trust_proxy):
    req = _request({
        "x-forwarded-host": "evil.example, app.example.com",
        "x-forwarded-proto": "http, https",
    })
    assert auth_public_origin(req) == "https://app.example.com"
    assert users_public_origin(req) == "https://app.example.com"
    assert sites_public_origin(req) == "https://app.example.com"


@pytest.mark.parametrize("bad_host", [
    "evil.example/reset?x=",
    "evil.example/reset",
    "app.example.com@evil.example",
    "user:pass@app.example.com",
    "app.example.com?x=1",
    "app.example.com#frag",
    "app.example.com\\@evil.example",
    "app.example.com:0",
    "app.example.com:99999",
    "app.example.com:abc",
    "app.example.com:-443",
    "app.example.com:+443",
    "app.example.com:",
    "app.example.com:443:1",
    ":443",
    "app..example.com",
    "-app.example.com",
    "app-.example.com",
    "app_example.com",
    "*.example.com",
    "app.example.com,",
    "app example.com",
    "app.example.com.",
    "[::1",
    "::1",
    "%65vil.example",
])
def test_forwarded_host_anomalies_rejected(trust_proxy, bad_host):
    req = _request({"x-forwarded-host": bad_host,
                    "x-forwarded-proto": "https"})
    for fn in (auth_public_origin, users_public_origin):
        with pytest.raises(HTTPException) as exc:
            fn(req)
        assert exc.value.status_code == 503
    # Site embed origin must never mint the attacker host either.
    assert "evil" not in sites_public_origin(req)
    assert sites_public_origin(req) == "https://your-sentineltrace-origin"


@pytest.mark.parametrize("bad_proto", [
    "https://evil.example#",
    "javascript",
    "https:evil",
    "https, javascript",
    "//evil.example",
    "",
])
def test_forwarded_proto_anomalies_rejected(trust_proxy, bad_proto):
    # Empty proto header falls back to the request scheme; only non-empty
    # invalid values are anomalies. Skip the empty case expectation change:
    req = _request({"x-forwarded-host": "app.example.com",
                    "x-forwarded-proto": bad_proto})
    if bad_proto == "":
        assert auth_public_origin(req) == "https://app.example.com"
        return
    for fn in (auth_public_origin, users_public_origin):
        with pytest.raises(HTTPException) as exc:
            fn(req)
        assert exc.value.status_code == 503
    assert sites_public_origin(req) == "https://your-sentineltrace-origin"


@pytest.mark.parametrize("good_host,expected", [
    ("app.example.com:8443", "https://app.example.com:8443"),
    ("APP.Example.COM", "https://app.example.com"),
    ("127.0.0.1:8000", "https://127.0.0.1:8000"),
    ("[::1]:8000", "https://[::1]:8000"),
    ("localhost:8000", "https://localhost:8000"),
])
def test_forwarded_host_valid_forms(trust_proxy, good_host, expected):
    req = _request({"x-forwarded-host": good_host,
                    "x-forwarded-proto": "https"})
    assert auth_public_origin(req) == expected


def test_forwarded_headers_ignored_without_trust(monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "")
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
    req = _request({"x-forwarded-host": "evil.example",
                    "x-forwarded-proto": "https"}, host="prod.example.com")
    with pytest.raises(HTTPException) as exc:
        auth_public_origin(req)
    assert exc.value.status_code == 503
    assert sites_public_origin(req) == "https://your-sentineltrace-origin"


def test_public_base_url_wins_over_forwarded(trust_proxy, monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL",
                        "https://canonical.example.com/")
    req = _request({"x-forwarded-host": "evil.example",
                    "x-forwarded-proto": "javascript"})
    assert auth_public_origin(req) == "https://canonical.example.com"
    assert users_public_origin(req) == "https://canonical.example.com"
    assert sites_public_origin(req) == "https://canonical.example.com"


# --------------------------------------------------------------------------
# Blocker 5: guard before commit / token invalidation
# --------------------------------------------------------------------------

def _make_user(db_session, email):
    role = db_session.query(RoleRecord).first()
    if role is None:
        role = RoleRecord(id="role_pr7fix", name="viewer",
                          display_name="Viewer", hierarchy_rank=25)
        db_session.add(role)
        db_session.commit()
    user = UserRecord(
        id=f"usr_pr7fix_{uuid.uuid4().hex[:12]}", email=email,
        username=f"pr7fix_{uuid.uuid4().hex[:8]}", full_name="PR7 Fix",
        password_hash="unused", role_id=role.id, status="active",
    )
    db_session.add(user)
    db_session.commit()
    return user


def test_forgot_password_misconfigured_no_oracle_no_token_damage(
        client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "")
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
    uniq = uuid.uuid4().hex[:10]
    email = f"pr7fix_{uniq}@example.com"
    user = _make_user(db_session, email)
    prior = PasswordResetToken(
        id=f"prt_pr7fix_{uniq}", user_id=user.id,
        token_hash=f"hash_pr7fix_{uniq}",
        expires_at=datetime.now(timezone.utc).replace(tzinfo=None)
        + timedelta(minutes=30),
        used_at=None,
        created_at=datetime.now(timezone.utc).replace(tzinfo=None),
    )
    db_session.add(prior)
    db_session.commit()
    try:
        headers = {"Host": "prod.example.com"}
        res_existing = client.post("/api/v1/auth/forgot-password",
                                   json={"email": email}, headers=headers)
        res_missing = client.post(
            "/api/v1/auth/forgot-password",
            json={"email": f"missing_{uniq}@example.com"}, headers=headers)
        # Identical response: no account-enumeration oracle.
        assert res_existing.status_code == res_missing.status_code == 503
        assert res_existing.json() == res_missing.json()
        db_session.expire_all()
        rows = db_session.query(PasswordResetToken).filter_by(
            user_id=user.id).all()
        assert len(rows) == 1  # no new token committed/discarded
        assert rows[0].used_at is None  # prior token not invalidated
    finally:
        db_session.query(PasswordResetToken).filter_by(
            user_id=user.id).delete()
        db_session.query(UserRecord).filter_by(id=user.id).delete()
        db_session.commit()


def test_invite_misconfigured_atomic_no_pending_no_supersede(
        client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "")
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
    uniq = uuid.uuid4().hex[:10]
    email = f"invite_pr7fix_{uniq}@example.com"
    role = db_session.query(RoleRecord).filter_by(name="viewer").first() \
        or db_session.query(RoleRecord).first()
    assert role is not None, "RBAC roles must be seeded for invite test"
    prior = UserInvitation(
        id=f"inv_pr7fix_{uniq}", email=email, full_name="Prior",
        role_id=role.id, site_ids=[], all_sites_access=False,
        can_invite_users=False, token_hash=f"invhash_pr7fix_{uniq}",
        invited_by_user_id=None, status="pending",
        expires_at=datetime.now(timezone.utc).replace(tzinfo=None)
        + timedelta(hours=72),
        created_at=datetime.now(timezone.utc).replace(tzinfo=None),
    )
    db_session.add(prior)
    db_session.commit()
    try:
        res = client.post(
            "/api/v1/users/invite",
            json={"email": email, "full_name": "New", "role": "viewer",
                  "site_ids": []},
            headers={**TEST_ADMIN_HEADERS, "Host": "prod.example.com"},
        )
        assert res.status_code == 503, res.text
        db_session.expire_all()
        rows = db_session.query(UserInvitation).filter_by(email=email).all()
        assert len(rows) == 1  # no committed pending invitation
        assert rows[0].id == prior.id
        assert rows[0].status == "pending"  # prior not superseded
    finally:
        db_session.query(UserInvitation).filter_by(email=email).delete()
        db_session.commit()


def test_invite_forwarded_attacker_prefix_not_in_link(
        client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "")
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    uniq = uuid.uuid4().hex[:10]
    email = f"invite_fwd_{uniq}@example.com"
    try:
        res = client.post(
            "/api/v1/users/invite",
            json={"email": email, "full_name": "Fwd", "role": "viewer",
                  "site_ids": []},
            headers={**TEST_ADMIN_HEADERS, "Host": "prod.example.com",
                     "X-Forwarded-Host": "evil.example, app.example.com",
                     "X-Forwarded-Proto": "http, https"},
        )
        assert res.status_code == 201, res.text
        invite_url = res.json().get("invite_url") or ""
        if invite_url:  # present when SMTP unconfigured (test default)
            assert invite_url.startswith("https://app.example.com/invite?")
            assert "evil.example" not in invite_url
    finally:
        db_session.query(UserInvitation).filter_by(email=email).delete()
        db_session.commit()
