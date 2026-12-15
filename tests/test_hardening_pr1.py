"""
PR #1 Security Hardening Regression Suite — Safe Defaults, SSRF Prevention,
Origin Restriction, Opt-In Demo Seeding, Security Headers, and Safe Enforcement.
"""

import socket
import uuid
import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import packages.database.db as db_module
from apps.api.config import settings
from apps.api.main import app, _ensure_default_sites
from apps.api.routes.sessions import _compute_mitigation_action
from apps.api.security import (
    WebhookValidationError,
    redact_url_for_log,
    send_safe_webhook,
    clear_ingest_origin_cache,
    validate_allowed_origins,
    validate_webhook_url,
)
from packages.database.models import AdminAuditLog, Base, SessionRecord, SiteRecord
from tests.conftest import TEST_ADMIN_HEADERS


def test_default_sites_never_use_wildcard_and_reject_bad_customer_origins(client, monkeypatch):
    """Default provisioned sites must use restrictive origins and customer CRUD rejects bare '*'."""
    # 1. Fresh DB provisions restrictive origins (never '*')
    mem_engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=mem_engine)
    MemSession = sessionmaker(bind=mem_engine)
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)
    monkeypatch.delenv("DEFAULT_SITE_ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("EXTENSION_ALLOWED_ORIGINS", raising=False)

    with MemSession() as db:
        _ensure_default_sites(db)
        meridian = db.query(SiteRecord).filter_by(site_id=settings.DEFAULT_SITE_ID).first()
        ext = db.query(SiteRecord).filter_by(site_id=settings.EXTENSION_SITE_ID).first()
        assert meridian is not None and meridian.allowed_origins != "*"
        assert "http://localhost:8000" in meridian.allowed_origins
        assert ext is not None and ext.allowed_origins == "" and ext.is_active is False

        # Tighten existing '*' default site row when PUBLIC_BASE_URL is configured
        meridian.allowed_origins = "*"
        ext.allowed_origins = "*"
        db.commit()
        monkeypatch.setenv("PUBLIC_BASE_URL", "https://sentinel.prod.example")
        _ensure_default_sites(db)
        db.refresh(meridian)
        db.refresh(ext)
        assert meridian.allowed_origins == "https://sentinel.prod.example"
        assert ext.allowed_origins == "" and ext.is_active is False
        hardened_audit = (
            db.query(AdminAuditLog)
            .filter(AdminAuditLog.action == "site.origins.hardened")
            .first()
        )
        assert hardened_audit is not None

    # 2. Validation rejects bare wildcard '*', empty origins, paths, and whitespace
    for bad in ("", "   ", "*", "https://ok.com, *", "https://example.com/path", "ftp://example.com"):
        with pytest.raises(ValueError):
            validate_allowed_origins(bad)

    assert validate_allowed_origins("https://Shop.Example.com/, *.example.net") == (
        "https://shop.example.com,*.example.net"
    )

    # 3. Authenticated site registration / update rejects '*' and omitted allowed_origins with 422
    res_missing = client.post(
        "/api/v1/sites",
        json={"name": "No Origin Site"},
        headers=TEST_ADMIN_HEADERS,
    )
    assert res_missing.status_code == 422

    res_star = client.post(
        "/api/v1/sites",
        json={"name": "Wildcard Site", "allowed_origins": "*"},
        headers=TEST_ADMIN_HEADERS,
    )
    assert res_star.status_code == 422

    res_ok = client.post(
        "/api/v1/sites",
        json={"name": "Strict Origin Site", "allowed_origins": "https://strict-store.example"},
        headers=TEST_ADMIN_HEADERS,
    )
    assert res_ok.status_code == 201
    site_id = res_ok.json()["site_id"]

    res_patch_star = client.patch(
        f"/api/v1/sites/{site_id}",
        json={"allowed_origins": "*"},
        headers=TEST_ADMIN_HEADERS,
    )
    assert res_patch_star.status_code == 422
    client.delete(f"/api/v1/sites/{site_id}", headers=TEST_ADMIN_HEADERS)


def test_ingest_preflight_blocks_evil_origin_when_no_site_is_wildcard(client, db_session):
    """When default sites use restrictive origins, unknown Origin preflight on /api/v1/sessions returns 403."""
    meridian = db_session.query(SiteRecord).filter_by(site_id=settings.DEFAULT_SITE_ID).first()
    ext = db_session.query(SiteRecord).filter_by(site_id=settings.EXTENSION_SITE_ID).first()
    orig_m, orig_e = meridian.allowed_origins, ext.allowed_origins
    orig_active = ext.is_active
    try:
        meridian.allowed_origins = "https://official.example"
        ext.allowed_origins = "chrome-extension://*"
        ext.is_active = True
        db_session.commit()
        clear_ingest_origin_cache()

        evil_opt = client.options(
            "/api/v1/sessions",
            headers={"Origin": "https://evil-attacker.example", "Access-Control-Request-Method": "POST"},
        )
        assert evil_opt.status_code == 403
        assert "access-control-allow-origin" not in evil_opt.headers

        wildcard_ext_opt = client.options(
            "/api/v1/sessions",
            headers={"Origin": "chrome-extension://abcdefghijklmnop", "Access-Control-Request-Method": "POST"},
        )
        assert wildcard_ext_opt.status_code == 403

        ext.allowed_origins = "chrome-extension://abcdefghijklmnop"
        db_session.commit()
        clear_ingest_origin_cache()
        ext_opt = client.options(
            "/api/v1/sessions",
            headers={"Origin": "chrome-extension://abcdefghijklmnop", "Access-Control-Request-Method": "POST"},
        )
        assert ext_opt.status_code == 204
    finally:
        meridian.allowed_origins = orig_m
        ext.allowed_origins = orig_e
        ext.is_active = orig_active
        db_session.commit()
        clear_ingest_origin_cache()


def test_demo_seeding_disabled_by_default_and_analytics_exclude_synthetic(client, db_session, monkeypatch, tmp_path):
    """Startup seeding is opt-in (ENABLE_DEMO_SEED=false) and stats/list exclude synthetic when DEMO_MODE=false."""
    # 1. Fresh empty DB with ENABLE_DEMO_SEED=false stays empty on startup
    iso_db_path = tmp_path / "empty_startup.db"
    iso_engine = create_engine(f"sqlite:///{iso_db_path}", connect_args={"check_same_thread": False})
    IsoSession = sessionmaker(autocommit=False, autoflush=False, bind=iso_engine)
    orig_engine, orig_sl = db_module.engine, db_module.SessionLocal
    monkeypatch.setattr(db_module, "engine", iso_engine)
    monkeypatch.setattr(db_module, "SessionLocal", IsoSession)
    monkeypatch.setenv("ENABLE_DEMO_SEED", "false")
    try:
        with TestClient(app):
            with IsoSession() as check_db:
                assert check_db.query(SessionRecord).count() == 0
    finally:
        monkeypatch.setattr(db_module, "engine", orig_engine)
        monkeypatch.setattr(db_module, "SessionLocal", orig_sl)

    # 2. Admin POST /api/v1/seed/demo returns 403 when disabled, 200 when enabled
    monkeypatch.setenv("ENABLE_DEMO_SEED", "false")
    monkeypatch.setenv("DEMO_MODE", "false")
    r_denied = client.post("/api/v1/seed/demo", headers=TEST_ADMIN_HEADERS)
    assert r_denied.status_code == 403

    monkeypatch.setenv("ENABLE_DEMO_SEED", "true")
    r_allowed = client.post("/api/v1/seed/demo?count_per_class=1&seed=999", headers=TEST_ADMIN_HEADERS)
    assert r_allowed.status_code == 200

    # 3. With DEMO_MODE=false, default stats/sessions exclude synthetic rows unless explicitly opted in
    real_sid = f"st_live_only_{uuid.uuid4().hex[:8]}"
    r_live = client.post(
        "/api/v1/sessions",
        json={
            "session_id": real_sid,
            "site_id": settings.DEFAULT_SITE_ID,
            "visitor_id": "vis_real_analytics_01",
            "task": "shopping",
            "seq": 1,
            "final": True,
            "start_time": 1700000000000.0,
            "end_time": 1700000006000.0,
            "duration_ms": 6000.0,
            "active_duration_ms": 4800.0,
            "is_synthetic": False,
            "data_source": "realtime_sdk",
            "mouse_events": [{"x": 100 + i * 8, "y": 140 + (i % 3) * 5, "t": 100 + i * 40, "type": "move"} for i in range(12)],
            "keyboard_events": [],
            "scroll_events": [{"t": 500, "scroll_y": 120, "delta_y": 120}],
            "click_events": [{"x": 200, "y": 160, "t": 1100, "target_category": "button", "is_trusted": True}],
            "task_actions": [],
        },
    )
    assert r_live.status_code == 200

    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("ENABLE_DEMO_SEED", "false")
    stats_default = client.get("/api/v1/stats/overview", headers=TEST_ADMIN_HEADERS).json()
    assert stats_default["demo_mode"] is False
    assert stats_default["demo_seed_enabled"] is False
    assert stats_default["synthetic_excluded"] is True
    assert stats_default["synthetic_session_count"] > 0

    sess_default = client.get("/api/v1/sessions?limit=200", headers=TEST_ADMIN_HEADERS).json()
    assert all(not row["is_synthetic"] for row in sess_default)
    assert any(row["session_id"] == real_sid for row in sess_default)

    sess_demo = client.get("/api/v1/sessions?source=DEMO&limit=200", headers=TEST_ADMIN_HEADERS).json()
    assert len(sess_demo) >= 1 and all(row["is_synthetic"] for row in sess_demo)

    stats_with_synth = client.get("/api/v1/stats/overview?include_synthetic=true", headers=TEST_ADMIN_HEADERS).json()
    assert stats_with_synth["synthetic_excluded"] is False
    assert stats_with_synth["total_sessions"] > stats_default["total_sessions"]


def test_webhook_ssrf_blocked_on_registration_and_delivery(client, monkeypatch):
    """Webhook registration and delivery block private/loopback/link-local IPs, HTTP, creds, DNS rebinding, and redirects."""
    bad_urls = [
        "http://hooks.example.com/alert",
        "https://localhost/internal",
        "https://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/secret",
        "https://192.168.1.10/hook",
        "https://[::1]/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://user:pass@hooks.example.com/hook",
        "https://metadata.google.internal/computeMetadata/v1/",
    ]
    for bad in bad_urls:
        with pytest.raises(WebhookValidationError):
            validate_webhook_url(bad, allow_http=False, allow_private=False, resolve_dns=False)
        reg = client.post(
            "/api/v1/sites",
            json={
                "name": "SSRF Probe",
                "allowed_origins": "https://probe.example",
                "webhook_url": bad,
            },
            headers=TEST_ADMIN_HEADERS,
        )
        assert reg.status_code == 422, f"Expected 422 for unsafe webhook {bad!r}, got {reg.status_code}"

    # DNS resolving to private IP must also fail closed at registration AND delivery
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))],
    )
    reg_dns = client.post(
        "/api/v1/sites",
        json={
            "name": "Rebind Probe",
            "allowed_origins": "https://probe.example",
            "webhook_url": "https://rebind.attacker.example/hook",
        },
        headers=TEST_ADMIN_HEADERS,
    )
    assert reg_dns.status_code == 422

    # Public DNS + blocked redirect test in send_safe_webhook
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", port))],
    )
    captured = {}

    class _FakeResp:
        def __init__(self, status_code: int):
            self.status_code = status_code

    class _FakeClient:
        def __init__(self, **kwargs):
            captured["client_kwargs"] = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, **kwargs):
            captured["post_url"] = url
            captured["post_kwargs"] = kwargs
            return _FakeResp(captured.get("resp_code", 200))

    monkeypatch.setattr(httpx, "Client", _FakeClient)
    captured["resp_code"] = 200
    assert send_safe_webhook("https://hooks.example.com/ingest?token=secret123", "k", {"a": 1}) is True
    assert captured["client_kwargs"]["follow_redirects"] is False
    assert captured["client_kwargs"]["trust_env"] is False
    assert captured["post_url"].startswith("https://93.184.215.14/")
    assert captured["post_kwargs"]["headers"]["Host"] == "hooks.example.com"
    assert captured["post_kwargs"]["extensions"]["sni_hostname"] == "hooks.example.com"

    # 3xx redirect must NOT succeed
    captured["resp_code"] = 302
    assert send_safe_webhook("https://hooks.example.com/ingest", "k", {"a": 1}) is False

    # URL log redaction removes secrets
    redacted = redact_url_for_log("https://user:pw@hooks.example.com:8443/cb?token=secret999#frag")
    assert "secret999" not in redacted
    assert "pw" not in redacted


def test_security_headers_csp_hsts_and_self_hosted_assets(client, monkeypatch):
    """Security headers, self-only CSP, conditional HSTS, and self-hosted Chart.js/Lucide/Tailwind render cleanly."""
    login_res = client.get("/login")
    assert login_res.status_code == 200
    assert login_res.headers.get("x-content-type-options") == "nosniff"
    assert login_res.headers.get("x-frame-options") == "DENY"
    assert login_res.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "permissions-policy" in login_res.headers
    assert "frame-ancestors 'none'" in login_res.headers.get("content-security-policy", "")
    assert "strict-transport-security" not in login_res.headers

    dash_res = client.get("/dashboard", headers=TEST_ADMIN_HEADERS)
    assert dash_res.status_code == 200
    assert dash_res.headers.get("x-frame-options") == "SAMEORIGIN"
    csp = dash_res.headers.get("content-security-policy", "")
    assert "frame-ancestors 'self'" in csp
    assert "object-src 'none'" in csp
    # Dashboard assets are self-hosted: no CDN/font origins anywhere.
    for external in ("cdn.tailwindcss.com", "cdn.jsdelivr.net", "unpkg.com",
                     "fonts.googleapis.com", "fonts.gstatic.com"):
        assert external not in dash_res.text
        assert external not in login_res.text
        assert external not in csp
    assert "/static/vendor/tailwind.css" in dash_res.text
    assert "/static/vendor/chart.umd.min.js" in dash_res.text
    assert "/static/vendor/lucide.min.js" in dash_res.text
    assert 'integrity="sha384-' in dash_res.text
    assert "script-src 'self';" in csp
    assert "'unsafe-inline'" not in csp.split("style-src")[0]
    assert "style-src 'self' 'unsafe-inline';" in csp
    for asset in ("tailwind.css", "chart.umd.min.js", "lucide.min.js"):
        asset_res = client.get(f"/static/vendor/{asset}")
        assert asset_res.status_code == 200
        assert len(asset_res.content) > 1000

    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    https_res = client.get("/healthz", headers={"X-Forwarded-Proto": "https"})
    assert https_res.status_code == 200
    assert https_res.headers.get("strict-transport-security") == "max-age=31536000; includeSubDomains"


def test_enforcement_defaults_monitor_and_never_hard_blocks_uncertain(client):
    """Monitor mode always yields ALLOW, UNCERTAIN never hard-BLOCKs, and advisory metadata is explicit."""
    monitor_site = SiteRecord(site_id="s_mon", name="Mon", allowed_origins="https://a.com", enforcement_mode="monitor", risk_threshold=50)
    assert _compute_mitigation_action(monitor_site, "AGENTIC_AI", 99.0) == "ALLOW"

    block_site = SiteRecord(site_id="s_blk", name="Blk", allowed_origins="https://a.com", enforcement_mode="block", risk_threshold=50)
    assert _compute_mitigation_action(block_site, "UNCERTAIN", 95.0) == "CHALLENGE"
    assert _compute_mitigation_action(block_site, "TRADITIONAL_AUTOMATION", 95.0) == "BLOCK"

    res = client.post(
        "/api/v1/sessions",
        json={
            "session_id": f"st_adv_{uuid.uuid4().hex[:8]}",
            "site_id": settings.DEFAULT_SITE_ID,
            "task": "general",
            "seq": 1,
            "final": True,
            "start_time": 1700000000000.0,
            "end_time": 1700000003000.0,
            "duration_ms": 3000.0,
            "mouse_events": [{"x": 100, "y": 100, "t": 100, "type": "move"}],
            "keyboard_events": [],
            "scroll_events": [],
            "click_events": [],
            "task_actions": [],
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["action"] == "ALLOW"
    assert body["advisory_only"] is True
    assert body["enforcement_enforced_by"] == "customer_integration"
