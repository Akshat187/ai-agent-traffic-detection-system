"""
Global pytest configuration and fixtures for WebSense test suite.

Provides an isolated temporary database for the test run so tests do not depend
on or mutate developer/demo database files.
"""

import os
import tempfile

# Tests only talk to localhost / in-process ASGI. Inherited proxy variables
# (especially malformed bracketed NO_PROXY values in some sandboxes) break
# httpx client construction and leak into subprocess test servers, causing
# environment-dependent failures unrelated to the code under test.
for _proxy_var in (
    "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
    "all_proxy", "ALL_PROXY",
):
    os.environ.pop(_proxy_var, None)
os.environ["NO_PROXY"] = "127.0.0.1,localhost"
os.environ["no_proxy"] = "127.0.0.1,localhost"
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient

# Deterministic test-only admin credentials (set BEFORE importing app/settings)
TEST_ADMIN_USERNAME = os.environ.setdefault("ADMIN_USERNAME", "testadmin")
TEST_ADMIN_PASSWORD = os.environ.setdefault("ADMIN_PASSWORD", "TestOnlyAdminPass!2026")
TEST_ADMIN_API_KEY = os.environ.setdefault("ADMIN_API_KEY", "test_only_admin_key_sentinel_2026")
os.environ.setdefault("ADMIN_SESSION_SECRET", "test_only_session_signing_secret_sentinel_2026")
os.environ.setdefault("CORS_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000")
# Tests ingest synthetic payloads without a site; production default is
# ALLOW_ANONYMOUS_INGEST=false (Phase 4). Explicit opt-in for the suite.
os.environ.setdefault("ALLOW_ANONYMOUS_INGEST", "true")
TEST_ADMIN_HEADERS = {"X-Admin-Key": TEST_ADMIN_API_KEY}

import packages.database.db as db_module
from packages.database.models import SiteRecord, Base
from apps.api.auth import (
    _login_failure_limiter,
    generate_site_api_key,
    hash_site_api_key,
    mask_site_api_key,
)
from apps.api.main import app
from apps.api.config import settings
from apps.api.routes.sessions import _session_limiter, _ip_limiter
from apps.api.security import clear_ingest_origin_cache


@pytest.fixture(autouse=True)
def _clear_ingest_origin_cache():
    clear_ingest_origin_cache()
    yield
    clear_ingest_origin_cache()


@pytest.fixture(scope="session")
def test_db_path():
    """Creates a temporary sqlite file for the test session."""
    fd, path = tempfile.mkstemp(prefix="websense_test_", suffix=".db")
    os.close(fd)
    yield path
    try:
        if os.path.exists(path):
            os.remove(path)
    except Exception:
        pass


@pytest.fixture(scope="session", autouse=True)
def setup_test_database(test_db_path):
    """Sets up a clean database schema and seeds default sites for tests."""
    engine = create_engine(
        f"sqlite:///{test_db_path}",
        connect_args={"check_same_thread": False},
        echo=False
    )

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=5000")
        try:
            cur.execute("PRAGMA journal_mode=WAL")
        except Exception:
            pass
        cur.close()

    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    # Patch the global engine & SessionLocal in db_module
    orig_engine = db_module.engine
    orig_sessionlocal = db_module.SessionLocal
    orig_model_path = settings.MODEL_PATH
    fd_model, temp_model_path = tempfile.mkstemp(prefix="websense_test_model_", suffix=".joblib")
    os.close(fd_model)
    if os.path.exists(temp_model_path):
        os.remove(temp_model_path)
    settings.MODEL_PATH = temp_model_path

    db_module.engine = engine
    db_module.SessionLocal = TestingSessionLocal

    # Create all tables and run additive migrations
    db_module.init_db()

    # Ensure default sites exist (using cryptographic keys, never hardcoded defaults)
    with TestingSessionLocal() as session:
        default_sites = [
            {
                "site_id": settings.DEFAULT_SITE_ID,
                "name": "Meridian Honey-Suite (Official)",
                "allowed_origins": "http://localhost:8000,http://127.0.0.1:8000",
                "is_active": True,
            },
            {
                "site_id": settings.EXTENSION_SITE_ID,
                "name": "SentinelTrace Chrome Extension",
                "allowed_origins": "chrome-extension://testextension",
                "is_active": True,
            },
        ]
        for s_data in default_sites:
            if not session.query(SiteRecord).filter_by(site_id=s_data["site_id"]).first():
                raw_k = generate_site_api_key()
                session.add(
                    SiteRecord(
                        site_id=s_data["site_id"],
                        name=s_data["name"],
                        allowed_origins=s_data["allowed_origins"],
                        api_key=None,
                        api_key_hash=hash_site_api_key(raw_k),
                        api_key_prefix=mask_site_api_key(raw_k),
                        is_active=s_data["is_active"],
                    )
                )
        session.commit()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[db_module.get_db] = override_get_db

    yield

    app.dependency_overrides.pop(db_module.get_db, None)
    db_module.engine = orig_engine
    db_module.SessionLocal = orig_sessionlocal
    settings.MODEL_PATH = orig_model_path
    try:
        if os.path.exists(temp_model_path):
            os.remove(temp_model_path)
    except Exception:
        pass


@pytest.fixture(autouse=True)
def reset_rate_limiters():
    """Resets in-memory sliding window rate limiters before every test."""
    _session_limiter.reset()
    _ip_limiter.reset()
    _login_failure_limiter.reset_all()
    yield
    _session_limiter.reset()
    _ip_limiter.reset()
    _login_failure_limiter.reset_all()


@pytest.fixture(scope="session")
def admin_headers():
    """Valid administrator API key headers for tests exercising protected admin endpoints."""
    return dict(TEST_ADMIN_HEADERS)


@pytest.fixture(scope="session")
def client(setup_test_database):
    """FastAPI TestClient session-scoped fixture with lifespan context enabled."""
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def db_session(setup_test_database):
    """Provides an isolated SQLAlchemy session connected to the active test database."""
    session = db_module.SessionLocal()
    try:
        yield session
    finally:
        session.close()


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    for report in terminalreporter.stats.get("failed", []) + terminalreporter.stats.get("error", []):
        print(f"::error::FAILED {report.nodeid} :: {str(report.longrepr)[:400]}")
