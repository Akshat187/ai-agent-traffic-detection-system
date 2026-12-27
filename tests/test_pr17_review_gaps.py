"""PR #17: external-review gap fixes (pool, docs, CSP, limits, pins)."""
import re
from pathlib import Path

from apps.api.config import validate_deployment_config
from packages.database.db import engine_kwargs

ROOT = Path(__file__).resolve().parents[1]


def test_postgres_pool_hardening_kwargs():
    kw = engine_kwargs("postgresql+psycopg://u:p@host:5432/db")
    assert kw["pool_pre_ping"] is True
    assert kw["pool_recycle"] == 1800
    assert kw["pool_size"] == 5
    assert kw["max_overflow"] == 10
    assert kw["pool_timeout"] == 30


def test_sqlite_engine_kwargs_unchanged():
    kw = engine_kwargs("sqlite:///./data/x.db")
    assert kw == {"connect_args": {"check_same_thread": False}, "echo": False}
    assert "pool_pre_ping" not in kw


def test_alert_webhook_secret_pairing_validated():
    env = {"ENVIRONMENT": "production",
           "OPERATIONAL_ALERT_WEBHOOK_URL": "https://hooks.example.com/x"}
    result = validate_deployment_config(env)
    assert any("OPERATIONAL_ALERT_WEBHOOK_SECRET" in e for e in result["errors"])
    env2 = {"ENVIRONMENT": "production",
            "OPERATIONAL_ALERT_WEBHOOK_SECRET": "x" * 40}
    result2 = validate_deployment_config(env2)
    assert any("OPERATIONAL_ALERT_WEBHOOK_URL" in e for e in result2["errors"])


def test_dashboard_no_inline_handlers_or_scripts():
    html = (ROOT / "apps/web/templates/dashboard.html").read_text()
    assert "onclick=" not in html and "onchange=" not in html
    assert "<script>\n" not in html
    assert "dashboard-boot.js" in html
    assert "v1.2.0" not in html and "{{ app_version }}" in html
    js = (ROOT / "apps/web/public/dashboard.js").read_text()
    assert 'onclick="' not in js
    # session ids reach handlers via escaped JSON data-args, never raw
    assert "inspectSession('${s.session_id}')" not in js
    assert "data-action=\"inspectSession\"" in js
    assert (ROOT / "apps/web/public/dashboard-boot.js").exists()


def test_dashboard_strict_script_csp_in_main():
    main = (ROOT / "apps/api/main.py").read_text()
    assert 'path == "/dashboard"' in main
    assert '"script-src \'self\'; "' in main


def test_api_docs_gated_in_production():
    main = (ROOT / "apps/api/main.py").read_text()
    assert "ENABLE_API_DOCS" in main
    assert 'docs_url="/docs" if _API_DOCS_ENABLED else None' in main
    assert 'openapi_url="/openapi.json" if _API_DOCS_ENABLED else None' in main


def test_ingest_origin_cache_and_study_limiter_wired():
    main = (ROOT / "apps/api/main.py").read_text()
    assert "cached_site_origin_policies" in main
    security = (ROOT / "apps/api/security.py").read_text()
    assert "INGEST_ORIGIN_CACHE_TTL_SEC" in security
    sites = (ROOT / "apps/api/routes/sites.py").read_text()
    assert "clear_ingest_origin_cache()" in sites
    sessions = (ROOT / "apps/api/routes/sessions.py").read_text()
    assert sessions.count("_enforce_study_rate_limit(request)") == 2
    assert 'namespace="study_ip"' in sessions


def test_model_artifact_cross_worker_sync_wired():
    deps = (ROOT / "apps/api/dependencies.py").read_text()
    assert "_sync_model_artifact" in deps
    assert "load_model_artifact" in deps
    model = (ROOT / "apps/api/routes/model.py").read_text()
    assert "save_model_artifact" in model
    assert ".retrain.lock" in model
    dist = (ROOT / "apps/api/distributed.py").read_text()
    assert "KEY_MODEL_ARTIFACT" in dist


def test_requirements_exact_pinned_and_lock_present():
    req = (ROOT / "requirements.txt").read_text()
    for line in req.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            assert "==" in line, line
    lock = (ROOT / "requirements.lock").read_text()
    assert "fastapi==" in lock and "sqlalchemy==" in lock.lower()
    dockerfile = (ROOT / "docker/Dockerfile").read_text()
    assert "requirements.lock" in dockerfile


def test_dockerignore_excludes_eval_corpora():
    ignore = (ROOT / ".dockerignore").read_text()
    for entry in ("data/external", "data/benchmarks", "data/test",
                  "data/real/test", "paper_overleaf"):
        assert re.search(rf"^{re.escape(entry)}$", ignore, re.M), entry


def test_operations_ack_permission_doc_matches_code():
    ops = (ROOT / "docs" / "OPERATIONS.md").read_text()
    ack_line = [l for l in ops.splitlines() if "acknowledge" in l][0]
    assert "system.health.write" in ack_line


def test_windows_sqlite_lock_path_unquotes_drive():
    db = (ROOT / "packages/database/db.py").read_text()
    assert "unquote(url_str.split" in db
