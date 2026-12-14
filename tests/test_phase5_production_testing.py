"""Phase 5 production-testing contracts.

These tests pin the production surface that must not drift silently:
OpenAPI paths, error shapes, SDK serving, migration chain integrity,
frozen dataset integrity, generator determinism, config sanity, CI
workflow guarantees, and a bounded detection latency smoke check.
They deliberately assert contracts, not implementation details.
"""

import hashlib
import json
import statistics
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

from tests.conftest import TEST_ADMIN_HEADERS


def test_openapi_critical_paths_contract(client):
    spec = client.get("/openapi.json")
    assert spec.status_code == 200
    paths = spec.json()["paths"]
    for path, methods in {
        "/healthz": {"get"},
        "/readyz": {"get"},
        "/metrics": {"get"},
        "/api/v1/sessions": {"post"},
        "/api/v1/auth/login": {"post"},
        "/api/v1/sites": {"get"},
        "/api/v1/observability/summary": {"get"},
    }.items():
        assert path in paths, f"missing OpenAPI path {path}"
        assert methods <= set(paths[path]), f"{path} missing {methods}"


def test_error_response_contract(client):
    missing = client.get("/api/v1/definitely-not-a-route-phase5")
    assert missing.status_code == 404
    assert "detail" in missing.json()

    invalid = client.post("/api/v1/sessions", json={"bogus": True})
    assert invalid.status_code in (401, 403, 422)
    assert "detail" in invalid.json()


def test_health_and_readiness_contract(client):
    health = client.get("/healthz")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "healthy"
    assert body["version"]
    assert body["model_version"]

    ready = client.get("/readyz", headers=TEST_ADMIN_HEADERS)
    assert ready.status_code in (200, 503)
    rbody = ready.json()
    assert rbody["status"] in ("ready", "degraded", "unavailable")
    assert rbody["database"] in ("connected", "error")
    if ready.status_code == 200:
        assert rbody["database"] == "connected"


def test_sentinel_js_sdk_contract(client):
    res = client.get("/sentinel.js")
    assert res.status_code == 200
    assert "javascript" in res.headers.get("content-type", "")
    assert "sdk_version" in res.text
    assert "sentinel:action" in res.text
    # Legacy alias must keep redirecting to the canonical SDK.
    legacy = client.get("/collector.js", follow_redirects=False)
    assert legacy.status_code in (301, 307, 308)
    assert legacy.headers["location"].endswith("/sentinel.js")


def test_migration_chain_is_single_headed_and_reversible():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    config = Config(str(REPO_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(REPO_ROOT / "alembic"))
    script = ScriptDirectory.from_config(config)
    heads = script.get_heads()
    assert len(heads) == 1, f"expected single migration head, got {heads}"
    revisions = list(script.walk_revisions())
    assert len(revisions) >= 5
    for rev in revisions:
        module = rev.module
        assert callable(getattr(module, "upgrade", None)), rev.revision
        assert callable(getattr(module, "downgrade", None)), rev.revision
    # Chain must be linear back to base (no branches/merges).
    downs = [r.down_revision for r in revisions]
    assert downs.count(None) == 1


def test_frozen_test_dataset_matches_manifest():
    manifest_path = REPO_ROOT / "data" / "test" / "FROZEN_MANIFEST.json"
    manifest = json.loads(manifest_path.read_text())
    files = manifest["files"]
    assert manifest["file_count"] == len(files)
    assert len(files) >= 300
    for rel, meta in files.items():
        path = REPO_ROOT / "data" / "test" / rel
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != meta["sha256"]:
            # Windows checkout may convert LF->CRLF; frozen content is the
            # LF form. Normalise line endings, never accept other changes.
            data = data.replace(b"\r\n", b"\n")
        assert len(data) == meta["bytes"], rel
        assert hashlib.sha256(data).hexdigest() == meta["sha256"], rel


def test_synthetic_generator_is_deterministic_per_seed():
    from packages.generators.seed_data import generate_synthetic_session

    a = generate_synthetic_session(label="HUMAN", task="shopping", seed=1234)
    b = generate_synthetic_session(label="HUMAN", task="shopping", seed=1234)
    assert a == b
    c = generate_synthetic_session(label="HUMAN", task="shopping", seed=4321)
    assert a != c


def test_settings_sanity_bounds():
    from apps.api.config import settings

    assert settings.ADMIN_SESSION_TTL_SECONDS > 0
    assert settings.ADMIN_LOGIN_MAX_ATTEMPTS > 0
    assert settings.INVITE_TOKEN_TTL_HOURS > 0
    assert settings.PASSWORD_RESET_TOKEN_TTL_MINUTES > 0
    assert settings.MFA_CHALLENGE_TTL_SECONDS > 0
    assert settings.WEBHOOK_MAX_ATTEMPTS > 0
    assert 0 < settings.WEBHOOK_BASE_BACKOFF_SECONDS
    assert settings.WEBHOOK_MAX_BACKOFF_SECONDS >= (
        settings.WEBHOOK_BASE_BACKOFF_SECONDS
    )
    assert settings.WS_MAX_RETRY_ATTEMPTS > 0
    assert settings.WS_DB_SPOOL_MAX_SIZE > 0
    assert settings.CORS_ORIGINS, "CORS origins must never default to empty"
    assert "*" not in settings.CORS_ORIGINS


def test_ci_workflow_production_guarantees():
    ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text()
    # Live integration and browser-JS tests must fail, not silently skip.
    assert "REQUIRE_LIVE_INTEGRATION" in ci
    assert "REQUIRE_BROWSER_JS_TEST" in ci
    # Windows subprocess verification and pinned Node for dashboard JS.
    assert "windows-latest" in ci
    assert "setup-node" in ci
    # PostgreSQL/Redis services with health checks.
    assert "postgres:16" in ci
    assert "redis:7" in ci
    assert "pg_isready" in ci
    # Coverage gate and job timeouts/concurrency guard rails.
    assert "--cov-fail-under" in ci
    assert "timeout-minutes" in ci
    assert "concurrency:" in ci
    # fix/** branches must get push CI, not only PR CI.
    assert '"fix/**"' in ci


def test_detection_latency_smoke_bounded():
    """Bounded smoke check only — not a benchmark claim.

    Guards against pathological per-session latency regressions
    (e.g. accidental O(n^2) or per-call model reload) with a generous
    bound that should never flake on CI hardware.
    """
    from packages.core.features import extract_all_features
    from packages.detection.engine import DecisionEngine
    from packages.generators.seed_data import generate_synthetic_session

    engine = DecisionEngine()
    labels = ["HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"]
    durations_ms = []
    for i in range(30):
        session = generate_synthetic_session(
            label=labels[i % 3], task="shopping", seed=9000 + i
        )
        feats = extract_all_features(session)
        start = time.perf_counter()
        verdict = engine.evaluate_session(
            session_id=session["session_id"],
            task="shopping",
            session_data=session,
            features=feats,
        )
        durations_ms.append((time.perf_counter() - start) * 1000)
        assert verdict["final_verdict"] in (
            "HUMAN",
            "TRADITIONAL_AUTOMATION",
            "AGENTIC_AI",
            "UNCERTAIN",
        )
    assert statistics.median(durations_ms) < 500, durations_ms
