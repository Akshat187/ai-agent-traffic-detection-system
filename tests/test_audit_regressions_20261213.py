import os
from pathlib import Path

from apps.api.config import validate_deployment_config
from apps.api.routes.ws import _is_persistent_spool_path
from packages.detection.engine import load_thresholds
from packages.detection.rules import RuleEngine
from scripts.db_ops import _pg_env
from scripts.tune_thresholds import _CachedReplay

ROOT = Path(__file__).resolve().parents[1]


def test_spool_persistent_path_rejects_temp_and_relative():
    assert not _is_persistent_spool_path("/tmp")
    assert not _is_persistent_spool_path("spool")
    assert _is_persistent_spool_path("/data/spool")


def test_pg_env_no_ambient_leak(monkeypatch):
    monkeypatch.setenv("PGHOST", "evil")
    monkeypatch.setenv("PGPORT", "5999")
    env, db = _pg_env("postgresql://user:pass@dbhost:5432/proddb")
    assert env["PGHOST"] == "dbhost" and env["PGPORT"] == "5432" and db == "proddb"


def test_production_marker_any_var_wins():
    env = {"ENVIRONMENT": "development", "RAILWAY_ENVIRONMENT": "production"}
    assert validate_deployment_config(env)["production"] is True


def test_threshold_nan_rejected(tmp_path):
    p = tmp_path / "t.json"
    p.write_text('{"thresholds": {"ml_fallback_conf": NaN, "rule_automation_high": -50}}')
    cfg = load_thresholds(p)
    assert cfg["ml_fallback_conf"] == cfg["ml_fallback_conf"]  # not NaN
    assert cfg["rule_automation_high"] >= 0


def test_rules_points_map_single_events():
    detailed = RuleEngine().evaluate_detailed(
        {"untrusted_event_count": 1, "total_event_count": 10})
    codes = {c["code"]: c["points"] for c in detailed["contributions"]}
    if "SINGLE_UNTRUSTED_EVENT" in codes:
        assert codes["SINGLE_UNTRUSTED_EVENT"] == 15.0


def test_cached_replay_accepts_scope_kwargs():
    r = _CachedReplay({})
    assert r.check_replay("s", [], scope="x", db=None) == (0.0, None, False)
    assert r.register_session("s", [], scope="x", db=None) is None


def test_dashboard_refresh_and_pause_wiring():
    js = (ROOT / "apps/web/public/dashboard.js").read_text()
    assert "function refreshAll" in js
    assert "4401" in js and "sessionsFetchToken" in js
    html = (ROOT / "apps/web/templates/dashboard.html").read_text()
    assert "site_meridian_prod" not in html
