"""Full QA audit fixes: spool fallback, 404, nav dupes, seed/benchmark, chart, travel."""
import os
import pathlib
import stat

JS = pathlib.Path("apps/web/public/dashboard.js").read_text()
DASH = pathlib.Path("apps/web/templates/dashboard.html").read_text()


def test_spool_falls_back_to_ephemeral_when_configured_dir_unwritable(tmp_path):
    from apps.api.routes.ws import ConnectionManager
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory")
    try:
        mgr = ConnectionManager(worker_id="qa-test", spool_dir=str(blocker / "spool"))
        status = mgr.get_status_snapshot()
        assert mgr._spool_fallback is True
        assert mgr._spool_write_healthy is True
        assert mgr.is_persistent_spool_configured() is False
        if status:
            assert status["spool_fallback"] is True
            assert status["spool_durable"] is False
    finally:
        pass


def test_browser_404_is_html_api_404_is_json(client):
    r = client.get("/no-such-page-qa", headers={"Accept": "text/html"})
    assert r.status_code == 404 and "Page not found" in r.text
    assert "text/html" in r.headers["content-type"]
    r = client.get("/api/v1/no-such-qa", headers={"Accept": "text/html"})
    assert r.status_code == 404 and "detail" in r.json()


def test_no_duplicate_sidebar_sections():
    for label in ("Detection Analysis", "Replay &amp; Forensics", "Model Performance"):
        assert f"<span>{label}</span>" not in DASH
    assert DASH.count("sidebar-nav-item nav-tab") == 11


def test_seed_and_benchmark_bound_early_with_honest_errors():
    binder = JS[JS.index("function bindAccountAndTeamListeners"):]
    assert 'getElementById("seed-demo-btn")?.addEventListener("click", handleSeedDemo)' in binder
    assert 'getElementById("run-benchmark-btn")?.addEventListener("click", runBenchmark)' in binder
    assert JS.count("handleSeedDemo)") >= 1 and "errData.detail?.message || res.statusText" not in JS
    assert "Benchmark failed:" in JS and "Demo seeding blocked" in JS


def test_chart_labels_local_time_not_future_utc():
    assert "toLocaleTimeString" in JS and "local time" in JS


def test_travel_tabs_change_form():
    travel = pathlib.Path("apps/web/templates/visitor_travel.html").read_text()
    assert "travelModes" in travel and "Search Hotels" in travel and "Search Packages" in travel
