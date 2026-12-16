"""Retest fixes: visitor light mode, benchmark/demo dead ends, travel,
sidebar sticky scroll, silent feedback, contradictory health labels."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FOREST = (ROOT / "apps/web/public/forest.css").read_text()
DASH_CSS = (ROOT / "apps/web/public/dashboard.css").read_text()
DASH_JS = (ROOT / "apps/web/public/dashboard.js").read_text()
BOOT_JS = (ROOT / "apps/web/public/dashboard-boot.js").read_text()
DASH_HTML = (ROOT / "apps/web/templates/dashboard.html").read_text()
TRAVEL = (ROOT / "apps/web/templates/visitor_travel.html").read_text()
FORUM = (ROOT / "apps/web/templates/visitor_forum.html").read_text()


def test_visitor_light_mode_uses_data_theme():
    assert 'html[data-theme="light"]' in FOREST
    assert "--bg:#f7f5ff" in FOREST
    assert 'html[data-theme="light"] body' in FOREST
    assert 'html[data-theme="light"] .btn-primary' in FOREST
    for name in ("visitor_home", "visitor_shop", "visitor_travel", "visitor_forum"):
        html = (ROOT / f"apps/web/templates/{name}.html").read_text()
        assert "forest.css?v=7" in html, name


def test_sidebar_sticky_not_broken_by_overflow_hidden():
    assert "overflow-x:clip" in DASH_CSS
    assert "overflow-x:hidden}.soc-card" not in DASH_CSS
    assert ".soc-sidebar{height:100dvh" in DASH_CSS


def test_benchmark_export_not_a_dead_end():
    assert DASH_HTML.count('data-action="exportBenchmarkReport"') == 2
    assert "Run Full Benchmark first — nothing to export yet" in DASH_HTML
    assert "Nothing to export yet — run Full Benchmark first." in BOOT_JS
    assert "Running benchmark…" in DASH_JS


def test_health_labels_do_not_contradict():
    assert "Stream degraded via" in DASH_JS
    assert "Degraded (${backendLabel})" not in DASH_JS
    assert "counts may lag" in DASH_JS


def test_copy_failure_gives_feedback():
    assert "Copy failed — select and copy manually" in DASH_JS
    assert "Nothing to copy yet" in DASH_JS


def test_travel_tabs_validation_and_date():
    assert "currentTravelMode" in TRAVEL
    assert "demo hotels" in TRAVEL or "demo " in TRAVEL
    assert 'id="travelError"' in TRAVEL
    assert "Please select your destination." in TRAVEL
    assert "Departure Date (DD/MM/YYYY)" not in TRAVEL
    assert "Selected: " in TRAVEL and "formatTravelDate(v)" in TRAVEL
    assert "formatTravelDate(date)" in TRAVEL


def test_forum_empty_post_gives_feedback():
    assert 'id="postError"' in FORUM
    assert "Please write something before adding your demo post." in FORUM
