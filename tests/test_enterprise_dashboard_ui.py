from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "apps/web/templates/dashboard.html").read_text()
JS = (ROOT / "apps/web/public/dashboard.js").read_text()
CSS = (ROOT / "apps/web/public/dashboard.css").read_text()


def test_enterprise_overview_real_data_hooks():
    for marker in ("Security Overview", "stat-uncertain", "attn-highrisk",
                   "attn-uncertain", "attn-engine", "attn-ws"):
        assert marker in HTML
    assert "data.uncertain_count" in JS and "data.high_risk_count" in JS


def test_live_pause_and_accessibility():
    assert "live-pause-btn" in HTML and "liveFeedPaused" in JS
    assert "skip-link" in HTML and 'id="main-content"' in HTML
    assert "aria-current" in JS and "prefers-reduced-motion" in CSS
    assert ":focus-visible" in CSS


def test_no_external_assets_and_null_task_search():
    assert "https://cdn" not in HTML and "fonts.googleapis" not in HTML
    assert '(s.task || "")' in JS


def test_pr20_topology_queue_live_states():
    for marker in ("Logical topology", "topology-map", "topology-list",
                   "incident-queue", "incident-new-pill", "tilt-card",
                   "Critical ≥85", "Map", "List"):
        assert marker in HTML
    for marker in ("renderTopologyAndQueue", "slice(0,24)",
                   "incidentQueueFrozen", "applyPendingIncidents",
                   'setLiveState("LIVE")', '"DELAYED"', '"DISCONNECTED"',
                   "prefers-reduced-motion: reduce", "pointer: coarse",
                   "no fabricated nodes"):
        assert marker in JS
    assert ".soc-hero-grid" in CSS and ".topology-node" in CSS
    assert "@media(max-width:900px)" in CSS and ".incident-card{order:-1}" in CSS


def test_vibrant_v2_monochrome_bento_sticky():
    assert "--bg-app:#0a0a0b" in CSS
    assert "grid-template-columns:minmax(0,8fr) minmax(300px,4fr)" in CSS
    assert ".soc-topbar{position:sticky" in CSS
    assert "prefers-reduced-motion:reduce" in CSS
