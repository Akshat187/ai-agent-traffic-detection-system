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
