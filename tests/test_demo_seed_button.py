"""Demo-seed controls must not appear as dead buttons in production.

Seeding is disabled unless ENABLE_DEMO_SEED/DEMO_MODE is set, so both the
header button and the empty-state "Load Demo Data" button start hidden and
are only revealed by the stats handler when seeding is actually enabled.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD_HTML = (ROOT / "apps/web/templates/dashboard.html").read_text()
DASHBOARD_JS = (ROOT / "apps/web/public/dashboard.js").read_text()
BOOT_JS = (ROOT / "apps/web/public/dashboard-boot.js").read_text()


def test_seed_buttons_hidden_until_enabled():
    assert 'id="seed-demo-btn" type="button" data-perm="seed.demo" style="display:none"' in DASHBOARD_HTML
    assert 'id="load-demo-data-btn" type="button" data-perm="seed.demo" style="display:none"' in DASHBOARD_HTML


def test_stats_handler_syncs_both_seed_buttons():
    assert 'document.getElementById("load-demo-data-btn")' in DASHBOARD_JS
    assert 'seedBtn.style.display = canSeed ? "" : "none"' in DASHBOARD_JS


def test_command_palette_hides_disabled_seed_action():
    assert "btn.disabled" in BOOT_JS
    assert "btn.style.display === 'none'" in BOOT_JS
