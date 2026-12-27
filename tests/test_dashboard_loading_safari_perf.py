"""Dashboard loading state (no fabricated 0) + Safari paint-cost guards.

Wiring assertions in the existing dashboard-test style; rendered behaviour
was verified in a local headless-Chromium preview with mocked stats.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "apps/web/templates/dashboard.html").read_text()
JS = (ROOT / "apps/web/public/dashboard.js").read_text()
BOOT = (ROOT / "apps/web/public/dashboard-boot.js").read_text()
CSS = (ROOT / "apps/web/public/dashboard.css").read_text()

OVERVIEW_IDS = ["stat-total", "stat-agent", "stat-bot", "stat-uncertain",
                "stat-human", "donut-total-count", "dist-human-val",
                "dist-bot-val", "dist-agent-val", "dist-uncertain-val",
                "dist-other-val", "attn-highrisk", "attn-uncertain"]


def test_overview_never_paints_zero_before_first_load():
    for el_id in OVERVIEW_IDS:
        m = re.search(rf'id="{el_id}"[^>]*>([^<]*)<', HTML)
        assert m, el_id
        assert m.group(1).strip() == "—", (el_id, m.group(1))
        assert "data-loading-value" in m.group(0), el_id
    assert 'id="tab-overview" class="tab-content space-y-6 is-loading" aria-busy="true"' in HTML
    assert 'id="stat-total-delta">Loading sessions…<' in HTML
    assert "Loading sessions…" in HTML.split('id="topology-map"')[1][:200]
    assert "Loading sessions…" in HTML.split('id="incident-queue"')[1][:200]
    # Live Traffic must not claim "no telemetry" before its first fetch.
    assert "Loading sessions…" in HTML.split('id="sessions-table-tbody"')[1][:300]


def test_loading_state_is_scope_keyed_and_failure_keeps_dash():
    assert "let overviewLoadedScope = null" in JS
    assert "function overviewScopeKey()" in JS
    assert "if (scopeKey !== overviewLoadedScope) setOverviewLoading(true, true)" in JS
    assert "overviewLoadedScope = scopeKey" in JS
    # Failure before any load for the scope must not claim last-loaded values.
    assert "retrying automatically" in JS
    assert "Stats unavailable — retrying…" in JS
    # A genuine empty result still paints real zeros after a successful fetch.
    assert 'document.getElementById("stat-total").textContent = data.total_sessions || 0' in JS


def test_scripts_deferred_in_dependency_order():
    # Parser-blocking Chart/Lucide in <head> left Safari on a blank page;
    # all four scripts defer, preserving chart -> lucide -> boot -> dashboard.
    order = [HTML.index(x) for x in ("vendor/chart.umd.min.js", "vendor/lucide.min.js",
                                     "dashboard-boot.js", "dashboard.js?v=")]
    assert order == sorted(order)
    for src in ("vendor/chart.umd.min.js", "vendor/lucide.min.js",
                "dashboard-boot.js", "dashboard.js?v="):
        tag = HTML[HTML.rindex("<script", 0, HTML.index(src)):HTML.index(src)]
        assert "defer" in tag, src
    # Cache-bust so browsers pick up the fixed assets after deploy.
    assert "dashboard.js?v=20261227c" in HTML
    assert "dashboard-boot.js?v=4" in HTML
    assert "dashboard.css?v=20261227c" in HTML


def test_safari_paint_cost_guards():
    # forest.css (loaded later) blurs every card + the sticky topbar over a
    # fixed animated canvas; dashboard.css must outrank it for this page.
    assert "body .soc-card,body .saas-card{-webkit-backdrop-filter:none;backdrop-filter:none}" in CSS
    assert "body .soc-topbar{" in CSS and "-webkit-backdrop-filter:none" in CSS
    assert ".tilt-card{will-change:auto}" in CSS
    assert "#tab-overview.is-loading [data-loading-value]" in CSS
    # Constellation: ~30fps, paused when hidden, static under reduced motion,
    # started after first paint/idle.
    assert "now - lastFrameAt < 33" in BOOT
    assert "prefers-reduced-motion: reduce" in BOOT
    assert "visibilitychange" in BOOT and "cancelAnimationFrame" in BOOT
    assert "requestIdleCallback" in BOOT
    # Spotlight mousemove is coalesced into one rAF with a cached card list.
    assert "const cards = document.querySelectorAll('.soc-card, .saas-card')" in BOOT
    assert "frameQueued" in BOOT
    # Charts do not animate on every 15s poll, and a missing Chart.js must
    # not stop the stats from painting.
    assert JS.count("animation: false") == 3
    assert 'typeof Chart === "undefined"' in JS
