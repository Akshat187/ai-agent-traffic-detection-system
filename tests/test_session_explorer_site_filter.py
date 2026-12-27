"""Session Explorer must not show another site's session after filter change.

Live bug 27 Dec 2026: super-admin set site filter to FogRescue, but
Session Explorer still displayed the selected Muhurat session and the
dropdown contained sessions from both sites. Overview/Live Traffic
filtering already worked; only Explorer selection state was stale.

The pure selection helpers are executed in Node (real logic, not string
matching). Wiring assertions follow the existing dashboard test style;
there is no full DOM harness for dashboard.js in this repo, so rendered
detail-pane behaviour itself is not exercised here.
"""
import json
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
JS = (ROOT / "apps/web/public/dashboard.js").read_text()
HTML = (ROOT / "apps/web/templates/dashboard.html").read_text()

MUHURAT = "site_c87be69a4b83"
FOGRESCUE = "site_be536746a638"


def _extract_function(source: str, name: str) -> str:
    start = source.index(f"function {name}(")
    brace = source.index("{", start)
    depth = 0
    for i in range(brace, len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[start:i + 1]
    raise AssertionError(f"unterminated function {name}")


@pytest.mark.browser
def test_explorer_selection_respects_site_filter():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available")
    helpers = "\n".join(
        _extract_function(JS, name)
        for name in (
            "sessionMatchesSiteFilter",
            "explorerSessionsForSite",
            "resolveExplorerSelection",
        )
    )
    script = helpers + f"""
const sessions = [
  {{ session_id: "muhurat-1", site_id: "{MUHURAT}" }},
  {{ session_id: "fogrescue-1", site_id: "{FOGRESCUE}" }},
];
const out = {{
  // Muhurat selected, filter switches to FogRescue -> selection cleared
  muhuratUnderFogrescue: resolveExplorerSelection(sessions, "muhurat-1", "{FOGRESCUE}"),
  // FogRescue selected, filter switches to Muhurat -> selection cleared
  fogrescueUnderMuhurat: resolveExplorerSelection(sessions, "fogrescue-1", "{MUHURAT}"),
  // Matching filter keeps the selection
  muhuratUnderMuhurat: resolveExplorerSelection(sessions, "muhurat-1", "{MUHURAT}"),
  fogrescueUnderFogrescue: resolveExplorerSelection(sessions, "fogrescue-1", "{FOGRESCUE}"),
  // Specific -> All keeps either selection
  muhuratUnderAll: resolveExplorerSelection(sessions, "muhurat-1", "ALL"),
  fogrescueUnderAll: resolveExplorerSelection(sessions, "fogrescue-1", "ALL"),
  // Empty filter result clears selection
  emptyFilter: resolveExplorerSelection([], "muhurat-1", "{FOGRESCUE}"),
  // Dropdown contents are filtered to the selected site only
  fogrescueDropdown: explorerSessionsForSite(sessions, "{FOGRESCUE}").map(s => s.session_id),
  muhuratDropdown: explorerSessionsForSite(sessions, "{MUHURAT}").map(s => s.session_id),
  allDropdown: explorerSessionsForSite(sessions, "ALL").map(s => s.session_id),
}};
console.log(JSON.stringify(out));
"""
    result = subprocess.run(
        [node, "-e", script], capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    out = json.loads(result.stdout.strip())
    assert out["muhuratUnderFogrescue"] == ""
    assert out["fogrescueUnderMuhurat"] == ""
    assert out["muhuratUnderMuhurat"] == "muhurat-1"
    assert out["fogrescueUnderFogrescue"] == "fogrescue-1"
    assert out["muhuratUnderAll"] == "muhurat-1"
    assert out["fogrescueUnderAll"] == "fogrescue-1"
    assert out["emptyFilter"] == ""
    assert out["fogrescueDropdown"] == ["fogrescue-1"]
    assert out["muhuratDropdown"] == ["muhurat-1"]
    assert out["allDropdown"] == ["muhurat-1", "fogrescue-1"]


def test_site_filter_change_clears_stale_explorer_detail():
    # Filter change clears a selected/pending session outside the filter
    # (resetExplorerView also invalidates any in-flight detail load).
    assert "clearExplorerIfOutsideSiteFilter();" in JS
    set_filter = _extract_function(JS, "setSiteFilter")
    assert "clearExplorerIfOutsideSiteFilter()" in set_filter
    # Dropdown no longer re-adds the current session unconditionally.
    dropdown = _extract_function(JS, "updateExplorerDropdown")
    assert "resolveExplorerSelection(visibleSessions, curr, selectedSite)" in dropdown
    assert "explorerSessionsForSite(sessions, selectedSite)" in dropdown
    # A detail load landing after a filter change is re-checked.
    load = _extract_function(JS, "loadSessionDetails")
    assert "sessionMatchesSiteFilter(detail.session, selectedSite)" in load
    # Empty filtered list shows an explicit empty state.
    assert "No sessions for selected site" in JS


def test_explorer_detail_header_shows_site():
    assert 'id="explorer-session-site"' in HTML
    assert "explorerSiteLabel(detail.session.site_id)" in JS
    # Cache-bust so browsers pick up the fixed dashboard.js after deploy.
    assert "dashboard.js?v=20261227c" in HTML
