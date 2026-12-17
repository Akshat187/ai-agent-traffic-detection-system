"""Viewer sidebar must not show admin nav items.

Regression: dashboard.css loads after Tailwind, so
``.sidebar-nav-item{display:flex}`` (same specificity as Tailwind's
``.hidden{display:none}``, later stylesheet) overrode the ``hidden``
class that applyRbacUiVisibility() toggles on permission-gated nav
items. Viewers therefore saw Attack Simulator, Team Management,
System Health and Detection Settings even though they cannot use them.
"""

from __future__ import annotations

import re
from pathlib import Path

from packages.database.rbac_seed import DEFAULT_ROLE_GRANTS, ROLE_VIEWER

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "apps/web/templates/dashboard.html").read_text()
CSS = (ROOT / "apps/web/public/dashboard.css").read_text()
CSS_COMPACT = re.sub(r"\s+", "", CSS)

ADMIN_TABS = {"tab-adversarial", "tab-team", "tab-health", "tab-settings"}
VIEWER_TABS = {
    "tab-overview",
    "tab-sessions",
    "tab-explorer",
    "tab-experiments",
    "tab-sites",
    "tab-profile",
    "tab-security",
}


def _nav_items() -> list[dict]:
    items = []
    for match in re.finditer(
        r'<button class="sidebar-nav-item[^"]*" data-target="(?P<target>[^"]+)"'
        r'(?: data-perm="(?P<perm>[^"]+)")?'
        r'(?: data-any-perm="(?P<any_perm>[^"]+)")?>',
        HTML,
    ):
        items.append(match.groupdict())
    return items


def test_hidden_sidebar_item_rule_beats_display_flex():
    # Root cause guard: dashboard.css is loaded after Tailwind...
    assert HTML.index("vendor/tailwind.css") < HTML.index("dashboard.css")
    assert ".sidebar-nav-item{display:flex" in CSS_COMPACT
    # ...so a higher-specificity hidden rule must exist in this sheet.
    assert ".sidebar-nav-item.hidden{display:none}" in CSS_COMPACT
    assert (
        "body.rbac-ready[data-perm].hidden,"
        "body.rbac-ready[data-any-perm].hidden{display:none!important}"
        in CSS_COMPACT
    )
    # Cache-bust so browsers do not keep the pre-fix stylesheet.
    assert "dashboard.css?v=20261130d" not in HTML


def test_empty_nav_group_heading_is_hidden():
    # e.g. the Threat Intelligence heading must not linger for Viewers
    # once its only item (Attack Simulator) is permission-hidden.
    assert (
        "#soc-sidebarnav>div:has(>.sidebar-nav-item)"
        ":not(:has(>.sidebar-nav-item:not(.hidden))){display:none}"
        in CSS_COMPACT
    )


def test_viewer_permissions_hide_exactly_the_admin_nav_items():
    viewer_perms = DEFAULT_ROLE_GRANTS[ROLE_VIEWER]
    visible, hidden = set(), set()
    for item in _nav_items():
        if item["perm"]:
            allowed = item["perm"] in viewer_perms
        elif item["any_perm"]:
            allowed = any(
                perm.strip() in viewer_perms
                for perm in item["any_perm"].split(",")
            )
        else:
            allowed = True
        (visible if allowed else hidden).add(item["target"])
    assert hidden == ADMIN_TABS
    assert visible == VIEWER_TABS
