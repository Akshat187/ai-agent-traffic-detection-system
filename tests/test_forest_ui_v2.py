"""UI v2 violet glass v3 design system applied to every page."""
import pathlib

TEMPLATES = pathlib.Path("apps/web/templates")


def test_every_template_loads_forest_css():
    for tpl in sorted(TEMPLATES.glob("*.html")):
        assert "/static/forest.css?v=8" in tpl.read_text(), tpl.name


def test_forest_css_tokens():
    css = pathlib.Path("apps/web/public/forest.css").read_text()
    for token in ("--ink:#0d0a1f", "--violet:#c4b5fd", "--text:#f4f2ff", "trustlabels",
                  "prefers-reduced-motion", ".sidebar-nav-item.active"):
        assert token in css


def test_landing_one_primary_cta_and_trust_line(client):
    res = client.get("/", follow_redirects=False)
    assert res.status_code == 200
    assert "shadow-mode gate before booking" in res.text
    assert "blocks nobody" in res.text
    assert "✓ No typed characters" in res.text and "Human. Script. AI agent." in res.text
    assert "/static/forest.css?v=8" in res.text


def test_login_and_legal_load_forest(client):
    for path in ("/login", "/privacy", "/terms"):
        res = client.get(path, follow_redirects=False)
        assert res.status_code == 200, path
        assert "/static/forest.css?v=8" in res.text, path


def test_high_risk_kpi_wrapping_fix():
    css = pathlib.Path("apps/web/public/forest.css").read_text()
    assert "#stat-bot{font-size:1.125rem" in css
