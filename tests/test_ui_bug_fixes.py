"""Regression tests for the 6 reported UI bugs (shop images, dead links,
privacy back link, travel validation layout, login contrast, demo contrast)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TPL = ROOT / "apps" / "web" / "templates"
CSS = (ROOT / "apps" / "web" / "public" / "forest.css").read_text()


def read(name):
    return (TPL / name).read_text()


def test_shop_images_eager_and_exist():
    shop = read("visitor_shop.html")
    assert 'loading="lazy"' not in shop
    for img in ("shop_bowl", "shop_pillow", "shop_books", "shop_tshirt",
                "shop_sneakers", "shop_earbuds", "shop_lamp"):
        assert f"/static/images/{img}.jpg" in shop
        assert (ROOT / "apps" / "web" / "public" / "images" / f"{img}.jpg").exists()
    assert ".product-card__img img" in CSS


def test_no_dead_hash_links_on_visitor_pages():
    for name in ("visitor_home.html", "visitor_shop.html",
                 "visitor_travel.html", "visitor_forum.html"):
        assert 'href="#"' not in read(name), name
        assert 'href="/visitor" class="footer-col__link"' not in read(name), name


def test_destination_cards_preselect_destination():
    travel = read("visitor_travel.html")
    for code in ("BOM", "AGR", "GOI"):
        assert f'href="/visitor/travel?to={code}"' in travel
        assert f'<option value="{code}">' in travel
    assert "URLSearchParams" in travel


def test_privacy_and_terms_back_link_goes_home():
    for name in ("privacy.html", "terms.html"):
        assert '<a href="/" class="text-blue-400' in read(name), name


def test_travel_error_outside_search_grid():
    travel = read("visitor_travel.html")
    grid_end = travel.index("<!-- Cabin class row -->")
    assert travel.index('id="travelError"') < grid_end
    # error must not sit between the date field and the search button
    assert travel.index('id="searchFlights"') < travel.index('id="travelError"')


def test_login_error_and_checkbox_contrast():
    assert "body:has(main.column) .card .alert-error" in CSS
    assert "#881337" in CSS  # dark rose text on pale pink
    assert '.remember input[type="checkbox"]' in CSS
    assert "accent-color:#6d28d9" in CSS


def test_standalone_demo_button_contrast():
    assert ".rating-btn.active" in CSS
    assert ".btn-submit{background:#6d28d9!important;color:#fff!important}" in CSS
    assert ".btn-submit:disabled" in CSS


def test_forest_css_cache_bumped_on_fixed_pages():
    for name in ("visitor_shop.html", "visitor_travel.html", "visitor_forum.html",
                 "privacy.html", "login.html", "standalone_demo.html"):
        assert "forest.css?v=8" in read(name), name
