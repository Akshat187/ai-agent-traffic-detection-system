"""Landing page at /: public for signed-out, dashboard redirect when signed in."""

from tests.conftest import TEST_ADMIN_HEADERS


def test_landing_public_demo_labelled(client):
    res = client.get("/", follow_redirects=False)
    assert res.status_code == 200
    assert "Know who's really visiting" in res.text
    assert "Demo session — synthetic example" in res.text
    assert "synthetic only" in res.text
    assert 'href="/login"' in res.text
    assert 'href="/standalone_demo"' in res.text
    assert 'href="/privacy"' in res.text
    assert "LOCAL PREVIEW" not in res.text
    assert "Pricing" not in res.text


def test_landing_signed_in_redirects_dashboard(client):
    res = client.get("/", headers=TEST_ADMIN_HEADERS, follow_redirects=False)
    assert res.status_code in (302, 307)
    assert res.headers.get("location") == "/dashboard"
