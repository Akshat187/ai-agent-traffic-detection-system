"""Landing page at /: public for signed-out, dashboard redirect when signed in."""

from tests.conftest import TEST_ADMIN_HEADERS


def test_landing_public_minimal_no_fake_benchmark(client):
    res = client.get("/", follow_redirects=False)
    assert res.status_code == 200
    assert "shadow-mode gate before booking" in res.text
    assert "blocks nobody" in res.text
    assert "Stop bots" not in res.text
    assert "shadow mode" in res.text
    assert "not yet measured" in res.text
    # Removed: hero proof card, synthetic demo, benchmark numbers.
    assert "Demo session" not in res.text
    assert "benchmark 360" not in res.text
    assert "risk 92" not in res.text
    assert 'href="/login"' in res.text
    assert 'href="/privacy"' in res.text
    assert "LOCAL PREVIEW" not in res.text
    assert "Pricing" not in res.text


def test_gate_page_requires_admin_and_is_honest(client):
    anon = client.get("/gate", follow_redirects=False)
    assert anon.status_code in (302, 307, 401, 403)
    res = client.get("/gate", headers=TEST_ADMIN_HEADERS, follow_redirects=False)
    assert res.status_code == 200
    assert "Shadow — not enforcing" in res.text
    assert "Not measured yet" in res.text
    assert "Static preview — not live data" in res.text
    assert "Benchmark" not in res.text


def test_landing_signed_in_redirects_dashboard(client):
    res = client.get("/", headers=TEST_ADMIN_HEADERS, follow_redirects=False)
    assert res.status_code in (302, 307)
    assert res.headers.get("location") == "/dashboard"


def test_dashboard_nav_links_to_gate(client):
    res = client.get("/dashboard", headers=TEST_ADMIN_HEADERS, follow_redirects=False)
    assert res.status_code == 200
    assert 'href="/gate"' in res.text
    assert "Prevention Gate" in res.text
