"""HTTPS file/meta ownership proof for subdomain sites (no DNS control)."""
import hashlib

from apps.api import security
from apps.api.security import ownership_file_url, ownership_meta_tag, verify_site_ownership_https

TOKEN = "test-token-123"
HASH = hashlib.sha256(TOKEN.encode()).hexdigest()
ORIGIN = "https://fogrescue-production.up.railway.app"


def test_file_url_and_meta_tag():
    assert ownership_file_url(ORIGIN) == ORIGIN + "/.well-known/sentineltrace-verification.txt"
    assert ownership_file_url("http://example.com") is None
    assert TOKEN in ownership_meta_tag(TOKEN)


def test_file_proof(monkeypatch):
    monkeypatch.setattr(security, "_fetch_ownership_text",
                        lambda url: f"sentineltrace-site-verification={TOKEN}\n" if "well-known" in url else None)
    assert verify_site_ownership_https(ORIGIN, HASH) is True


def test_meta_proof(monkeypatch):
    monkeypatch.setattr(security, "_fetch_ownership_text",
                        lambda url: None if "well-known" in url else f'<html><head><meta name="sentineltrace-site-verification" content="{TOKEN}"></head>')
    assert verify_site_ownership_https(ORIGIN, HASH) is True


def test_wrong_token_and_http_fail(monkeypatch):
    monkeypatch.setattr(security, "_fetch_ownership_text", lambda url: "sentineltrace-site-verification=wrong")
    assert verify_site_ownership_https(ORIGIN, HASH) is False
    assert verify_site_ownership_https("http://example.com", HASH) is False
    assert verify_site_ownership_https(ORIGIN, None) is False


def test_fetch_pins_public_doh_ip_when_local_dns_private(monkeypatch):
    """Railway internal DNS may answer private; DoH public IP must be used."""
    seen = {}

    class FakeResp:
        status_code = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def iter_bytes(self): yield f"sentineltrace-site-verification={TOKEN}\n".encode()

    class FakeClient:
        def __init__(self, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def stream(self, method, url, headers=None, extensions=None):
            seen.update(url=url, headers=headers, extensions=extensions)
            return FakeResp()

    monkeypatch.setattr(security, "_public_ips_via_doh", lambda host, timeout=5.0: ["153.52.255.52"])
    monkeypatch.setattr(security, "_public_ips_local", lambda host: [])
    monkeypatch.setattr(security.httpx, "Client", FakeClient)
    text = security._fetch_ownership_text(ORIGIN + "/.well-known/sentineltrace-verification.txt")
    assert TOKEN in text
    assert seen["url"].startswith("https://153.52.255.52/")
    assert seen["headers"]["Host"] == "fogrescue-production.up.railway.app"
    assert seen["extensions"]["sni_hostname"] == "fogrescue-production.up.railway.app"


def test_fetch_fails_closed_without_public_ip(monkeypatch):
    monkeypatch.setattr(security, "_public_ips_via_doh", lambda host, timeout=5.0: [])
    monkeypatch.setattr(security, "_public_ips_local", lambda host: [])

    class DeadClient:
        def __init__(self, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def stream(self, *a, **kw): raise OSError("unreachable")

    monkeypatch.setattr(security.httpx, "Client", DeadClient)
    assert security._fetch_ownership_text(ORIGIN + "/.well-known/sentineltrace-verification.txt") is None


def test_fetch_hostname_fallback_when_pinned_ip_fails(monkeypatch):
    """Railway hairpin: pinned edge IP fails, hostname egress works."""
    seen = []

    class FakeResp:
        status_code = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def iter_bytes(self): yield f"sentineltrace-site-verification={TOKEN}\n".encode()

    class FakeClient:
        def __init__(self, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def stream(self, method, url, headers=None, extensions=None):
            seen.append(url)
            if "153.52.255.52" in url:
                raise OSError("hairpin blocked")
            return FakeResp()

    monkeypatch.setattr(security, "_public_ips_via_doh", lambda host, timeout=5.0: ["153.52.255.52"])
    monkeypatch.setattr(security.httpx, "Client", FakeClient)
    text = security._fetch_ownership_text(ORIGIN + "/.well-known/sentineltrace-verification.txt")
    assert TOKEN in text
    assert seen[-1].startswith("https://fogrescue-production.up.railway.app/")


def test_detailed_reason_mismatch_vs_unreachable(monkeypatch):
    monkeypatch.setattr(security, "_fetch_ownership_text",
                        lambda url: "sentineltrace-site-verification=rotated-token")
    assert security.verify_site_ownership_https_detailed(ORIGIN, HASH) == (False, "token_mismatch")
    monkeypatch.setattr(security, "_fetch_ownership_text", lambda url: None)
    assert security.verify_site_ownership_https_detailed(ORIGIN, HASH) == (False, "proof_unreachable")


def test_doh_second_resolver_when_first_blocked(monkeypatch):
    class FakeResp:
        status_code = 200
        def json(self):
            return {"Answer": [{"type": 1, "data": "153.52.255.52"}]}

    class FakeClient:
        def __init__(self, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def get(self, url, params=None, headers=None):
            if "cloudflare" in url:
                raise OSError("doh blocked")
            return FakeResp()

    monkeypatch.setattr(security.httpx, "Client", FakeClient)
    assert security._public_ips_via_doh("fogrescue-production.up.railway.app") == ["153.52.255.52"]
