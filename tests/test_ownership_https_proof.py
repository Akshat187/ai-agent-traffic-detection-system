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
