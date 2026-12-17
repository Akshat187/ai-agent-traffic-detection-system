"""SDK built-in consent banner.

Regression: an embed snippet with data-require-consent="true" on a site
with no banner of its own (e.g. FogRescue) could never start collection:
the SDK waited for Sentinel.grantConsent() that nothing ever called, so
no consent UI appeared and no session was ever sent. The SDK now renders
its own Accept/Decline banner by default (opt out with
data-consent-banner="false" when the host site has its own notice).
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / "apps" / "web" / "public" / "sentinel.js"

HARNESS = r"""
const fs = require('fs');
const cfg = JSON.parse(process.argv[1]);
class El {
  constructor(tag) { this.tagName = tag; this.children = []; this.style = {}; this.dataset = {}; this.attrs = {}; this.listeners = {}; this.parentNode = null; this.textContent = ''; }
  setAttribute(k, v) { this.attrs[k] = v; }
  appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
  removeChild(c) { this.children = this.children.filter(x => x !== c); c.parentNode = null; return c; }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  click() { (this.listeners.click || []).forEach(fn => fn()); }
  find(id) { if (this.id === id) return this; for (const c of this.children) { const r = c.find(id); if (r) return r; } return null; }
}
function storage(seed) { const m = new Map(Object.entries(seed || {})); return { getItem: k => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), _map: m }; }
const localStorage = storage(cfg.stored ? { 'ws_sentinel_consent_site_test123': cfg.stored } : {});
const body = new El('body'); body.dataset = {};
const attrs = { 'data-site-id': 'site_test123', 'data-task': 'general', 'data-require-consent': cfg.requireConsent };
if (cfg.banner !== null) attrs['data-consent-banner'] = cfg.banner;
const document = {
  documentElement: { dataset: {} }, body, readyState: 'complete', visibilityState: 'visible',
  currentScript: { src: 'https://sentinel.example/sentinel.js', getAttribute: k => (k in attrs ? attrs[k] : null) },
  createElement: t => new El(t), addEventListener: () => {}, getElementsByTagName: () => [],
};
const window = { addEventListener: () => {}, dispatchEvent: () => true, postMessage: () => {}, crypto: globalThis.crypto };
window.top = window; window.self = window;
globalThis.window = window; globalThis.document = document;
globalThis.history = { pushState: () => {}, replaceState: () => {} };
globalThis.location = { pathname: '/', origin: 'https://fogrescue.example' };
globalThis.navigator = { userAgent: 'node-test', language: 'en', maxTouchPoints: 0, hardwareConcurrency: 4, platform: 'test', webdriver: false };
globalThis.localStorage = localStorage; globalThis.sessionStorage = storage();
eval(fs.readFileSync(process.argv[2], 'utf8'));
if (cfg.reset) window.Sentinel.resetConsent();
const banner = body.find('sentinel-consent-banner');
const out = { bannerShown: Boolean(banner), storedBefore: localStorage.getItem('ws_sentinel_consent_site_test123') };
if (banner && cfg.click) {
  body.find(cfg.click === 'accept' ? 'sentinel-consent-accept' : 'sentinel-consent-decline').click();
  out.bannerAfterClick = Boolean(body.find('sentinel-consent-banner'));
  out.storedAfter = localStorage.getItem('ws_sentinel_consent_site_test123');
}
console.log(JSON.stringify(out));
process.exit(0);
"""


def run_scenario(**cfg):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available")
    cfg.setdefault("requireConsent", "true")
    cfg.setdefault("banner", None)
    cfg.setdefault("stored", None)
    cfg.setdefault("click", None)
    proc = subprocess.run(
        [node, "-e", HARNESS, json.dumps(cfg), str(SDK)],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_banner_shows_and_accept_grants_consent():
    out = run_scenario(click="accept")
    assert out["bannerShown"] is True
    assert out["storedBefore"] is None
    assert out["bannerAfterClick"] is False
    assert out["storedAfter"] == "granted"


def test_banner_decline_stores_declined_and_removes_banner():
    out = run_scenario(click="decline")
    assert out["bannerShown"] is True
    assert out["bannerAfterClick"] is False
    assert out["storedAfter"] == "declined"


def test_no_banner_when_choice_already_stored():
    assert run_scenario(stored="granted")["bannerShown"] is False
    assert run_scenario(stored="declined")["bannerShown"] is False


def test_no_banner_when_host_site_opts_out():
    assert run_scenario(banner="false")["bannerShown"] is False


def test_no_banner_when_consent_not_required():
    assert run_scenario(requireConsent="false")["bannerShown"] is False


def test_visitor_pages_with_own_banner_opt_out():
    templates = ROOT / "apps" / "web" / "templates"
    for name in ("visitor_home.html", "visitor_shop.html", "visitor_travel.html", "visitor_forum.html"):
        assert 'data-consent-banner="false"' in (templates / name).read_text(encoding="utf-8"), name


def test_reset_consent_reshows_banner_after_decline():
    # Stored 'declined' hides the banner; resetConsent() forgets the
    # choice and shows it again (owner testing / changed mind).
    out = run_scenario(stored="declined", reset=True)
    assert out["bannerShown"] is True
