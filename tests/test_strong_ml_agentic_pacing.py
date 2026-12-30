"""Strong ML must not veto extreme agentic pacing; fast webdriver
zero-interaction visits must not be invisible.

Live retest 27 Dec 2026: 6 FogRescue agent journeys = 18 page
sessions, 11 HUMAN / 7 UNCERTAIN. First pages stayed HUMAN so
journey_prior_risk never started. Escapes were diluted below the
scroll-heavy gates (<40 scrolls or >2 clicks/page) with planning
ratio >=0.90. Two rapid bot journeys produced no session at all:
zero interaction + final flush was suppressed in the SDK.

Synthetic sessions only, labelled as such. Demotion is UNCERTAIN
(challenge), never AGENTIC_AI on pacing alone; real-human
false-positive rate remains unmeasured.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from packages.core.features import extract_all_features
from packages.detection.engine import DecisionEngine
from packages.generators.seed_data import generate_synthetic_session
from tests.test_scroll_heavy_agentic_pacing import _scroll_heavy_session

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / "apps" / "web" / "public" / "sentinel.js"


def _verdict(session):
    feats = extract_all_features(session)
    return feats, DecisionEngine().evaluate_session(
        session["session_id"], "general", session, feats)


def test_strong_ml_diluted_scroll_escape_demoted():
    # 32 scrolls (<40 gate), 2 clicks: escaped scroll-heavy before.
    session = _scroll_heavy_session(clicks=2, scrolls_per=4)
    session["journey_visit_count"] = 3
    feats, verdict = _verdict(session)
    assert feats["planning_pause_ratio"] >= 0.90
    assert feats["scroll_event_count"] < 40
    assert verdict["l2_ml_pred"] == "HUMAN"
    assert verdict["l2_ml_confidence"] >= 75.0  # strong ML
    assert verdict["l3_is_anomaly"] is True
    assert verdict["final_verdict"] == "UNCERTAIN"
    assert verdict["risk_score"] >= 35.0  # seeds journey floor
    assert verdict["conflict_analysis"]["override_reason"] == \
        "strong_ml_agentic_pacing"


def test_slow_reader_guard_stays_human():
    session = _scroll_heavy_session(clicks=8, pause_range=(1500, 2500))
    session["active_duration_ms"] = session["duration_ms"]
    feats, verdict = _verdict(session)
    assert feats["planning_pause_ratio"] < 0.90
    assert verdict["final_verdict"] == "HUMAN"


def test_organic_typing_and_touch_exempt():
    _f, verdict = _verdict(_scroll_heavy_session(
        clicks=2, scrolls_per=4, keys=12))
    assert verdict["final_verdict"] == "HUMAN"
    _f, verdict = _verdict(_scroll_heavy_session(
        clicks=2, scrolls_per=4, pointer_type="touch"))
    assert verdict["final_verdict"] == "HUMAN"


def test_synthetic_human_subtypes_stay_human():
    engine = DecisionEngine()
    for subtype in ("organic_mouse", "keyboard_focused", "mobile_touch",
                    "browsing_human", "copy_paste_filler",
                    "fast_power_user"):
        session = generate_synthetic_session(
            label="HUMAN", task="shopping", seed=42, subtype=subtype)
        feats = extract_all_features(session)
        verdict = engine.evaluate_session(
            session["session_id"], "shopping", session, feats)
        assert verdict["final_verdict"] == "HUMAN", (subtype, verdict)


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
function storage(seed) { const m = new Map(Object.entries(seed || {})); return { getItem: k => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k) }; }
const beacons = []; const fetches = [];
const body = new El('body'); body.dataset = {};
const attrs = { 'data-site-id': 'site_test123', 'data-task': 'general', 'data-require-consent': 'true' };
const document = {
  documentElement: { dataset: {} }, body, readyState: 'complete', visibilityState: 'visible',
  currentScript: { src: 'https://sentinel.example/sentinel.js', getAttribute: k => (k in attrs ? attrs[k] : null) },
  createElement: t => new El(t), addEventListener: () => {}, getElementsByTagName: () => [], referrer: '',
};
const window = { addEventListener: () => {}, dispatchEvent: () => true, postMessage: () => {}, crypto: globalThis.crypto,
  screen: { width: 1280, height: 720 }, innerWidth: 1280, innerHeight: 720, devicePixelRatio: 1, scrollY: 0 };
window.top = window; window.self = window;
globalThis.window = window; globalThis.document = document;
globalThis.history = { pushState: () => {}, replaceState: () => {} };
globalThis.location = { pathname: '/', origin: 'https://fogrescue.example' };
Object.defineProperty(globalThis, 'navigator', { value: { userAgent: 'node-test', language: 'en', maxTouchPoints: 0, hardwareConcurrency: 4,
  platform: 'test', webdriver: cfg.webdriver,
  sendBeacon: (url, blob) => { beacons.push(url); return true; } }, configurable: true });
globalThis.fetch = async () => { fetches.push(1); return { ok: true, status: 200, json: async () => ({ action: 'ALLOW' }) }; };
globalThis.localStorage = storage({ 'ws_sentinel_consent_site_test123': 'granted' });
globalThis.sessionStorage = storage();
eval(fs.readFileSync(process.argv[2], 'utf8'));
(async () => {
  await window.Sentinel.flush(null, true);
  console.log(JSON.stringify({ beacons: beacons.length, sent: beacons.length + fetches.length }));
  process.exit(0);
})();
"""


def _run_sdk(webdriver):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available")
    proc = subprocess.run(
        [node, "-e", HARNESS, json.dumps({"webdriver": webdriver}),
         str(SDK)],
        capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_fast_webdriver_zero_interaction_final_flush_sent():
    # Public final flush is awaitable: fetch-ack, not beacon-queued.
    assert _run_sdk(True)["sent"] == 1


def test_zero_interaction_human_final_flush_still_suppressed():
    assert _run_sdk(False)["sent"] == 0
