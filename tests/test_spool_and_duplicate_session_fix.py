"""Regression tests 24 Dec 2026: spool degraded + duplicate sessions.

Spool: WS_DB_SPOOL_DIR=/data/spool without a /data volume (and without
the entrypoint ownership bootstrap) left appuser unable to write, so
/readyz reported spool degraded on the shared-VM deployment. The fix
ships a production Compose stack with the volume + bootstrap and
pre-creates appuser-owned /data dirs in the image.

Duplicate sessions: (1) embedding the SDK twice created two instances
before consent (ownership is only claimed after consent), hence two
session_ids for one visit; (2) a final flush of a zero-interaction
visit ingested an empty seq=1 payload, creating an empty session next
to the real one.
"""
import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_dockerfile_precreates_appuser_owned_data_dirs():
    dockerfile = (ROOT / "docker/Dockerfile").read_text()
    assert "/data/spool" in dockerfile
    assert "/data/backups" in dockerfile
    assert "chown -R appuser:appuser" in dockerfile
    assert "/data" in dockerfile.split("chown -R appuser:appuser", 1)[1]


def test_production_compose_mounts_data_volume_with_bootstrap():
    compose = (ROOT / "docker/docker-compose.production.yml").read_text()
    # Persistent volume at /data is what makes the spool durable.
    assert "sentinel_data:/data" in compose
    assert "WS_DB_SPOOL_DIR: /data/spool" in compose
    # Root only so the entrypoint can chown the volume dirs then drop
    # to appuser (Compose equivalent of RAILWAY_RUN_UID=0).
    assert 'user: "0:0"' in compose
    assert "sentinel_data:" in compose.split("volumes:", 1)[-1]


def test_deployment_docs_name_the_spool_failure_mode():
    docs = (ROOT / "docs" / "DEPLOYMENT.md").read_text()
    assert "docker-compose.production.yml" in docs
    assert "spool: degraded" in docs


_NODE_HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const src = fs.readFileSync(process.argv[2], 'utf8');

function storage() {
  const m = new Map();
  return {
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => m.set(k, String(v)),
    removeItem: (k) => m.delete(k),
  };
}
let fetchCount = 0;
let bannerAppends = 0;
const sandbox = {};
sandbox.window = sandbox;
sandbox.self = sandbox;
sandbox.top = sandbox;
sandbox.console = console;
sandbox.setTimeout = setTimeout;
sandbox.clearTimeout = clearTimeout;
sandbox.setInterval = () => 0;
sandbox.URL = URL;
sandbox.Blob = class {};
sandbox.AbortController = AbortController;
sandbox.CustomEvent = class { constructor(type, opts) { this.type = type; this.detail = opts && opts.detail; } };
sandbox.performance = { now: () => Date.now() % 100000 };
sandbox.localStorage = storage();
sandbox.sessionStorage = storage();
sandbox.navigator = { maxTouchPoints: 0, userAgent: 'test', language: 'en', platform: 'test', hardwareConcurrency: 4 };
sandbox.location = { pathname: '/', href: 'https://example.com/' };
sandbox.history = { pushState() {}, replaceState() {} };
sandbox.addEventListener = () => {};
sandbox.dispatchEvent = () => true;
sandbox.postMessage = () => {};
sandbox.fetch = async () => {
  fetchCount++;
  return { ok: true, status: 200, json: async () => ({ action: 'ALLOW' }) };
};
sandbox.document = {
  documentElement: { dataset: {} },
  currentScript: {
    src: 'https://sentinel.example.com/sentinel.js',
    getAttribute: (n) => (n === 'data-site-id' ? 'site_test' : null),
  },
  body: { dataset: {}, appendChild: () => { bannerAppends++; } },
  readyState: 'complete',
  visibilityState: 'visible',
  getElementsByTagName: () => [],
  getElementById: () => null,
  addEventListener: () => {},
  createElement: () => ({
    style: {}, children: [],
    setAttribute() {}, addEventListener() {},
    appendChild(c) { this.children.push(c); },
  }),
};
vm.createContext(sandbox);

// Embed the snippet twice (a common customer-site mistake).
vm.runInContext(src, sandbox);
const firstSentinel = sandbox.Sentinel;
const firstSession = firstSentinel.getSessionId();
vm.runInContext(src, sandbox);
if (sandbox.Sentinel !== firstSentinel) throw new Error('second SDK load replaced the first instance');
if (sandbox.Sentinel.getSessionId() !== firstSession) throw new Error('second SDK load created a new session_id');
if (bannerAppends !== 1) throw new Error('expected exactly 1 consent banner, got ' + bannerAppends);

(async () => {
  sandbox.Sentinel.grantConsent();
  // Final flush of a zero-interaction visit must not create a session.
  await sandbox.Sentinel.flush(null, true);
  if (fetchCount !== 0) throw new Error('empty final flush sent ' + fetchCount + ' request(s)');
  // Real interaction still sends exactly one chunk...
  sandbox.Sentinel.logAction('test_action');
  await sandbox.Sentinel.flush(null, false);
  if (fetchCount !== 1) throw new Error('expected 1 chunk after interaction, got ' + fetchCount);
  // ...and the empty final marker after a sent chunk still sends.
  await sandbox.Sentinel.flush(null, true);
  if (fetchCount !== 2) throw new Error('expected final marker after sent chunk, got ' + fetchCount);
  console.log('SDK_DUPLICATE_GUARD_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""


def test_sdk_double_embed_and_empty_final_do_not_duplicate_sessions(tmp_path):
    node = shutil.which("node")
    if not node:
        if os.getenv("REQUIRE_BROWSER_JS_TEST") == "1":
            pytest.fail("REQUIRE_BROWSER_JS_TEST=1 but Node.js is not installed")
        pytest.skip("Node.js not installed in environment")
    harness = tmp_path / "sdk_dup_harness.js"
    harness.write_text(_NODE_HARNESS)
    out = subprocess.run(
        [node, str(harness), str(ROOT / "apps/web/public/sentinel.js")],
        capture_output=True, text=True, timeout=30,
    )
    assert out.returncode == 0, out.stderr
    assert "SDK_DUPLICATE_GUARD_OK" in out.stdout
