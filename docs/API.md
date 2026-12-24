# SentinelTrace REST API Reference

The SentinelTrace backend exposes clean, OpenAPI-compliant REST endpoints for multi-site registration, session telemetry ingestion, classification, statistics, and experiments.

Interactive Swagger documentation is available at:
`http://localhost:8000/docs`

---

## 0. Public Sign-Up API

### Create Account
`POST /api/v1/auth/signup` — also available as the `/signup` page (linked from `/login`).

```json
{
  "full_name": "Alex Rivera",
  "username": "arivera",
  "email": "alex@example.com",
  "password": "a-strong-password-1",
  "website_name": "My Website",
  "website_origin": "https://example.com",
  "accept_terms": true,
  "captcha_token": "<turnstile-token>"
}
```

Production sign-up is fail-closed. It requires Terms/Privacy acceptance,
Cloudflare Turnstile, SMTP-backed email verification, and DNS TXT proof of
website ownership. The initial response is `201` with
`status: "pending_email_verification"`; it does not set a session cookie or
return a site ID/snippet. The account cannot sign in until the single-use
email link is verified through `POST /api/v1/auth/verify-email`. Verification
returns the site and DNS record to add. The site remains inactive and rejects
telemetry until `POST /api/v1/sites/{site_id}/verify-ownership` confirms the
TXT record at `_sentineltrace.<host>`.

The account is always a read-only **viewer** with access to only its one new
site. Role/scope fields (`role`, `all_sites_access`, `site_ids`, …) are
rejected. Attempts are rate-limited per IP and email
(`AUTH_SIGNUP_MAX_ATTEMPTS`, default 5/hour), a honeypot field is supported,
and duplicate responses are generic. `POST /api/v1/auth/resend-verification`
uses a uniform non-enumerating response. Disable registration with
`PUBLIC_SIGNUP_ENABLED=false`. Outside production only, operators may relax
email/ownership checks for local testing; production ignores those relaxations.

New site API keys use the `st_live_` prefix. Existing `ws_live_` keys remain
valid until rotated. Legacy wildcard origin policies (`*` or
`chrome-extension://*`) fail closed and must be replaced with explicit origins.

## 1. Sessions API

### Ingest Session Telemetry
`POST /api/v1/sessions`

**Request Body:**
```json
{
  "session_id": "st_session_12345",
  "visitor_id": "vis_98765",
  "task": "shopping",
  "start_time": 1724900000000,
  "end_time": 1724900006200,
  "duration_ms": 6200,
  "browser_signals": {
    "webdriver": false,
    "screen_width": 1920,
    "screen_height": 1080,
    "hardware_concurrency": 8
  },
  "mouse_events": [
    { "x": 120, "y": 240, "t": 40, "type": "move" },
    { "x": 280, "y": 380, "t": 120, "type": "move" }
  ],
  "keyboard_events": [
    { "t": 450, "interval": 140, "hold": 65, "is_paste": false }
  ],
  "click_events": [
    { "x": 280, "y": 380, "t": 125, "target_category": "button" }
  ],
  "task_actions": [
    { "action": "add_to_cart", "t": 125, "details": { "product_id": "prod_1" } }
  ]
}
```

**Response (200 OK):**
```json
{
  "session_id": "st_session_12345",
  "predicted_label": "HUMAN",
  "confidence": 94.2,
  "risk_score": 12.0,
  "l1_rule_score": 0.0,
  "l2_ml_pred": "HUMAN",
  "l3_is_anomaly": false,
  "l4_is_replay": false,
  "l5_context_valid": true,
  "contributing_signals": [],
  "counter_signals": [
    "Natural human trajectory curvature with 4 micro-corrections",
    "Organic typing rhythm variation (CV: 0.32)"
  ],
  "human_explanation": "Classified as Human (94% confidence) with low risk (12/100). Demonstrated organic motor variability...",
  "model_version": "v1.2.1-actor-inference"
}
```

---

### List Recent Sessions
`GET /api/v1/sessions?limit=50&offset=0&label=ALL`

**Query Parameters:**
- `limit` (int, default=50)
- `offset` (int, default=0)
- `label` (string, optional: `HUMAN`, `TRADITIONAL_AUTOMATION`, `AGENTIC_AI`, `UNCERTAIN`)

---

### Get Session Detail & Trajectories
`GET /api/v1/sessions/{session_id}`

Returns complete session summary, full extracted feature vector, 5-layer verdict breakdown, and raw coordinate telemetry for 2D visualizer playback.

---

## 2. Multi-Site Registration API

### Register a Site
`POST /api/v1/sites`

Registers a new site for the SentinelTrace hosted SDK (`sentinel.js`), returning a `site_id`, server-to-server `api_key` (`st_live_...`; legacy `ws_live_` keys still work), and copy-pasteable `embed_snippet`.

**Request Body:**
```json
{
  "name": "Acme Global Store",
  "allowed_origins": "https://acmestore.com,https://staging.acmestore.com",
  "risk_threshold": 80,
  "enforcement_mode": "monitor"
}
```

**Response (`201 Created`):**
Includes `site_id`, `api_key`, policy settings, and `embed_snippet` (`<script src=".../sentinel.js" data-site-id="..." data-task="general" async></script>`).

### List Registered Sites
`GET /api/v1/sites`

Returns all registered sites, their session counts, and `embed_snippet`.

### Get Site Details
`GET /api/v1/sites/{site_id}`

Returns metadata, configuration, and `embed_snippet` for a specific registered site.

---

## 3. Statistics API

### Get Platform Overview Metrics
`GET /api/v1/stats/overview`

Returns aggregated counts, class percentages, average confidence, average risk score, and recent activity log.

---

## 4. Experiments & Adversarial API

### Run 6-Experiment Ablation Suite
`POST /api/v1/experiments/run`

Runs the 6-experiment comparative evaluation and ablation suite (Browser Only vs Behavioral Only vs Full 5-Layer Defense-in-Depth, Feature Importance, Calibration, and Evasive Resistance) and returns Confusion Matrix and Feature Importance rankings.

### Simulate Adversarial Attack
`POST /api/v1/adversarial/simulate`

**Request Body:**
```json
{
  "attack_type": "synthetic_jitter"
}
```
*Supported `attack_type` values: `simple_bot`, `synthetic_jitter`, `trajectory_replay`, `cross_context`.*

---

## 5. Observability, Health & Operational Alerts

- `GET /healthz` - Public lightweight process liveness check (never blocked by DB or Redis outages).
- `GET /readyz` - Readiness check verifying PostgreSQL/SQLite connectivity, worker availability, and Redis fallback status. Public callers receive a sanitized minimal readiness status (`status`, `condition`, `checks`) with `503` on unavailable critical dependencies and `200` on `ready`/`degraded`. Callers authenticated via `METRICS_AUTH_TOKEN`, trusted `METRICS_ALLOWED_CIDRS`, or admin `system.health.read` receive full diagnostic details (set `PROTECT_READYZ=true` to require auth on all `/readyz` requests).
- `GET /metrics` - Authenticated Prometheus metrics endpoint (`Authorization: Bearer <METRICS_AUTH_TOKEN>`, `X-Metrics-Token`, allowed internal CIDR, or `system.health.read` RBAC admin). Exposes HTTP, detection, worker, durable WebSocket queue/lag/recovery/pending-ACK, disk WAL spool, auth failure, and alert metrics without sensitive or high-cardinality tenant labels.
- `GET /api/v1/observability/summary` - RBAC (`system.health.read`) dashboard telemetry summary including normalized health indicators (`healthy`, `warning`, `critical`, `unknown`), worker counts/failures, WebSocket lag/queue depth, spool utilization/overflow/drops, and recent tenant-scoped operational alerts.
- `GET /api/v1/observability/alerts` - RBAC (`system.health.read`) filtered list of structured operational alerts (`status`, `severity`, `limit`).
- `POST /api/v1/observability/alerts/{alert_id}/acknowledge` - RBAC (`system.health.write`) endpoint to acknowledge an active alert with audit logging.

See [OPERATIONS.md](./OPERATIONS.md) for deployment, credential configuration, alert thresholds, and incident runbooks.

