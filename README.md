# SentinelTrace — AI-Agent Traffic Detection & Behavioral Security Intelligence Platform

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100%2B-emerald.svg)](https://fastapi.tiangolo.com)
[![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-2.0%2B-red.svg)](https://www.sqlalchemy.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-purple.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-67%20Passed-brightgreen.svg)](tests/)

**SentinelTrace** is an end-to-end behavioral security intelligence and active mitigation platform designed to classify modern web traffic into **Human**, **Traditional Automation**, and **Agentic AI** (plus an internal **Uncertain** state) using high-resolution browser, kinematic, and agency-cadence fingerprinting.

Inspired by contemporary research (*FP-Agent: Fingerprinting AI Browsing Agents, 2026*) and modern mouse dynamics threat modeling, SentinelTrace implements a **5-Layer Defense-in-Depth Engine** with sub-10ms mean inference latency, real-time WebSocket threat streaming, and active policy enforcement (`ALLOW | CHALLENGE | BLOCK`).

---

## ✨ Key Capabilities

1. **5-Layer Multi-Defense Engine (`v1.2.1-actor-inference`)**:
   - **Layer 1: Rule-Based Heuristics** — Detects `navigator.webdriver`, linear trajectories, synthetic typing cadence, and impossible sub-second completions, with built-in **Mobile/Touch & Accessibility (a11y)** exemptions so touchscreen and keyboard-only users are never penalized.
   - **Layer 2: Temperature-Calibrated Behavioral ML** — Random Forest / Native Ensemble over **26 kinematic, agency, and environmental features** (Fitts's law target deceleration, jerk-to-velocity ratio, LLM inference pause burstiness, cursor teleportation, keystroke CV), persisted via `make train` (`models/behavioral_v1.2.joblib`).
   - **Layer 3: Behavioral Anomaly Detection** — Multi-variate Mahalanobis baseline distance and kinematic outlier scoring.
   - **Layer 4: Fast Historical Replay Defense** — Bounding-box aspect-ratio & length pre-filtering with windowed Dynamic Time Warping (DTW) similarity matching.
   - **Layer 5: Contextual Task Validation** — Finite-state workflow validation catching out-of-order interactions.

2. **Real-Time Threat Stream & Active Mitigation**:
   - **WebSocket Live Feed (`WS /ws/sessions`)** — Streams incoming session verdicts instantaneously to `/dashboard` without full-page refreshes.
   - **Policy Engine & Signed Webhooks** — Per-site `risk_threshold` and `enforcement_mode` (`monitor | challenge | block`, defaulting strictly to `monitor`). `POST /api/v1/sessions` returns advisory policy actions (`ALLOW | CHALLENGE | BLOCK`, never hard-blocking `UNCERTAIN` verdicts) that customer edge/backend integrations must explicitly enforce; alerts are delivered via **SSRF-protected HTTPS webhooks** signed with **HMAC-SHA256**.
   - **Safe Production Defaults** — `ENABLE_DEMO_SEED=false` and `DEMO_MODE=false` keep synthetic demo data out of empty production databases and production analytics by default; customer sites must declare explicit non-wildcard `allowed_origins`.
   - **Multi-Site Auth & Tenant-Isolated Rate Limiting** — Enforces `site_id` + `Origin` (browser SDK) or `Authorization: Bearer ws_live_...` (server-to-server) with per-`(site_id, client_ip)` sliding-window rate limits.

3. **Hosted SDK, Honey Sites & Analyst Tools**:
   - **`sentinel.js` Hosted SDK (Customer Production)** — Site owners never install a Chrome extension and never copy SDK source code. They register their site via `/dashboard` (**Sites & Embed**) or `POST /api/v1/sites` and paste one hosted `<script>` tag pointing at your deployed SentinelTrace origin. Tracks `pointerType` (`mouse | touch | pen`), caps buffered mouse deltas at 500 points per flush, and uses `navigator.sendBeacon()` (with `fetch(..., { keepalive: true })` fallback) for reliable unload delivery.
   - **Chrome Extension (Manifest V3 — Analyst / Demo Only)** — Internal analyst and demo tool for inspecting third-party sites without modifying their HTML.
   - **Instrumented Honey Websites** (`/visitor/shop`, `/visitor/travel`, `/visitor/forum`) + **External Embed Demo** (`/standalone_demo`).
   - **Dashboard (`/dashboard`)** — Self-hosted site registration & snippet generator, 2D Canvas mouse trajectory replay, 6-experiment ablation lab, and interactive adversarial simulator.

4. **Continuous ML & Production Operations**:
   - **Active Learning Loop** — Analyst label overrides via `POST /api/v1/sessions/{session_id}/feedback` (`session_feedback` table) and regression-gated retraining via `make retrain` (`scripts/retrain_model.py`).
   - **Alembic Migrations** — Schema management via `alembic upgrade head` (`make migrate`).
   - **GDPR/CCPA Telemetry Pruning** — `scripts/prune_telemetry.py` (`make prune`) strips raw `mouse_events`, `click_events`, `keyboard_events`, and `scroll_events` past a configurable TTL (default 14 days) while preserving anonymized verdicts and metrics.
   - **Observability** — Structured JSON logging with `session_id` and `site_id` correlation IDs and Prometheus metrics at `GET /metrics` (HTTP requests/errors, verdict counts, and L1–L5 layer latencies).

---

## 📊 Empirical Benchmark (600 Traces)

Evaluated across **600 persistent holdout traces** (200 per class, including hard-negative human subtypes: `fast_power_user`, `mobile_touch`, `copy_paste_filler`, `slow_network_lag`) — see [BENCHMARK.md](BENCHMARK.md):

| Metric | Measured | Target |
| :--- | :---: | :---: |
| **Overall Accuracy** | **95.00%** (570/600) | $\ge 95.0\%$ |
| **Macro-Averaged F1** | **0.9499** | $\ge 0.9500$ |
| **Expected Calibration Error (ECE)** | **0.0002** | $\le 0.1000$ |
| **Mean Inference Latency** | **8.52 ms** | $\le 50.0\text{ ms}$ |
| **P95 Inference Latency** | **25.97 ms** | $\le 100.0\text{ ms}$ |

---

## 🚀 Quickstart & Setup

### 1. Installation
```bash
git clone https://github.com/Akshat187/ai-agent-traffic-detection-system.git
cd ai-agent-traffic-detection-system

python -m venv .venv
# Windows (PowerShell): .\.venv\Scripts\activate
# Linux/macOS:         source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Environment Configuration, Migrations, Model Training & Optional Demo Seed
```bash
cp .env.example .env
# Set ADMIN_PASSWORD (or ADMIN_PASSWORD_HASH), ADMIN_API_KEY, ADMIN_SESSION_SECRET, CORS_ORIGINS, DEFAULT_SITE_ALLOWED_ORIGINS
# Production defaults: ENABLE_DEMO_SEED=false, DEMO_MODE=false (synthetic sessions disabled & excluded from live stats)

make migrate   # Runs alembic upgrade head
make train     # Trains & saves models/behavioral_v1.2.joblib
# Optional local demo only: set ENABLE_DEMO_SEED=true or run `make seed` explicitly
```

### 3. Start the Application
```bash
make dev       # Starts FastAPI on http://localhost:8000
```

Open in your browser:
- **Security Dashboard**: [http://localhost:8000/dashboard](http://localhost:8000/dashboard) (use **Sites & Embed** to register a customer site and copy its hosted `<script>` snippet; set `PUBLIC_BASE_URL` in `.env` for production origins)
- **Honey Sites**: `/visitor/shop`, `/visitor/travel`, `/visitor/forum`
- **External Embed Demo**: [http://localhost:8000/standalone_demo](http://localhost:8000/standalone_demo)
- **OpenAPI Docs**: [http://localhost:8000/docs](http://localhost:8000/docs)
- **Prometheus Metrics**: [http://localhost:8000/metrics](http://localhost:8000/metrics)

> **Customer vs. Analyst Distribution:** Production site owners only embed the hosted `<script src="https://<your-deployed-sentineltrace-origin>/sentinel.js" data-site-id="...">` tag (see [EMBED.md](EMBED.md)). The [Chrome extension](extension/README.md) is strictly for internal analysts and demos on third-party websites.

---

## 🧪 Testing, Benchmarking & Maintenance

```bash
make test          # Run full pytest suite (67 tests)
make evaluate      # Run detection unit tests
make retrain       # Merge analyst feedback & promote model if Macro-F1 & ECE improve
make prune         # Strip raw coordinate/keystroke telemetry older than 14 days
make lint          # Strict flake8 syntax/undefined-name check
make format-check  # Verify Black formatting
```

### Database Migrations, Backup & Recovery

```bash
alembic upgrade head                        # Apply versioned migrations up to head (0005_durable_ws_delivery)
alembic downgrade 0001_initial_schema       # Roll back PR #2-#5 reliability tables safely
python scripts/db_ops.py backup --output backups/sentinel.db   # WAL-safe snapshot + SHA-256 manifest
python scripts/db_ops.py verify --backup backups/sentinel.db   # Checksum + PRAGMA integrity_check
python scripts/db_ops.py restore --backup backups/sentinel.db --yes  # Verified restore with pre-restore rollback snapshot
```

### Production Deployment (Railway) & Rollback

#### Railway Deployment Requirements
1. Attach managed **PostgreSQL** (`DATABASE_URL`) and **Redis** (`REDIS_URL`).
2. Attach a persistent **Railway Volume** (for example mounted at `/data/ws_spool`) and set:
   ```env
   WS_DB_SPOOL_DIR=/data/ws_spool
   WS_DB_SPOOL_MAX_SIZE=4096
   APP_ENV=production
   ENFORCE_SUPER_ADMIN_MFA=true
   REALTIME_EVENT_RETENTION_HOURS=24
   REALTIME_MIN_RECOVERY_HOURS=24
   ADMIN_SESSION_SECRET=<strong-random-secret>
   COOKIE_SECURE=true
   TRUST_PROXY_HEADERS=true
   ```
   - `APP_ENV=production` / `RAILWAY_ENVIRONMENT=production` automatically enforces mandatory Super Admin MFA enrollment on interactive sessions.
   - Mounting a Railway Volume at `WS_DB_SPOOL_DIR` preserves DB-outage WAL events across worker crashes and container restarts (including PID 1 container restarts).
3. Run pre-deploy migrations before booting workers:
   ```bash
   alembic upgrade head
   ```
4. Configure health checks against `/readyz` (readiness) and `/healthz` (liveness).

#### Rollback Steps
1. Revert the Railway deployment to the previous working deployment revision in Railway Deployments (without modifying or truncating production PostgreSQL tables or the `WS_DB_SPOOL_DIR` volume).
2. Keep existing database tables intact; if schema rollback were ever needed on a non-production database:
   ```bash
   alembic downgrade 0004_multi_user_rbac
   ```
3. Verify `/healthz` and `/readyz` return `200`, inspect `GET /metrics` (`sentineltrace_websocket_spool_durable`, `sentineltrace_websocket_pending_events`, `sentineltrace_websocket_oldest_unacked_age_seconds`), and confirm spooled WAL events replay automatically once database connectivity recovers.

---

## 📁 Repository Structure

```text
ai-agent-traffic-detection-system/
├── alembic/                  # Alembic database migrations
├── apps/
│   ├── api/                  # FastAPI application, observability, and REST/WS routers
│   │   ├── main.py           # App lifecycle, structured JSON logging, /metrics
│   │   ├── observability.py  # Correlation IDs & Prometheus MetricsRegistry
│   │   ├── config.py         # Centralized configuration & thresholds
│   │   └── routes/           # sessions, sites, ws, stats, experiments, adversarial, seed
│   └── web/                  # Static CSS/JS (sentinel.js, dashboard.js) & HTML templates
├── packages/
│   ├── core/                 # Kinematics, 26-feature extraction, fast 2D DTW
│   ├── database/             # SQLAlchemy models, Alembic-ready DB setup, Pydantic schemas
│   ├── detection/            # 5-Layer Defense-in-Depth Engine & BehavioralClassifier
│   └── generators/           # Synthetic session generator & agent adapters
├── scripts/
│   ├── generate_benchmarks.py # 600-trace benchmark generator (with hard negatives)
│   ├── benchmark_evaluation.py# Empirical evaluation & BENCHMARK.md generator
│   ├── train_model.py        # Visitor-grouped training & joblib serialization
│   ├── retrain_model.py      # Active-learning retrain with regression gate
│   └── prune_telemetry.py    # GDPR/CCPA TTL raw telemetry pruning job
├── models/                   # Persisted Layer-2 model artifacts (behavioral_v1.2.joblib)
├── extension/                # Chrome Extension (Manifest V3)
├── tests/                    # Pytest suite (67 tests)
├── API.md                    # REST API reference (v1.2.1)
├── ARCHITECTURE.md           # Architecture & threat model documentation
├── BENCHMARK.md              # 600-trace benchmark report
└── EMBED.md                  # sentinel.js embed & multi-site integration guide
```

---

## 🛡️ License

Released under the [MIT License](LICENSE).
