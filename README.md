# SentinelTrace

**Experimental behavioural traffic detection and non-enforcing shadow prevention gate (not production-ready).**

[![CI](https://github.com/Akshat187/ai-agent-traffic-detection-system/actions/workflows/ci.yml/badge.svg)](https://github.com/Akshat187/ai-agent-traffic-detection-system/actions/workflows/ci.yml)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-purple.svg)](LICENSE)

SentinelTrace is under active development and is **not approved for production
enforcement or blocking**. It evaluates web sessions as **Human**,
**Traditional Automation**, **Agentic AI**, or **Uncertain**, and includes a
**shadow-only, non-enforcing prevention gate** (`mode: "shadow"`,
`enforced: false`, `outcome_unchanged: true`) that logs would-be
`ALLOW | CHALLENGE | BLOCK` decisions without blocking, approving, holding, or
modifying reservations or payments.

## Current Status

| Area | Status | Details |
| :--- | :--- | :--- |
| Prevention gate | **Shadow only (non-enforcing)** | `POST /api/v1/gate/shadow/evaluate` and `/redeem` always return `enforced: false` and `outcome_unchanged: true`. Challenge and blocking enforcement are **not implemented**. See [docs/SHADOW_GATE.md](docs/SHADOW_GATE.md). |
| Gate 2 (real agent journey verification) | **In progress** | End-to-end verification of live, task-directed agentic-AI journeys with full persistence/chain integrity has not yet passed. |
| Dataset & ML training | **NO-GO** | Verified real labelled data is below minimum thresholds for training and promotion. Training guards block promotion; no production model training or promotion is authorized. |
| Accuracy / human FP rate | **Not measured yet** | No validated real-world multi-class accuracy claim exists. Human false-positive rates and live agentic-AI false-negative rates are unmeasured. |
| Production readiness | **Not production-ready** | Prototype/research stage only; do not rely on verdicts to block real users or protect live bookings or payments. |

## Why SentinelTrace?

Modern AI browsing agents can imitate ordinary browser automation, while
simple bot rules can penalise touch, keyboard-only, and assistive-technology
users. SentinelTrace aims to distinguish those cases with calibrated
behavioural evidence, honest `UNCERTAIN` abstention, tenant isolation, and
shadow-first verification before any future enforcement is considered — rather
than a single brittle signal such as `navigator.webdriver`.

## Quick Start

Requires Python 3.12. This runs a **local development instance** only.

```bash
git clone https://github.com/Akshat187/ai-agent-traffic-detection-system.git
cd ai-agent-traffic-detection-system
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\activate
# Linux/macOS:         source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Set the required admin, session, CORS, and site-origin values in .env.
make migrate
make train   # experimental prototype artifact only; dataset/training status is NO-GO
make dev
```

Open <http://localhost:8000/dashboard>. API docs are at
<http://localhost:8000/docs>. Site owners embed the hosted `sentinel.js`
script described in [docs/EMBED.md](docs/EMBED.md); the Chrome extension is
for internal analysts and demos only. Optional external reference corpora
(~40 MB, excluded from git) are checksum-pinned in `data/external_manifest.json`
and can be fetched with `python scripts/download_external_data.py`.

## How It Works

### Non-enforcing shadow gate (Mode A)

- `POST /api/v1/gate/shadow/evaluate` derives tenant identity from the site API
  key, reads server-persisted session verdicts/probabilities (ignoring client
  labels or probabilities), validates the 3 ML class probabilities strictly,
  records the would-be decision in `shadow_gate_decisions`, and optionally
  issues a short-lived, single-use HMAC-signed token bound to site, session,
  endpoint, protected action, decision, model/policy version, nonce, and expiry.
- `POST /api/v1/gate/shadow/redeem` enforces binding verification and atomic
  single-use replay protection. Every outcome remains `mode: "shadow"`,
  `enforced: false`, and `outcome_unchanged: true`.
- `SHADOW_GATE_TOKEN_SECRET` is dedicated (>=32 UTF-8 bytes, non-placeholder)
  with zero fallback to other secrets. See [docs/SHADOW_GATE.md](docs/SHADOW_GATE.md).

### Current detector pipeline (legacy prototype)

The repository currently contains a legacy 5-layer advisory detector that is
planned to be replaced by a single supervised ML model with `UNCERTAIN`
abstention once dataset and validation gates pass (currently **NO-GO**):

1. **Rules** check automation signals, impossible timing, linear movement,
   and synthetic typing, with touch/accessibility exemptions.
2. **Calibrated ML** scores 50 kinematic, agency, and environmental features.
3. **Anomaly detection** compares a session with behavioural baselines.
4. **Replay defence** uses fast pre-filtering and Dynamic Time Warping.
5. **Task validation** checks whether the interaction flow makes sense.

Server-to-server ingestion uses `Authorization: Bearer st_live_...` with
tenant-isolated rate limiting. Verdicts stream to the dashboard over authenticated, tenant-scoped
`WS /ws/sessions`. Webhooks are HTTPS-only, SSRF-protected, and signed with
HMAC-SHA256. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[docs/API.md](docs/API.md).

## Configuration

Copy `.env.example` to `.env` and review every value before any deployment
(shadow-only; blocking enforcement is not implemented). Important safety
defaults include:

| Setting | Purpose |
| :--- | :--- |
| `ENABLE_DEMO_SEED=false` | Keep synthetic demo sessions out of live analytics |
| `DEMO_MODE=false` | Exclude demo data from live analytics |
| `PUBLIC_SIGNUP_ENABLED=false` | Disable public registration when not needed |
| `ENFORCE_SUPER_ADMIN_MFA=true` | Require super-admin MFA enrolment |
| `DEFAULT_SITE_ALLOWED_ORIGINS` | Explicit, non-wildcard customer origins |
| `SHADOW_GATE_TOKEN_SECRET` | Dedicated HMAC secret (>=32 bytes); no fallback |

Deployment and operations notes are in
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## Dataset & Benchmark Honesty

- **Training/promotion status: `NO-GO`.** Minimum qualifying real Human and
  Agentic-AI counts are not met, and `scripts/retrain_model.py` blocks
  promotion until those gates pass.
- **No validated real-world accuracy claim.** Synthetic scores measure only
  consistency with the simulator family, not real-world accuracy. Existing
  real captures cover Traditional Automation only; verified real-human and
  live agentic-AI trace cohorts do not exist yet, so human false-positive
  rates and live agentic-AI false-negative rates are **Not measured yet**.
- Frozen `data/test/` raw files are never rewritten; loaders apply
  `data/test_provenance_overlay.json` to correct effective synthetic
  provenance and subtype. See [docs/BENCHMARK.md](docs/BENCHMARK.md) and
  [docs/DATASET.md](docs/DATASET.md).

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
make test
make lint
make format-check
python scripts/validate_dataset.py
```

CI runs automatically on pull requests via `.github/workflows/ci.yml`
(PostgreSQL/Redis/Docker integration tests run where those services are
configured).

The dataset validator currently reports synthetic-split anomalies; do not hide
that result behind a pass claim.

## Repository Layout

```text
apps/        FastAPI application and web assets
packages/    Detection, gate, database, collectors, and generators
scripts/     Training, evaluation, dataset, demo seed, and operations tools
tests/       Pytest suite
docs/        Architecture, API, shadow gate, benchmark, dataset, ops (stale docs in docs/archive/)
extension/   Analyst/demo Chrome extension
data/        Synthetic/real splits, reports/ outputs, provenance overlay, external_manifest.json
models/      Persisted experimental model artifacts
```

## Contributing and Security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

Released under the [MIT License](LICENSE).
