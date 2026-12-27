# SentinelTrace

**AI-agent traffic detection and behavioural security intelligence.**

[![CI](https://github.com/Akshat187/ai-agent-traffic-detection-system/actions/workflows/ci.yml/badge.svg)](https://github.com/Akshat187/ai-agent-traffic-detection-system/actions/workflows/ci.yml)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-purple.svg)](LICENSE)

SentinelTrace classifies web sessions as **Human**, **Traditional
Automation**, **Agentic AI**, or **Uncertain**. It combines browser signals,
mouse/keyboard kinematics, agency cadence, anomaly detection, replay
defence, and task-flow validation, then returns an advisory
`ALLOW | CHALLENGE | BLOCK` policy action for the integrating site.

## Why SentinelTrace?

Modern AI browsing agents can imitate ordinary browser automation, while
simple bot rules can penalise touch, keyboard-only, and assistive-technology
users. SentinelTrace is built to separate those cases with layered evidence,
honest uncertainty, tenant isolation, and safe monitor-first defaults rather
than a single brittle signal such as `navigator.webdriver`.

## Quick Start

Requires Python 3.12.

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
make train
make dev
```

Open <http://localhost:8000/dashboard>. API docs are at
<http://localhost:8000/docs>. Site owners embed the hosted `sentinel.js`
script described in [docs/EMBED.md](docs/EMBED.md); the Chrome extension is
for internal analysts and demos only.

## How It Works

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

Copy `.env.example` to `.env` and review every value before production.
Important safety defaults include:

| Setting | Purpose |
| :--- | :--- |
| `ENABLE_DEMO_SEED=false` | Keep synthetic demo sessions out of production |
| `DEMO_MODE=false` | Exclude demo data from live analytics |
| `PUBLIC_SIGNUP_ENABLED=false` | Disable public registration when not needed |
| `ENFORCE_SUPER_ADMIN_MFA=true` | Require super-admin MFA enrolment |
| `DEFAULT_SITE_ALLOWED_ORIGINS` | Explicit, non-wildcard customer origins |

Production deployment and operations are documented in
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## Benchmark Honesty

Synthetic scores measure consistency with the simulator family, not
real-world accuracy. Real traces currently cover Traditional Automation
only; verified real-human and live agentic-AI traces do not exist yet, so
human false-positive rates are unmeasured. Frozen `data/test/` raw files are
never rewritten; loaders apply `data/test_provenance_overlay.json` to correct
effective synthetic provenance and subtype. See
[docs/BENCHMARK.md](docs/BENCHMARK.md) and
[docs/DATASET.md](docs/DATASET.md).

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
make test
make lint
make format-check
python scripts/validate_dataset.py
```

Full test suite: **883 passed, 10 skipped** (verified 27 December 2026;
skipped tests need PostgreSQL/Redis/Docker).

The validator currently reports synthetic-split anomalies; do not hide that
result behind a pass claim.

## Repository Layout

```text
apps/        FastAPI application and web assets
packages/    Detection, database, collectors, and generators
scripts/     Training, evaluation, dataset, and operations tools
tests/       Pytest suite
docs/        Architecture, API, benchmark, dataset, deployment, operations
extension/   Analyst/demo Chrome extension
data/        Synthetic and real evaluation splits plus provenance overlay
models/      Persisted model artifacts
```

## Contributing and Security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

Released under the [MIT License](LICENSE).
