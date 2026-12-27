# Contributing

Thanks for helping improve SentinelTrace.

## Setup
Use Python 3.12, create a virtual environment, then install
`requirements.txt` and `requirements-dev.txt`. Copy `.env.example` to `.env`
for local runs; never commit secrets or real user telemetry.

## Changes
- Keep pull requests focused and explain the user/security impact.
- Add or update tests for behaviour changes; never delete or weaken tests to
  make CI pass.
- Preserve public APIs and database compatibility unless the change is
  explicitly reviewed as breaking.
- Never rewrite frozen `data/test/` or `data/real/test/` files. Provenance
  corrections for frozen synthetic traces belong in the versioned overlay.
- Do not fabricate benchmarks or claim real-human/agent accuracy without
  verified traces.

## Checks
```bash
make lint
make test
python scripts/validate_dataset.py
```
Report exact test counts and any known validator failures in the PR.
