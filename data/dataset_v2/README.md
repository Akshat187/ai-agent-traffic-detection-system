# `data/dataset_v2/` — Schema & Quarantine Rules

Status: **specs only** (zero run records, zero `COUNT` journeys, training/promotion status remains **`NO-GO`**).

## Purpose

Defines the additive, redacted layout for future Gate 2 / `dataset-v2` contracts and verification records without duplicating existing hashing, verification, counting, or training-guard tooling, and without modifying frozen v1 splits (`data/test/`, `data/real/test/`, `data/test_provenance_overlay.json`, `data/reports/`).

## Directory Layout

```text
data/dataset_v2/
  README.md                           # this specification (no run evidence)
  manifest.json                       # future: index of accepted/quarantined records + off-git raw SHA-256
  manifest.json.sha256                # detached receipt (never self-hashed inside manifest.json)
  contracts/<run_id>.json             # future: immutable redacted pre-run contract (UTF-8, LF)
  contracts/<run_id>.json.sha256      # detached receipt verified before launch
  records/accepted/<run_id>.yaml      # Rubric v1.1 audit record with final_verdict: COUNT only
  records/quarantine/<run_id>.yaml    # INCOMPLETE / INVALID audit records + extra_records_log
  raw/                                # gitignored local staging for raw exports (never committed)
```

## Governing Specifications

- [GATE2_COUNTABILITY_ACCEPTANCE_RUBRIC.md](../../docs/audit/GATE2_COUNTABILITY_ACCEPTANCE_RUBRIC.md) (Rubric v1.1 — `COUNT` / `INCOMPLETE` / `INVALID` precedence, independent `expected` source, deterministic late-arrival cutoff, extra-record handling)
- [GATE2_COLLECTION_START_ENFORCEMENT_REVIEW.md](../../docs/audit/GATE2_COLLECTION_START_ENFORCEMENT_REVIEW.md) (Start-Gate Review v1.1 — 3-step lock/review/launch ordering, required `proof_ref`, blank `RUN011` contract template)

## Rules

1. **Detached receipts only:** Every frozen contract and manifest stores its raw byte count and SHA-256 in a separate `.sha256` file — never self-hashed inside the file it covers.
2. **Strict verdict separation:** Only journeys with `final_verdict: COUNT` may enter `records/accepted/`. `INCOMPLETE` and `INVALID` records belong solely in `records/quarantine/` and must never be edited, deleted, or merged into `accepted/`.
3. **No silent edits or retroactive allowlists:** Contracts, raw artifacts, and quarantine records are append-only; retries require a new `run_id` and a new pre-run contract.
4. **No PII, secrets, or raw dumps in git:** Never commit API keys, tokens, cookies, OTPs, emails, participant PII, browser profiles, or large raw exports. Store raw exports outside git (under `raw/` locally or immutable off-git storage) and pin exact raw byte sizes and SHA-256 digests in the manifest.
5. **LF UTF-8 everywhere:** All committed contracts, receipts, manifests, and audit records use UTF-8 encoding with LF line endings.

## Existing Tooling to Reuse (Do Not Duplicate)

- `packages/detection/dataset_splits.py` (`sha256_file`, `verify_frozen_manifest`, `wilson_interval`)
- `scripts/collectors/run_agent_collectors.py` (`_canonical_sha256`, `_file_sha256`, predecessor-chain verification, `sha256_report`)
- `data/external_manifest.json` + `scripts/download_external_data.py` (off-git manifest + checksum verification pattern)
- `scripts/collection_status.py`, `scripts/check_balance.py`, `scripts/check_leakage.py`, `scripts/validate_dataset.py`
- `scripts/retrain_model.py` (`NO-GO` guard — remains blocking until real `HUMAN` and `AGENTIC_AI` thresholds are met and separately approved)
