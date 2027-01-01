# SentinelTrace Dataset — Provenance, Limits, and Human-Data Collection Protocol

Phase 6 audit, 11 Dec 2026. Measured with `scripts/validate_dataset.py`
and `scripts/benchmark_evaluation.py` / `scripts/evaluate_real_traces.py`
on `main` (`fde0e94`).

## What exists

| Split | N | Classes | Provenance |
| :--- | ---: | :--- | :--- |
| `data/benchmarks/` | 600 | 200/class | Simulator-generated; provenance repaired 17 Dec 2026 (`is_synthetic=True`, `subtype` derived from recorded `data_source`) |
| `data/dev/` | 360 | 120/class, 18 subtypes | Simulator, correctly marked `is_synthetic=True` |
| `data/test/` | 300 | 100/class | Frozen (SHA-256 manifest, 301 files incl. metadata); **subset of `data/benchmarks/`** (300/300 session overlap), raw files retain legacy labels; effective provenance corrected by `data/test_provenance_overlay.json` (frozen files/hashes not rewritten) |
| `data/real/dev/` | 46 | Traditional Automation only, 10 runners | Real browser captures, no anomalies found |
| `data/real/test/` | 15 | Traditional Automation only, 10 runners | Frozen real captures |
| `data/external/` | Balabit mouse CSVs, HF keystroke/Lumos (~40 MB) | Gitignored; checksum-pinned in `data/external_manifest.json`; fetch via `python scripts/download_external_data.py` (opt-in reference only, `--include-external`) |

Training (`scripts/train_model.py`) uses procedural simulator sessions
with seeds 1,000,000–9,999,999, disjoint from benchmark item seeds
(1,000–999,999), and never loads dev/test/real splits by default.
Dev/test/real session, visitor, and event overlap is zero; the only
overlap is benchmarks↔test by construction. `scripts/check_leakage.py`
audits every split pair (benchmarks/dev/test/real-dev/real-test) for
session/visitor overlap — reporting benchmarks↔test as expected, not
as independent-holdout evidence — and the training corpus against
every eval split, including benchmarks, for visitor and exact
feature-vector overlap. Empty/missing splits fail that audit, and
`scripts/validate_dataset.py` currently exits 1 on the
synthetic-split anomalies above; effective test provenance is corrected
by the overlay described below.

## Honest limits

- Real-world accuracy and human/agent benchmark accuracy: **Not measured yet**.
  Synthetic benchmark scores are withheld because they reflect simulator
  consistency, not real-world accuracy.
- Real accuracy is 43/46 dev (95% Wilson CI 82.5–97.8%) and 14/15 test
  (70.2–98.8%), **automation only**. Human false-positive rates —
  password managers, autofill, smooth-mouse readers, mobile touch,
  keyboard-only users — are unmeasured. No live agentic-AI captures exist.
- Synthetic traces contain realism defects: UA/platform mismatches
  (71/600 benchmarks, 40/360 dev), duration inconsistencies
  (57/600, 26/360), and many automation/agent traces with no mouse or
  keyboard events. Real traces show none of these anomalies and are
  far from synthetic traces in feature space (median nearest-neighbour
  distance real-dev→dev 10.9 standardised units vs dev→dev 2.0).

## Human-data collection protocol (not yet executed)

No human data should be added until this protocol is followed; never
label simulator output as human.

1. **Consent & privacy**: informed consent per participant; collect only
   behavioural events already captured by `sentinel.js`; no keystroke
   content (timing only), no form values, no page text; participant IDs
   pseudonymous; deletion on request; store under `data/real/` only
   after review.
2. **Cohorts** (target ≥30 sessions each before quoting FP rates):
   desktop mouse, smooth/trackpad readers, password-manager + autofill
   users, keyboard-only, mobile touch, assistive-technology users.
   Record cohort in `subtype`, `is_synthetic=False`, capture metadata
   (browser, OS, pointer type) in `collector_metadata`.
3. **Labelling**: ground truth from supervised session, not engine
   verdict; two-person review for ambiguous sessions; `UNCERTAIN`
   excluded from accuracy denominators and reported separately.
4. **Splits**: participant-disjoint dev/test (no visitor in both);
   freeze test with SHA-256 manifest before first evaluation; never
   tune thresholds on test.
5. **Reporting**: per-cohort false-positive rate with Wilson CIs;
   a cohort result is not quoted below n=30.
6. **Agentic AI**: capture live agents (browser-use, Stagehand, etc.)
   under the same split/freeze rules, labelled by runner + model.

## Provenance repair tool (PR18)

`scripts/repair_dataset_provenance.py` (dry-run by default) repairs the
legacy benchmarks labels: `is_synthetic=True` and `subtype` derived from
the recorded `data_source` (`benchmark_<subtype>`), never guessed.
Frozen `data/test` is excluded unless `--include-frozen-test` is passed
(owner decision; regenerate `FROZEN_MANIFEST.json` afterwards). The
600 benchmark files were not rewritten in PR18 to keep the PR
reviewable; `--apply` was run in the dedicated data PR on 17 Dec 2026
(only `is_synthetic` and `subtype` changed; frozen `data/test`
untouched). UA/duration anomalies
remain validator errors: they require regenerated synthetic data, not
label edits. Real HUMAN/AGENTIC_AI traces still do not exist; the
collection protocol above remains unexecuted.

## Frozen-test provenance overlay

`data/test_provenance_overlay.json` (schema version 1) records, for every
frozen synthetic test trace, its relative path, session ID, raw SHA-256,
effective `is_synthetic=True`, and subtype derived from the recorded
`data_source` (`benchmark_<subtype>`). It lives outside `data/test/` so the
frozen manifest and all 301 raw files remain byte-for-byte unchanged.
`load_traces_from_dir()` and `scripts/validate_dataset.py` apply it only
when path, session ID, synthetic `data_source`, and legacy raw flag match;
the loaded trace keeps `_raw_is_synthetic=False` and
`_provenance_overlay` metadata for auditability. Directly reading a raw
JSON file still shows the legacy field, so consumers must use the loader.
