# Explainability and analyst tools

SentinelTrace verdicts are evidence-based behavioural estimates. They do not
directly identify the software or model controlling a browser, and confidence
is not a real-world accuracy guarantee. No verified real-human trace set
exists yet, so human false-positive rates remain unmeasured.

## Structured explanation

Authenticated session detail (`GET /api/v1/sessions/{session_id}`) returns
`verdict.explanation` in addition to the existing layer fields:

- `completeness`: `complete` for verdicts recorded with an explanation, or
  `legacy_partial` for older verdicts. Legacy rows did not persist rule
  mitigations, anomaly reasons, applied risk components, confidence blending,
  override reason or per-session ML contributions; those fields are listed in
  `missing_fields` and reported as unknown rather than reconstructed as empty.
- `flags` / `mitigations`: catalogue title, plain-language description,
  direction, layer, nominal points, applied points (complete explanations),
  and the evidence feature names. Unknown future/legacy codes are preserved
  with `known: false`.
- `risk_decomposition`: every behavioural risk component, the Layer-1 rule
  score at 0.25 weight, and explicit clamp/floor adjustments. Components plus
  `adjustment_points` reconcile to the final risk score.
- `confidence_decomposition`: the actual method used — for example the
  65% ML-probability / 35% heuristic blend, a bounded calibrated ML
  confidence, low-confidence shrinkage, or the fixed low-signal gate.
- `uncertainty_reason`: why an `UNCERTAIN` verdict was not forced into a
  class (for example `low_signal_gate` or `webdriver_low_ml_confidence`).
- `ml_explanation`: batched occlusion of the highest global-importance
  features to the explicit reference value `0.0`, reporting the change in
  calibrated probability for the ML-predicted class. This is model
  sensitivity, **not causal evidence**, and deltas need not sum to the class
  probability. Heuristic-fallback and low-signal verdicts say so explicitly.
- `model_provenance`: model/feature-schema versions, ML initialisation
  status, model type, trained/calibrated state, calibration metrics, feature
  count and the decision thresholds in force for that verdict.
- `caveats`: including a synthetic/demo warning when the session itself is
  synthetic.

The detailed explanation is analyst-facing. The ingest response intentionally
keeps its existing minimal contract rather than exposing thresholds and
component points to the measured client.

## Analyst workflow

All endpoints below require `sessions.read` and are tenant/site scoped;
feedback submission additionally requires `sessions.feedback`.

- `GET /api/v1/sessions` — server-side `q` search (session, visitor, site,
  task, page path/title, data source), label/site/source filters,
  `min_risk`/`max_risk`, `min_confidence`/`max_confidence`, `label_trust`,
  `review_status` (`unreviewed`, `disputed`, `reviewed`, `labelled`),
  `created_after`/`created_before`, and `sort` (`recent`, `oldest`,
  `risk_desc`, `risk_asc`, `confidence_asc`, `confidence_desc`). Pagination
  is bounded (`limit <= 200`, `offset <= 10000`).
- `GET /api/v1/sessions/review-queue` — disputed, uncertain, elevated-risk
  or low-confidence sessions that are still unreviewed/disputed, prioritised
  with explicit `reasons` per item.
- `GET /api/v1/sessions/export?format=json|csv` — bounded export
  (`limit <= 1000`, with `truncated` reported in JSON), using the same scoped
  filters. Exports are audit-logged without recording the free-text search
  query, and CSV cells are neutralised against spreadsheet formula injection.
- `GET /api/v1/sessions/{session_id}/feedback` — latest feedback plus a
  bounded labelling `history` and `history_total`.
- `GET /api/v1/sessions/{session_id}/timeline` — per-chunk verdicts; each
  point's evidence now includes the structured explanation recorded for that
  chunk.

## Labelling trust

Analyst feedback is recorded as `REVIEWED` / `analyst_review` at 0.90 label
confidence. Collector runner labels (`certain_runner_label|...`) are elevated
to `VERIFIED` / `external_benchmark` only when submitted with the super-admin
collector key; an ordinary analyst cannot self-elevate provenance, training
or export eligibility by putting a magic prefix in free-text notes. Startup
migration no longer re-elevates trust from a notes prefix.
