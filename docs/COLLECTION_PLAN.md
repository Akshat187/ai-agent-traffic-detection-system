# Real trace collection plan

SentinelTrace has **no real HUMAN and no real AGENTIC_AI traces** yet
(`data/real/` holds only real TRADITIONAL_AUTOMATION: 46 dev + 15 test).
Until that changes, the real-world false-positive rate is unmeasured and
benchmark scores are synthetic-only evidence. Traces must never be
fabricated or relabelled synthetic data; this plan collects real ones
through the paths that already exist in the codebase.

Check progress any time (read-only):

```bash
python scripts/collection_status.py
```

## Targets (minimum useful cohort, dev+test combined)

| Class | Target | Why |
|---|---|---|
| HUMAN | 100 | Measure false-positive rate; must include password-manager/autofill, smooth-mouse, mobile-touch, keyboard-only users |
| AGENTIC_AI | 60 | Real browser agents (e.g. Muse in Chrome, other LLM agents) doing real tasks |
| TRADITIONAL_AUTOMATION | 60 | Already 62; keep adding runner diversity |

Split visitor-grouped into `data/real/dev` and `data/real/test` with the
existing exporter; never tune thresholds on the test split.

## Human traces (consent first)

1. Volunteer opens `/visitor/study`, reads the disclosure, ticks explicit
   consent. Only sessions after consent can be tagged.
2. Volunteer does the study tasks (shop / travel / forum) naturally —
   including, for some volunteers: password-manager fill, mobile phone,
   keyboard-only navigation, slow reading.
3. On the study page, confirm the session as HUMAN. The
   `study-consent` endpoint verifies site + visitor, rejects
   low-quality/synthetic sessions, and quarantines automated-looking
   traces as DISPUTED instead of VERIFIED.
4. Privacy: timing/movement only. Typed content and passwords are never
   recorded (keyboard features are intervals/hold times only).

## AI-agent traces (known agent, labelled by operator)

1. Run a real browser agent (e.g. Muse in Chrome) against the demo site
   or FogRescue with consent accepted, doing a real multi-step task.
2. Label the resulting session `AGENTIC_AI` through analyst feedback
   (`POST /api/v1/sessions/{id}/feedback`, REVIEWED trust) or, for
   collector runners, the super-admin API-key runner label (VERIFIED).
   Public ingest can never self-certify a label.
3. Record which agent/tool and task in the feedback notes so subtypes
   stay honest (e.g. `claude_chrome`, `dom_agent`).

## Export to dataset format

```bash
python scripts/export_real_traces.py --split
```

Exports only non-synthetic sessions with training-eligible trust
(VERIFIED/REVIEWED) into `data/real/raw/`, split visitor-grouped into
dev/test, with provenance fields (`ground_truth_label`, `label_trust`,
`label_provenance`, `is_synthetic=False`, `data_source`).

## Rules

- Never fabricate, copy, or relabel synthetic traces as real.
- Never tune on `data/real/test` or the frozen synthetic test split.
- A session whose label is disputed stays DISPUTED and out of training.
- Report benchmark numbers with the cohort size and split; synthetic
  scores are not proof of real-world accuracy.
