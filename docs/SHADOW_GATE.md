# Shadow Gate (Mode A, combined)

Server records would-be allow/challenge/block decisions. It never blocks,
approves, holds, or modifies a reservation: every outcome is
`mode:"shadow", enforced:false, outcome_unchanged:true`.

- `POST /api/v1/gate/shadow/evaluate` — site API-key authenticated (tenant
  derived from the key). Verdict/probabilities are read only from the
  server-persisted session for that site; client labels/probabilities are
  ignored and logged. Server probabilities are strictly validated (exact 3 ML
  classes: `HUMAN`, `TRADITIONAL_AUTOMATION`, `AGENTIC_AI`; finite `int`/`float`,
  0–1, unrounded sum within `1e-3` of 1.0); invalid vectors yield `unavailable`,
  no token.
  On success it may issue an HMAC-signed, short-lived, single-use token bound
  to site+session+endpoint+protected_action+decision+model/policy+nonce+expiry.
- `POST /api/v1/gate/shadow/redeem` — same site-key auth; expected
  protected_action/endpoint/session must match signed payload and stored row
  (including decision, model/policy version, nonce hash, and DB expiry).
  Atomic conditional update: concurrent redeems give exactly one success and
  replayed_token for losers; replay/malformed/expired/binding-mismatch/audit-
  failure return `valid:false, enforced:false, outcome_unchanged:true`.
- `GET /api/v1/gate/shadow/decisions` and `/summary` — RBAC `sessions.read`,
  site-scoped; no accuracy metrics while dataset status is NO-GO.
- Secret: dedicated `SHADOW_GATE_TOKEN_SECRET` (>=32 UTF-8 bytes, non-placeholder),
  zero fallback to `ADMIN_SESSION_SECRET` or any other secret. Unset/invalid =>
  decisions recorded, no token issued, redeem returns `gate_unconfigured`.
- Storage: Alembic `0009_shadow_gate_decisions`.
- Promotion to challenge/block needs separate Akshat approval + measured
  human false-positive evidence. Not implemented here.
