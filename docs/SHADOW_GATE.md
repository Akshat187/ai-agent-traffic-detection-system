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

## Deploy (shadow only, no enforcement)

Deploying this code does not block anyone: decisions stay
`mode:"shadow", enforced:false, outcome_unchanged:true`. Challenge/block
promotion is a separate change needing measured human false-positive
evidence and explicit owner approval.

1. Back up the database first (see `docs/DEPLOYMENT.md`).
2. Set the dedicated token secret in the service environment (never commit
   a real value; generate one per environment, at least 32 bytes):

   ```dotenv
   # Generate: python -c "import secrets; print(secrets.token_urlsafe(48))"
   SHADOW_GATE_ENABLED=true
   SHADOW_GATE_TOKEN_SECRET=<paste-generated-secret-here>
   SHADOW_GATE_TOKEN_TTL_SEC=300
   ```

   There is zero fallback to `ADMIN_SESSION_SECRET` or any other secret.
   Unset, placeholder, or shorter than 32 bytes means decisions are still
   recorded but no token is issued and redeem returns `gate_unconfigured`.
   Rotating the secret invalidates outstanding (short-lived) tokens only.
3. Run migrations as the release step before starting the new version:

   ```bash
   alembic upgrade head   # includes 0009_shadow_gate_decisions
   alembic current        # expect 0009_shadow_gate_decisions (head)
   ```

   Migration `0009_shadow_gate_decisions` creates the
   `shadow_gate_decisions` audit table (plus its indexes and the
   `(site_id, endpoint, idempotency_key)` unique constraint). It does not
   alter existing tables.
4. Start the new version and verify `/readyz`, then one shadow evaluate +
   redeem against a test site: both responses must show
   `enforced:false` and `outcome_unchanged:true`, and a replayed redeem
   must return `valid:false`.
5. Rollback: redeploy the previous image. Only downgrade
   (`alembic downgrade 0008_user_status_length`) if you accept dropping
   `shadow_gate_decisions` and its audit rows; the pre-deploy backup is
   the real rollback.
