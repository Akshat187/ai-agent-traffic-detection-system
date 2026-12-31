# PR #65 / Combined Shadow Gate — Independent Security Review

- **Audit date:** 2027-01-01
- **Audit branch:** `audit/pr65-shadow-gate-security` (local only; no push, PR, merge, or deploy)
- **Audited target (combined shadow gate, `origin/feat/shadow-gate-only`, `refs/pull/66/head`):** `a1939a967b4d9c522a916beb169d6351e88a265a`
- **Reference standalone PR #65 (`origin/feat/shadow-gate-20270101`, `refs/pull/65/head`):** `5ae80cf4849e097f2e737d39c6871d2d2c80a907`
- **Prior uncombined branch commit:** `74ad84db8fe8c0b2b49fe8605e96c69bd0fabb4a`
- **Base (`origin/main` after PR #64):** `1df758679ec1d03904683f77eebffba1f882af88`
- **Scope:** Shadow Gate Mode A only. Zero SDK (`apps/web/public/sentinel.js`), UI (`apps/web/`), ML (`packages/detection/`), schema (`packages/database/schemas.py`), or dataset (`data/`, `models/`) changes.
- **ML / Dataset status:** `NO-GO` (unchanged; no training, no accuracy claims, no blocking/enforcement enabled).

## Blocker Summary

| # | Blocker | Pre-Fix Status (`a1939a9`) | Post-Fix Status |
| --- | --- | --- | --- |
| 1 | Token `protected_action` binding on redeem | **PARTIAL** (bound, but no whitespace/control-char normalization, DB `UPDATE` omitted `shadow_decision`/`model_version`/`policy_version`/`token_expires_at` checks) | **PASS** |
| 2 | Probability validation: finite, `0–1`, `sum=1`, exact classes | **FAIL** (allowed subsets such as `{"HUMAN": 1.0}`, allowed `"UNCERTAIN"`, coerced key case/whitespace, tolerated `0.02` sum drift, summed after rounding) | **PASS** |
| 3 | Trusted inference only; client cannot inject predictions | **PASS with hardening fixes** (server DB lookup already used, but `probabilities` used falsy `or` fall-through and `run_shadow_gate_nonblocking` omitted `protected_action`) | **PASS** |
| 4 | Concurrent redeem: exactly one success, one replay rejection | **PARTIAL** (atomic SQL `UPDATE` present, but test only checked `sum(valid)==1` without asserting losers got `replayed_token`; post-update lookup lacked `site_id` scoping) | **PASS** (SQLite WAL verified; PostgreSQL pending staging env) |

## Detailed Findings & Remediations

### F1 — High: Loose probability validation violated exact-classes and `sum=1` invariants (Blocker 2)
- **Where:** `packages/gate/shadow.py` (`PROBABILITY_LABELS`, `validate_probabilities`)
- **Defect in `a1939a9`:**
  - Included `"UNCERTAIN"` even though `packages/detection/ml_classifier.py` (`CLASS_LABELS`) emits exactly `{"HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"}` (`{"UNCERTAIN": 1.0}` is a low-signal abstention sentinel in `packages/detection/engine.py:650`).
  - Accepted non-empty subsets (e.g. `{"HUMAN": 1.0}`, `{"HUMAN": 0.5, "AGENTIC_AI": 0.5}`) — two tests in `a1939a9` passed `{"HUMAN": 1.0}` as valid.
  - Coerced keys via `str(k).strip().upper()`, allowing lowercase/whitespace-padded/non-string keys.
  - Allowed `abs(sum - 1.0) <= 0.02` after rounding each entry to 6 decimals.
  - Did not explicitly reject string numeric values (only `bool` was explicitly rejected).
- **Fix:**
  - Locked `EXACT_PROBABILITY_CLASSES = frozenset({"HUMAN", "TRADITIONAL_AUTOMATION", "AGENTIC_AI"})`.
  - Require exact length `3`, exact `str` keys with zero coercion, real `int`/`float` values (never `bool` or `str`), finite values in `[0.0, 1.0]`, and raw unrounded `abs(raw_sum - 1.0) <= 1e-3` (accommodates `round(v, 4)` in `engine.py:162`, whose max 3-class drift is `0.00015`, while rejecting `0.98`, `0.99`, `0.998`, `1.01`, `1.02`).
  - Invalid or missing vectors never yield a signed token; `invalid_probabilities` sets `fallback_used=True` and `shadow_decision="unavailable"`.

### F2 — Medium: `protected_action` normalization and DB-side binding completeness (Blocker 1)
- **Where:** `packages/gate/shadow.py` (`normalize_protected_action`, `evaluate_and_record_shadow_gate`, `redeem_shadow_token`)
- **Defect in `a1939a9`:**
  - `evaluate` did not strip `protected_action`, and `redeem` accepted whitespace-only `"   "` (`min_length=1`) and control characters.
  - Atomic `UPDATE` on redeem did not check `shadow_decision`, `model_version`, `policy_version`, or `token_expires_at >= now`.
- **Fix:**
  - Added `normalize_protected_action()` (strips whitespace, rejects empty/control chars/>128 chars on redeem with `invalid_protected_action`).
  - Expanded atomic `UPDATE` `WHERE` clause to bind `decision_id`, `site_id`, `session_id`, `endpoint`, `protected_action`, `shadow_decision`, `model_version`, `policy_version`, `token_nonce_hash`, `token_expires_at >= now`, and `token_status == "issued"`.

### F3 — Medium: Cross-tenant existence oracle and misclassified mismatch on redeem (Blocker 4)
- **Where:** `packages/gate/shadow.py` (`redeem_shadow_token`)
- **Defect in `a1939a9`:**
  - When `updated != 1`, the follow-up query filtered only by `decision_id` (no `site_id`), enabling cross-tenant existence probing and returning `"replayed_token"` even when `token_status == "issued"`.
- **Fix:**
  - Scoped follow-up lookup strictly to `(decision_id, site_id)`.
  - Returns exact reason codes: `"unknown_decision"` (missing or different tenant), `"replayed_token"` (`token_status == "redeemed"`), `"expired_token"` (DB expiry passed), or `"binding_mismatch"` (other column mismatch).

### F4 — High: `_token_secret()` fallback on runtime empty/short env override
- **Where:** `packages/gate/shadow.py` (`_token_secret`)
- **Defect in `a1939a9`:**
  - `(os.getenv("SHADOW_GATE_TOKEN_SECRET") or settings.SHADOW_GATE_TOKEN_SECRET or "").strip()` fell back to import-time `settings.SHADOW_GATE_TOKEN_SECRET` if the env var was explicitly set to `""`.
  - Did not reject placeholder secrets (`change-me`, `placeholder`, `dev-secret`, etc.) or single-character repetition.
- **Fix:**
  - If `"SHADOW_GATE_TOKEN_SECRET" in os.environ`, use **only** that value (zero fallback to `settings`, `ADMIN_SESSION_SECRET`, or `ADMIN_API_KEY`).
  - Require `>= 32` UTF-8 bytes, reject `_is_placeholder(secret)` (reused from `apps/api/config.py`), and reject `< 4` distinct characters. Unset/invalid => no token issued on `/evaluate`, `gate_unconfigured` on `/redeem`.

### F5 — Medium: Falsy `or` probability fall-through, signature typing, and auth helper cleanup (Blocker 3)
- **Where:** `packages/gate/shadow.py`, `apps/api/routes/gate.py`
- **Defect in `a1939a9`:**
  - `eval_res.get("probabilities") or eval_res.get("l2_ml_probabilities")` silently fell through when `"probabilities"` was explicitly `{}` or invalid.
  - `redeem_shadow_token` coerced non-string `signature`, `expires_at`, `decision_id`, and `nonce` with `str(...)`.
  - `redeem_shadow_gate` called `verify_shadow_gate_site_access` with `# type: ignore[arg-type]`.
- **Fix:**
  - Replaced `or` with explicit `"probabilities" in eval_res` check.
  - Strictly validate `isinstance(raw_sig, str)` + 64-char lowercase hex regex, `isinstance(raw_expires, str)`, `isinstance(decision_id, str)`, and `isinstance(nonce, str)` (`len >= 16`).
  - Extracted shared `_verify_shadow_gate_site_access(request, payload_site_id, db)` for `/evaluate` and `/redeem` with no `# type: ignore`.

### F6 — Low: `run_shadow_gate_nonblocking` parameter/schema parity & docs alignment
- **Where:** `packages/gate/shadow.py`, `docs/SHADOW_GATE.md`
- **Fix:** Forwarded `protected_action` through `run_shadow_gate_nonblocking`, included `protected_action`/`token_status`/`decision_token` in fallback return dicts, and updated `docs/SHADOW_GATE.md` to document exact 3 ML classes and `1e-3` sum tolerance.

### F7 — Non-blocker Note: `admin_audit_logs` vs `shadow_gate_decisions`
- Combined `a1939a9` persists redeem outcomes and timestamps on `shadow_gate_decisions` (`token_status`, `redeemed_at`) rather than duplicating rows in `admin_audit_logs`. Because `shadow_gate_decisions` is site-scoped, immutable outside the single `issued -> redeemed` transition, and fails closed (`audit_write_failed:<ExcType>`) on commit error, this is acceptable for Mode A.

## Residual Risks / Out of Scope
1. **No server-side reservation API exists yet** in this repository (`visitor_travel.html` and `visitor_shop.html` are client-side DOM mocks). Non-interference is verified against `POST /api/v1/sessions` and isolated test-only reservation handlers.
2. **PostgreSQL runtime verification not executed locally** (`TEST_POSTGRES_URL` / `TEST_REDIS_URL` unset). Migration `0009_shadow_gate_decisions` roundtrip and barrier-synchronized concurrent redeems ran on SQLite WAL only; re-run on staging PostgreSQL before merge/promotion.
3. **Dataset / ML remains `NO-GO`**; `accuracy_available` stays `False`. Do not enable challenge/block enforcement without separate approval and verified human false-positive evidence.
4. `docs/DEPLOYMENT.md` and `docs/OPERATIONS.md` still mention `0008_user_status_length` (left untouched to keep this audit diff minimal).

## Files Changed on `audit/pr65-shadow-gate-security` (vs `a1939a9`)
- `packages/gate/shadow.py`
- `packages/gate/__init__.py`
- `apps/api/routes/gate.py`
- `docs/SHADOW_GATE.md`
- `tests/test_shadow_gate.py`
- `docs/audit/PR65_SECURITY_REVIEW.md`
- `docs/audit/PR65_SECURITY_VALIDATION.md`

## Final Audit Verdict
**PASS** (all 4 blockers and supporting security checks fixed and verified locally in shadow-only Mode A; PostgreSQL staging check remains pending before merge/promotion).
