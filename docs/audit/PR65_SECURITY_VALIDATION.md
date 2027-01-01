# PR #65 / Combined Shadow Gate — Security Validation Report

- **Date:** 2027-01-01
- **Environment:** Windows (`win32`), Python `3.12.14`, `pytest-9.2.0`, SQLite WAL (PostgreSQL/Redis env vars not configured locally)
- **Branch:** `audit/pr65-shadow-gate-security` (local only; no push, PR, merge, or deploy)
- **Audited Base SHA (`origin/feat/shadow-gate-only`, `refs/pull/66/head`):** `a1939a967b4d9c522a916beb169d6351e88a265a`
- **Reference PR #65 SHA (`origin/feat/shadow-gate-20270101`, `refs/pull/65/head`):** `5ae80cf4849e097f2e737d39c6871d2d2c80a907`
- **Base `origin/main` SHA:** `1df758679ec1d03904683f77eebffba1f882af88`

## Blocker Validation Matrix

| Blocker / Check | Test Coverage | Result |
| --- | --- | --- |
| 1. Token `protected_action` binding on redeem | `test_signed_token_redeem_action_binding_and_replay`, `test_redeem_rejects_malformed_expired_wrong_bindings_and_auth` (mismatch `seat_hold` vs `payment`, whitespace normalization, whitespace-only `"   "` rejected as `invalid_protected_action`, DB-mutated `shadow_decision` rejected as `binding_mismatch`) | **PASS** |
| 2. Probability validation (`finite`, `0–1`, `sum=1`, exact 3 classes) | `test_invalid_server_probabilities_no_token_and_no_secret_fallback` (accepts exact 3 ML classes including 4-decimal rounding `0.3333*3`, rejects 19 invalid cases incl. `{"HUMAN": 1.0}`, `{"UNCERTAIN": 1.0}`, missing/extra/unknown/lowercase/whitespace/non-string keys, `bool`, `str`, `NaN`, `±inf`, `<0`, `>1`, `0.98`, `0.998`, `1.01`, non-mapping; explicit `{}` never falls through to `l2_ml_probabilities`) | **PASS** |
| 3. Trusted inference only; client cannot inject predictions | `test_untrusted_client_labels_ignored_and_pii_hashed`, `test_signed_token_redeem_action_binding_and_replay` (client `probabilities`, `l2_ml_probabilities`, `predicted_label`, `ground_truth_label`, `risk_score`, `confidence`, `decision`, `allow`, `valid`, `enforced`, `role` ignored and sanitized field names recorded) | **PASS** |
| 4. Concurrent redeem: exactly one success, exact replay rejection | `test_concurrent_redeem_exactly_one_and_audit_db_failures` (barrier-synchronized 2-thread direct DB redeem → `1` `valid=True, error=None` + `1` `replayed_token`; barrier-synchronized 6-thread HTTP `/redeem` → `1` `valid=True, error=None` + `5` `replayed_token`) | **PASS** (SQLite WAL) |
| Dedicated HMAC secret, zero fallback | `test_invalid_server_probabilities_no_token_and_no_secret_fallback` (`""`, `"too-short"`, placeholder `"change-me-..."`, repeated `"x"*48` with valid `ADMIN_SESSION_SECRET`, `ADMIN_API_KEY`, and stale `settings.SHADOW_GATE_TOKEN_SECRET` → `decision_token=None` and `gate_unconfigured`) | **PASS** |
| Audit / DB failure handling | `test_concurrent_redeem_exactly_one_and_audit_db_failures` (redeem commit failure → `valid=False, error="audit_write_failed:RuntimeError"`, no leaked exception text; evaluate commit failure → `fallback_used=True, shadow_decision="unavailable", failure_reason="db_write_error:RuntimeError", decision_token=None`, no leaked exception text) | **PASS** |
| Malformed / expired / wrong tenant / session / endpoint / action / auth | `test_redeem_rejects_malformed_expired_wrong_bindings_and_auth` (`401` unauth, `401` cross-site key, `malformed_token`, non-hex `bad_signature`, tampered payload `bad_signature`, `malformed_expiry`, `wrong_mode`, `wrong_tenant`, cross-tenant probe → `unknown_decision`, `wrong_session`, `wrong_endpoint`, `wrong_protected_action`, `expired_token`, `binding_mismatch`) | **PASS** |
| `enforced=false` always & reservation outcome unchanged | `test_reservation_outcomes_unchanged_under_block_timeout_and_failure`, `test_reservation_outcome_unchanged_across_redeem_failures`, `test_real_session_ingest_unchanged_with_shadow_gate` | **PASS** |
| Alembic `0008 -> 0009 -> 0008 -> 0009` roundtrip | `test_migration_0009_shadow_gate_decisions_roundtrip` (SQLite) | **PASS** |
| Zero SDK / UI / ML / dataset modifications | `git diff origin/main -- apps/web/ packages/detection/ data/ models/ packages/database/schemas.py` → empty | **PASS** |

## Exact Commands & Outputs

### 1. Boundary Integrity Check
```powershell
git diff origin/main -- apps/web/ packages/detection/ data/ models/ packages/database/schemas.py
```
- Exit code: `0`
- Output: *(empty — zero diff)*

### 2. Static Lint & Regression Suite (Run 1 — `task-1449`)
```powershell
.\.venv\Scripts\python.exe -m flake8 packages/gate apps/api/routes/gate.py alembic/versions/0009_shadow_gate_decisions.py tests/test_shadow_gate.py --count --select=E9,F63,F7,F82,F401 --show-source --statistics
.\.venv\Scripts\python.exe -m pytest tests/test_shadow_gate.py tests/test_signup_status_length.py tests/test_sdk_ack_chain.py tests/test_sdk_spa_visit_identity.py tests/test_security_p0.py tests/test_rbac_dashboard_security.py -q --tb=short
```
- `flake8` count: **`0`**
- `pytest` result: **`1 failed, 55 passed in 120.35s`**
  - All 5 existing regression files (`test_signup_status_length.py`, `test_sdk_ack_chain.py`, `test_sdk_spa_visit_identity.py`, `test_security_p0.py`, `test_rbac_dashboard_security.py`) passed `100%`.
  - Sole failure: `tests/test_shadow_gate.py:800` in the new tamper fixture (`tampered = dict(tok["payload"], shadow_decision="would_allow")` on a token that was already `would_allow`). Fixed to `shadow_decision="would_block"` (no production code changed).

### 3. Re-verification After Test Fixture Fix (Run 2 — `task-1455`)
```powershell
.\.venv\Scripts\python.exe -m flake8 packages/gate apps/api/routes/gate.py alembic/versions/0009_shadow_gate_decisions.py tests/test_shadow_gate.py --count --select=E9,F63,F7,F82,F401 --show-source --statistics
.\.venv\Scripts\python.exe -m pytest tests/test_shadow_gate.py -v --tb=short
```
- `flake8` count: **`0`**
- `pytest` result: **`13 passed in 22.35s`**
  1. `test_shadow_policy_guardrails_never_block_agent_or_uncertain` — PASSED
  2. `test_evaluate_auth_fail_closed_and_deactivated_site` — PASSED
  3. `test_untrusted_client_labels_ignored_and_pii_hashed` — PASSED
  4. `test_cross_tenant_session_probe_and_read_isolation` — PASSED
  5. `test_idempotency_conflict_and_concurrent_writes` — PASSED
  6. `test_reservation_outcomes_unchanged_under_block_timeout_and_failure` — PASSED
  7. `test_real_session_ingest_unchanged_with_shadow_gate` — PASSED
  8. `test_migration_0009_shadow_gate_decisions_roundtrip` — PASSED
  9. `test_signed_token_redeem_action_binding_and_replay` — PASSED
  10. `test_redeem_rejects_malformed_expired_wrong_bindings_and_auth` — PASSED
  11. `test_invalid_server_probabilities_no_token_and_no_secret_fallback` — PASSED
  12. `test_concurrent_redeem_exactly_one_and_audit_db_failures` — PASSED
  13. `test_reservation_outcome_unchanged_across_redeem_failures` — PASSED

### 4. Explicitly Unverified Locally
- PostgreSQL execution of Alembic `0009_shadow_gate_decisions` upgrade/downgrade and multi-connection PostgreSQL row-level locking on concurrent `/redeem` (`TEST_POSTGRES_URL` / `TEST_REDIS_URL` not configured locally).
- No production environment, credentials, paid services, push, PR, merge, or deploy used.

## Final Status
**PASS** (local security audit & test validation complete for shadow-only Mode A; run PostgreSQL staging validation before merge/promotion).
