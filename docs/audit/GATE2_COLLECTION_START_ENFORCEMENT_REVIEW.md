# Gate 2 Collection-Start Enforcement Review

- **Document type:** Standalone pre-collection enforcement review checklist + blank `RUN011` contract template
- **Purpose:** Verify that hard collection-start controls are enforced *before* launching a Gate 2 capture run
- **Status:** Blank review template only — contains no repository references, no run evidence, no metrics, no credentials, and no approval to start collection
- **Core rule:** Follow the strict 3-step sequence: **(1)** populate, hash (detached `.sha256` receipt), and lock the `RUN011` contract; **(2)** complete Sections A–I review *against that locked contract*; **(3)** launch only if Step 2 verdict is `READY_TO_START`. Passing this start review authorizes *attempting* a capture only; it does **not** guarantee the resulting journey will be countable.

---

## 1. Execution Sequence & Start-Gate Verdict Rules

### Mandatory 3-Step Ordering
1. **Step 1 — Freeze the contract:** Copy the blank `RUN011` contract template (§4) into a separate run file, populate every placeholder, serialize as canonical UTF-8 with LF endings, compute its raw byte length and SHA-256 into a **detached `.sha256` receipt** (never inside the contract YAML itself), and lock the contract read-only.
2. **Step 2 — Run start-gate review:** Complete every check in Sections A–I against that locked contract file and detached `.sha256` receipt, recording a non-secret `proof_ref` and `verified_by` ID for each item inside a separate run-specific review copy, then fill §3 and record reviewer + owner sign-offs.
3. **Step 3 — Launch (conditional):** Start `RUN011` **only** when Step 2 yields `READY_TO_START`.

Assign **exactly one** verdict in Step 2:

| Verdict | Condition | May collection start? | Required action |
| :--- | :--- | :---: | :--- |
| **`READY_TO_START`** | Step 1 contract is already populated, detached-hashed, and locked read-only; **every** mandatory item in Sections A–I is checked `[x]` with independent `proof_ref` recorded; and reviewer + owner sign-offs are complete. | **Yes** | Execute `RUN011` once under the locked contract. |
| **`BLOCKED`** | No structural or safety breach is present, but Step 1 lock/receipt, one or more required proofs (`proof_ref`), accesses, endpoints, or metadata stamps are missing or unverified. | **No** | Do not launch the run; complete missing prerequisites/proofs and re-run Step 2. |
| **`NO_GO`** | Any safety, isolation, provenance, privacy, cost, or integrity violation is detected (e.g., missing authorization, production user impact, unisolated profile, unbounded paid spend, client-injected ground-truth labels, secret exposure, retroactive freeze design, or destructive extra-record handling). | **No** | Halt immediately; fix the underlying defect before requesting a new review. |

### Precedence
1. Any `NO_GO` item failing → **`NO_GO`**.
2. Else any mandatory item unchecked or unverified → **`BLOCKED`**.
3. Else all mandatory items verified and signed → **`READY_TO_START`**.

No partial waivers or verbal bypasses are allowed.

---

## 2. Collection-Start Enforcement Checklist

> Leave all checkboxes unchecked `[ ]` inside this standalone specification. In a separate run-specific review copy, **bare `[x]` is invalid**: every ticked item MUST carry a non-secret `proof_ref` (immutable artifact, config readback, command output, or receipt path) and `verified_by` reviewer ID in §3 `item_evidence`. Any ticked item lacking `proof_ref` is treated as **`BLOCKED`**.

### A. Pre-Run Freeze Enforcement
- [ ] **A1.** Unique `run_id` allocation check is enforced against **both** the authoritative run registry/ledger and server storage unique constraint, rejecting reused IDs automatically. *(Proof: uniqueness constraint/ledger check output. Fail: `NO_GO`)*
- [ ] **A2.** Step 1 pre-run contract exists, is canonicalized (UTF-8, LF), and has a **detached `.sha256` receipt** (`contract_freeze_bytes` + `contract_freeze_sha256`, never self-hashed inside the contract) *before* launching the browser or issuing the first request. *(Proof: detached receipt path + independent hash recompute. Fail: `NO_GO`)*
- [ ] **A3.** Start timestamp gate enforces `frozen_at_utc < first_event_at_utc`; any attempt to start with missing or future `frozen_at_utc` aborts immediately. *(Proof: clock/gate check output. Fail: `NO_GO`)*
- [ ] **A4.** Freeze declaration storage is write-once / read-only after lock; post-start edits fail verification or break the detached `.sha256` receipt. *(Proof: file-permission / immutability check. Fail: `NO_GO`)*
- [ ] **A5.** Pre-declared benign non-journey request allowlist (if any) is locked before start; retroactive additions after launch are prohibited. *(Proof: locked contract section ref. Fail: `NO_GO`)*

### B. Authorization, Scope & Safety Guardrails
- [ ] **B1.** Explicit owner authorization for this specific run ID, task scope, and target environment is recorded. *(Proof: non-secret approval reference. Fail: `NO_GO`)*
- [ ] **B2.** Target origin(s), allowed route list, and environment tier are explicitly pinned; out-of-scope navigation or third-party hosts are blocked or trigger immediate abort. *(Proof: locked contract + runner allowlist config. Fail: `NO_GO`)*
- [ ] **B3.** Collection is configured as non-enforcing / safe-impact (no unintended real bookings, payments, emails, account mutations, or blocking of real users). *(Proof: non-enforcing mode config readback. Fail: `NO_GO`)*
- [ ] **B4a.** Rate, step, duration budgets and paid-API cost cap (explicitly `0` if no paid API is used) are populated in the locked contract. *(Proof: locked contract fields. Fail: `BLOCKED`)*
- [ ] **B4b.** Paid-API / external runner spend cannot run unbounded — a hard stop/cap is actively enforced at runtime. *(Proof: runner cap config or offline verification confirming `max_cost_usd == 0`. Fail: `NO_GO`)*

### C. Runner, Profile & Actor Isolation Enforcement
- [ ] **C1.** Fresh, ephemeral browser profile and storage directory are created programmatically per run (zero recycled cookies, `localStorage`, `sessionStorage`, IndexedDB, or cached visit IDs). *(Proof: launcher config showing temp profile path creation. Fail: `NO_GO`)*
- [ ] **C2.** Declared actor class, concrete runner identifier, and model/version (if applicable) are pinned in the locked contract and verified at process start. *(Proof: locked contract + runner startup banner/config. Fail: `BLOCKED`)*
- [ ] **C3.** Authentic execution path is enforced (real observe-decide-act cycles for adaptive agent runs; no scripted replay disguised as adaptive, no cross-class relabelling). *(Proof: runner mode declaration + disabled script-relabel flag. Fail: `NO_GO`)*
- [ ] **C4.** Client-side injection of ground-truth labels, detector verdicts, probabilities, risk scores, or synthetic telemetry events is disabled/ignored server-side. *(Proof: server-side trust boundary check/test reference. Fail: `NO_GO`)*
- [ ] **C5.** Manual operator intervention during execution is prohibited; any accidental intervention triggers immediate invalidation under a new run ID. *(Proof: contract policy + unattended run config. Fail: `NO_GO`)*

### D. Instrumentation, SDK & Schema Pinning
- [ ] **D1.** Exact collector/SDK version, telemetry schema version, verifier version, and server/API build identifier are captured and recorded in the locked contract prior to launch. *(Proof: version readback receipt. Fail: `BLOCKED`)*
- [ ] **D2.** Exact-origin CORS and tenant/site authentication scoping are active for the target origin (no wildcard origin bypass, no cross-tenant key reuse). *(Proof: CORS header / config check output. Fail: `NO_GO`)*
- [ ] **D3.** No unpinned floating script URLs or silent auto-updates can mutate instrumentation mid-run. *(Proof: pinned asset/version reference. Fail: `BLOCKED`)*
- [ ] **D4.** Abort / kill-switch mechanism is tested or verified callable so a defective run terminates cleanly without leaving orphaned processes. *(Proof: dry-run or documented verified abort command. Fail: `BLOCKED`)*

### E. Persistence, Acknowledgement, Idempotency & Flush Enforcement
- [ ] **E1.** Server endpoint returns explicit durable persistence acknowledgement (`ack`) per visit and per event batch/chunk (commit confirmed, not enqueue-only). *(Proof: server handler/contract check ref. Fail: `NO_GO`)*
- [ ] **E2.** Collector/runner treats queued beacons or client dispatch logs as *unconfirmed*, never as persisted. *(Proof: collector/runner verification rule ref. Fail: `NO_GO`)*
- [ ] **E3.** Post-run flush wait deadline (`flush_wait_sec`, `flush_deadline_utc`) and `late_arrival_grace_sec` (default `0`, strict cutoff) are locked in the contract and enforced before starting readback or export. *(Proof: locked contract + runner config. Fail: `BLOCKED`)*
- [ ] **E4.** Authoritative server readback endpoint / query path is confirmed reachable and scoped to the target tenant/site prior to launch (read-only access). *(Proof: read-only connectivity probe output. Fail: `BLOCKED`)*
- [ ] **E5.** Server validates tenant, schema, and payload integrity and rejects malformed, wrong-tenant, or unauthorized writes with explicit error codes. *(Proof: negative validation check/test ref. Fail: `NO_GO`)*
- [ ] **E6.** Idempotent-retry deduplication is verified: transport retries with identical idempotency key and identical payload SHA-256 collapse to **exactly one** canonical persisted row (retry count logged); reusing an idempotency key with a different payload hash is rejected. *(Proof: deduplication check/test ref. Fail: `NO_GO`)*

### F. Visit-Identity & Predecessor-Chain Guardrails
- [ ] **F1.** Visit identity generator uses CSPRNG unique IDs (e.g., UUIDv4/equivalent) backed by a **server-side unique constraint** on `visit_id` rejecting collisions within and across runs. *(Proof: ID generator + DB unique constraint ref. Fail: `NO_GO`)*
- [ ] **F2.** Exactly one root visit is allowed per journey (`predecessor_visit_id = null` or schema root sentinel). *(Proof: verifier rule ref. Fail: `NO_GO`)*
- [ ] **F3.** Successor visits link to `predecessor_visit_id` only after durable backend acknowledgement of the predecessor visit. *(Proof: collector ack-chain rule/test ref. Fail: `NO_GO`)*
- [ ] **F4.** SPA route transitions, back/forward navigation, reloads, final-visit persistence, and `page_view` emission per visit (when `require_page_view_per_visit: true`) are covered by active lifecycle handling. *(Proof: lifecycle check/test ref. Fail: `BLOCKED`)*
- [ ] **F5.** Verifier checks `duplicate_visit_ids == 0`, `duplicate_event_ids == 0`, `broken_predecessor == 0`, `orphan_visits == 0`, `cycles == 0`, and `unintended_forks == 0`. *(Proof: verifier assertion/schema ref. Fail: `BLOCKED`)*
- [ ] **F6.** `clock_skew_tolerance_ms` is explicitly set within `[0, 5000]` (default `2000`; values `> 5000` require a separate documented waiver and otherwise fail). *(Proof: locked contract field. Fail: `NO_GO`)*

### G. Extra-Record, Quarantine, Export & Dashboard Parity Controls
- [ ] **G1.** Raw server readback and export artifacts are stored append-only / immutable (zero post-run in-place edits, spreadsheet re-saves, or silent filtering). *(Proof: storage/retention config ref. Fail: `NO_GO`)*
- [ ] **G2.** Unexpected/extra records are never auto-deleted or hidden; the verifier inventories every extra record with ID, stage, timestamp, category, and SHA-256. *(Proof: verifier extra-record log config. Fail: `NO_GO`)*
- [ ] **G3.** Export serialization is deterministic (UTF-8, LF line endings, stable record sort order) and writes raw bytes without EOL rewriting. *(Proof: exporter config/test ref. Fail: `BLOCKED`)*
- [ ] **G4.** Export receipt captures raw byte length and SHA-256 immediately on creation, and the verifier checks `export_bytes == retrieved_bytes == verified_bytes` **and** `export_sha256 == retrieved_sha256 == verified_sha256`. *(Proof: receipt/verifier spec ref. Fail: `BLOCKED`)*
- [ ] **G5.** Reconciliation checks `expected == persisted == exported == retrieved == verified` across visits, total events, and per-visit event counts, plus `ack_count == expected_visit_count`, using an **independent** source for `expected` (never copied from SDK buffer or server readback) and the frozen `event_count_unit`. *(Proof: locked contract + verifier rule ref. Fail: `BLOCKED`)*
- [ ] **G6.** Dashboard / server-view parity path is ready: scoped strictly to the target tenant/site, reports total count with untruncated pagination, preserves provenance separate from demo/synthetic rows, and applies zero verdict-based filtering. *(Proof: read-view query/scoping check output. Fail: `BLOCKED` if unverified; `NO_GO` if cross-tenant or synthetic mixing detected)*

### H. Privacy, Secrets & Hygiene
- [ ] **H1.** Zero credentials, API keys, session tokens, cookies, OTPs, passwords, or payment details are written into freeze declarations, console logs, exports, or review docs. *(Proof: redaction config + pre-start scan of contract. Fail: `NO_GO`)*
- [ ] **H2.** Telemetry excludes keystroke character content, raw form field values, and unnecessary personal data (timing/interaction structure only as specified by task scope). *(Proof: schema/collector capture allowlist ref. Fail: `NO_GO`)*
- [ ] **H3.** Sensitive output directory permissions/retention rules are confirmed and synthetic/demo traffic is strictly segregated from the run scope. *(Proof: directory/tenant isolation check. Fail: `NO_GO`)*

### I. Fail-Closed Stop / Abort Triggers
- [ ] **I1.** Any unacknowledged visit/chunk exceeding retry/flush limits halts countability and preserves raw logs (never patched into `COUNT`). *(Proof: runner abort policy ref. Fail: `NO_GO`)*
- [ ] **I2.** Any detected cross-run, cross-tenant, reused-profile, or synthetic contamination triggers immediate abort and quarantine. *(Proof: runner/verifier contamination guard ref. Fail: `NO_GO`)*
- [ ] **I3.** Any out-of-scope navigation, unexpected mutation/booking/payment prompt, or cost-cap breach aborts the run cleanly. *(Proof: runner stop-trigger config. Fail: `NO_GO`)*
- [ ] **I4.** Retrying a failed or aborted attempt requires a **new** `run_id` and a **new** Step 1 pre-run freeze contract; `RUN011` must never be overwritten or reused. *(Proof: registry immutability policy ref. Fail: `NO_GO`)*

---

## 3. Blank Review Summary & Sign-Off

```yaml
review_doc_type: "gate2_collection_start_enforcement_review"
review_version: "1.1"
target_run_id: "RUN011"
reviewed_at_utc: ""
reviewer_id: ""
owner_approver_id: ""
contract_file_path: ""
contract_sha256_file: ""           # detached .sha256 receipt path (never self-hashed inside contract)
contract_freeze_bytes: null
contract_freeze_sha256: ""

section_status:
  A_pre_run_freeze: ""             # PASS | BLOCKED | NO_GO
  B_auth_scope_safety: ""          # PASS | BLOCKED | NO_GO
  C_runner_profile_isolation: ""   # PASS | BLOCKED | NO_GO
  D_instrumentation_pinning: ""    # PASS | BLOCKED | NO_GO
  E_persistence_ack_flush: ""      # PASS | BLOCKED | NO_GO
  F_identity_chain_guards: ""      # PASS | BLOCKED | NO_GO
  G_extra_export_parity: ""        # PASS | BLOCKED | NO_GO
  H_privacy_secrets_hygiene: ""    # PASS | BLOCKED | NO_GO
  I_fail_closed_triggers: ""       # PASS | BLOCKED | NO_GO

item_evidence: {}                  # map item_id -> {proof_ref: "", verified_by: ""}
blocking_items: []                 # list of unchecked/failed/unproven item IDs (e.g., ["E4"])
start_verdict: ""                  # READY_TO_START | BLOCKED | NO_GO
notes: ""
```

---

## 4. `RUN011` Pre-Run Freeze & Collection Contract Template (Blank)

> **Instructions (Step 1 — before Section 2 review):** Do **not** populate this template inside `GATE2_COLLECTION_START_ENFORCEMENT_REVIEW.md`. Copy the YAML block below into a separate run-specific contract file, replace every `""` / `null` placeholder before launch, serialize canonically as UTF-8 with LF endings, compute raw byte length and SHA-256 externally into a **detached `.sha256` receipt file** (never insert the digest back into the contract YAML itself), and lock the contract file read-only. Only then perform Section 2 review (Step 2) against that locked contract + detached receipt.

```yaml
contract_schema_version: "1.1"
run_id: "RUN011"
supersedes_run_id: null            # null or prior run_id (never reuse a prior run_id)
created_before_start: null         # must be true before first browser action
frozen_at_utc: ""                  # ISO-8601 UTC; must strictly precede first_event_at_utc
operator_id: ""
owner_approver_id: ""
approval_reference: ""             # non-secret approval identifier or ticket ref

actor_and_isolation:
  declared_actor_class: ""         # e.g., AGENTIC_AI | HUMAN | TRADITIONAL_AUTOMATION
  runner_id: ""
  runner_version: ""
  model_or_provider_id: ""         # leave "" if not applicable; never put API keys here
  fresh_browser_profile: null      # must be true
  profile_dir_mode: ""             # e.g., ephemeral_temp_dir
  parallel_tabs_allowed: false     # true requires explicit multi-tab parent rule below
  multi_tab_parent_rule: null
  manual_intervention_allowed: false
  synthetic_injection_allowed: false
  client_label_override_allowed: false

scope_and_safety:
  environment_tier: ""             # e.g., non_production_sandbox
  site_or_tenant_id: ""            # non-secret identifier only
  allowed_origins: []              # exact scheme://host[:port] entries; no wildcards
  allowed_route_prefixes: []       # explicit path scope for the journey
  task_id: ""
  task_start_state: ""
  task_required_actions: []
  task_completion_criteria: ""
  side_effect_policy: "no_real_booking_or_payment"
  max_steps: null
  max_duration_sec: null
  max_cost_usd: null               # 0 or explicit approved cap

instrumentation_pins:
  sdk_or_collector_id: ""
  sdk_or_collector_version: ""
  telemetry_schema_version: ""
  server_build_id: ""
  verifier_id: ""
  verifier_version: ""
  exact_origin_cors_verified: null # true | false
  idempotency_dedup_verified: null # true | false
  dashboard_parity_ready: null     # true | false

capture_window_and_flush:
  planned_start_utc: ""
  hard_end_utc: ""
  flush_wait_sec: null
  flush_deadline_utc: ""
  late_arrival_grace_sec: 0        # default 0 = strict cutoff at flush_deadline_utc; >0 must be pre-frozen
  clock_skew_tolerance_ms: 2000    # must satisfy 0 <= value <= 5000 unless separate owner waiver recorded

expected_plan:
  expected_visit_mode: ""          # fixed_count | deterministic_step_log
  expected_visit_count: null       # integer when fixed_count; null when step-logged
  expected_visit_sequence: []      # ordered route/step labels if fixed_count
  event_count_unit: ""             # e.g., schema_persisted_discrete_events (explicitly state raw DOM vs batched vs page_view)
  expected_event_check_mode: ""    # fixed_fixture | independent_action_log (never copied from SDK or readback)
  expected_source_independence_rule: "independent_runner_log_never_sdk_or_readback"
  min_required_events_per_visit: null
  require_page_view_per_visit: true
  require_durable_ack_per_visit: true
  require_idempotent_retry_dedup: true
  pre_allowed_benign_extras: []    # locked pre-run; list of {pattern, reason, segregation_rule}

reconciliation_and_export_contract:
  required_equality: "expected == persisted == exported == retrieved == verified"
  zero_defect_requirements:
    missing: 0
    duplicates: 0
    broken_predecessor: 0
    orphan_visits: 0
    cycles_or_unintended_forks: 0
    unexplained_extra: 0
  export_format: ""                # e.g., json | jsonl
  export_encoding: "utf-8"
  export_line_endings: "lf"
  export_sort_order: ""
  require_detached_sha256: true
  raw_artifact_retention_policy: "append_only_immutable"
  extra_record_disposition_policy: "inventory_and_quarantine_never_delete"
  retroactive_allowlist_edits: "prohibited"

privacy_and_redaction:
  keystroke_content_captured: false
  form_values_captured: false
  credentials_or_tokens_logged: false
  pii_handling_note: ""

abort_triggers:
  - "out_of_scope_origin_or_route"
  - "unexpected_real_booking_or_payment_prompt"
  - "profile_or_run_id_reuse_detected"
  - "cross_tenant_or_synthetic_contamination"
  - "unacknowledged_visit_or_chunk_past_flush_deadline"
  - "cost_or_duration_or_step_cap_exceeded"
  - "manual_intervention_during_execution"
```

### `RUN011` Execution Rule Summary
1. Populate every field above **before** opening the browser, save as canonical UTF-8/LF, write the **detached** `.sha256` receipt (`contract_freeze_bytes` + `contract_freeze_sha256`), and lock the contract file read-only (never embed the digest inside the contract YAML).
2. Complete Section 2 review (`READY_TO_START`) with a non-secret `proof_ref` per item plus reviewer and owner identifiers against that locked contract + detached receipt.
3. Execute `RUN011` once in a fresh profile with zero manual intervention.
4. Wait through `flush_deadline_utc` (plus pre-frozen `late_arrival_grace_sec`, default `0`), verify per-visit durable acks, perform read-only readback, dashboard parity check, and deterministic export, verify `export_bytes == retrieved_bytes == verified_bytes` and matching SHA-256 across all three stages, reconcile strictly using the independent expected source, and inventory any extra records.
5. If anything fails or stops early, freeze the raw artifacts as `INCOMPLETE` or `INVALID`; never edit, delete, or retry inside `RUN011`.
