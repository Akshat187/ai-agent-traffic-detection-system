# Gate 2 Countability Acceptance Rubric

- **Document type:** Standalone acceptance rubric (self-contained specification)
- **Scope:** Determining whether a single Gate 2 real-journey capture is **countable** toward verified dataset totals
- **Status:** Rubric specification only — contains no run evidence, no repository measurements, and no pass/fail claim for any capture
- **Core principle:** Client-side "sent" or "queued" signals are never proof of capture. A journey counts only when its pre-run scope is frozen, execution is authentic and isolated, persistence is server-acknowledged, lineage is intact, export digests verify end-to-end, reconciliation balances exactly, and every extra record is transparently accounted for.

---

## 1. Verdict Taxonomy & Precedence

Every audited Gate 2 journey receives **exactly one** final verdict:

| Verdict | Definition | Counts toward Gate 2 total? | Allowed next action |
| :--- | :--- | :---: | :--- |
| **`COUNT`** | **All** mandatory gates (§2–§8) pass with zero unresolved defects, zero unexplained deltas, and zero unapproved extra records. | **Yes (1)** | Record immutable artifact digest and lock into countable ledger. |
| **`INCOMPLETE`** | No integrity violation, fabrication, or scope breach is found, **but** one or more required proofs are missing, pending, timed out, truncated, or unverifiable (e.g., missing ack, unreachable export, incomplete task stop before finish, ambiguous extra record awaiting classification, operator aborted before readback). | **No (0)** | Preserve raw artifacts untouched; resolve missing evidence if genuinely recoverable without altering captured data, or supersede with a new run ID. |
| **`INVALID`** | A structural, provenance, isolation, integrity, or rule violation occurred (e.g., missing/retroactive pre-run freeze, scripted/relabelled run, client-injected label, broken predecessor chain, SHA-256 mismatch, duplicate/colliding visit identity, cross-run/synthetic contamination, manual editing of raw exports, or unapproved extra record). | **No (0)** | Quarantine permanently with reason codes; never repair, cherry-pick, or relabel into `COUNT`. |

### Precedence Rule
Evaluate in strict order — first match wins:
1. If **any** criterion triggers **`INVALID`** → final verdict is **`INVALID`**.
2. Else if **any** criterion triggers **`INCOMPLETE`** → final verdict is **`INCOMPLETE`**.
3. Else (every mandatory criterion passes) → final verdict is **`COUNT`**.

Partial credit is forbidden. A journey that passes 7 of 8 gates is never `COUNT`.

### Non-Equivalence Rule
- Countability is **independent** of any detector/model verdict (e.g., whether a system labels the journey Human, Bot, Agent, or Uncertain). A journey is never discarded or kept because a detector agreed or disagreed with the ground-truth label.

---

## 2. Pre-Run Freeze (Mandatory Before First Action)

Before launching the browser or issuing the first request, the operator must record and hash an immutable **Pre-Run Freeze Declaration**.

### Required Frozen Fields
- `run_id`: globally unique identifier not reused from any prior attempt
- `declared_actor_class`: exact intended class (e.g., task-directed agent) and concrete runner/model identifier (or participant cohort ID if applicable)
- `task_id` & `task_completion_criteria`: explicit start state, required actions, and objective finish condition
- `target_environment`: exact base origin(s), allowed route/domain scope, and environment tier (non-production sandbox vs approved target)
- `isolation_spec`: confirmation of fresh browser profile/storage (no recycled cookies, session storage, local storage, or cached visit IDs)
- `instrumentation_versions`: exact collector/SDK identifier, telemetry schema version, and server/API build identifier
- `capture_window`: planned UTC start bound, hard end/flush deadline (`flush_deadline_utc`), and pre-frozen `late_arrival_grace_sec` (default `0` = strict cutoff)
- `expected_plan`: expected visit count (or deterministic step-log rule if task-adaptive), explicit `event_count_unit` (raw DOM vs batched telemetry vs `page_view` lifecycle markers), `expected_event_check_mode` (independent source, never copied from SDK/readback), `require_page_view_per_visit`, minimum required events per visit, and explicit allowlist of any benign non-journey requests (if any)
- `reconciliation_policy`: exact disposition rules for late arrivals, retries, and extra records (§8)
- `operator_id`, `owner_approver_id`, & `frozen_at_utc`: timestamp strictly earlier than the first captured event
- **Detached hash receipt** (stored in a **separate** `.sha256` file — **never** embedded inside the frozen declaration itself): records `contract_freeze_bytes` and `contract_freeze_sha256` over the exact raw UTF-8/LF bytes of the locked declaration

### Acceptance Rules
- **`COUNT`**: Freeze declaration exists, `frozen_at_utc` precedes the first captured event timestamp, the **detached** `.sha256` receipt (`contract_freeze_bytes` + `contract_freeze_sha256`) recomputes identically after the run, and runtime parameters match frozen values.
- **`INCOMPLETE`**: Freeze declaration exists and detached receipt matches, but a non-tampered metadata field is pending verification (e.g., server build stamp unavailable at audit time) or run ended before reaching its declared flush deadline without completion confirmation.
- **`INVALID`**: Missing freeze declaration or detached receipt; declaration created or modified after the run began; self-referential hash embedded inside the declaration; byte-length or `contract_freeze_sha256` mismatch; task, target origin, runner, or actor class silently changed mid-run; or reused `run_id`/profile.

### Authenticity & Isolation Checks (Paired with Freeze)
- No scripted replay disguised as an adaptive run, no relabelling across actor classes, no synthetic event injection, no client-supplied ground-truth verdict override, and no undocumented manual intervention during the journey.
- Violation of any authenticity or isolation rule → **`INVALID`**.

---

## 3. Persistence Verification (Server-Acknowledged Durability)

Client queues, `sendBeacon` return values, or console logs proving a request was dispatched do **not** establish persistence.

### Mandatory Requirements
1. **Per-visit acknowledgement:** Every visit generated during the journey must receive an explicit server durability acknowledgement (`ack`) confirming the visit record was accepted and committed to persistent storage (with server-assigned/echoed identifier and timestamp or sequence receipt).
2. **Event-batch durability:** Every event batch/chunk belonging to a visit must receive durable commit acknowledgement, with zero silently dropped chunks or unhandled HTTP error/timeout responses.
3. **Independent readback:** Post-run persistence must be verified directly against authoritative server storage / durable read endpoint — **not** by trusting browser memory or outbound network logs.
4. **No phantom-pending buffer:** After the declared post-run flush wait window expires, zero unacknowledged visits or events may remain buffered client-side.

### Acceptance Rules
- **`COUNT`**: 100% of expected visits have recorded durable server acks **and** match authoritative server readback with identical visit IDs and event counts.
- **`INCOMPLETE`**: Any expected visit lacks a durable ack (e.g., beacon queued only, timeout with unknown server commit state, flush window not completed, or readback API unavailable).
- **`INVALID`**: Server reports explicit rejection/validation failure for required visit/event payloads, persisted data differs substantively from acknowledged payloads (silent truncation, field corruption, wrong site/tenant attribution), or persistence records are fabricated/manually inserted post-run.

---

## 4. Visit-Identity & Predecessor-Chain Integrity

Every visit within a journey must form a single, unambiguous, linear or strictly defined causal chain.

### Mandatory Invariants
- **Unique identity:** Every `visit_id` is globally unique (zero collisions within the run and zero reuse from prior runs).
- **Single root:** Exactly **one** root visit exists for the journey, with `predecessor_visit_id = null` (or explicit root sentinel defined in schema).
- **Exact predecessor linkage:** Every non-root visit references the exact `visit_id` of its immediately preceding visit in actual navigation/view order (including SPA route transitions, back/forward transitions, and full page reloads).
- **Zero structural defects:**
  - `broken_predecessor == 0` (no dangling pointer to a non-existent or out-of-run visit)
  - `duplicate_visit_ids == 0`
  - `orphan_visits == 0` (no second unlinked root)
  - `cycles == 0` and `unintended_forks == 0` (unless parallel tabs were explicitly permitted in the pre-run freeze with explicit parent rules)
- **Required lifecycle event parity:** When `require_page_view_per_visit: true` is frozen, every visit must contain its required `page_view` lifecycle event (missing `page_view` on any visit → **`INVALID`**).
- **Temporal consistency:** Predecessor start/first-event timestamp is not after successor start timestamp beyond the pre-frozen `clock_skew_tolerance_ms` (bounded to `0 <= clock_skew_tolerance_ms <= 5000`; default `2000`; values `> 5000` require a separate pre-run owner waiver or trigger **`INVALID`**).
- **Task-sequence alignment:** Observed visit order corresponds coherently to the executed task steps recorded in the run log.

### Acceptance Rules
- **`COUNT`**: All invariants hold: `1` root, `0` broken predecessors, `0` `orphan_visits`, `0` cycles/unintended forks, `0` duplicate visit IDs, required `page_view` present on every visit (when frozen), and temporal/task order coherent.
- **`INCOMPLETE`**: Chain cannot be fully reconstructed because a visit is still missing/unretrieved (no structural contradiction among retrieved visits).
- **`INVALID`**: Any broken predecessor pointer, second unlinked root/`orphan_visits > 0`, missing required `page_view`, cycle, unintended fork, cross-run predecessor reference, duplicate `visit_id` with conflicting payload, or impossible causal ordering.

---

## 5. Dashboard & Server-View Parity

Where an analyst dashboard or operator read view is part of the verification path, it must faithfully reflect authoritative persisted records.

### Mandatory Checks
1. **Complete visibility:** Every expected visit/session from the run is discoverable under the correct tenant/site scope and run/time filter in the dashboard or server listing view.
2. **Field parity:** Displayed visit IDs, predecessor references (where shown), start/end timestamps, event counts, task/site identifiers, and data-source provenance tags match authoritative storage values.
3. **Isolation from demo/synthetic data:** The journey is not mixed into, masked by, or misclassified as demo/seeded/synthetic traffic, nor routed to another tenant/site.
4. **Pagination/filtering completeness:** Operator queries explicitly confirm zero truncation (e.g., total count and full page walk verified, not just page 1).
5. **No verdict-based filtering:** Presence or absence in the view does not depend on model confidence or classification label.

### Acceptance Rules
- **`COUNT`**: All expected visits/sessions appear under the correct tenant/site with matching key fields, exact counts, and zero truncation or provenance distortion.
- **`INCOMPLETE`**: Dashboard/view is temporarily unreachable, auth-blocked, or paginated output could not be completely read back, while no mismatch was observed.
- **`INVALID`**: Persisted visit exists in the wrong tenant/site scope, displays altered IDs/event counts/provenance versus storage, silently disappears from an untruncated authoritative query despite confirmed persistence, or mixes with synthetic/demo rows without distinct provenance.

---

## 6. Export Integrity & SHA-256 Verification

Exports must be bit-for-bit verifiable from generation through retrieval and final audit.

### Mandatory Controls
1. **Deterministic serialization:** Export format, character encoding (UTF-8), line endings (LF unless explicitly frozen otherwise), and record ordering must be deterministic and documented in the export metadata.
2. **Export-time digest:** Immediately upon creating the export artifact (raw bytes), compute and record `export_bytes` and `export_sha256`.
3. **Retrieval verification:** After transferring/downloading the export to the verification location, independently recompute `retrieved_bytes` and `retrieved_sha256` over the exact raw bytes on disk (never normalizing text endings silently).
4. **Verifier recomputation:** Before signing the final verdict, independently recompute `verified_bytes` and `verified_sha256` from the exact file parsed during reconciliation.
5. **Exact equality:** `export_bytes == retrieved_bytes == verified_bytes` **and** `export_sha256 == retrieved_sha256 == verified_sha256`.
6. **Immutability:** Raw export files are never manually edited, re-saved in spreadsheet/text editors, filtered in-place, or overwritten. Any derived summary lives in a separate file that references the raw export SHA-256.

### Acceptance Rules
- **`COUNT`**: All three byte lengths and SHA-256 digests match identically, UTF-8/format parses cleanly with zero malformed records, and the export manifest matches the run ID.
- **`INCOMPLETE`**: Export has not been generated yet, download/retrieval was interrupted, or independent checksum tool/manifest receipt is missing (no mismatch observed).
- **`INVALID`**: Any byte-length mismatch, SHA-256 mismatch (including silent EOL rewriting), unparseable/truncated JSON/CSV/JSONL, mixed run content inside a single-run export without separation, or evidence of post-export manual editing.

---

## 7. End-to-End Reconciliation

Reconciliation must balance **exactly** across every pipeline boundary, for **both** visits and events (and per-visit event counts individually).

### Required Equality Chain
```text
expected == persisted == exported == retrieved == verified
```

### Event Counting Unit & Non-Circular Expected-Source Rule
- **Explicit event unit (`event_count_unit`):** The pre-run contract must define the exact counting unit (e.g., discrete server-schema persisted telemetry events) and specify whether raw DOM events, throttled/batched events, and synthetic lifecycle markers (`page_view`) are included or counted separately. Changing the counting unit post-run → **`INVALID`**.
- **Independent expected source (`expected_event_check_mode`):** `expected_visits` and `expected_events[v]` **must** come from an independent pre-run fixture or independent runner/operator action log — **never** copied from the SDK/collector buffer, outbound beacon queue, or server readback. Deriving `expected` from the system under test is circular and invalidates reconciliation (**`INVALID`**).

### Mandatory Zero-Defect Counters
- `missing == 0` (any expected visit or event absent from any downstream stage)
- `duplicates == 0` (any duplicate visit ID or duplicate event ID/sequence beyond exact idempotent retry collapse confirmed by storage)
- `broken_predecessor == 0`
- `orphan_visits == 0`
- `unexplained_extra == 0`
- `ack_count == expected_visit_count` (every expected visit explicitly acknowledged)
- For every visit `v`: `expected_events[v] == persisted_events[v] == exported_events[v] == retrieved_events[v] == verified_events[v]`

### Stage-by-Stage Reconciliation Table (Blank Template)

| Metric | Expected | Persisted | Exported | Retrieved | Verified | Delta vs Expected | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Visits | — | — | — | — | — | — | — |
| Per-visit acks | — | — | N/A | N/A | — | — | — |
| Total events | — | — | — | — | — | — | — |
| Duplicate visit IDs | 0 | — | — | — | — | — | — |
| Duplicate event IDs | 0 | — | — | — | — | — | — |
| Broken predecessor links | 0 | — | — | — | — | — | — |
| Unexplained extra records | 0 | — | — | — | — | — | — |

### Acceptance Rules
- **`COUNT`**: Exact equality across all five stages for visits, total events, and every individual visit's event count; `ack_count == expected_visit_count`; all zero-defect counters equal `0`.
- **`INCOMPLETE`**: `expected` count cannot yet be finalized due to missing operator/runner step log, or a downstream stage (`exported`/`retrieved`/`verified`) has not completed without contradiction.
- **`INVALID`**: Any non-zero discrepancy where two completed authoritative stages disagree (e.g., `persisted != exported`, `missing > 0` after flush deadline, `duplicates > 0`, `broken_predecessor > 0`, or per-visit event mismatch).

---

## 8. Extra Record Handling

Unexpected or extra records discovered in persistence, dashboard, export, retrieval, or verification must **never** be silently dropped, hidden, overwritten, or deleted to force reconciliation to balance.

### Mandatory Handling Procedure
1. **Preserve raw evidence:** Keep the complete unaltered export/query output and its original SHA-256.
2. **Inventory every extra record:** Assign an entry in an Extra Records Log containing:
   - `record_id` (`visit_id` / `event_id` / row identifier)
   - `stage_first_seen` (`persisted` / `dashboard` / `exported` / `retrieved` / `verified`)
   - `timestamp_utc`
   - `linked_predecessor_or_visit` (or `none`)
   - `category` (from the table below)
   - `raw_record_sha256`
   - `disposition` & `justification`
3. **Classify using the fixed taxonomy:**

| Category | Description | Allowed Disposition | Resulting Gate Verdict |
| :--- | :--- | :--- | :--- |
| **A. Pre-allowed benign metadata** | Explicitly listed in the **pre-run freeze** allowlist (e.g., specific non-journey health ping or static asset probe) and cleanly segregated from journey visits/events. | Retain in raw log; exclude from journey total with cited freeze rule. | **`COUNT`** (if zero ambiguity & raw + canonical counts both reported) |
| **B. Exact idempotent retry (storage-deduped)** | Identical payload hash and identical idempotency key from transport retry; storage committed **exactly one** canonical record and never exposed a duplicate row. | Log transport retry count; verify canonical row count is `1`. | **`COUNT`** (only if confirmed identical hash and canonical `duplicates == 0`) |
| **C. Duplicate persisted record** | Same `visit_id`/`event_id` stored more than once, or distinct ID carrying identical replayed sequence from retry bug. | Quarantine; do not delete from raw evidence. | **`INVALID`** |
| **D. Late arrival after freeze window** | Record from the same run committed strictly after `flush_deadline_utc`. | Quarantine; document exact arrival timestamp vs `flush_deadline_utc` and pre-frozen `late_arrival_grace_sec` (default `0`). No post-run discretion is allowed. | **`INVALID`** by default; **`COUNT`** *only* if strictly within a pre-frozen `late_arrival_grace_sec > 0` window, logged transparently, and balanced across raw + canonical reconciliation |
| **E. Unlinked / orphaned / unexplained extra** | Record in the run scope with no matching step in the runner log, missing/unknown predecessor, or no pre-run allowlist justification. | Quarantine; never hand-filter into `COUNT`. | **`INVALID`** |
| **F. Cross-run, cross-tenant, or synthetic contamination** | Record carrying a different `run_id`, different site/tenant ID, stale profile cookie, or synthetic/demo provenance marker inside the run scope. | Quarantine immediately; flag isolation failure. | **`INVALID`** |
| **G. Post-export injected or tampered record** | Extra row present in `retrieved`/`verified` that did not exist in `exported` (or conflicts with export hash). | Preserve both artifacts; halt acceptance. | **`INVALID`** |

### Strict Prohibition
- Retroactively expanding the pre-run freeze allowlist **after** seeing extra records is forbidden and converts the run to **`INVALID`**.
- Re-running an ad-hoc `DELETE` or editing a CSV/JSONL export to achieve `extra == 0` is forbidden and converts the run to **`INVALID`**.

---

## 9. Integrated Decision Matrix

| Gate | `COUNT` | `INCOMPLETE` | `INVALID` |
| :--- | :--- | :--- | :--- |
| Pre-run freeze | Frozen pre-run, detached receipt intact, zero drift | Detached receipt intact, minor non-tampered metadata check pending | Missing, retroactive, self-hashed, receipt mismatch, or scope/runner drift |
| Authenticity & isolation | Fresh profile, genuine execution, no injection | Execution log awaiting retrieval | Scripted replay, relabel, reused profile, manual tampering, or injected labels |
| Persistence | 100% per-visit acks + durable readback match | Missing ack, unconfirmed timeout, or readback unavailable | Payload rejection, silent truncation, corruption, or fabricated rows |
| Predecessor chain | 1 root, 0 broken, 0 `orphan_visits`, 0 duplicates, 0 cycles, required `page_view` present (when frozen) | Incomplete retrieval prevents full walk (no contradiction) | Any broken link, `orphan_visits > 0`, missing required `page_view`, cycle, unintended fork, duplicate ID, or bad order |
| Dashboard / server view | Complete scoped match, 0 truncation, clean provenance | View unreachable/auth-blocked or incomplete pagination | Wrong tenant/site, mismatched counts/IDs/provenance, missing persisted visit, or demo mix |
| Export SHA-256 | Exact bytes + SHA-256 match across export/retrieve/verify | Export/receipt missing or transfer incomplete | Any byte/hash mismatch, malformed file, EOL rewrite, or post-export edit |
| Reconciliation | `expected == persisted == exported == retrieved == verified` (independent `expected` source, frozen `event_count_unit`), all defect counters `0` | Stage/baseline incomplete without conflict | Any discrepancy across completed stages, circular `expected` source, `missing > 0`, `duplicates > 0` |
| Extra records | `0` unexplained; only Category A (pre-allowed), B (single-row idempotent), or D within pre-frozen `late_arrival_grace_sec` | Flush/arrival timestamp receipt unretrievable (no contradiction) | Categories C, E, F, G, any Category D past `flush_deadline_utc + pre-frozen grace` (default grace `0`), or retroactive allowlist / silent deletion |

---

## 10. Minimal Blank Audit Record Template

> This audit record is a **separate** post-run file referencing the frozen contract's **detached** `.sha256` receipt. Do not embed it inside the rubric or inside the hashed contract declaration.

```yaml
rubric_version: "1.1"
run_id: ""
contract_sha256_file: ""             # detached .sha256 receipt path
contract_freeze_bytes: null
contract_freeze_sha256: ""
frozen_at_utc: ""
first_event_at_utc: ""
flush_deadline_utc: ""
late_arrival_grace_sec: 0
declared_actor_class: ""
task_id: ""
target_origin: ""
owner_approver_id: ""
fresh_profile_confirmed: null        # true | false
instrumentation_versions: ""
event_count_unit: ""
expected_event_check_mode: ""        # fixed_fixture | independent_action_log

counts:
  expected_visits: null
  acked_visits: null
  persisted_visits: null
  exported_visits: null
  retrieved_visits: null
  verified_visits: null
  expected_events: null
  persisted_events: null
  exported_events: null
  retrieved_events: null
  verified_events: null
  missing: null
  duplicates: null
  broken_predecessor: null
  orphan_visits: null
  cycles_or_unintended_forks: null
  unexplained_extra: null

export_integrity:
  format: ""
  export_bytes: null
  export_sha256: ""
  retrieved_bytes: null
  retrieved_sha256: ""
  verified_bytes: null
  verified_sha256: ""

extra_records_log: []                # list of {record_id, stage_first_seen, timestamp_utc, category, raw_record_sha256, disposition, justification}

gate_results:
  pre_run_freeze: ""                 # PASS | INCOMPLETE | INVALID
  authenticity_and_isolation: ""     # PASS | INCOMPLETE | INVALID
  persistence: ""                    # PASS | INCOMPLETE | INVALID
  chain_integrity: ""                # PASS | INCOMPLETE | INVALID
  dashboard_parity: ""               # PASS | INCOMPLETE | INVALID
  export_sha256: ""                  # PASS | INCOMPLETE | INVALID
  reconciliation: ""                 # PASS | INCOMPLETE | INVALID
  extra_records: ""                  # PASS | INCOMPLETE | INVALID

final_verdict: ""                    # COUNT | INCOMPLETE | INVALID
reason_codes: []
reviewer_id: ""
reviewed_at_utc: ""
```

---

## 11. Sign-Off Checklist (Required Before Assigning `COUNT`)

- [ ] Pre-run freeze timestamp strictly precedes first event and the **detached** `.sha256` receipt (`contract_freeze_bytes` + `contract_freeze_sha256`) recomputes cleanly.
- [ ] Profile isolation and authentic execution confirmed with zero manual tampering or relabelling.
- [ ] Every expected visit has durable server acknowledgement and matches authoritative storage readback.
- [ ] Exactly one root visit exists; `broken_predecessor = 0`, `orphan_visits = 0`, `cycles = 0`, `duplicates = 0`, and required `page_view` present on every visit (when frozen).
- [ ] Dashboard / server view shows all visits under the correct tenant/site scope with matching IDs, counts, and provenance (no pagination truncation, no synthetic mixing).
- [ ] `export_bytes == retrieved_bytes == verified_bytes` and `export_sha256 == retrieved_sha256 == verified_sha256`.
- [ ] `expected == persisted == exported == retrieved == verified` for visits, total events, and every individual visit's event count, using an independent `expected` source and the frozen `event_count_unit`.
- [ ] Every extra record (if any) is preserved in raw evidence, logged with hash and category, and satisfies Category A, Category B, or Category D strictly within pre-frozen `late_arrival_grace_sec` — zero unexplained extras, zero silent deletions.
- [ ] Final verdict assigned strictly using §1 precedence without regard to any detector/model classification outcome.
