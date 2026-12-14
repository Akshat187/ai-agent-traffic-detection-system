# SentinelTrace Production Observability & Operational Security Guide

This document describes production configuration, health-check behavior, alerting thresholds, multi-tenant isolation boundaries, and incident recovery procedures introduced in PR #6.

---

## 1. Monitoring Credentials & Endpoint Security

SentinelTrace keeps process liveness separate from readiness and metrics telemetry:

| Endpoint | Purpose | Access Control | Response Contents |
| :--- | :--- | :--- | :--- |
| `GET /healthz` | Process liveness probe | Public (no DB/Redis calls) | Service name, version, FastAPI & model version |
| `GET /readyz` | Dependency readiness probe | Public minimal payload by default; optional full auth via `PROTECT_READYZ=true` | Public: `status`, `condition`, high-level `checks` (`database`, `redis`, `workers`, `spool`). Authenticated: full component latency, schema rev, queue & worker stats |
| `GET /metrics` | Prometheus metrics scrape | Required (`METRICS_AUTH_TOKEN`, `METRICS_ALLOWED_CIDRS`, or RBAC `system.health.read`) | Aggregated HTTP, detection, WebSocket, spool, worker, auth, and alert metrics (zero high-cardinality tenant/user/session labels) |
| `GET /api/v1/observability/summary` | Dashboard System Health feed | Required RBAC (`system.health.read`) | Normalized component health, WS lag/queue/ACKs, spool utilization, worker summary, recent alerts |
| `GET /api/v1/observability/alerts` | Operational alerts API | Required RBAC (`system.health.read`) | Deduplicated structured alert records scoped to caller site permissions |
| `POST /api/v1/observability/alerts/{id}/acknowledge` | Alert acknowledgement | Required RBAC (`system.health.write`) | Marks alert `acknowledged` and appends an immutable `admin_audit_logs` entry |

### Configuring Monitoring Credentials

Set one or both of the following in production:

1. **Dedicated scraper token** (recommended for Prometheus / Grafana Agent / Datadog):
   ```env
   METRICS_AUTH_TOKEN=<strong-random-token>
   METRICS_ALLOW_ADMIN_AUTH=true
   PROTECT_READYZ=false
   ```
   Scrapers authenticate using either:
   - `Authorization: Bearer <METRICS_AUTH_TOKEN>`
   - `X-Metrics-Token: <METRICS_AUTH_TOKEN>`
2. **Optional internal network allowlist**:
   ```env
   METRICS_ALLOWED_CIDRS=10.0.0.0/8,172.16.0.0/12
   ```
   Only enable `METRICS_ALLOWED_CIDRS` if `TRUST_PROXY_HEADERS` and reverse-proxy IP forwarding are properly locked down, or private mesh networking is enforced.
3. **Never expose DB/Redis URLs, passwords, tokens, cookies, or raw tracebacks** in public responses or alerts.

---

## 2. Health Checks & Dependency Availability Implications

- **`/healthz` (Liveness)**: Checks only that the FastAPI worker process is responsive. Container orchestrators should use `/healthz` for restart/liveness decisions so transient DB or Redis blips do not cause restart storms.
- **`/readyz` (Readiness)**:
  - **PostgreSQL / Database**: Essential dependency. Failure returns HTTP `503` (`status="unavailable"`).
  - **Workers**: If `REQUIRE_ACTIVE_WORKER=true`, fewer than `MIN_REQUIRED_WORKERS` active workers returns HTTP `503`. Even when `REQUIRE_ACTIVE_WORKER=false`, if registered workers exist in `worker_heartbeats` and all become stale (`age > WORKER_HEARTBEAT_CRITICAL_SECONDS`), `/readyz` returns HTTP `503` (`status="unavailable"`).
  - **Redis**: Non-essential acceleration dependency. Because rate limiters, nonces, replay caches, and WebSocket fan-out fall back cleanly to PostgreSQL/DB polling when Redis is unavailable, Redis outages return HTTP `200` with `status="degraded"` rather than taking down ingestion traffic.
  - **Disk WAL Spool (`spool_write_healthy` vs `spool_persistent_configured`)**: Tracks local filesystem writeability separately from persistent-volume configuration. Ephemeral temporary storage (`WS_DB_SPOOL_DIR` unset or targeting OS temp) keeps `spool_durable=false` everywhere; in production (or when `REQUIRE_PERSISTENT_SPOOL=true`), missing persistent storage degrades readiness (`HTTP 200`, `status="degraded"`, `checks.spool="degraded"`) without failing local development. Any disk write failure (`ENOSPC`, `PermissionError`) always marks `spool_write_healthy=false` and degrades readiness.

---

## 3. Configurable Thresholds & Operational Alerts

All thresholds can be tuned via environment variables (see `.env.example`):

| Condition | Warning Var (Default) | Critical Var (Default) | Alert Component / Key |
| :--- | :--- | :--- | :--- |
| Worker heartbeat delay / staleness | `WORKER_HEARTBEAT_WARNING_SECONDS` (`30.0`) | `WORKER_HEARTBEAT_CRITICAL_SECONDS` (`45.0`) | `worker` / `worker:stale` |
| Disk WAL spool utilization | `SPOOL_WARN_PCT` (`70.0`) | `SPOOL_CRITICAL_PCT` (`90.0`) | `spool` / `spool:capacity` |
| Disk spool overflow / dropped events | — | Always `critical` | `spool` / `spool:overflow` |
| Disk spool ephemeral temp storage (prod) | `REQUIRE_PERSISTENT_SPOOL=true` (auto in prod) | — | `spool` / `spool:ephemeral_storage` |
| Disk spool WAL write / replay error | — | Always `critical` | `spool` / `spool:write_failure`, `spool:recovery_failure` |
| WebSocket delivery lag | `WS_DELIVERY_LAG_WARN_SECONDS` (`5.0`) | `WS_DELIVERY_LAG_CRITICAL_SECONDS` (`15.0`) | `websocket` / `websocket:delivery_lag` |
| API HTTP 5xx server error rate | `API_ERROR_RATE_WARN_PCT` (`5.0`) | `API_ERROR_RATE_CRITICAL_PCT` (`15.0`) (min `API_ERROR_RATE_MIN_REQUESTS=20`) | `api` / `api:error_rate` |
| Repeated authentication failures | `AUTH_FAILURE_ALERT_THRESHOLD` (`10`) in `AUTH_FAILURE_ALERT_WINDOW_SECONDS` (`300`s) | `2x` threshold | `auth` / `auth:repeated_failures` |
| Database / Redis outages | Auto-detected | Database `critical`, Redis `warning` | `database:connection_failure`, `redis:connection_failure` |

### Alert Deduplication & Failure-Safe Resilience

- Identical active alerts sharing an `alert_key` are deduplicated across workers using database coordination (PostgreSQL `pg_advisory_xact_lock`, `SELECT ... FOR UPDATE`, and partial unique index `uq_op_alerts_unresolved_key` on `status IN ('active', 'acknowledged')`) within `ALERT_DEDUP_WINDOW_SECONDS` (default `300`s): `occurrence_count` and `last_seen_at` increment without duplicating rows or flooding webhooks. Operator acknowledgements remain intact for non-escalating repeats and automatically reopen to `active` if severity escalates (`warning` -> `critical`).
- When PostgreSQL itself is down, alerts are still recorded in thread-safe memory and Redis (`st:alerts:operational`), emitted to structured JSON logs, and visible in `/api/v1/observability/summary`.
- If `OPERATIONAL_ALERT_WEBHOOK_URL` is configured, `OPERATIONAL_ALERT_WEBHOOK_SECRET` **must** also be configured. Missing or blank signing secrets fail safely (recording `notification_status="failed"` and incrementing `sentineltrace_alert_delivery_failures_total`) and **never** transmit unsigned or fallback-signed operational alerts. SSRF-guarded HMAC webhooks (`deliver_safe_webhook`) are dispatched outside DB locks so transient webhook timeouts cannot block workers or crash the API.

---

## 4. Queue, Worker & Disk Spool Runbooks

### Investigating Worker Failures

1. Open Dashboard **System Health** or call `GET /api/v1/observability/summary`.
2. Inspect `workers_stale`, `worker_restarts_total`, and `worker_processing_failures_total`.
3. Scrape `GET /metrics` for:
   - `sentineltrace_workers_active`, `sentineltrace_workers_warning`, `sentineltrace_workers_stale`
   - `sentineltrace_worker_loop_errors_total`, `sentineltrace_worker_processing_failures_total`
4. Check worker JSON logs (`observability_loop_error`, `observability_loop_unhealthy`, `worker_heartbeat_db_failed`) for root cause (DB locks, OOM restart, blocked asyncio thread).
5. Verify database schema is at expected head (`alembic current` == `0007_signup_verification_ownership`).

### Investigating WebSocket Queue & Delivery Lag

1. Check `sentineltrace_ws_queue_depth`, `sentineltrace_ws_delivery_lag_seconds`, `sentineltrace_ws_oldest_pending_event_age_seconds`, `sentineltrace_ws_pending_acks`, `sentineltrace_ws_cursor_lag_events`, and `sentineltrace_ws_delivery_failures_total`.
2. Elevated `queue_depth` + high `cursor_lag_events` with normal `pending_acks` usually indicates a slow or disconnected subscriber falling behind `commit_seq`; reconnect catch-up (`sentineltrace_ws_catchup_requests_total`) will drain backlog.
3. High `pending_acks` + `delivery_failures_total` indicates connected clients are failing to send ACK frames within `WS_ACK_TIMEOUT_SECONDS`.

### Investigating & Recovering from Spool Overflow

PR #5 stores events in a bounded disk WAL (`WS_DB_SPOOL_DIR`, max entries `WS_DB_SPOOL_MAX_SIZE`) whenever database writes fail.

1. Watch `sentineltrace_ws_spool_utilization_ratio`, `sentineltrace_ws_spool_overflow_total`, `sentineltrace_ws_spool_dropped_total`, `sentineltrace_ws_spool_write_failures_total`, `sentineltrace_ws_spool_write_healthy`, `sentineltrace_ws_spool_persistent_configured`, and `sentineltrace_ws_spool_durable` (alongside their `sentineltrace_websocket_spool_*` aliases).
2. Spool capacity alerts trigger at 70% (`warning`) and 90% (`critical`). If capacity hits 100%, oldest events are evicted (`ws_db_spool_overflow`), `sentineltrace_ws_spool_dropped_total` increments, and a persistent `critical` alert (`spool:overflow`) fires — SentinelTrace never claims clean recovery when events were dropped.
3. **Recovery actions**:
   - Restore PostgreSQL connectivity and verify disk space + write permissions on `WS_DB_SPOOL_DIR`.
   - Workers automatically call `flush_pending_db_events_sync()` and `recover_orphaned_spools_sync()` to replay valid WAL entries idempotently into `realtime_events`.
   - For prolonged DB maintenance, raise `WS_DB_SPOOL_MAX_SIZE` (e.g., `8192` or `16384`) backed by a persistent volume.
   - Acknowledge `spool:overflow` / `spool:recovery_failure` only after verifying DB catch-up and auditing dropped counts.

---

## 5. Multi-Tenant Isolation Guarantees

- Every website-specific REST and WebSocket operation (`sessions`, `stats`, `sites`, `webhooks`, `experiments`, `/api/v1/realtime/*`, `/ws/sessions`) validates caller RBAC permissions and enforces server-side website grants (`principal.allowed_site_ids` / `all_sites_access`).
- Client-supplied `site_id` values are never trusted without server authorization; cross-tenant error responses omit foreign `site_id` values so resource existence is not disclosed.
- User management mutations (`PATCH /api/v1/users/{id}`, session revocation) enforce both hierarchy rank and tenant website boundaries, and cross-tenant user listings mask ungranted website IDs.
- Layer-4 replay detection scopes caches per tenant (`site_id`), and adversarial simulations / synthetic demo seeders run in isolated non-tenant replay scopes.

---

## 6. Railway Production Deployment Checklist

1. **Provision Managed Services**: Attach Railway **PostgreSQL** (`DATABASE_URL`) and **Redis** (`REDIS_URL`).
2. **Mount Persistent Volume**: Attach a Railway Volume (e.g., `/data/spool`) and configure:
   ```env
   WS_DB_SPOOL_DIR=/data/spool
   WS_DB_SPOOL_MAX_SIZE=4096
   ```
   This guarantees WAL spool files survive container restarts/redeployments.
3. **Run Migrations Before Serving**: Configure release/pre-deploy command:
   ```bash
   alembic upgrade head
   ```
4. **Configure Security & Monitoring Secrets**:
   - Set `APP_ENV=production` (or rely on Railway's `RAILWAY_ENVIRONMENT=production` / `RAILWAY_ENVIRONMENT_NAME=production`). All environment variables (`APP_ENV`, `ENVIRONMENT`, `RAILWAY_ENVIRONMENT`, `RAILWAY_ENVIRONMENT_NAME`) are inspected independently so any production indicator automatically enforces mandatory Super Admin MFA (`ENFORCE_SUPER_ADMIN_MFA=true`) and `REQUIRE_PERSISTENT_SPOOL=true` even if conflicting dev flags exist.
   - Set `REALTIME_EVENT_RETENTION_HOURS=24`, `REALTIME_MIN_RECOVERY_HOURS=24`, `WS_ACTIVE_RECOVERY_WINDOW_HOURS=72`.
   - Set strong `ADMIN_SESSION_SECRET`, `ADMIN_API_KEY` (only if machine key needed), `METRICS_AUTH_TOKEN`, `COOKIE_SECURE=true`, `TRUST_PROXY_HEADERS=true`.
   - Set `REQUIRE_ACTIVE_WORKER=true` if running dedicated worker availability gating on `/readyz`.
   - Optionally set `OPERATIONAL_ALERT_WEBHOOK_URL` (HTTPS endpoint) together with a strong `OPERATIONAL_ALERT_WEBHOOK_SECRET` (required whenever webhook URL is set).
5. **Healthcheck Path**: Configure Railway HTTP healthcheck to `GET /healthz` for liveness or `GET /readyz` for readiness gating (`PROTECT_READYZ=false` allows Railway edge probes while keeping DB/Redis internals hidden from unauthenticated callers).
6. **Rollback Procedure (Application vs. Schema Rollback)**:
   - **Normal Production Rollback (Application Rollback — Safe & Non-Destructive)**: Revert the Railway service deployment to the previous working container image/revision while leaving PostgreSQL tables at `head` (`0007_signup_verification_ownership`) and preserving the `/data/spool` persistent volume. Do **not** run `alembic downgrade` during routine production rollbacks; forward schema additions from PR #2–#6 remain backward-compatible with normal operational preservation.
   - **Database Schema Rollback (Destructive — Non-Production / Disaster Recovery Only)**: `alembic downgrade 0004_multi_user_rbac` and especially `alembic downgrade 0001_initial_schema` **drop tables and columns** added in PR #2–#6 (`operational_alerts`, `worker_heartbeats`, `realtime_events`, `realtime_event_acks`, `webhooks`, multi-user RBAC tables/columns) and **permanently destroy application data** stored in those structures. Never run destructive `alembic downgrade` against live production data unless performing offline recovery after taking and verifying a full database backup (`pg_dump` / `scripts/db_ops.py backup`).
   - After any rollback, re-verify `GET /healthz`, `GET /readyz`, and authenticated `GET /metrics` (`sentineltrace_ws_spool_write_healthy 1`, `sentineltrace_ws_spool_persistent_configured 1`, `sentineltrace_ws_spool_durable 1`).

---

## 7. External Monitoring & Alert Verification

In-process alerts only fire while the process is alive; add outside eyes:

1. **Uptime probe** (UptimeRobot/Better Stack/etc.): poll
   `GET /healthz` every 1-5 min from outside Railway and alert a human
   channel (email/WhatsApp) after 2 consecutive failures. Probe
   `/readyz` separately if you want DB-down pages; expect
   `200-degraded` during Redis-only outages, not a page.
2. **Metrics scraping**: point Prometheus/Grafana Agent at `/metrics`
   with `METRICS_AUTH_TOKEN`; dashboard the WS queue depth/delivery
   lag, spool utilisation, worker staleness, API 5xx rate and auth
   failures from section 3. Alert on `sentineltrace_ws_spool_durable 0`
   in production (spool fell back to ephemeral storage).
3. **Log retention**: Railway logs are short-lived; ship structured
   JSON logs to an external store with >=30-day retention before
   relying on them for incident forensics.
4. **Verify alerts quarterly**: trigger a test operational alert
   (webhook receiver returns 200 and the HMAC signature validates),
   confirm the uptime probe pages, and confirm a failed
   `backup_schedule.py` run notifies. Record date/result in the
   incident log; an untested alert path is not monitoring.
5. **SLO starting point**: `/healthz` availability 99.5% monthly,
   `/readyz` non-503 99%, p95 ingest latency tracked from `/metrics`;
   tighten only after a month of real traffic baselines.
