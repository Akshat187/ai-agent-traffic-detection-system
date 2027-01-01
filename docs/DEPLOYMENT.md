# Deployment, Backup & Disaster Recovery

No step in this document has been executed against production by the
Phase 9 work; it is a runbook for the operator. Nothing here deploys
automatically.

## Pre-deploy checklist

1. `python scripts/check_deployment.py` — must exit 0. It validates as
   production by default (non-production requires `--allow-nonproduction`
   plus an explicit development environment), and the Docker image runs it
   before starting the server. It rejects placeholder/weak/repeated
   secrets, `DEBUG=true`, demo seeding, anonymous ingest, insecure/private
   webhook flags, super-admin MFA enforcement off, non-HTTPS or local
   `PUBLIC_BASE_URL`, wildcard/placeholder/non-HTTPS CORS, default-site or
   extension origins, weak admin credentials, and invalid/out-of-range
   numerics. It never prints secret values. It also prints stable `error_codes`
(e.g. `CFG_COOKIE_SECURE_DEPLOYMENT_APP_HONOURS_1`): platform log
redactors such as Railway mask any line containing an env-var value,
and common values (`true`/`false`/`production`) appear in the human
messages, so read the codes in redacted logs. On Railway,
`PUBLIC_BASE_URL` may be omitted when `RAILWAY_PUBLIC_DOMAIN` is
injected (derived as `https://<domain>`), and `JWT_SECRET` is accepted
as the `ADMIN_SESSION_SECRET` fallback; `COOKIE_SECURE=true`,
`CORS_ORIGINS`, and a strong `ADMIN_API_KEY` must still be set.
2. Required production env: strong `ADMIN_PASSWORD_HASH` (or strong
   `ADMIN_PASSWORD`) **and** `ADMIN_API_KEY` (≥32 chars, non-repeated),
   `ADMIN_SESSION_SECRET` (≥32 chars, explicit — do not rely on
   derivation), `COOKIE_SECURE=true` (only `true`/`1` count),
   `ENFORCE_SUPER_ADMIN_MFA=true` (enrol super-admin MFA before enabling),
   `PUBLIC_BASE_URL=https://…` (public host, no path), explicit public-HTTPS
   `CORS_ORIGINS` and `DEFAULT_SITE_ALLOWED_ORIGINS`, and
   `EXTENSION_ALLOWED_ORIGINS=chrome-extension://<32-char-id>` (never a
   wildcard or placeholder). See `.env.example` for the full inventory.
3. **API-security breaking changes** (merged): anonymous ingest is 401
   unless `ALLOW_ANONYMOUS_INGEST=true`; the extension site is inactive
   until `EXTENSION_ALLOWED_ORIGINS` names the real ID; account links
   require `PUBLIC_BASE_URL`; a model digest mismatch refuses to load.
   Set these *before* the first production deploy.
4. Database: prefer PostgreSQL (`DATABASE_URL=postgresql://…`) plus
   `REDIS_URL` for multi-worker rate limits/replay state. SQLite is only
   acceptable on a persistent volume with scheduled backups; without
   Redis, run exactly one worker.
5. Take a backup (below) before every deploy and every migration.

## Railway service (config as code)

`railway.toml` at the repo root declares the service: Dockerfile build
(`docker/Dockerfile`), `alembic upgrade head` as the pre-deploy release
step (a migration failure aborts the deploy), `/readyz` healthcheck
(503 = DB down, 200-degraded = Redis fallback only; keep
`PROTECT_READYZ=false` so Railway's unauthenticated probe can pass),
and restart-on-failure (max 3 retries). It contains **no secrets**.

Still dashboard/owner steps config as code cannot do:

1. Attach **PostgreSQL** and **Redis** services; reference their
   variables (`DATABASE_URL=${{Postgres.DATABASE_URL}}`,
   `REDIS_URL=${{Redis.REDIS_URL}}` — service names must match yours).
2. Attach a **persistent volume** mounted at `/data`; set
   `WS_DB_SPOOL_DIR=/data/spool` and `BACKUP_DIR=/data/backups`.
   Railway mounts volumes owned by **root**, while the image runs as
   non-root `appuser`, so without the next step the spool cannot write
   to the volume and `/readyz` reports `spool: degraded` (ephemeral
   temp fallback, not durable). Set the service variable
   `RAILWAY_RUN_UID=0`: the container then starts as root only for
   `scripts/docker_entrypoint.sh`, which chowns just the spool/backup
   dirs and drops to `appuser` before starting the server — the server
   itself never runs as root. Do **not** work around this by running
   the whole service as root without the entrypoint.
3. Set every production variable from `.env.example` in Variables
   (the container runs `check_deployment.py` and refuses to serve
   until they pass). Generate the public domain first so
   `PUBLIC_BASE_URL`/`CORS_ORIGINS` can name it exactly.
4. First deploy only: enrol super-admin MFA promptly —
   `ENFORCE_SUPER_ADMIN_MFA=true` blocks dashboard access until done.

## Self-hosted Docker / VM (Compose)

Use `docker/docker-compose.production.yml` (app + PostgreSQL + Redis).
The spool rule is the same as Railway: `WS_DB_SPOOL_DIR=/data/spool`
**plus** a persistent volume mounted at `/data` **plus** the entrypoint
ownership bootstrap (the Compose file sets `user: "0:0"` so
`scripts/docker_entrypoint.sh` chowns only `/data/spool` and
`/data/backups`, then drops to `appuser`). Setting the env var without
the volume is the known failure mode: `/data` is unwritable by
`appuser`, the spool falls back to ephemeral temp storage, and
`/readyz` reports `spool: degraded` forever. After `up -d`, verify
`checks.spool` is `"healthy"` in `/readyz` before calling it deployed.

## Deploy / rollback

- Image: `docker build -t sentineltrace:<git-sha> -f docker/Dockerfile .`
  Tag by commit SHA, never deploy a floating `latest` you cannot name.
  The container runs as non-root, honours the platform `PORT`, and
  health-checks `/healthz`; point platform readiness at `/readyz`
  (503 when the DB is down, 200-degraded when Redis falls back).
- Migrations: `alembic upgrade head` as a release step before starting
  the new version. Startup also runs additive, lock-guarded
  `create_all` + column/index backfill and stamps the Alembic revision —
  idempotent, but it is not a substitute for reviewing migrations.
  Head is `0009_shadow_gate_decisions` (shadow-gate audit table; see
  `docs/SHADOW_GATE.md`). Before deploying it, set the dedicated
  `SHADOW_GATE_TOKEN_SECRET` env var (>=32 bytes, generated per
  environment, e.g. `python -c "import secrets;
  print(secrets.token_urlsafe(48))"`; no fallback to other secrets —
  unset means shadow decisions are recorded but no token is issued).
  Downgrading past `0009` drops `shadow_gate_decisions` audit rows.
- Rollback: redeploy the previous image tag. If the release ran a
  migration, check its downgrade first (`alembic downgrade <rev>` can be
  destructive — the backup from step 5 is the real rollback). Model
  rollback: restore the previous `models/behavioral_v1.2.joblib` +
  `thresholds_dev.json`; backup manifests record both SHA-256 digests so
  a mismatched model is detectable.
- Graceful shutdown: uvicorn gets SIGTERM with a 25 s graceful window;
  lifespan stops webhook/observability loops and marks the worker stopped.

## Backup

```bash
python scripts/db_ops.py backup --output backups/sentinel-$(date -u +%Y%m%dT%H%M%SZ).db
python scripts/db_ops.py verify --backup backups/<file>.db
python scripts/db_ops.py prune --dir backups --keep 14
```

- SQLite: WAL-safe online snapshot; manifest (`.manifest.json`) carries
  SHA-256, schema revision, per-table row counts taken from the snapshot
  itself, and model/threshold digests. Verify rejects unknown formats,
  schema/model/threshold digest mismatches, and empty databases.
  PostgreSQL: inventory and `pg_dump --format=custom` share one exported
  repeatable-read snapshot (requires `pg_dump`/`pg_restore` on PATH;
  credentials are passed via `PG*` environment, never argv). PG verify is
  checksum + manifest + `pg_restore --list` TOC; data pages are validated
  by the count/schema check during restore. The manifest is
  unauthenticated: it detects accidental corruption and inconsistent
  tampering, not an attacker who can rewrite both backup and manifest —
  protect/encrypt backups and store copies off-host.
- Schedule: at least daily, plus pre-deploy (see "Backup schedule"
  below). Copy backups **off the host**
  (object storage with versioning); a backup on the same volume as the DB
  is not disaster recovery. Encrypt at rest — backups contain session
  telemetry and user/MFA data.
- **Not backed up** by `db_ops.py`: Redis state (rate limits, replay
  nonces — rebuildable), the WebSocket DB-outage spool directory
  (`WS_DB_SPOOL_DIR`, transient), and environment secrets (store those in
  the platform secret manager / password manager, separately).
- Retention: `prune --keep N [--dry-run]` deletes only fully validated
  backup/manifest pairs beyond the N newest by manifest creation time,
  after verifying the newest survivor. A single `--keep N` cannot express
  tiered retention; implement 14 daily + 8 weekly in the off-host store.

## Backup schedule

`scripts/backup_schedule.py` is the scheduler entry point: it takes an
exclusive lock, creates a UTC-timestamped backup, verifies it, and only
then prunes beyond `BACKUP_KEEP` (default 14). Any failure exits
non-zero and prunes nothing. It refuses to run without `BACKUP_DIR`.

Railway: add a second service from the same repo/image with a cron
schedule (e.g. daily `0 2 * * *` UTC) and start command
`python scripts/backup_schedule.py`, sharing the `/data` volume and
`DATABASE_URL`/`BACKUP_DIR=/data/backups` variables. The image ships
`postgresql-client` so `pg_dump`/`pg_restore` work in-container.

systemd timer / cron equivalent:

```cron
0 2 * * *  cd /srv/sentineltrace && BACKUP_DIR=/data/backups BACKUP_KEEP=14 python scripts/backup_schedule.py >> /var/log/sentineltrace-backup.log 2>&1
```

Alert on a non-zero exit (the scheduler's failure notification or the
operational alert webhook). Same-volume backups only survive process
failure, not volume/host loss — sync `BACKUP_DIR` off-host with
versioning + encryption, and test restores from the off-host copy.

## Restore drill (do this quarterly, on a throwaway target)

```bash
python scripts/db_ops.py verify --backup backups/<file>.db
DATABASE_URL=sqlite:////tmp/restore-drill.db \
  python scripts/db_ops.py restore --backup backups/<file>.db --yes
```

Restore verifies checksum + integrity first, snapshots the current target
to `<db>.pre_restore.bak`, restores, and checks restored row counts match
the manifest. For PostgreSQL it takes a safety `pg_dump` beside the backup
(that directory must be writable; target database must already exist),
then runs `pg_restore --clean --if-exists --single-transaction
--exit-on-error`, checks counts/schema, and rolls back from the safety
snapshot on failure or mismatch. Cross-format restores are refused.
Client/server major mismatch: a `pg_restore` >= 17 restoring into a
PostgreSQL <= 16 server fails on `SET transaction_timeout = 0;` (a PG17+
setting); that single-transaction failure applies nothing, and restore
then retries by streaming `pg_restore --file=-` SQL through a filter that
drops only that first line into `psql --single-transaction
ON_ERROR_STOP=1` (so `psql` must be on PATH for that fallback). Matching
client/server majors remains the preferred setup.
Never restore over a running
app's database; stop writers first. After a real restore: run
`alembic upgrade head`, start the app, check `/readyz`, and confirm the
model digest matches the manifest.

## RPO / RTO (honest)

- RPO = backup interval. Daily backups ⇒ up to 24 h of sessions/feedback
  lost. There is no WAL archiving / PITR configured; do not claim one.
- RTO = time to provision, restore, migrate and verify — unmeasured
  against production; the local drill in the Phase 9 report measures only
  a small SQLite restore. Measure it during the quarterly drill.

## Incident checklist

1. `/readyz` + `/metrics`; check DB, Redis, worker heartbeat, webhook queue.
2. Bad deploy → roll back image tag (above). Bad model → restore previous
   artifact pair. DB corruption → stop writers, restore latest verified
   backup, replay is not possible beyond it (RPO).
3. Suspected secret leak → rotate `ADMIN_API_KEY`, `ADMIN_SESSION_SECRET`
   (invalidates sessions), admin password, and site API keys; check audit log.
4. Single points of failure today: one DB, one Redis (optional), one
   host/volume for SQLite + spool, in-process retrain lock (Phase 3 note).

## Verification status

The Docker image has not been build-verified in the development
environment (Docker absent); build and smoke-test it in CI/staging before
production use. PostgreSQL backup/restore paths are fake-binary tested
locally and need live-PostgreSQL confirmation in CI/staging.

## Off-host backup sync (operator setup, required before production)

Same-volume backups do not survive volume/host loss. The operator must
provision versioned, encrypted object storage (any S3-compatible bucket)
outside the hosting platform and sync `BACKUP_DIR` after each scheduled
backup, e.g. `rclone copy "$BACKUP_DIR" remote:sentineltrace-backups
--immutable` or `aws s3 sync "$BACKUP_DIR" s3://<bucket>/backups
--sse aws:kms`. Enable bucket versioning + a lifecycle rule implementing
14 daily + 8 weekly retention, restrict the sync credential to
put/list on that prefix only, and alert on sync failure. Quarterly:
download the newest off-host pair to a throwaway host, run
`python scripts/db_ops.py verify --backup <file>`, restore into a
throwaway database, and record date/result. No off-host store is
configured by this repository; until the operator completes this,
disaster recovery is **not** verified.

## Automated deployment drill (CI / staging)

`scripts/verify_deployment_drill.py` runs Alembic upgrade -> downgrade
base -> upgrade, a real PostgreSQL backup + verify + restore into a
second database with a row-count check, and a Redis ping. It refuses
database names without `test`/`drill`. CI runs it against PostgreSQL 16
+ Redis 7 services (`test_live_pg_redis_deployment_drill`); run it
manually against staging throwaway databases before production cutover:

```bash
DRILL_DATABASE_URL=postgresql://.../sentineltrace_drill \
DRILL_RESTORE_URL=postgresql://.../sentineltrace_drill_restore \
REDIS_URL=redis://... python scripts/verify_deployment_drill.py
```

### Public sign-up launch gate

Before enabling public registration in production, run Alembic migration
`0008_user_status_length`, configure email delivery with a public-domain
`SMTP_FROM_EMAIL` (verified sender) — set `BREVO_API_KEY` for Brevo
HTTPS API delivery, which is required on Railway Free/Trial/Hobby
because outbound SMTP ports are blocked there and SMTP connects time
out; plain SMTP (`SMTP_HOST` etc.) only works where outbound SMTP is
allowed — and configure Cloudflare Turnstile
(`SIGNUP_CAPTCHA_PROVIDER=turnstile`, site key, and secret key). Production
startup validation fails if public sign-up is enabled without email
verification, DNS ownership proof, email delivery, or Turnstile. Set
`PUBLIC_SIGNUP_ENABLED=false` to deploy without public registration.
Existing wildcard-only customer sites are tightened/deactivated on startup;
replace `*` or `chrome-extension://*` with explicit origins. New site keys use
`st_live_`; existing `ws_live_` keys remain valid until rotated.
