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
   numerics. It never prints secret values.
2. Required production env: strong `ADMIN_PASSWORD_HASH` (or strong
   `ADMIN_PASSWORD`) **and** `ADMIN_API_KEY` (≥32 chars, non-repeated),
   `ADMIN_SESSION_SECRET` (≥32 chars, explicit — do not rely on
   derivation), `COOKIE_SECURE=true` (only `true`/`1` count),
   `ENFORCE_SUPER_ADMIN_MFA=true` (enrol super-admin MFA before enabling),
   `PUBLIC_BASE_URL=https://…` (public host, no path), explicit public-HTTPS
   `CORS_ORIGINS` and `DEFAULT_SITE_ALLOWED_ORIGINS`, and
   `EXTENSION_ALLOWED_ORIGINS=chrome-extension://<32-char-id>` (never a
   wildcard or placeholder). See `.env.example` for the full inventory.
3. **PR #7 breaking changes** (when it merges): anonymous ingest is 401
   unless `ALLOW_ANONYMOUS_INGEST=true`; the extension site is inactive
   until `EXTENSION_ALLOWED_ORIGINS` names the real ID; account links
   require `PUBLIC_BASE_URL`; a model digest mismatch refuses to load.
   Set these *before* deploying that merge.
4. Database: prefer PostgreSQL (`DATABASE_URL=postgresql://…`) plus
   `REDIS_URL` for multi-worker rate limits/replay state. SQLite is only
   acceptable on a persistent volume with scheduled backups; without
   Redis, run exactly one worker.
5. Take a backup (below) before every deploy and every migration.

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
  Head on `main` is `0006_observability_alerts`.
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
- Schedule: at least daily, plus pre-deploy. Copy backups **off the host**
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
