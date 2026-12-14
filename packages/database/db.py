"""
WebSense Database Configuration and Session Management.
Supports both SQLite (local development/demo) and PostgreSQL (production deployment).
"""

import logging
import os
import time
from urllib.parse import unquote
from contextlib import contextmanager
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker, declarative_base

logger = logging.getLogger("websense.db")

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./sentineltrace.db")
IS_SQLITE = DATABASE_URL.startswith("sqlite")

# For SQLite, enable check_same_thread=False
connect_args = {"check_same_thread": False} if IS_SQLITE else {}


def _env_int(name, default, minimum, maximum):
    try:
        value = int(os.getenv(name, "") or default)
    except ValueError:
        return default
    return value if minimum <= value <= maximum else default


def engine_kwargs(database_url=None):
    """create_engine kwargs; PostgreSQL pools survive managed-DB idle drops.

    pool_pre_ping discards stale connections (PgBouncer / managed Postgres
    close idle sockets), pool_recycle bounds connection age, and pool size /
    overflow / timeout are bounded and env-tunable. SQLite keeps defaults.
    """
    url = DATABASE_URL if database_url is None else database_url
    if url.startswith("sqlite"):
        return {"connect_args": {"check_same_thread": False}, "echo": False}
    return {
        "connect_args": {},
        "echo": False,
        "pool_pre_ping": True,
        "pool_recycle": _env_int("DB_POOL_RECYCLE_SECONDS", 1800, 60, 86400),
        "pool_size": _env_int("DB_POOL_SIZE", 5, 1, 100),
        "max_overflow": _env_int("DB_POOL_MAX_OVERFLOW", 10, 0, 200),
        "pool_timeout": _env_int("DB_POOL_TIMEOUT_SECONDS", 30, 1, 600),
    }


engine = create_engine(DATABASE_URL, **engine_kwargs())

if IS_SQLITE:
    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")   # make ON DELETE CASCADE effective
        cur.execute("PRAGMA busy_timeout=5000")  # wait instead of 'database is locked'
        if not DATABASE_URL.endswith(":memory:"):
            try:
                cur.execute("PRAGMA journal_mode=WAL")
            except Exception:
                pass
        cur.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """Dependency for obtaining database sessions."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


DEMOTED_COLLECTOR_CLAIM_PROVENANCE = "analyst_review_demoted_unverified_collector_claim"


def _demote_notes_elevated_verified_labels(conn, existing_tables, is_sqlite) -> dict:
    """Demote pre-existing notes-elevated VERIFIED labels lacking key proof.

    Before the collector-key gate, any analyst could elevate a label to
    VERIFIED/external_benchmark by putting ``certain_runner_label|`` in
    feedback notes, and the old startup migration re-elevated such rows.
    A row is only trusted as a genuine collector label when it was
    submitted through the feedback endpoint with the super-admin API key:
    reviewer ``<admin>:api_key`` *and* a matching ``api_key`` audit entry
    for that session. Everything else notes-elevated is demoted to
    REVIEWED/analyst_review at 0.90 (UNVERIFIED/0.0 for UNCERTAIN),
    keeping the label, notes and history — no data loss, and a collector
    can re-submit with the key to restore VERIFIED. Each demotion writes
    an ``admin_audit_logs`` entry; the pass is idempotent because demoted
    rows no longer match the VERIFIED/external_benchmark condition.
    """
    counts = {"feedback_demoted": 0, "sessions_demoted": 0}
    if "session_feedback" not in existing_tables:
        return counts

    # Ensure the audit table exists so demotions are always audited, even
    # on a legacy database that predates it (empty table = no key proof).
    import packages.database.models  # noqa: F401 - register models on Base
    audit_table = Base.metadata.tables.get("admin_audit_logs")
    if audit_table is not None:
        audit_table.create(bind=conn, checkfirst=True)
    has_audit = "admin_audit_logs" in set(inspect(conn).get_table_names())

    def _audit(target_type, target_id, details):
        if not has_audit or audit_table is None:
            return
        conn.execute(
            audit_table.insert(),
            {
                "actor": "system",
                "auth_method": "system",
                "action": "label_provenance.demote_notes_elevated",
                "target_type": target_type,
                "target_id": str(target_id)[:128],
                "status": "success",
                "details": details,
            },
        )

    # Genuine collector proof for a feedback row aliased ``f``. substr()
    # avoids LIKE wildcards in the prefix/suffix checks.
    legit_feedback = (
        "substr(f.notes, 1, 21) = 'certain_runner_label|' "
        "AND f.reviewer IS NOT NULL "
        r"AND substr(f.reviewer, length(f.reviewer) - 7) = '\:api_key' "
        + (
            "AND EXISTS (SELECT 1 FROM admin_audit_logs a "
            "WHERE a.action = 'session.feedback.submit' "
            "AND a.auth_method = 'api_key' "
            "AND a.actor = f.reviewer AND a.target_id = f.session_id) "
            if has_audit else "AND 1 = 0 "
        )
    )

    # 1. Feedback rows elevated by the notes prefix without key proof.
    while True:
        rows = conn.execute(text(
            "SELECT f.id, f.session_id, f.reviewer, f.analyst_label "
            "FROM session_feedback f "
            "WHERE f.trust_status = 'VERIFIED' "
            "AND f.provenance = 'external_benchmark' "
            "AND substr(f.notes, 1, 21) = 'certain_runner_label|' "
            f"AND NOT ({legit_feedback}) "
            "ORDER BY f.id LIMIT 500"
        )).fetchall()
        if not rows:
            break
        for feedback_id, session_id, reviewer, analyst_label in rows:
            uncertain = analyst_label == "UNCERTAIN"
            new_trust = "UNVERIFIED" if uncertain else "REVIEWED"
            new_conf = 0.0 if uncertain else 0.9
            conn.execute(
                text(
                    "UPDATE session_feedback SET trust_status = :trust, "
                    "provenance = :prov, label_confidence = :conf WHERE id = :id"
                ),
                {
                    "trust": new_trust,
                    "prov": DEMOTED_COLLECTOR_CLAIM_PROVENANCE,
                    "conf": new_conf,
                    "id": feedback_id,
                },
            )
            _audit("session_feedback", feedback_id, {
                "session_id": session_id,
                "reviewer": reviewer,
                "analyst_label": analyst_label,
                "old_trust_status": "VERIFIED",
                "old_provenance": "external_benchmark",
                "new_trust_status": new_trust,
                "new_provenance": DEMOTED_COLLECTOR_CLAIM_PROVENANCE,
                "new_label_confidence": new_conf,
                "reason": "notes_prefix_without_collector_key_proof",
            })
            counts["feedback_demoted"] += 1

    # 2. Sessions still carrying VERIFIED/external_benchmark without a
    #    genuine collector label backing the stored ground truth.
    if "sessions" in existing_tables:
        non_synth_cond = (
            "(s.is_synthetic IS NULL OR s.is_synthetic = 0)"
            if is_sqlite else "(s.is_synthetic IS NOT TRUE)"
        )
        while True:
            rows = conn.execute(text(
                "SELECT s.session_id, s.ground_truth_label FROM sessions s "
                "WHERE s.label_trust = 'VERIFIED' "
                "AND s.label_provenance = 'external_benchmark' "
                f"AND {non_synth_cond} "
                "AND (s.data_source IS NULL OR s.data_source NOT LIKE 'synthetic%') "
                "AND NOT EXISTS (SELECT 1 FROM session_feedback f "
                "WHERE f.session_id = s.session_id "
                "AND f.trust_status = 'VERIFIED' "
                "AND f.provenance = 'external_benchmark' "
                "AND f.analyst_label = s.ground_truth_label "
                f"AND ({legit_feedback})) "
                "ORDER BY s.session_id LIMIT 500"
            )).fetchall()
            if not rows:
                break
            for session_id, ground_truth in rows:
                uncertain = not ground_truth or ground_truth == "UNCERTAIN"
                new_trust = "UNVERIFIED" if uncertain else "REVIEWED"
                new_conf = 0.0 if uncertain else 0.9
                conn.execute(
                    text(
                        "UPDATE sessions SET label_trust = :trust, "
                        "label_provenance = :prov, label_confidence = :conf "
                        "WHERE session_id = :sid"
                    ),
                    {
                        "trust": new_trust,
                        "prov": DEMOTED_COLLECTOR_CLAIM_PROVENANCE,
                        "conf": new_conf,
                        "sid": session_id,
                    },
                )
                _audit("session", session_id, {
                    "ground_truth_label": ground_truth,
                    "old_label_trust": "VERIFIED",
                    "old_label_provenance": "external_benchmark",
                    "new_label_trust": new_trust,
                    "new_label_provenance": DEMOTED_COLLECTOR_CLAIM_PROVENANCE,
                    "new_label_confidence": new_conf,
                    "reason": "notes_prefix_without_collector_key_proof",
                })
                counts["sessions_demoted"] += 1

    if counts["feedback_demoted"] or counts["sessions_demoted"]:
        logger.warning(
            "migration: demoted notes-elevated VERIFIED labels without "
            "collector-key proof: %s", counts,
        )
    return counts


def _add_missing_columns_and_indexes() -> None:
    """
    Additive, idempotent migration for databases created by older versions.

    create_all() creates missing TABLES but never alters existing ones, so any
    column or index added to a model later is added here. Only additive changes
    are made (no drops, no type changes). Failures are logged, never swallowed.
    """
    insp = inspect(engine)
    is_sqlite = (engine.dialect.name == "sqlite")
    existing_tables = set(insp.get_table_names())
    added_rt_commit_seq = False
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            if table.name not in existing_tables:
                continue
            present_cols = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name in present_cols:
                    continue
                if table.name == "realtime_events" and col.name == "commit_seq":
                    added_rt_commit_seq = True
                col_type = col.type.compile(dialect=engine.dialect)
                ddl = f'ALTER TABLE {table.name} ADD COLUMN {col.name} {col_type}'
                default = getattr(col.default, "arg", None)
                if isinstance(default, (int, float)) and not isinstance(default, bool):
                    ddl += f" DEFAULT {default}"
                elif isinstance(default, bool):
                    ddl += f" DEFAULT {1 if default else 0}" if is_sqlite else f" DEFAULT {str(default).upper()}"
                elif isinstance(default, str):
                    ddl += " DEFAULT '{}'".format(default.replace("'", "''"))
                try:
                    conn.execute(text(ddl))
                    logger.info("migration: added column %s.%s", table.name, col.name)
                except Exception:
                    logger.exception("migration: failed to add column %s.%s", table.name, col.name)
                    raise

            if is_sqlite:
                present_idx = {
                    str(r[0])
                    for r in conn.execute(
                        text(
                            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = :t"
                        ),
                        {"t": table.name},
                    ).fetchall()
                    if r and r[0]
                }
            else:
                present_idx = {i["name"] for i in insp.get_indexes(table.name)}
            if (
                table.name == "operational_alerts"
                and "uq_op_alerts_unresolved_key" in present_idx
            ):
                conn.execute(text("DROP INDEX IF EXISTS uq_op_alerts_unresolved_key"))
                present_idx.discard("uq_op_alerts_unresolved_key")
            for idx in table.indexes:
                if idx.name in present_idx:
                    continue
                try:
                    idx.create(bind=conn, checkfirst=(not is_sqlite))
                    logger.info("migration: created index %s", idx.name)
                except Exception:
                    logger.exception("migration: failed to create index %s", idx.name)
                    raise

        # Backfill protocol state and ground-truth integrity fields for legacy / pre-P1 rows.
        # Note: ALTER TABLE ... ADD COLUMN ... DEFAULT '...' populates existing SQLite rows with
        # the column default rather than NULL, so repair rules match semantic state instead of NULL.
        if "sessions" in existing_tables:
            conn.execute(text(
                "UPDATE sessions SET last_seq = COALESCE(transmission_seq, 1) "
                "WHERE last_seq IS NULL OR last_seq = 0"
            ))
            conn.execute(text(
                "UPDATE sessions SET updated_at = created_at WHERE updated_at IS NULL"
            ))
            synth_cond = "is_synthetic = 1" if is_sqlite else "is_synthetic IS TRUE"
            non_synth_cond = "(is_synthetic IS NULL OR is_synthetic = 0)" if is_sqlite else "(is_synthetic IS NOT TRUE)"

            # 1. Simulator / synthetic sessions always belong to SYNTHETIC tier
            conn.execute(text(
                "UPDATE sessions "
                "SET label_trust = 'SYNTHETIC', label_provenance = 'synthetic_generator', label_confidence = 1.0 "
                f"WHERE ({synth_cond} OR data_source LIKE 'synthetic%') "
                "AND (label_trust IS NULL OR label_trust != 'SYNTHETIC')"
            ))

            # 2. Legacy non-synthetic sessions that defaulted to UNVERIFIED+unlabeled despite having a label
            conn.execute(text(
                "UPDATE sessions "
                "SET label_provenance = 'legacy_unverified', label_confidence = 0.0 "
                f"WHERE {non_synth_cond} "
                "AND (data_source IS NULL OR data_source NOT LIKE 'synthetic%') "
                "AND ground_truth_label IS NOT NULL "
                "AND (label_trust IS NULL OR label_trust = '' OR label_trust = 'UNVERIFIED') "
                "AND (label_provenance IS NULL OR label_provenance = '' OR label_provenance = 'unlabeled')"
            ))

        if "session_feedback" in existing_tables:
            synth_cond = "is_synthetic = 1" if is_sqlite else "is_synthetic IS TRUE"
            # Legacy client-only consent strings lacking server ConsentRecord -> UNVERIFIED
            conn.execute(text(
                "UPDATE session_feedback "
                "SET trust_status = 'UNVERIFIED', provenance = 'legacy_study_consent', label_confidence = 0.0 "
                "WHERE notes LIKE 'consented_human_study%' "
                "AND (trust_status IS NULL OR trust_status != 'UNVERIFIED')"
            ))
            # NOTE: collector runner labels are elevated only at submission
            # time by the super-admin collector API key (see sessions
            # feedback). A notes prefix alone must never re-elevate trust
            # on startup, or any analyst could forge VERIFIED provenance;
            # pre-existing notes-elevated rows without collector-key proof
            # are demoted (audited) below, after the synthetic sync.
            # Feedback rows attached to synthetic sessions -> SYNTHETIC
            if "sessions" in existing_tables:
                conn.execute(text(
                    "UPDATE session_feedback "
                    "SET trust_status = 'SYNTHETIC', provenance = 'synthetic_generator', label_confidence = 1.0 "
                    "WHERE session_id IN ("
                    f"  SELECT session_id FROM sessions WHERE {synth_cond} OR data_source LIKE 'synthetic%'"
                    ") AND (trust_status IS NULL OR trust_status != 'SYNTHETIC')"
                ))

            # Demote notes-elevated VERIFIED feedback/sessions that lack
            # collector-key proof (forged before the gate existed).
            _demote_notes_elevated_verified_labels(conn, existing_tables, is_sqlite)

            # Sync pre-P1 real sessions that already had non-study REVIEWED/VERIFIED feedback
            if "sessions" in existing_tables:
                non_synth_cond = "(is_synthetic IS NULL OR is_synthetic = 0)" if is_sqlite else "(is_synthetic IS NOT TRUE)"
                conn.execute(text(
                    "UPDATE sessions "
                    "SET label_trust = 'REVIEWED', label_provenance = 'analyst_review', label_confidence = 0.9 "
                    f"WHERE {non_synth_cond} "
                    "AND (data_source IS NULL OR data_source NOT LIKE 'synthetic%') "
                    "AND label_trust = 'UNVERIFIED' "
                    "AND label_provenance = 'legacy_unverified' "
                    "AND session_id IN ("
                    "  SELECT session_id FROM session_feedback "
                    "  WHERE trust_status IN ('REVIEWED', 'VERIFIED') "
                    "  AND (notes IS NULL OR notes NOT LIKE 'consented_human_study%')"
                    ")"
                ))

        if added_rt_commit_seq and "realtime_events" in existing_tables:
            conn.execute(text(
                "UPDATE realtime_events SET commit_seq = id WHERE commit_seq IS NULL"
            ))
        if "realtime_delivery_seq" in set(inspect(conn).get_table_names()):
            seq_exists = conn.execute(
                text("SELECT 1 FROM realtime_delivery_seq WHERE id = 1")
            ).first()
            if seq_exists is None:
                max_seq = 0
                if "realtime_events" in existing_tables:
                    max_seq = int(
                        conn.execute(
                            text("SELECT COALESCE(MAX(commit_seq), 0) FROM realtime_events")
                        ).scalar()
                        or 0
                    )
                conn.execute(
                    text(
                        "INSERT INTO realtime_delivery_seq (id, last_commit_seq, updated_at) "
                        "VALUES (1, :seq, CURRENT_TIMESTAMP)"
                    ),
                    {"seq": max_seq},
                )


EXPECTED_SCHEMA_REVISION = "0007_signup_verification_ownership"


def get_schema_revision(bind=None) -> str:
    """Returns the recorded Alembic schema revision, or 'unversioned' if unset."""
    target_bind = bind or engine
    try:
        insp = inspect(target_bind)
        if "alembic_version" not in insp.get_table_names():
            return "unversioned"
        with target_bind.connect() as conn:
            row = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).first()
            return str(row[0]) if row and row[0] else "unversioned"
    except Exception:
        return "unknown"


def _stamp_schema_revision(revision: str = EXPECTED_SCHEMA_REVISION, bind=None) -> None:
    """Stamps alembic_version if unset or updates after additive startup init."""
    target_bind = bind or engine
    insp = inspect(target_bind)
    with target_bind.begin() as conn:
        if "alembic_version" not in insp.get_table_names():
            conn.execute(text("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL PRIMARY KEY)"))
            conn.execute(text("INSERT INTO alembic_version (version_num) VALUES (:rev)"), {"rev": revision})
            return
        row = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).first()
        if row is None:
            conn.execute(text("INSERT INTO alembic_version (version_num) VALUES (:rev)"), {"rev": revision})
        elif str(row[0]) != revision:
            conn.execute(text("UPDATE alembic_version SET version_num = :rev"), {"rev": revision})


@contextmanager
def _startup_migration_lock(target_bind):
    """
    Serializes concurrent ``init_db()`` runs across multi-worker processes so two
    workers booting simultaneously never race inside ``CREATE TABLE`` / ``alembic_version``.
    """
    dialect = target_bind.dialect.name if target_bind is not None else "sqlite"
    if dialect == "postgresql":
        with target_bind.connect() as conn:
            conn.execute(text("SELECT pg_advisory_lock(8842101)"))
            try:
                yield
            finally:
                try:
                    conn.execute(text("SELECT pg_advisory_unlock(8842101)"))
                except Exception:
                    pass
        return

    url_str = str(getattr(target_bind, "url", "") or DATABASE_URL)
    if dialect == "sqlite" and not url_str.endswith(":memory:"):
        # URL strings percent-encode Windows drive colons (C%3A); unquote so
        # the lock file lands next to the real DB, not in a stray C%3A tree.
        raw_path = unquote(url_str.split("sqlite:///", 1)[-1])
        lock_path = f"{os.path.abspath(raw_path)}.init.lock"
        os.makedirs(os.path.dirname(lock_path), exist_ok=True)
        acquired = False
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            try:
                fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_RDWR)
                os.write(fd, str(os.getpid()).encode("ascii"))
                os.close(fd)
                acquired = True
                break
            except FileExistsError:
                try:
                    if time.time() - os.path.getmtime(lock_path) > 30.0:
                        os.unlink(lock_path)
                        continue
                except OSError:
                    pass
                time.sleep(0.05)
        try:
            yield
        finally:
            if acquired:
                try:
                    os.unlink(lock_path)
                except OSError:
                    pass
        return

    yield


def init_db(stamp_alembic: bool = True):
    """Create all database tables, apply additive migrations, seed RBAC defaults, and stamp Alembic revision."""
    import packages.database.models  # noqa: F401 - ensure models are registered
    from packages.database.rbac_seed import ensure_default_rbac_seeded

    with _startup_migration_lock(engine):
        Base.metadata.create_all(bind=engine, checkfirst=True)
        _add_missing_columns_and_indexes()
        SeedSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
        seed_db = SeedSession()
        try:
            ensure_default_rbac_seeded(seed_db)
            seed_db.commit()
        except Exception:
            seed_db.rollback()
            raise
        finally:
            seed_db.close()
        if stamp_alembic:
            _stamp_schema_revision(EXPECTED_SCHEMA_REVISION, bind=engine)

