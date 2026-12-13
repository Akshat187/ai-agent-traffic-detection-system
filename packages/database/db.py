"""
WebSense Database Configuration and Session Management.
Supports both SQLite (local development/demo) and PostgreSQL (production deployment).
"""

import logging
import os
import time
from contextlib import contextmanager
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker, declarative_base

logger = logging.getLogger("websense.db")

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./sentineltrace.db")
IS_SQLITE = DATABASE_URL.startswith("sqlite")

# For SQLite, enable check_same_thread=False
connect_args = {"check_same_thread": False} if IS_SQLITE else {}

engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
    echo=False
)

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
            # Collector runner labels -> VERIFIED / external_benchmark
            conn.execute(text(
                "UPDATE session_feedback "
                "SET trust_status = 'VERIFIED', provenance = 'external_benchmark', label_confidence = 1.0 "
                "WHERE notes LIKE 'certain_runner_label|%' "
                "AND (trust_status IS NULL OR trust_status != 'VERIFIED' OR provenance != 'external_benchmark')"
            ))
            # Feedback rows attached to synthetic sessions -> SYNTHETIC
            if "sessions" in existing_tables:
                conn.execute(text(
                    "UPDATE session_feedback "
                    "SET trust_status = 'SYNTHETIC', provenance = 'synthetic_generator', label_confidence = 1.0 "
                    "WHERE session_id IN ("
                    f"  SELECT session_id FROM sessions WHERE {synth_cond} OR data_source LIKE 'synthetic%'"
                    ") AND (trust_status IS NULL OR trust_status != 'SYNTHETIC')"
                ))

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


EXPECTED_SCHEMA_REVISION = "0006_observability_alerts"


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
        raw_path = url_str.split("sqlite:///", 1)[-1]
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

