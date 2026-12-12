"""PR #5 regression tests: Alembic percent-URL handling and 0006 rollback.

Covers the live PostgreSQL CI failure where the schema URL contains
"%3D" (options=-csearch_path=...): the test escaped "%" for ConfigParser,
but alembic/env.py wrote the raw URL back and reintroduced the invalid
interpolation syntax. Also covers restoring a pre-existing
uq_op_alerts_unresolved_key index on downgrade.
"""

from __future__ import annotations

import io
import os
import shutil
import tempfile
import uuid
from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

PERCENT_PG_URL = (
    "postgresql+psycopg://user:pass@localhost:5432/sentineltrace"
    "?options=-csearch_path%3Dst_mig0006_test"
)


def _offline_upgrade_sql(cfg: AlembicConfig) -> str:
    buf = io.StringIO()
    cfg.output_buffer = buf
    alembic_command.upgrade(
        cfg, "0005_durable_ws_delivery:0006_observability_alerts", sql=True
    )
    return buf.getvalue()


def test_programmatic_percent_url_survives_alembic_env():
    """Escaped programmatic URL must not crash env.py ConfigParser storage."""
    cfg = AlembicConfig("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", PERCENT_PG_URL.replace("%", "%%"))
    sql = _offline_upgrade_sql(cfg)
    assert "CREATE TABLE operational_alerts" in sql
    # Read-back must be the actual URL, not the escaped storage form.
    assert cfg.get_main_option("sqlalchemy.url") == PERCENT_PG_URL


def test_env_percent_url_survives_alembic_env(monkeypatch):
    """Environment-provided URL with %3D must work without any escaping."""
    monkeypatch.setenv("DATABASE_URL", PERCENT_PG_URL)
    cfg = AlembicConfig("alembic.ini")
    sql = _offline_upgrade_sql(cfg)
    assert "CREATE TABLE operational_alerts" in sql
    assert cfg.get_main_option("sqlalchemy.url") == PERCENT_PG_URL


def test_offline_downgrade_warns_it_is_destructive():
    cfg = AlembicConfig("alembic.ini")
    cfg.set_main_option(
        "sqlalchemy.url",
        "postgresql+psycopg://user:pass@localhost:5432/sentineltrace",
    )
    buf = io.StringIO()
    cfg.output_buffer = buf
    alembic_command.downgrade(
        cfg, "0006_observability_alerts:0005_durable_ws_delivery", sql=True
    )
    sql = buf.getvalue()
    assert "WARNING: offline 0006 downgrade drops operational_alerts" in sql
    assert "DROP TABLE operational_alerts" in sql


def _alert_index_sql(engine) -> dict[str, str]:
    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT name, sql FROM sqlite_master "
                "WHERE type = 'index' AND tbl_name = 'operational_alerts'"
            )
        ).fetchall()
    return {str(r[0]): (r[1] or "") for r in rows if r and r[0]}


def test_migration_0006_restores_preexisting_unscoped_index_on_downgrade():
    """Pre-existing table/index/heartbeat columns survive the full cycle.

    Upgrade drops the old unscoped unique index for the scoped one;
    downgrade must restore the old index (resolving cross-site duplicates
    created under the scoped index, preserving rows), and re-upgrade must
    return to the scoped index without losing data.
    """
    tmp_dir = Path(tempfile.mkdtemp(prefix="st_pr5_alembic_"))
    db_path = tmp_dir / "migr_pr5.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    try:
        cfg = AlembicConfig("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", db_url)
        alembic_command.upgrade(cfg, "0005_durable_ws_delivery")

        eng = create_engine(db_url)
        with eng.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE operational_alerts ("
                    "id VARCHAR(64) NOT NULL PRIMARY KEY, "
                    "alert_key VARCHAR(160) NOT NULL, "
                    "severity VARCHAR(24) NOT NULL DEFAULT 'warning', "
                    "component VARCHAR(64) NOT NULL, "
                    "event_type VARCHAR(64) NOT NULL, "
                    "status VARCHAR(24) NOT NULL DEFAULT 'active', "
                    "site_id VARCHAR(64), "
                    "message VARCHAR(500) NOT NULL, "
                    "occurrence_count INTEGER NOT NULL DEFAULT 1, "
                    "first_seen_at DATETIME, "
                    "last_seen_at DATETIME)"
                )
            )
            conn.execute(
                text(
                    "CREATE UNIQUE INDEX uq_op_alerts_unresolved_key "
                    "ON operational_alerts (alert_key) "
                    "WHERE status IN ('active', 'acknowledged')"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX ix_operational_alerts_alert_key "
                    "ON operational_alerts (alert_key)"
                )
            )
            # Two pre-existing heartbeat columns with data.
            conn.execute(
                text(
                    "ALTER TABLE worker_heartbeats "
                    "ADD COLUMN worker_group VARCHAR(64) NOT NULL DEFAULT 'api'"
                )
            )
            conn.execute(
                text(
                    "ALTER TABLE worker_heartbeats "
                    "ADD COLUMN restart_count INTEGER NOT NULL DEFAULT 0"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO worker_heartbeats "
                    "(worker_id, pid, hostname, status, redis_status, "
                    "ws_connections, started_at, last_heartbeat_at, "
                    "worker_group, restart_count) VALUES "
                    "('wrk_pre', 4321, 'pre-host', 'healthy', 'healthy', 0, "
                    "'2026-12-10 00:00:00', '2026-12-10 00:00:00', "
                    "'custom-pool', 7)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO operational_alerts "
                    "(id, alert_key, component, event_type, status, site_id, "
                    "message, occurrence_count, first_seen_at, last_seen_at) "
                    "VALUES "
                    "('alt_a', 'webhook:failure', 'webhooks', 'delivery_fail', "
                    "'active', 'site_a', 'site a', 2, "
                    "'2026-12-10 00:00:00', '2026-12-10 00:01:00'), "
                    "('alt_old_resolved', 'webhook:failure', 'webhooks', "
                    "'delivery_fail', 'resolved', 'site_b', 'old', 1, "
                    "'2026-12-09 00:00:00', '2026-12-09 00:01:00'), "
                    "('alt_global', 'spool:capacity', 'spool', 'capacity', "
                    "'acknowledged', NULL, 'global', 4, "
                    "'2026-12-10 00:02:00', '2026-12-10 00:03:00')"
                )
            )
        eng.dispose()

        alembic_command.upgrade(cfg, "0006_observability_alerts")
        eng = create_engine(db_url)
        idx_up = _alert_index_sql(eng)
        assert "uq_op_alerts_unresolved_scope_key" in idx_up
        assert "uq_op_alerts_unresolved_key" not in idx_up
        # Scoped index allows the same unresolved key on another site.
        with eng.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO operational_alerts "
                    "(id, alert_key, component, event_type, status, site_id, "
                    "message, occurrence_count, first_seen_at, last_seen_at, "
                    "notification_status) VALUES "
                    "('alt_b', 'webhook:failure', 'webhooks', 'delivery_fail', "
                    "'active', 'site_b', 'site b newer', 1, "
                    "'2026-12-10 01:00:00', '2026-12-10 01:05:00', 'none')"
                )
            )
        eng.dispose()

        alembic_command.downgrade(cfg, "0005_durable_ws_delivery")
        eng = create_engine(db_url)
        insp_down = inspect(eng)
        assert "operational_alerts" in insp_down.get_table_names()
        assert "_alembic_0006_state" not in insp_down.get_table_names()
        idx_down = _alert_index_sql(eng)
        # The pre-existing unscoped index is restored, scoped one removed,
        # and the other pre-existing index is untouched.
        assert "uq_op_alerts_unresolved_key" in idx_down
        assert "UNIQUE" in idx_down["uq_op_alerts_unresolved_key"].upper()
        assert "status IN ('active', 'acknowledged')" in idx_down[
            "uq_op_alerts_unresolved_key"
        ]
        assert "uq_op_alerts_unresolved_scope_key" not in idx_down
        assert "ix_operational_alerts_alert_key" in idx_down

        cols_down = {c["name"] for c in insp_down.get_columns("operational_alerts")}
        assert "worker_id" not in cols_down
        assert "resolved_at" not in cols_down
        hb_down = {c["name"] for c in insp_down.get_columns("worker_heartbeats")}
        assert {"worker_group", "restart_count"}.issubset(hb_down)
        assert "last_processed_at" not in hb_down
        assert "processing_failures" not in hb_down

        with eng.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT id, status, occurrence_count, message "
                    "FROM operational_alerts ORDER BY id"
                )
            ).fetchall()
            assert len(rows) == 4, "downgrade must not delete alert rows"
            by_id = {r[0]: (r[1], r[2], r[3]) for r in rows}
            # Newest cross-site duplicate wins under the unscoped index;
            # the older one is resolved, not deleted.
            assert by_id["alt_b"] == ("active", 1, "site b newer")
            assert by_id["alt_a"] == ("resolved", 2, "site a")
            assert by_id["alt_global"] == ("acknowledged", 4, "global")
            assert by_id["alt_old_resolved"][0] == "resolved"
            hb = conn.execute(
                text(
                    "SELECT worker_group, restart_count FROM worker_heartbeats "
                    "WHERE worker_id = 'wrk_pre'"
                )
            ).fetchone()
            assert tuple(hb) == ("custom-pool", 7)

        # Restored index enforces one unresolved row per key again.
        with pytest.raises(IntegrityError):
            with eng.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO operational_alerts "
                        "(id, alert_key, component, event_type, status, site_id, "
                        "message, occurrence_count, first_seen_at, last_seen_at) "
                        "VALUES ('alt_dup', 'webhook:failure', 'webhooks', "
                        "'delivery_fail', 'active', 'site_c', 'dup', 1, "
                        "'2026-12-10 02:00:00', '2026-12-10 02:00:00')"
                    )
                )
        eng.dispose()

        alembic_command.upgrade(cfg, "0006_observability_alerts")
        eng = create_engine(db_url)
        idx_re = _alert_index_sql(eng)
        assert "uq_op_alerts_unresolved_scope_key" in idx_re
        assert "uq_op_alerts_unresolved_key" not in idx_re
        with eng.connect() as conn:
            assert (
                conn.execute(text("SELECT COUNT(*) FROM operational_alerts")).scalar()
                == 4
            )
            assert (
                conn.execute(
                    text(
                        "SELECT worker_group FROM worker_heartbeats "
                        "WHERE worker_id = 'wrk_pre'"
                    )
                ).scalar()
                == "custom-pool"
            )
        eng.dispose()
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_live_postgres_0006_restores_preexisting_unscoped_index():
    """Live PG: percent-escaped schema URL + old index restored on downgrade."""
    pg_url = os.getenv("TEST_POSTGRES_URL", "").strip()
    if not pg_url:
        pytest.skip("TEST_POSTGRES_URL not configured in this environment.")

    from sqlalchemy.engine.url import make_url

    schema_name = f"st_pr5fix_{uuid.uuid4().hex[:8]}"
    admin_eng = create_engine(pg_url)
    with admin_eng.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema_name}"'))
    base_url = make_url(pg_url)
    query_params = dict(base_url.query)
    query_params["options"] = f"-csearch_path={schema_name}"
    schema_url = base_url.set(query=query_params).render_as_string(
        hide_password=False
    )
    assert "%3D" in schema_url

    def _pg_indexes(engine) -> dict[str, dict]:
        return {
            i["name"]: i
            for i in inspect(engine).get_indexes("operational_alerts")
        }

    try:
        cfg = AlembicConfig("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", schema_url.replace("%", "%%"))
        alembic_command.upgrade(cfg, "0005_durable_ws_delivery")

        eng = create_engine(schema_url)
        with eng.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE operational_alerts ("
                    "id VARCHAR(64) NOT NULL PRIMARY KEY, "
                    "alert_key VARCHAR(160) NOT NULL, "
                    "severity VARCHAR(24) NOT NULL DEFAULT 'warning', "
                    "component VARCHAR(64) NOT NULL, "
                    "event_type VARCHAR(64) NOT NULL, "
                    "status VARCHAR(24) NOT NULL DEFAULT 'active', "
                    "site_id VARCHAR(64), "
                    "message VARCHAR(500) NOT NULL, "
                    "occurrence_count INTEGER NOT NULL DEFAULT 1, "
                    "first_seen_at TIMESTAMP WITHOUT TIME ZONE, "
                    "last_seen_at TIMESTAMP WITHOUT TIME ZONE)"
                )
            )
            conn.execute(
                text(
                    "CREATE UNIQUE INDEX uq_op_alerts_unresolved_key "
                    "ON operational_alerts (alert_key) "
                    "WHERE status IN ('active', 'acknowledged')"
                )
            )
            conn.execute(
                text(
                    "ALTER TABLE worker_heartbeats "
                    "ADD COLUMN worker_group VARCHAR(64) NOT NULL DEFAULT 'api'"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO worker_heartbeats "
                    "(worker_id, pid, hostname, status, redis_status, "
                    "ws_connections, started_at, last_heartbeat_at, worker_group) "
                    "VALUES ('wrk_pg_pre', 2222, 'pg-host', 'healthy', "
                    "'healthy', 0, '2026-12-10 00:00:00', "
                    "'2026-12-10 00:00:00', 'pg-pool')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO operational_alerts "
                    "(id, alert_key, component, event_type, status, site_id, "
                    "message, occurrence_count, first_seen_at, last_seen_at) "
                    "VALUES ('pg_a', 'webhook:pg', 'webhooks', 'delivery_fail', "
                    "'active', 'site_a', 'a', 1, '2026-12-10 00:00:00', "
                    "'2026-12-10 00:01:00')"
                )
            )
        eng.dispose()

        alembic_command.upgrade(cfg, "0006_observability_alerts")
        eng = create_engine(schema_url)
        idx_up = _pg_indexes(eng)
        assert "uq_op_alerts_unresolved_scope_key" in idx_up
        assert "uq_op_alerts_unresolved_key" not in idx_up
        with eng.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO operational_alerts "
                    "(id, alert_key, component, event_type, status, site_id, "
                    "message, occurrence_count, first_seen_at, last_seen_at, "
                    "notification_status) VALUES "
                    "('pg_b', 'webhook:pg', 'webhooks', 'delivery_fail', "
                    "'active', 'site_b', 'b newer', 1, "
                    "'2026-12-10 01:00:00', '2026-12-10 01:05:00', 'none')"
                )
            )
        eng.dispose()

        alembic_command.downgrade(cfg, "0005_durable_ws_delivery")
        eng = create_engine(schema_url)
        idx_down = _pg_indexes(eng)
        assert "uq_op_alerts_unresolved_key" in idx_down
        assert idx_down["uq_op_alerts_unresolved_key"]["unique"]
        assert "uq_op_alerts_unresolved_scope_key" not in idx_down
        with eng.connect() as conn:
            rows = conn.execute(
                text("SELECT id, status FROM operational_alerts ORDER BY id")
            ).fetchall()
            assert {r[0]: r[1] for r in rows} == {
                "pg_a": "resolved",
                "pg_b": "active",
            }
            assert (
                conn.execute(
                    text(
                        "SELECT worker_group FROM worker_heartbeats "
                        "WHERE worker_id = 'wrk_pg_pre'"
                    )
                ).scalar()
                == "pg-pool"
            )
        eng.dispose()

        alembic_command.upgrade(cfg, "0006_observability_alerts")
        eng = create_engine(schema_url)
        assert "uq_op_alerts_unresolved_scope_key" in _pg_indexes(eng)
        eng.dispose()
    finally:
        try:
            with admin_eng.begin() as conn:
                conn.execute(
                    text(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE')
                )
        finally:
            admin_eng.dispose()


# --- Merge blockers 3-4: downgrade wedge, no-state downgrade, partial failure ---


def _cfg_for(db_path: Path) -> AlembicConfig:
    cfg = AlembicConfig("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_path.as_posix()}")
    return cfg


def _version(engine) -> str | None:
    with engine.connect() as conn:
        return conn.execute(text("SELECT version_num FROM alembic_version")).scalar()


def _columns(engine, table: str) -> set[str]:
    return {c["name"] for c in inspect(engine).get_columns(table)}


def _seed_preexisting_alerts(engine, old_index_ddl: str) -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE operational_alerts ("
                "id VARCHAR(64) NOT NULL PRIMARY KEY, "
                "alert_key VARCHAR(160) NOT NULL, "
                "severity VARCHAR(24) NOT NULL DEFAULT 'warning', "
                "component VARCHAR(64) NOT NULL, "
                "event_type VARCHAR(64) NOT NULL, "
                "status VARCHAR(24) NOT NULL DEFAULT 'active', "
                "site_id VARCHAR(64), "
                "message VARCHAR(500) NOT NULL, "
                "occurrence_count INTEGER NOT NULL DEFAULT 1, "
                "first_seen_at DATETIME, "
                "last_seen_at DATETIME)"
            )
        )
        conn.execute(text(old_index_ddl))
        conn.execute(
            text(
                "INSERT INTO operational_alerts "
                "(id, alert_key, component, event_type, status, site_id, "
                "message, occurrence_count, first_seen_at, last_seen_at) VALUES "
                "('alt_a', 'webhook:failure', 'webhooks', 'delivery_fail', "
                "'active', 'site_a', 'site a', 2, "
                "'2026-12-10 00:00:00', '2026-12-10 00:01:00')"
            )
        )


def test_downgrade_nonpartial_old_index_with_resolved_history_fails_before_drops(
    tmp_path,
):
    """Wedge scenario: non-partial old unique index + resolved history.

    Resolving rows cannot satisfy a non-partial unique index (resolved rows
    are still indexed), so downgrade must refuse BEFORE dropping anything:
    scoped index, columns, rows and version stamp all intact, no batch
    temp table, and a retry after manual cleanup succeeds. Re-upgrade then
    recreates the scoped index.
    """
    db_path = tmp_path / "wedge.db"
    cfg = _cfg_for(db_path)
    alembic_command.upgrade(cfg, "0005_durable_ws_delivery")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    _seed_preexisting_alerts(
        eng,
        "CREATE UNIQUE INDEX uq_op_alerts_unresolved_key "
        "ON operational_alerts (alert_key)",
    )
    eng.dispose()

    alembic_command.upgrade(cfg, "0006_observability_alerts")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    with eng.begin() as conn:
        # Legal under the scoped partial index, illegal under the old one.
        conn.execute(
            text(
                "INSERT INTO operational_alerts "
                "(id, alert_key, component, event_type, status, site_id, "
                "message, occurrence_count, first_seen_at, last_seen_at, "
                "notification_status) VALUES "
                "('alt_hist', 'webhook:failure', 'webhooks', 'delivery_fail', "
                "'resolved', 'site_a', 'history', 1, "
                "'2026-12-09 00:00:00', '2026-12-09 00:01:00', 'none')"
            )
        )
    eng.dispose()

    with pytest.raises(RuntimeError, match="uq_op_alerts_unresolved_key"):
        alembic_command.downgrade(cfg, "0005_durable_ws_delivery")

    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    assert _version(eng) == "0006_observability_alerts"
    tables = inspect(eng).get_table_names()
    assert "_alembic_tmp_operational_alerts" not in tables
    assert "_alembic_0006_state" in tables
    idx = _alert_index_sql(eng)
    assert "uq_op_alerts_unresolved_scope_key" in idx, "scoped index must survive"
    assert "worker_id" in _columns(eng, "operational_alerts")
    assert "worker_group" in _columns(eng, "worker_heartbeats")
    with eng.connect() as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM operational_alerts")).scalar() == 2
    # Operator resolves the conflict manually; retry must now succeed.
    with eng.begin() as conn:
        conn.execute(text("DELETE FROM operational_alerts WHERE id = 'alt_hist'"))
    eng.dispose()

    alembic_command.downgrade(cfg, "0005_durable_ws_delivery")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    idx = _alert_index_sql(eng)
    assert "uq_op_alerts_unresolved_key" in idx
    assert "WHERE" not in idx["uq_op_alerts_unresolved_key"].upper()
    assert "uq_op_alerts_unresolved_scope_key" not in idx
    eng.dispose()

    alembic_command.upgrade(cfg, "0006_observability_alerts")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    idx = _alert_index_sql(eng)
    assert "uq_op_alerts_unresolved_scope_key" in idx
    assert "uq_op_alerts_unresolved_key" not in idx
    with eng.connect() as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM operational_alerts")).scalar() == 1
    eng.dispose()


def test_downgrade_restores_old_index_with_extra_columns_resolving_duplicates(
    tmp_path,
):
    """Old index on (alert_key, status): dedup must group by captured columns.

    Two active rows for one key on different sites duplicate under
    (alert_key, status) WHERE unresolved; downgrade resolves the older
    (preserving the row) instead of failing mid-restore.
    """
    db_path = tmp_path / "cols.db"
    cfg = _cfg_for(db_path)
    alembic_command.upgrade(cfg, "0005_durable_ws_delivery")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    _seed_preexisting_alerts(
        eng,
        "CREATE UNIQUE INDEX uq_op_alerts_unresolved_key "
        "ON operational_alerts (alert_key, status) "
        "WHERE status IN ('active', 'acknowledged')",
    )
    eng.dispose()

    alembic_command.upgrade(cfg, "0006_observability_alerts")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    with eng.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO operational_alerts "
                "(id, alert_key, component, event_type, status, site_id, "
                "message, occurrence_count, first_seen_at, last_seen_at, "
                "notification_status) VALUES "
                "('alt_b', 'webhook:failure', 'webhooks', 'delivery_fail', "
                "'active', 'site_b', 'site b newer', 1, "
                "'2026-12-10 01:00:00', '2026-12-10 01:05:00', 'none'), "
                "('alt_ack', 'webhook:failure', 'webhooks', 'delivery_fail', "
                "'acknowledged', 'site_c', 'acked', 1, "
                "'2026-12-10 00:30:00', '2026-12-10 00:31:00', 'none')"
            )
        )
    eng.dispose()

    alembic_command.downgrade(cfg, "0005_durable_ws_delivery")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    idx = _alert_index_sql(eng)
    assert "uq_op_alerts_unresolved_key" in idx
    assert "uq_op_alerts_unresolved_scope_key" not in idx
    with eng.connect() as conn:
        rows = conn.execute(
            text("SELECT id, status FROM operational_alerts ORDER BY id")
        ).fetchall()
    # Newest active wins; older active resolved (not deleted); the
    # acknowledged row is a distinct (alert_key, status) group and survives.
    assert {r[0]: r[1] for r in rows} == {
        "alt_a": "resolved",
        "alt_ack": "acknowledged",
        "alt_b": "active",
    }
    eng.dispose()


def test_no_state_downgrade_refuses_and_preserves_preexisting_data(tmp_path):
    """Without _alembic_0006_state, downgrade cannot prove what 0006 added."""
    db_path = tmp_path / "nostate.db"
    cfg = _cfg_for(db_path)
    alembic_command.upgrade(cfg, "0005_durable_ws_delivery")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    _seed_preexisting_alerts(
        eng,
        "CREATE UNIQUE INDEX uq_op_alerts_unresolved_key "
        "ON operational_alerts (alert_key) "
        "WHERE status IN ('active', 'acknowledged')",
    )
    with eng.begin() as conn:
        conn.execute(
            text(
                "ALTER TABLE worker_heartbeats ADD COLUMN worker_group "
                "VARCHAR(64) NOT NULL DEFAULT 'api'"
            )
        )
        conn.execute(
            text(
                "INSERT INTO worker_heartbeats "
                "(worker_id, pid, hostname, status, redis_status, "
                "ws_connections, started_at, last_heartbeat_at, worker_group) "
                "VALUES ('wrk_pre', 4321, 'pre-host', 'healthy', 'healthy', 0, "
                "'2026-12-10 00:00:00', '2026-12-10 00:00:00', 'mypool')"
            )
        )
    eng.dispose()

    alembic_command.upgrade(cfg, "0006_observability_alerts")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    with eng.begin() as conn:
        conn.execute(text("DROP TABLE _alembic_0006_state"))
    eng.dispose()

    with pytest.raises(RuntimeError, match="_alembic_0006_state"):
        alembic_command.downgrade(cfg, "0005_durable_ws_delivery")

    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    assert _version(eng) == "0006_observability_alerts"
    assert "uq_op_alerts_unresolved_scope_key" in _alert_index_sql(eng)
    assert "operational_alerts" in inspect(eng).get_table_names()
    with eng.connect() as conn:
        assert (
            conn.execute(
                text(
                    "SELECT worker_group FROM worker_heartbeats "
                    "WHERE worker_id = 'wrk_pre'"
                )
            ).scalar()
            == "mypool"
        )
        assert conn.execute(text("SELECT COUNT(*) FROM operational_alerts")).scalar() == 1
    eng.dispose()


def test_offline_upgrade_then_online_downgrade_refuses(tmp_path):
    """Offline upgrade writes no state; online downgrade must fail closed."""
    import sqlite3

    db_path = tmp_path / "offline.db"
    cfg = _cfg_for(db_path)
    alembic_command.upgrade(cfg, "0005_durable_ws_delivery")
    sql = _offline_upgrade_sql(cfg)
    raw = sqlite3.connect(db_path)
    try:
        raw.executescript(sql)
        raw.execute(
            "INSERT INTO operational_alerts "
            "(id, alert_key, component, event_type, status, message, "
            "occurrence_count, first_seen_at, last_seen_at, notification_status) "
            "VALUES ('alt_off', 'spool:capacity', 'spool', 'capacity', "
            "'active', 'offline', 1, '2026-12-10 00:00:00', "
            "'2026-12-10 00:01:00', 'none')"
        )
        raw.commit()
    finally:
        raw.close()

    with pytest.raises(RuntimeError, match="_alembic_0006_state"):
        alembic_command.downgrade(cfg, "0005_durable_ws_delivery")

    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    assert _version(eng) == "0006_observability_alerts"
    assert "uq_op_alerts_unresolved_scope_key" in _alert_index_sql(eng)
    assert "worker_group" in _columns(eng, "worker_heartbeats")
    with eng.connect() as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM operational_alerts")).scalar() == 1
    eng.dispose()


def test_no_state_downgrade_with_nothing_to_drop_is_noop(tmp_path):
    """No state and no 0006 objects: nothing could be destroyed, allow it."""
    db_path = tmp_path / "noop.db"
    cfg = _cfg_for(db_path)
    alembic_command.upgrade(cfg, "0005_durable_ws_delivery")
    alembic_command.stamp(cfg, "0006_observability_alerts")
    alembic_command.downgrade(cfg, "0005_durable_ws_delivery")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    assert _version(eng) == "0005_durable_ws_delivery"
    assert "operational_alerts" not in inspect(eng).get_table_names()
    assert "worker_group" not in _columns(eng, "worker_heartbeats")
    eng.dispose()


def test_sqlite_partial_upgrade_failure_retry_preserves_rollback_state(tmp_path):
    """Mid-upgrade failure on SQLite must not lose the captured old index
    or the record of which columns/indexes 0006 added."""
    db_path = tmp_path / "partial.db"
    cfg = _cfg_for(db_path)
    alembic_command.upgrade(cfg, "0005_durable_ws_delivery")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    _seed_preexisting_alerts(
        eng,
        "CREATE UNIQUE INDEX uq_op_alerts_unresolved_key "
        "ON operational_alerts (alert_key) "
        "WHERE status IN ('active', 'acknowledged')",
    )
    with eng.begin() as conn:
        # Unrelated table squatting on an index name 0006 wants to create:
        # upgrade fails after heartbeat/alert columns and the old-index
        # drop have already persisted (SQLite non-transactional DDL).
        conn.execute(text("CREATE TABLE blocker (id INTEGER PRIMARY KEY, status TEXT)"))
        conn.execute(
            text("CREATE INDEX ix_operational_alerts_status ON blocker (status)")
        )
    eng.dispose()

    with pytest.raises(Exception):
        alembic_command.upgrade(cfg, "0006_observability_alerts")

    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    assert _version(eng) == "0005_durable_ws_delivery"
    # State (incl. captured old-index definition) was recorded before the
    # destructive steps, so the retry/downgrade can still restore exactly.
    assert "_alembic_0006_state" in inspect(eng).get_table_names()
    with eng.begin() as conn:
        conn.execute(text("DROP TABLE blocker"))
    eng.dispose()

    alembic_command.upgrade(cfg, "0006_observability_alerts")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    idx = _alert_index_sql(eng)
    assert "uq_op_alerts_unresolved_scope_key" in idx
    assert "uq_op_alerts_unresolved_key" not in idx
    assert "worker_id" in _columns(eng, "operational_alerts")
    eng.dispose()

    alembic_command.downgrade(cfg, "0005_durable_ws_delivery")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    idx = _alert_index_sql(eng)
    # Old index restored from the pre-failure capture; 0006 additions from
    # the failed first attempt do not leak past downgrade.
    assert "uq_op_alerts_unresolved_key" in idx
    assert "status IN ('active', 'acknowledged')" in idx["uq_op_alerts_unresolved_key"]
    assert "uq_op_alerts_unresolved_scope_key" not in idx
    assert "ix_operational_alerts_status" not in idx
    cols = _columns(eng, "operational_alerts")
    assert "worker_id" not in cols
    assert "resolved_at" not in cols
    assert "worker_group" not in _columns(eng, "worker_heartbeats")
    with eng.connect() as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM operational_alerts")).scalar() == 1
    eng.dispose()


def test_live_postgres_downgrade_nonpartial_old_index_fails_before_drops():
    """Live PG wedge variant: refusal leaves scoped index + version intact."""
    pg_url = os.getenv("TEST_POSTGRES_URL", "").strip()
    if not pg_url:
        pytest.skip("TEST_POSTGRES_URL not configured in this environment.")

    from sqlalchemy.engine.url import make_url

    schema_name = f"st_pr5wedge_{uuid.uuid4().hex[:8]}"
    admin_eng = create_engine(pg_url)
    with admin_eng.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema_name}"'))
    base_url = make_url(pg_url)
    query_params = dict(base_url.query)
    query_params["options"] = f"-csearch_path={schema_name}"
    schema_url = base_url.set(query=query_params).render_as_string(
        hide_password=False
    )

    def _pg_index_names(engine) -> set[str]:
        return {i["name"] for i in inspect(engine).get_indexes("operational_alerts")}

    try:
        cfg = AlembicConfig("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", schema_url.replace("%", "%%"))
        alembic_command.upgrade(cfg, "0005_durable_ws_delivery")

        eng = create_engine(schema_url)
        with eng.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE operational_alerts ("
                    "id VARCHAR(64) NOT NULL PRIMARY KEY, "
                    "alert_key VARCHAR(160) NOT NULL, "
                    "severity VARCHAR(24) NOT NULL DEFAULT 'warning', "
                    "component VARCHAR(64) NOT NULL, "
                    "event_type VARCHAR(64) NOT NULL, "
                    "status VARCHAR(24) NOT NULL DEFAULT 'active', "
                    "site_id VARCHAR(64), "
                    "message VARCHAR(500) NOT NULL, "
                    "occurrence_count INTEGER NOT NULL DEFAULT 1, "
                    "first_seen_at TIMESTAMP WITHOUT TIME ZONE, "
                    "last_seen_at TIMESTAMP WITHOUT TIME ZONE)"
                )
            )
            conn.execute(
                text(
                    "CREATE UNIQUE INDEX uq_op_alerts_unresolved_key "
                    "ON operational_alerts (alert_key)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO operational_alerts "
                    "(id, alert_key, component, event_type, status, site_id, "
                    "message, occurrence_count, first_seen_at, last_seen_at) "
                    "VALUES ('pg_a', 'webhook:pg', 'webhooks', 'delivery_fail', "
                    "'active', 'site_a', 'a', 1, '2026-12-10 00:00:00', "
                    "'2026-12-10 00:01:00')"
                )
            )
        eng.dispose()

        alembic_command.upgrade(cfg, "0006_observability_alerts")
        eng = create_engine(schema_url)
        with eng.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO operational_alerts "
                    "(id, alert_key, component, event_type, status, site_id, "
                    "message, occurrence_count, first_seen_at, last_seen_at, "
                    "notification_status) VALUES "
                    "('pg_hist', 'webhook:pg', 'webhooks', 'delivery_fail', "
                    "'resolved', 'site_a', 'history', 1, "
                    "'2026-12-09 00:00:00', '2026-12-09 00:01:00', 'none')"
                )
            )
        eng.dispose()

        with pytest.raises(RuntimeError, match="uq_op_alerts_unresolved_key"):
            alembic_command.downgrade(cfg, "0005_durable_ws_delivery")

        eng = create_engine(schema_url)
        assert _version(eng) == "0006_observability_alerts"
        assert "uq_op_alerts_unresolved_scope_key" in _pg_index_names(eng)
        with eng.begin() as conn:
            conn.execute(text("DELETE FROM operational_alerts WHERE id = 'pg_hist'"))
        eng.dispose()

        alembic_command.downgrade(cfg, "0005_durable_ws_delivery")
        eng = create_engine(schema_url)
        assert "uq_op_alerts_unresolved_key" in _pg_index_names(eng)
        assert "uq_op_alerts_unresolved_scope_key" not in _pg_index_names(eng)
        eng.dispose()

        alembic_command.upgrade(cfg, "0006_observability_alerts")
        eng = create_engine(schema_url)
        assert "uq_op_alerts_unresolved_scope_key" in _pg_index_names(eng)
        eng.dispose()
    finally:
        try:
            with admin_eng.begin() as conn:
                conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE'))
        finally:
            admin_eng.dispose()


def test_downgrade_honours_narrower_captured_where(tmp_path):
    """Old index WHERE status='active': acknowledged rows are outside it
    and must not be resolved by downgrade dedup."""
    db_path = tmp_path / "narrow.db"
    cfg = _cfg_for(db_path)
    alembic_command.upgrade(cfg, "0005_durable_ws_delivery")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    _seed_preexisting_alerts(
        eng,
        "CREATE UNIQUE INDEX uq_op_alerts_unresolved_key "
        "ON operational_alerts (alert_key) WHERE status = 'active'",
    )
    eng.dispose()

    alembic_command.upgrade(cfg, "0006_observability_alerts")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    with eng.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO operational_alerts "
                "(id, alert_key, component, event_type, status, site_id, "
                "message, occurrence_count, first_seen_at, last_seen_at, "
                "notification_status) VALUES "
                "('alt_b', 'webhook:failure', 'webhooks', 'delivery_fail', "
                "'active', 'site_b', 'site b newer', 1, "
                "'2026-12-10 01:00:00', '2026-12-10 01:05:00', 'none'), "
                "('alt_ack', 'webhook:failure', 'webhooks', 'delivery_fail', "
                "'acknowledged', 'site_c', 'acked', 1, "
                "'2026-12-10 00:30:00', '2026-12-10 00:31:00', 'none')"
            )
        )
    eng.dispose()

    alembic_command.downgrade(cfg, "0005_durable_ws_delivery")
    eng = create_engine(f"sqlite:///{db_path.as_posix()}")
    idx = _alert_index_sql(eng)
    assert "status = 'active'" in idx["uq_op_alerts_unresolved_key"]
    with eng.connect() as conn:
        rows = conn.execute(
            text("SELECT id, status FROM operational_alerts ORDER BY id")
        ).fetchall()
    assert {r[0]: r[1] for r in rows} == {
        "alt_a": "resolved",
        "alt_ack": "acknowledged",
        "alt_b": "active",
    }
    eng.dispose()
