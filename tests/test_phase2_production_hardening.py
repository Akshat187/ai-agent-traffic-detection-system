"""Phase 2 regression tests for feat/pr6-production-hardening.

Covers gaps not exercised by the branch's original P2 tests:
- migration 0006 against a pre-existing operational_alerts table that has
  duplicate unresolved rows, the old unscoped unique index, missing
  indexes and missing columns (data must be preserved, not deleted)
- acknowledging an already-resolved alert must not report success
- mixed allowed+foreign vs allowed+nonexistent site_ids must remain
  indistinguishable to a site-scoped user manager
"""

from __future__ import annotations

import shutil
import tempfile
import uuid
from pathlib import Path

import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

import packages.database.db as db_module
from apps.api.main import app
from apps.api.observability import OperationalAlertManager
from packages.database.models import (
    OperationalAlertRecord,
    RolePermissionRecord,
    RoleRecord,
    SiteRecord,
)
from packages.database.rbac_seed import ensure_default_rbac_seeded
from tests.test_pr6_observability_security import (
    _cleanup_user,
    _create_site_in_db,
    _create_user_and_cookie,
)


def _alert_indexes(engine) -> set[str]:
    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'index' AND tbl_name = 'operational_alerts'"
            )
        ).fetchall()
    return {str(r[0]) for r in rows if r and r[0]}


def test_migration_0006_preexisting_table_duplicates_old_index_and_missing_columns():
    """Upgrade must create scoped indexes and preserve every alert row.

    A table created outside Alembic (e.g. by create_all on an older schema, or
    by hand) may have no scoped index, the old unscoped unique index, missing
    columns, and duplicate unresolved rows for one (site_id, alert_key).
    Creating the scoped partial unique index would fail on those duplicates,
    so the migration must resolve older duplicates (preserving the rows)
    instead of failing or deleting data.
    """
    tmp_dir = Path(tempfile.mkdtemp(prefix="st_phase2_alembic_"))
    db_path = tmp_dir / "migr_phase2.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    try:
        cfg = AlembicConfig("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", db_url)
        # Schema as of 0005, then simulate an out-of-band operational_alerts
        # table with an older shape: missing several columns, no scoped
        # index, only the old unscoped unique index present is impossible
        # alongside duplicates, so start with no indexes at all.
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
                    "first_seen_at DATETIME NOT NULL, "
                    "last_seen_at DATETIME NOT NULL)"
                )
            )
            # Pre-create one index before 0006 to confirm pre-existing indexes
            # are preserved on downgrade while 0006-added indexes are dropped.
            conn.execute(
                text(
                    "CREATE INDEX ix_operational_alerts_alert_key "
                    "ON operational_alerts (alert_key)"
                )
            )
            # Pre-add one worker_heartbeats column (worker_group) and a row
            # before 0006 runs so downgrade must preserve pre-existing columns/data.
            conn.execute(
                text(
                    "ALTER TABLE worker_heartbeats "
                    "ADD COLUMN worker_group VARCHAR(64) NOT NULL DEFAULT 'api'"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO worker_heartbeats "
                    "(worker_id, pid, hostname, status, redis_status, ws_connections, "
                    "started_at, last_heartbeat_at, worker_group) "
                    "VALUES ('wrk_pre_1', 1234, 'pre-host', 'healthy', 'healthy', 0, "
                    "'2026-12-10 00:00:00', '2026-12-10 00:00:00', 'custom-pool')"
                )
            )
            rows = [
                # duplicate unresolved pair for site_a (older must be resolved, not deleted)
                ("alt_dup_old", "webhook:failure", "active", "site_a", 2,
                 "2026-12-10 00:00:00", "2026-12-10 00:01:00"),
                ("alt_dup_new", "webhook:failure", "acknowledged", "site_a", 5,
                 "2026-12-10 00:02:00", "2026-12-10 00:09:00"),
                # same key, other tenant and global scope: must co-exist
                ("alt_site_b", "webhook:failure", "active", "site_b", 1,
                 "2026-12-10 00:03:00", "2026-12-10 00:03:00"),
                ("alt_global", "webhook:failure", "active", None, 1,
                 "2026-12-10 00:04:00", "2026-12-10 00:04:00"),
                # duplicate unresolved global pair
                ("alt_global_dup", "spool:capacity", "active", None, 1,
                 "2026-12-10 00:05:00", "2026-12-10 00:05:00"),
                ("alt_global_new", "spool:capacity", "active", None, 4,
                 "2026-12-10 00:06:00", "2026-12-10 00:10:00"),
            ]
            for rid, key, status, site_id, count, first, last in rows:
                conn.execute(
                    text(
                        "INSERT INTO operational_alerts "
                        "(id, alert_key, component, event_type, status, site_id, "
                        "message, occurrence_count, first_seen_at, last_seen_at) "
                        "VALUES (:id, :key, 'webhooks', 'delivery_fail', :status, "
                        ":site_id, 'preserved', :count, :first, :last)"
                    ),
                    {
                        "id": rid,
                        "key": key,
                        "status": status,
                        "site_id": site_id,
                        "count": count,
                        "first": first,
                        "last": last,
                    },
                )
        eng.dispose()

        alembic_command.upgrade(cfg, "0006_observability_alerts")

        eng = create_engine(db_url)
        insp = inspect(eng)
        cols = {c["name"] for c in insp.get_columns("operational_alerts")}
        assert {
            "worker_id",
            "details",
            "last_notified_at",
            "notification_status",
            "notification_error",
            "acknowledged_by",
            "acknowledged_at",
            "resolved_at",
        }.issubset(cols), f"missing columns after upgrade: {cols}"
        idx = _alert_indexes(eng)
        assert "uq_op_alerts_unresolved_scope_key" in idx
        assert "uq_op_alerts_unresolved_key" not in idx
        for expected in (
            "ix_operational_alerts_alert_key",
            "ix_operational_alerts_site_id",
            "ix_operational_alerts_status",
            "ix_op_alerts_key_status",
            "ix_op_alerts_status_last_seen",
        ):
            assert expected in idx

        # Check that worker_heartbeats kept pre-existing column/data and gained 0006 columns
        hb_cols_up = {c["name"] for c in insp.get_columns("worker_heartbeats")}
        assert {
            "worker_group",
            "restart_count",
            "last_processed_at",
            "processing_failures",
        }.issubset(hb_cols_up)

        with eng.connect() as conn:
            wg_val = conn.execute(
                text("SELECT worker_group FROM worker_heartbeats WHERE worker_id = 'wrk_pre_1'")
            ).scalar()
            assert wg_val == "custom-pool"
            preserved = conn.execute(
                text("SELECT id, status, occurrence_count FROM operational_alerts ORDER BY id")
            ).fetchall()
            assert len(preserved) == 6, "migration must not delete alert rows"
            by_id = {r[0]: (r[1], r[2]) for r in preserved}
            # Newest unresolved row per scope survives; older duplicates resolved.
            assert by_id["alt_dup_new"] == ("acknowledged", 5)
            assert by_id["alt_dup_old"][0] == "resolved"
            assert by_id["alt_site_b"] == ("active", 1)
            assert by_id["alt_global"] == ("active", 1)
            assert by_id["alt_global_new"] == ("active", 4)
            assert by_id["alt_global_dup"][0] == "resolved"

            # Scoped unique index now enforces one unresolved row per scope,
            # while another tenant with the same key is still allowed.
            with pytest.raises(IntegrityError):
                with eng.begin() as conn2:
                    conn2.execute(
                        text(
                            "INSERT INTO operational_alerts "
                            "(id, alert_key, component, event_type, status, site_id, "
                            "message, occurrence_count, first_seen_at, last_seen_at) "
                            "VALUES ('alt_dup_again', 'webhook:failure', 'webhooks', "
                            "'delivery_fail', 'active', 'site_a', 'dup', 1, "
                            "'2026-12-10 01:00:00', '2026-12-10 01:00:00')"
                        )
                    )
        eng.dispose()

        # Downgrade preserves pre-existing operational_alerts table, pre-existing
        # worker_heartbeats columns, and all historical rows; removes only 0006 additions.
        alembic_command.downgrade(cfg, "0005_durable_ws_delivery")
        eng = create_engine(db_url)
        insp_down = inspect(eng)
        assert "operational_alerts" in insp_down.get_table_names()
        assert "_alembic_0006_state" not in insp_down.get_table_names()

        cols_down = {c["name"] for c in insp_down.get_columns("operational_alerts")}
        assert {
            "id",
            "alert_key",
            "severity",
            "component",
            "event_type",
            "status",
            "site_id",
            "message",
            "occurrence_count",
            "first_seen_at",
            "last_seen_at",
        }.issubset(cols_down)
        for added_col in (
            "worker_id",
            "details",
            "last_notified_at",
            "notification_status",
            "notification_error",
            "acknowledged_by",
            "acknowledged_at",
            "resolved_at",
        ):
            assert added_col not in cols_down, f"0006 column {added_col} leaked past downgrade"

        idx_down = _alert_indexes(eng)
        assert "ix_operational_alerts_alert_key" in idx_down
        assert "uq_op_alerts_unresolved_scope_key" not in idx_down
        assert "ix_operational_alerts_site_id" not in idx_down
        assert "ix_op_alerts_key_status" not in idx_down

        hb_cols_down = {c["name"] for c in insp_down.get_columns("worker_heartbeats")}
        assert "worker_group" in hb_cols_down
        for added_hb_col in ("restart_count", "last_processed_at", "processing_failures"):
            assert added_hb_col not in hb_cols_down

        with eng.connect() as conn:
            down_rows = conn.execute(
                text(
                    "SELECT id, occurrence_count, message FROM operational_alerts ORDER BY id"
                )
            ).fetchall()
            assert len(down_rows) == 6
            assert {r[0]: (r[1], r[2]) for r in down_rows} == {
                "alt_dup_old": (2, "preserved"),
                "alt_dup_new": (5, "preserved"),
                "alt_site_b": (1, "preserved"),
                "alt_global": (1, "preserved"),
                "alt_global_dup": (1, "preserved"),
                "alt_global_new": (4, "preserved"),
            }
            wg_after_down = conn.execute(
                text("SELECT worker_group FROM worker_heartbeats WHERE worker_id = 'wrk_pre_1'")
            ).scalar()
            assert wg_after_down == "custom-pool"
        eng.dispose()

        # Re-upgrade restores 0006 columns and indexes without losing preserved data.
        alembic_command.upgrade(cfg, "0006_observability_alerts")
        eng = create_engine(db_url)
        insp_re = inspect(eng)
        assert "operational_alerts" in insp_re.get_table_names()
        assert "uq_op_alerts_unresolved_scope_key" in _alert_indexes(eng)
        assert {
            "worker_id",
            "details",
            "resolved_at",
        }.issubset({c["name"] for c in insp_re.get_columns("operational_alerts")})
        assert {
            "worker_group",
            "restart_count",
            "last_processed_at",
            "processing_failures",
        }.issubset({c["name"] for c in insp_re.get_columns("worker_heartbeats")})
        with eng.connect() as conn:
            re_count = conn.execute(text("SELECT COUNT(*) FROM operational_alerts")).scalar()
            assert re_count == 6
            assert conn.execute(
                text("SELECT worker_group FROM worker_heartbeats WHERE worker_id = 'wrk_pre_1'")
            ).scalar() == "custom-pool"
        eng.dispose()
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_migration_0006_null_timestamps_duplicate_resolution_and_clean_downgrade():
    """Verify NULL timestamps get non-null resolved_at and clean 0005->0006->0005 drops created tables."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="st_phase2_null_alembic_"))
    db_path = tmp_dir / "migr_null.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    try:
        cfg = AlembicConfig("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", db_url)
        alembic_command.upgrade(cfg, "0005_durable_ws_delivery")

        # Clean install (operational_alerts did NOT exist before 0006):
        # downgrade must remove 0006-created table and 0006-added heartbeat columns.
        alembic_command.upgrade(cfg, "0006_observability_alerts")
        alembic_command.downgrade(cfg, "0005_durable_ws_delivery")
        eng_clean = create_engine(db_url)
        insp_clean = inspect(eng_clean)
        assert "operational_alerts" not in insp_clean.get_table_names()
        assert "_alembic_0006_state" not in insp_clean.get_table_names()
        hb_clean = {c["name"] for c in insp_clean.get_columns("worker_heartbeats")}
        assert "worker_group" not in hb_clean
        assert "restart_count" not in hb_clean
        eng_clean.dispose()

        # Pre-existing operational_alerts with NULL timestamps on unresolved duplicates.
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
                    "INSERT INTO operational_alerts "
                    "(id, alert_key, component, event_type, status, site_id, message, occurrence_count, first_seen_at, last_seen_at) VALUES "
                    "('null_ts_1', 'dup_both_null', 'worker', 'err', 'active', 'site_x', 'null 1', 1, NULL, NULL), "
                    "('null_ts_2', 'dup_both_null', 'worker', 'err', 'active', 'site_x', 'null 2', 2, NULL, NULL), "
                    "('mixed_null', 'dup_mixed', 'worker', 'err', 'active', 'site_x', 'mixed null', 1, NULL, NULL), "
                    "('mixed_dated', 'dup_mixed', 'worker', 'err', 'active', 'site_x', 'mixed dated', 1, '2026-12-10 00:00:00', '2026-12-10 00:05:00')"
                )
            )
        eng.dispose()

        alembic_command.upgrade(cfg, "0006_observability_alerts")
        eng = create_engine(db_url)
        with eng.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT id, status, resolved_at FROM operational_alerts ORDER BY id"
                )
            ).fetchall()
            by_id = {r[0]: (r[1], r[2]) for r in rows}
            # Non-null timestamp row must win over NULL-timestamp row
            assert by_id["mixed_dated"][0] == "active"
            assert by_id["mixed_null"][0] == "resolved"
            assert by_id["mixed_null"][1] is not None
            # Dual-NULL duplicate pair: winner active (id DESC -> null_ts_2), loser resolved with non-null resolved_at
            assert by_id["null_ts_2"][0] == "active"
            assert by_id["null_ts_1"][0] == "resolved"
            assert by_id["null_ts_1"][1] is not None
        eng.dispose()
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_acknowledge_resolved_alert_does_not_report_success():
    """Acking a resolved alert (DB or memory fallback) returns None -> 404.

    Acknowledging an already-acknowledged alert stays idempotent.
    """
    db = db_module.SessionLocal()
    key = f"phase2:resolved_ack:{uuid.uuid4().hex[:8]}"
    mgr = OperationalAlertManager()
    try:
        emitted = mgr.emit_alert(
            alert_key=key,
            severity="warning",
            component="webhooks",
            event_type="delivery_fail",
            message="Phase2 resolved ack check",
            site_id=None,
            notify=False,
            db=db,
        )
        acked = mgr.acknowledge_alert(
            emitted["id"], actor_user_id="ops", all_sites=True, db=db
        )
        assert acked is not None and acked["status"] == "acknowledged"
        # Idempotent re-ack of an acknowledged alert still succeeds.
        acked_again = mgr.acknowledge_alert(
            emitted["id"], actor_user_id="ops", all_sites=True, db=db
        )
        assert acked_again is not None and acked_again["status"] == "acknowledged"

        assert mgr.resolve_alert(key, site_id=None, db=db) is True
        db.expire_all()
        assert (
            mgr.acknowledge_alert(
                emitted["id"], actor_user_id="ops", all_sites=True, db=db
            )
            is None
        ), "resolved alert must not be reported as acknowledged"

        # Memory fallback path (DB down) behaves the same.
        class _BrokenSession:
            def query(self, *args, **kwargs):
                raise RuntimeError("DB down")

            def rollback(self):
                pass

            def close(self):
                pass

        mem_mgr = OperationalAlertManager()
        mem = mem_mgr.emit_alert(
            alert_key=key,
            severity="warning",
            component="webhooks",
            event_type="delivery_fail",
            message="Phase2 memory resolved ack check",
            site_id=None,
            notify=False,
            db=_BrokenSession(),
        )
        assert mem_mgr.resolve_alert(key, site_id=None, db=_BrokenSession()) is True
        assert (
            mem_mgr.acknowledge_alert(
                mem["id"],
                actor_user_id="ops",
                all_sites=True,
                db=_BrokenSession(),
            )
            is None
        )
    finally:
        db.query(OperationalAlertRecord).filter(
            OperationalAlertRecord.alert_key == key
        ).delete(synchronize_session=False)
        db.commit()
        db.close()


def test_users_mixed_site_ids_oracle_indistinguishable():
    """Allowed+foreign vs allowed+nonexistent must give identical responses."""
    db = db_module.SessionLocal()
    site_a = f"site_p2_a_{uuid.uuid4().hex[:6]}"
    site_b = f"site_p2_b_{uuid.uuid4().hex[:6]}"
    missing = f"site_p2_missing_{uuid.uuid4().hex[:8]}"
    role_id = f"role_p2_mgr_{uuid.uuid4().hex[:6]}"
    created_users: list[str] = []
    try:
        _create_site_in_db(db, site_a, "Phase2 Oracle A")
        _create_site_in_db(db, site_b, "Phase2 Oracle B")
        ensure_default_rbac_seeded(db)
        role_name = f"phase2_mgr_{uuid.uuid4().hex[:6]}"
        db.add(
            RoleRecord(
                id=role_id,
                name=role_name,
                display_name="Phase2 Site Manager",
                description="Scoped user manager",
                hierarchy_rank=70,
                is_system=False,
            )
        )
        db.flush()
        for perm_id in ("users.read", "users.invite", "users.manage"):
            db.add(
                RolePermissionRecord(
                    role_id=role_id, permission_id=perm_id, granted=True
                )
            )
        db.commit()

        mgr, cookies = _create_user_and_cookie(
            db, role_name=role_name, site_ids=[site_a], all_sites_access=False
        )
        target, _ = _create_user_and_cookie(
            db, role_name="viewer", site_ids=[site_a], all_sites_access=False
        )
        created_users.extend([mgr.id, target.id])
        client = TestClient(app, cookies=cookies)

        for second_site in (site_b, missing):
            invite = client.post(
                "/api/v1/users/invite",
                json={
                    "email": f"p2_{uuid.uuid4().hex[:6]}@example.com",
                    "full_name": "Phase Two",
                    "role": "viewer",
                    "site_ids": [site_a, second_site],
                    "all_sites_access": False,
                    "can_invite_users": False,
                },
            )
            assert invite.status_code == 403, invite.text
            update = client.patch(
                f"/api/v1/users/{target.id}",
                json={"site_ids": [site_a, second_site]},
            )
            assert update.status_code == 403, update.text
            if second_site == site_b:
                invite_detail = invite.json()["detail"]
                update_detail = update.json()["detail"]
            else:
                assert invite.json()["detail"] == invite_detail
                assert update.json()["detail"] == update_detail
    finally:
        for uid in created_users:
            _cleanup_user(db, uid)
        db.query(RolePermissionRecord).filter(
            RolePermissionRecord.role_id == role_id
        ).delete(synchronize_session=False)
        db.query(RoleRecord).filter(RoleRecord.id == role_id).delete(
            synchronize_session=False
        )
        db.query(SiteRecord).filter(
            SiteRecord.site_id.in_([site_a, site_b])
        ).delete(synchronize_session=False)
        db.commit()
        db.close()


def test_subprocess_cleanup_waits_after_kill_and_strips_proxies():
    """Windows cleanup: kill() must be followed by wait() to release locks."""
    import subprocess as _sp

    from tests.subprocess_helpers import (
        stop_subprocess,
        subprocess_env_without_proxies,
    )

    calls: list[str] = []

    class _FakeProc:
        def poll(self):
            return None

        def terminate(self):
            calls.append("terminate")

        def kill(self):
            calls.append("kill")

        def wait(self, timeout=None):
            calls.append(f"wait:{timeout}")
            if "kill" not in calls:
                raise _sp.TimeoutExpired(cmd="fake", timeout=timeout)
            return 0

    stop_subprocess(_FakeProc(), timeout=1.5)  # type: ignore[arg-type]
    assert calls == ["terminate", "wait:1.5", "kill", "wait:1.5"]
    stop_subprocess(None)

    env = subprocess_env_without_proxies(
        {"ALL_PROXY": "http://[::1]:3128", "http_proxy": "x", "KEEP": "1"}
    )
    assert "ALL_PROXY" not in env and "http_proxy" not in env
    assert env["KEEP"] == "1"
    assert env["NO_PROXY"] == "127.0.0.1,localhost"
