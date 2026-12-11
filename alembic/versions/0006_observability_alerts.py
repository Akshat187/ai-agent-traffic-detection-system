"""Production observability and operational alerting schema additions.

Revision ID: 0006_observability_alerts
Revises: 0005_durable_ws_delivery
Create Date: 2026-12-09
"""

from datetime import datetime, timezone
import json

from alembic import context, op
import sqlalchemy as sa

revision = "0006_observability_alerts"
down_revision = "0005_durable_ws_delivery"
branch_labels = None
depends_on = None

STATE_TABLE = "_alembic_0006_state"
HB_COLUMN_SPECS = (
    (
        "worker_group",
        sa.Column(
            "worker_group",
            sa.String(length=64),
            nullable=False,
            server_default="api",
        ),
    ),
    (
        "restart_count",
        sa.Column(
            "restart_count",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    ),
    (
        "last_processed_at",
        sa.Column("last_processed_at", sa.DateTime(), nullable=True),
    ),
    (
        "processing_failures",
        sa.Column(
            "processing_failures",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    ),
)
ALERT_INDEX_SPECS = (
    ("ix_operational_alerts_alert_key", ["alert_key"]),
    ("ix_operational_alerts_severity", ["severity"]),
    ("ix_operational_alerts_component", ["component"]),
    ("ix_operational_alerts_event_type", ["event_type"]),
    ("ix_operational_alerts_status", ["status"]),
    ("ix_operational_alerts_site_id", ["site_id"]),
    ("ix_operational_alerts_last_seen_at", ["last_seen_at"]),
    ("ix_op_alerts_status_last_seen", ["status", "last_seen_at"]),
    ("ix_op_alerts_key_status", ["alert_key", "status"]),
)


def _merge_unique(existing_items: list[str], new_items: list[str]) -> list[str]:
    merged = list(existing_items)
    seen = set(merged)
    for item in new_items:
        if item not in seen:
            seen.add(item)
            merged.append(item)
    return merged


def _table_index_names(bind, insp, table_name: str) -> set[str]:
    if bind.dialect.name == "sqlite":
        rows = bind.execute(
            sa.text(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = :t"
            ),
            {"t": table_name},
        ).fetchall()
        return {str(r[0]) for r in rows if r and r[0]}
    return {i["name"] for i in insp.get_indexes(table_name) if i.get("name")}


def _ensure_alert_columns(bind, insp) -> list[str]:
    """Add columns missing from a pre-existing operational_alerts table.

    A table created outside Alembic (older create_all, manual DDL) may lack
    columns the indexes and application expect; index creation would then
    fail. Adding nullable/defaulted columns preserves existing rows.
    Returns only column names added by this migration so downgrade can drop
    only columns introduced by 0006.
    """
    existing_cols = {c["name"] for c in insp.get_columns("operational_alerts")}
    column_specs = (
        ("severity", sa.Column("severity", sa.String(length=24), nullable=False, server_default="warning")),
        ("component", sa.Column("component", sa.String(length=64), nullable=True)),
        ("event_type", sa.Column("event_type", sa.String(length=64), nullable=True)),
        ("status", sa.Column("status", sa.String(length=24), nullable=False, server_default="active")),
        ("site_id", sa.Column("site_id", sa.String(length=64), nullable=True)),
        ("worker_id", sa.Column("worker_id", sa.String(length=80), nullable=True)),
        ("message", sa.Column("message", sa.String(length=500), nullable=True)),
        ("details", sa.Column("details", sa.JSON(), nullable=True)),
        ("occurrence_count", sa.Column("occurrence_count", sa.Integer(), nullable=False, server_default="1")),
        ("first_seen_at", sa.Column("first_seen_at", sa.DateTime(), nullable=True)),
        ("last_seen_at", sa.Column("last_seen_at", sa.DateTime(), nullable=True)),
        ("last_notified_at", sa.Column("last_notified_at", sa.DateTime(), nullable=True)),
        ("notification_status", sa.Column("notification_status", sa.String(length=24), nullable=False, server_default="none")),
        ("notification_error", sa.Column("notification_error", sa.String(length=300), nullable=True)),
        ("acknowledged_by", sa.Column("acknowledged_by", sa.String(length=64), nullable=True)),
        ("acknowledged_at", sa.Column("acknowledged_at", sa.DateTime(), nullable=True)),
        ("resolved_at", sa.Column("resolved_at", sa.DateTime(), nullable=True)),
    )
    added_cols: list[str] = []
    for col_name, column in column_specs:
        if col_name not in existing_cols:
            op.add_column("operational_alerts", column)
            added_cols.append(col_name)
    return added_cols


def _coerce_datetime(value) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=None) if value.tzinfo else value
    if isinstance(value, str):
        return datetime.fromisoformat(value)
    return None


def _index_definition(insp, table_name: str, index_name: str) -> dict | None:
    """Capture an existing index definition so downgrade can restore it."""
    for index in insp.get_indexes(table_name):
        if index.get("name") != index_name:
            continue
        dialect_options = index.get("dialect_options") or {}
        where = dialect_options.get("postgresql_where") or dialect_options.get(
            "sqlite_where"
        )
        return {
            "name": index_name,
            "columns": [c for c in index.get("column_names") or [] if c],
            "unique": bool(index.get("unique")),
            "where": str(where) if where is not None else None,
        }
    return None


def _resolve_duplicate_unresolved_alerts(bind, scope_by_site: bool = True) -> None:
    """Resolve older duplicate unresolved rows so a unique index can build.

    Rows are preserved (never deleted): for each scope — (site_id, alert_key)
    on upgrade, alert_key alone when restoring the pre-0006 unscoped index on
    downgrade — the newest unresolved row stays active/acknowledged and older
    duplicates are marked resolved. Orders NULL timestamps last so PostgreSQL
    (NULLS FIRST by default on DESC) and SQLite pick the newest non-null row
    identically, and populates a non-null resolved_at fallback when both
    timestamps are NULL.
    """
    columns = {
        c["name"] for c in sa.inspect(bind).get_columns("operational_alerts")
    }
    site_expr = "site_id" if "site_id" in columns else "NULL"
    last_expr = "last_seen_at" if "last_seen_at" in columns else "NULL"
    first_expr = "first_seen_at" if "first_seen_at" in columns else "NULL"
    scope_order = (
        f"COALESCE({site_expr}, ''), alert_key" if scope_by_site else "alert_key"
    )
    rows = bind.execute(
        sa.text(
            f"SELECT id, alert_key, {site_expr}, {last_expr}, {first_expr} "
            "FROM operational_alerts "
            "WHERE status IN ('active', 'acknowledged') "
            f"ORDER BY {scope_order}, "
            f"CASE WHEN {last_expr} IS NULL THEN 1 ELSE 0 END ASC, "
            f"{last_expr} DESC, "
            f"CASE WHEN {first_expr} IS NULL THEN 1 ELSE 0 END ASC, "
            f"{first_expr} DESC, id DESC"
        )
    ).fetchall()
    if "resolved_at" in columns:
        update_stmt = sa.text(
            "UPDATE operational_alerts "
            "SET status = 'resolved', "
            "resolved_at = COALESCE(resolved_at, :resolved_at) "
            "WHERE id = :id"
        ).bindparams(sa.bindparam("resolved_at", type_=sa.DateTime()))
    else:
        update_stmt = sa.text(
            "UPDATE operational_alerts SET status = 'resolved' WHERE id = :id"
        )
    fallback_resolved_at = datetime.now(timezone.utc).replace(tzinfo=None)
    seen_scopes: set[tuple[str, str]] = set()
    for row in rows:
        scope = ((row[2] or "") if scope_by_site else "", row[1])
        if scope not in seen_scopes:
            seen_scopes.add(scope)
            continue
        resolved_ts = (
            _coerce_datetime(row[3])
            or _coerce_datetime(row[4])
            or fallback_resolved_at
        )
        params = {"id": row[0]}
        if "resolved_at" in columns:
            params["resolved_at"] = resolved_ts
        bind.execute(update_stmt, params)


def _save_online_state(
    bind,
    existing_tables: set[str],
    alerts_existed: bool,
    added_alert_cols: list[str],
    added_alert_indexes: list[str],
    added_hb_cols: list[str],
    dropped_old_unresolved_index: dict | None = None,
) -> None:
    if STATE_TABLE not in existing_tables:
        op.create_table(
            STATE_TABLE,
            sa.Column("revision", sa.String(length=64), nullable=False),
            sa.Column("state_json", sa.Text(), nullable=False),
            sa.PrimaryKeyConstraint("revision"),
        )
        prior_row = None
    else:
        prior_row = bind.execute(
            sa.text(f"SELECT state_json FROM {STATE_TABLE} WHERE revision = :rev"),
            {"rev": revision},
        ).fetchone()

    if prior_row and prior_row[0]:
        prior_state = json.loads(prior_row[0])
        payload = {
            "operational_alerts_existed": bool(
                prior_state.get("operational_alerts_existed", alerts_existed)
            ),
            "added_alert_cols": _merge_unique(
                list(prior_state.get("added_alert_cols", [])), added_alert_cols
            ),
            "added_alert_indexes": _merge_unique(
                list(prior_state.get("added_alert_indexes", [])),
                added_alert_indexes,
            ),
            "added_hb_cols": _merge_unique(
                list(prior_state.get("added_hb_cols", [])), added_hb_cols
            ),
            # A re-run after the old index was already dropped captures
            # nothing; keep the definition recorded by the first upgrade.
            "dropped_old_unresolved_index": (
                prior_state.get("dropped_old_unresolved_index")
                or dropped_old_unresolved_index
            ),
        }
        bind.execute(
            sa.text(
                f"UPDATE {STATE_TABLE} SET state_json = :state_json WHERE revision = :rev"
            ),
            {"rev": revision, "state_json": json.dumps(payload)},
        )
        return

    payload = {
        "operational_alerts_existed": alerts_existed,
        "added_alert_cols": added_alert_cols,
        "added_alert_indexes": added_alert_indexes,
        "added_hb_cols": added_hb_cols,
        "dropped_old_unresolved_index": dropped_old_unresolved_index,
    }
    bind.execute(
        sa.text(
            f"INSERT INTO {STATE_TABLE} (revision, state_json) VALUES (:rev, :state_json)"
        ),
        {"rev": revision, "state_json": json.dumps(payload)},
    )


def upgrade() -> None:
    is_offline = context.is_offline_mode()
    added_hb_cols: list[str] = []
    added_alert_cols: list[str] = []
    added_alert_indexes: list[str] = []
    dropped_old_unresolved_index: dict | None = None
    if is_offline:
        existing = {"worker_heartbeats"}
        hb_cols: set[str] = set()
        alerts_existed = False
    else:
        bind = op.get_bind()
        insp = sa.inspect(bind)
        existing = set(insp.get_table_names())
        hb_cols = (
            {c["name"] for c in insp.get_columns("worker_heartbeats")}
            if "worker_heartbeats" in existing
            else set()
        )
        alerts_existed = "operational_alerts" in existing

    if "worker_heartbeats" in existing:
        for col_name, column in HB_COLUMN_SPECS:
            if col_name not in hb_cols:
                op.add_column("worker_heartbeats", column)
                added_hb_cols.append(col_name)

    if "operational_alerts" not in existing:
        op.create_table(
            "operational_alerts",
            sa.Column("id", sa.String(length=64), nullable=False),
            sa.Column("alert_key", sa.String(length=160), nullable=False),
            sa.Column(
                "severity",
                sa.String(length=24),
                nullable=False,
                server_default="warning",
            ),
            sa.Column("component", sa.String(length=64), nullable=False),
            sa.Column("event_type", sa.String(length=64), nullable=False),
            sa.Column(
                "status",
                sa.String(length=24),
                nullable=False,
                server_default="active",
            ),
            sa.Column("site_id", sa.String(length=64), nullable=True),
            sa.Column("worker_id", sa.String(length=80), nullable=True),
            sa.Column("message", sa.String(length=500), nullable=False),
            sa.Column("details", sa.JSON(), nullable=True),
            sa.Column(
                "occurrence_count",
                sa.Integer(),
                nullable=False,
                server_default="1",
            ),
            sa.Column("first_seen_at", sa.DateTime(), nullable=False),
            sa.Column("last_seen_at", sa.DateTime(), nullable=False),
            sa.Column("last_notified_at", sa.DateTime(), nullable=True),
            sa.Column(
                "notification_status",
                sa.String(length=24),
                nullable=False,
                server_default="none",
            ),
            sa.Column("notification_error", sa.String(length=300), nullable=True),
            sa.Column("acknowledged_by", sa.String(length=64), nullable=True),
            sa.Column("acknowledged_at", sa.DateTime(), nullable=True),
            sa.Column("resolved_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )
        alert_indexes: set[str] = set()
    elif is_offline:
        alert_indexes = set()
    else:
        added_alert_cols = _ensure_alert_columns(bind, insp)
        alert_indexes = _table_index_names(bind, insp, "operational_alerts")

    if "uq_op_alerts_unresolved_key" in alert_indexes:
        # Record the pre-existing definition so downgrade can restore the
        # exact index instead of silently leaving the table without it.
        dropped_old_unresolved_index = _index_definition(
            insp, "operational_alerts", "uq_op_alerts_unresolved_key"
        )
        op.drop_index("uq_op_alerts_unresolved_key", table_name="operational_alerts")
        alert_indexes.discard("uq_op_alerts_unresolved_key")

    for idx_name, cols in ALERT_INDEX_SPECS:
        if idx_name not in alert_indexes:
            op.create_index(idx_name, "operational_alerts", cols)
            added_alert_indexes.append(idx_name)

    if not is_offline and "uq_op_alerts_unresolved_scope_key" not in alert_indexes:
        _resolve_duplicate_unresolved_alerts(bind)

    if "uq_op_alerts_unresolved_scope_key" not in alert_indexes:
        op.create_index(
            "uq_op_alerts_unresolved_scope_key",
            "operational_alerts",
            [sa.text("COALESCE(site_id, '')"), "alert_key"],
            unique=True,
            sqlite_where=sa.text("status IN ('active', 'acknowledged')"),
            postgresql_where=sa.text("status IN ('active', 'acknowledged')"),
        )
        added_alert_indexes.append("uq_op_alerts_unresolved_scope_key")

    if not is_offline:
        _save_online_state(
            bind=bind,
            existing_tables=existing,
            alerts_existed=alerts_existed,
            added_alert_cols=added_alert_cols,
            added_alert_indexes=added_alert_indexes,
            added_hb_cols=added_hb_cols,
            dropped_old_unresolved_index=dropped_old_unresolved_index,
        )


def downgrade() -> None:
    if context.is_offline_mode():
        # Offline SQL cannot inspect pre-existing state, so this is the
        # canonical downgrade for a table 0006 itself created. It is
        # destructive: do not apply it to a database whose
        # operational_alerts table (or heartbeat columns) pre-date 0006 —
        # run the online downgrade instead, which preserves them.
        op.execute(
            "-- WARNING: offline 0006 downgrade drops operational_alerts and "
            "the 0006 worker_heartbeats columns; only apply where 0006 "
            "created them, otherwise use the online downgrade"
        )
        for idx_name in (
            "uq_op_alerts_unresolved_scope_key",
            "ix_op_alerts_key_status",
            "ix_op_alerts_status_last_seen",
            "ix_operational_alerts_last_seen_at",
            "ix_operational_alerts_site_id",
            "ix_operational_alerts_status",
            "ix_operational_alerts_event_type",
            "ix_operational_alerts_component",
            "ix_operational_alerts_severity",
            "ix_operational_alerts_alert_key",
        ):
            op.drop_index(idx_name, table_name="operational_alerts")
        op.drop_table("operational_alerts")
        for col_name in (
            "processing_failures",
            "last_processed_at",
            "restart_count",
            "worker_group",
        ):
            op.drop_column("worker_heartbeats", col_name)
        return

    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    state: dict | None = None
    if STATE_TABLE in existing:
        row = bind.execute(
            sa.text(f"SELECT state_json FROM {STATE_TABLE} WHERE revision = :rev"),
            {"rev": revision},
        ).fetchone()
        if row and row[0]:
            state = json.loads(row[0])

    if "operational_alerts" in existing:
        alert_idx = _table_index_names(bind, insp, "operational_alerts")
        restore_old_index: dict | None = None
        if state is None:
            row_count = int(
                bind.execute(
                    sa.text("SELECT COUNT(*) FROM operational_alerts")
                ).scalar()
                or 0
            )
            alerts_existed = row_count > 0
            indexes_to_drop = [
                idx_name
                for idx_name in (
                    "uq_op_alerts_unresolved_scope_key",
                    "uq_op_alerts_unresolved_key",
                    "ix_op_alerts_key_status",
                    "ix_op_alerts_status_last_seen",
                    "ix_operational_alerts_last_seen_at",
                    "ix_operational_alerts_site_id",
                    "ix_operational_alerts_status",
                    "ix_operational_alerts_event_type",
                    "ix_operational_alerts_component",
                    "ix_operational_alerts_severity",
                    "ix_operational_alerts_alert_key",
                )
                if idx_name in alert_idx
            ]
            alert_cols_to_drop: list[str] = []
        else:
            alerts_existed = bool(state.get("operational_alerts_existed", False))
            if not alerts_existed:
                indexes_to_drop = [
                    idx_name
                    for idx_name in (
                        "uq_op_alerts_unresolved_scope_key",
                        "uq_op_alerts_unresolved_key",
                        "ix_op_alerts_key_status",
                        "ix_op_alerts_status_last_seen",
                        "ix_operational_alerts_last_seen_at",
                        "ix_operational_alerts_site_id",
                        "ix_operational_alerts_status",
                        "ix_operational_alerts_event_type",
                        "ix_operational_alerts_component",
                        "ix_operational_alerts_severity",
                        "ix_operational_alerts_alert_key",
                    )
                    if idx_name in alert_idx
                ]
                alert_cols_to_drop = []
            else:
                indexes_to_drop = [
                    idx_name
                    for idx_name in reversed(state.get("added_alert_indexes", []))
                    if idx_name in alert_idx
                ]
                current_alert_cols = {
                    c["name"] for c in insp.get_columns("operational_alerts")
                }
                alert_cols_to_drop = [
                    col_name
                    for col_name in reversed(state.get("added_alert_cols", []))
                    if col_name in current_alert_cols
                ]
                restore_old_index = state.get("dropped_old_unresolved_index")

        if (
            restore_old_index
            and restore_old_index.get("unique")
            and restore_old_index.get("columns") == ["alert_key"]
            and "uq_op_alerts_unresolved_key" not in alert_idx
        ):
            # The scoped index allowed the same unresolved key on several
            # sites; the restored unscoped index does not. Resolve older
            # cross-site duplicates (rows preserved) before recreating it,
            # while resolved_at still exists.
            _resolve_duplicate_unresolved_alerts(bind, scope_by_site=False)

        for idx_name in indexes_to_drop:
            op.drop_index(idx_name, table_name="operational_alerts")

        if not alerts_existed:
            op.drop_table("operational_alerts")
        else:
            if alert_cols_to_drop:
                with op.batch_alter_table("operational_alerts") as batch_op:
                    for col_name in alert_cols_to_drop:
                        batch_op.drop_column(col_name)
            if (
                restore_old_index
                and restore_old_index.get("columns")
                and "uq_op_alerts_unresolved_key"
                not in _table_index_names(bind, sa.inspect(bind), "operational_alerts")
            ):
                where = restore_old_index.get("where")
                op.create_index(
                    "uq_op_alerts_unresolved_key",
                    "operational_alerts",
                    list(restore_old_index["columns"]),
                    unique=bool(restore_old_index.get("unique")),
                    sqlite_where=sa.text(where) if where else None,
                    postgresql_where=sa.text(where) if where else None,
                )

    if "worker_heartbeats" in existing:
        insp = sa.inspect(bind)
        hb_cols = {c["name"] for c in insp.get_columns("worker_heartbeats")}
        if state is None:
            hb_cols_to_drop = [
                col_name
                for col_name in (
                    "processing_failures",
                    "last_processed_at",
                    "restart_count",
                    "worker_group",
                )
                if col_name in hb_cols
            ]
        else:
            hb_cols_to_drop = [
                col_name
                for col_name in reversed(state.get("added_hb_cols", []))
                if col_name in hb_cols
            ]
        if hb_cols_to_drop:
            with op.batch_alter_table("worker_heartbeats") as batch_op:
                for col_name in hb_cols_to_drop:
                    batch_op.drop_column(col_name)

    if STATE_TABLE in existing:
        op.drop_table(STATE_TABLE)
