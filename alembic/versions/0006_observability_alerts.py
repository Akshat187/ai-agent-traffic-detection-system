"""Production observability and operational alerting schema additions.

Revision ID: 0006_observability_alerts
Revises: 0005_durable_ws_delivery
Create Date: 2026-12-09
"""

from datetime import datetime, timezone
import json
import re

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
    added_cols: list[str] = []
    for col_name, column in _alert_column_specs():
        if col_name not in existing_cols:
            op.add_column("operational_alerts", column)
            added_cols.append(col_name)
    return added_cols


def _alert_column_specs() -> tuple:
    """Columns 0006 adds to a pre-existing operational_alerts table."""
    return (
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


def _resolving_excludes_rows(where: str | None) -> bool:
    """True if marking a row resolved removes it from the index predicate.

    Only recognised unresolved-status predicates qualify (including the
    PostgreSQL deparsed ``status = ANY (ARRAY['active', ...])`` form), and
    only as a conjunction: an ``OR`` branch could keep a resolved row in
    the index, so those predicates fail closed instead.
    """
    if not where:
        return False
    lowered = where.lower()
    if re.search(r"\bor\b", lowered) or "status" not in lowered:
        return False
    if re.search(r"status[^)]*(?:not\s+in|<>|!=)\s*\(?\s*'resolved'", lowered):
        return True
    mentions_unresolved = bool(re.search(r"\b(?:active|acknowledged)\b", lowered))
    mentions_resolved = bool(re.search(r"\bresolved\b", lowered))
    return mentions_unresolved and not mentions_resolved


def _restore_duplicate_groups(bind, columns: list[str], where: str | None):
    """Duplicate key groups under the restored index definition.

    Honours the captured columns and WHERE exactly, and excludes NULL keys
    (a unique index permits any number of them on SQLite and PostgreSQL).
    Grouping in SQL also honours column collation, unlike Python equality.
    """
    cols_sql = ", ".join(columns)
    conditions = [f"{col} IS NOT NULL" for col in columns]
    if where:
        conditions.append(f"({where})")
    return bind.execute(
        sa.text(
            f"SELECT {cols_sql}, COUNT(*) FROM operational_alerts "
            f"WHERE {' AND '.join(conditions)} "
            f"GROUP BY {cols_sql} HAVING COUNT(*) > 1"
        )
    ).fetchall()


def _preflight_restore_old_index(
    bind,
    restore_old_index: dict,
    alert_cols_to_drop: list[str],
    current_alert_cols: set[str],
) -> None:
    """Validate (and if safely possible, prepare) old-index restoration.

    Runs BEFORE any destructive downgrade step so a restore that cannot
    succeed fails cleanly with the scoped index, columns, rows and version
    stamp intact, instead of wedging the database half-downgraded.
    Duplicate rows are preserved: where the captured predicate is an
    unresolved-status filter, older duplicates are marked resolved
    (newest wins), exactly as upgrade dedup does. Where resolving cannot
    exclude rows from the restored index — e.g. a non-partial unique
    index, under which resolved history rows are still indexed and
    resolving them again changes nothing — downgrade refuses and the
    operator must remove/rename the conflicting rows manually, then retry.
    """
    columns = restore_old_index.get("columns")
    if not columns or not all(
        isinstance(c, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", c)
        for c in columns
    ):
        raise RuntimeError(
            "Refusing 0006 downgrade before dropping anything: the captured "
            "pre-0006 index uq_op_alerts_unresolved_key has no restorable "
            f"column list (columns={columns!r}); it may be an expression "
            "index. Restore it manually, then retry the downgrade."
        )
    remaining_cols = current_alert_cols - set(alert_cols_to_drop)
    missing = [c for c in columns if c not in remaining_cols]
    where = restore_old_index.get("where")
    where_dropped = [
        c
        for c in alert_cols_to_drop
        if where and re.search(rf"\b{re.escape(c)}\b", where)
    ]
    if missing or where_dropped:
        raise RuntimeError(
            "Refusing 0006 downgrade before dropping anything: restoring "
            "uq_op_alerts_unresolved_key needs column(s) "
            f"{missing + where_dropped} that would not exist after the "
            "downgrade. Fix the recorded 0006 state manually, then retry."
        )
    if not restore_old_index.get("unique"):
        return
    groups = _restore_duplicate_groups(bind, list(columns), where)
    if not groups:
        return
    if not _resolving_excludes_rows(where):
        example = ", ".join(
            f"{col}={value!r}" for col, value in zip(columns, groups[0][:-1])
        )
        raise RuntimeError(
            "Refusing 0006 downgrade before dropping anything: restoring "
            "the pre-0006 unique index uq_op_alerts_unresolved_key "
            f"(columns={list(columns)}, where={where!r}) would fail because "
            f"{len(groups)} duplicate key group(s) exist under that "
            f"definition (e.g. {example}). Marking rows resolved cannot "
            "exclude them from this index, and rows are never deleted by "
            "this migration. Remove or rename the conflicting rows "
            "manually, then retry the downgrade; the scoped index and all "
            "data are untouched."
        )
    # Resolve older duplicates per duplicate group, newest wins. Equality
    # on the group values uses column collation, matching the index.
    last_expr = "last_seen_at" if "last_seen_at" in current_alert_cols else "NULL"
    first_expr = "first_seen_at" if "first_seen_at" in current_alert_cols else "NULL"
    fallback_resolved_at = datetime.now(timezone.utc).replace(tzinfo=None)
    for group in groups:
        conditions = [f"{col} = :g{i}" for i, col in enumerate(columns)]
        if where:
            conditions.append(f"({where})")
        rows = bind.execute(
            sa.text(
                f"SELECT id, {last_expr}, {first_expr} FROM operational_alerts "
                f"WHERE {' AND '.join(conditions)} "
                f"ORDER BY CASE WHEN {last_expr} IS NULL THEN 1 ELSE 0 END ASC, "
                f"{last_expr} DESC, "
                f"CASE WHEN {first_expr} IS NULL THEN 1 ELSE 0 END ASC, "
                f"{first_expr} DESC, id DESC"
            ),
            {f"g{i}": value for i, value in enumerate(group[:-1])},
        ).fetchall()
        for row in rows[1:]:
            try:
                resolved_ts = (
                    _coerce_datetime(row[1])
                    or _coerce_datetime(row[2])
                    or fallback_resolved_at
                )
            except (TypeError, ValueError):
                resolved_ts = fallback_resolved_at
            if "resolved_at" in current_alert_cols:
                bind.execute(
                    sa.text(
                        "UPDATE operational_alerts SET status = 'resolved', "
                        "resolved_at = COALESCE(resolved_at, :resolved_at) "
                        "WHERE id = :id"
                    ).bindparams(sa.bindparam("resolved_at", type_=sa.DateTime())),
                    {"id": row[0], "resolved_at": resolved_ts},
                )
            else:
                bind.execute(
                    sa.text(
                        "UPDATE operational_alerts SET status = 'resolved' "
                        "WHERE id = :id"
                    ),
                    {"id": row[0]},
                )
    remaining = _restore_duplicate_groups(bind, list(columns), where)
    if remaining:
        raise RuntimeError(
            "Refusing 0006 downgrade before dropping anything: duplicate "
            "rows still violate the pre-0006 unique index "
            "uq_op_alerts_unresolved_key after resolving older duplicates "
            f"({len(remaining)} group(s) left). Remove or rename the "
            "conflicting rows manually, then retry the downgrade."
        )


def _save_online_state(
    bind,
    existing_tables: set[str],
    alerts_existed: bool,
    added_alert_cols: list[str],
    added_alert_indexes: list[str],
    added_hb_cols: list[str],
    dropped_old_unresolved_index: dict | None = None,
) -> None:
    # Inspect afresh: upgrade saves state before its DDL and again at the
    # end, so the caller's table snapshot may predate the state table.
    if STATE_TABLE not in sa.inspect(bind).get_table_names():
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

    if not is_offline:
        # Record rollback state BEFORE any destructive DDL. SQLite DDL is
        # non-transactional, so a mid-upgrade failure (index-name collision,
        # kill, disk full) persists whatever already ran; saving state only
        # at the end lost both the captured old-index definition and the
        # record of added columns/indexes, and the retry then recorded
        # added_*=[] because they "already existed". The plan below is
        # exactly what the steps after it add/drop; the final save merges
        # the actually-added sets into it. On PostgreSQL this is inside
        # the migration transaction and rolls back with everything else.
        planned_hb_cols = (
            [name for name, _ in HB_COLUMN_SPECS if name not in hb_cols]
            if "worker_heartbeats" in existing
            else []
        )
        if alerts_existed:
            current_alert_cols = {
                c["name"] for c in insp.get_columns("operational_alerts")
            }
            current_alert_indexes = _table_index_names(
                bind, insp, "operational_alerts"
            )
            planned_alert_cols = [
                name
                for name, _ in _alert_column_specs()
                if name not in current_alert_cols
            ]
            planned_alert_indexes = [
                name
                for name, _ in ALERT_INDEX_SPECS
                if name not in current_alert_indexes
            ]
            if "uq_op_alerts_unresolved_scope_key" not in current_alert_indexes:
                planned_alert_indexes.append("uq_op_alerts_unresolved_scope_key")
            if "uq_op_alerts_unresolved_key" in current_alert_indexes:
                dropped_old_unresolved_index = _index_definition(
                    insp, "operational_alerts", "uq_op_alerts_unresolved_key"
                )
        else:
            planned_alert_cols = []
            planned_alert_indexes = [name for name, _ in ALERT_INDEX_SPECS] + [
                "uq_op_alerts_unresolved_scope_key"
            ]
        _save_online_state(
            bind=bind,
            existing_tables=existing,
            alerts_existed=alerts_existed,
            added_alert_cols=planned_alert_cols,
            added_alert_indexes=planned_alert_indexes,
            added_hb_cols=planned_hb_cols,
            dropped_old_unresolved_index=dropped_old_unresolved_index,
        )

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
            try:
                state = json.loads(row[0])
            except (TypeError, ValueError) as exc:
                raise RuntimeError(
                    "Refusing 0006 downgrade before dropping anything: "
                    f"{STATE_TABLE} state is unreadable ({exc}); without it "
                    "the downgrade cannot prove which objects 0006 added."
                ) from exc
            if not isinstance(state, dict) or not all(
                isinstance(state.get(key, []), list)
                and all(isinstance(item, str) for item in state.get(key, []))
                for key in (
                    "added_alert_cols",
                    "added_alert_indexes",
                    "added_hb_cols",
                )
            ) or not isinstance(
                state.get("dropped_old_unresolved_index"), (dict, type(None))
            ):
                raise RuntimeError(
                    "Refusing 0006 downgrade before dropping anything: "
                    f"{STATE_TABLE} state has an unexpected shape; without "
                    "trustworthy state the downgrade cannot prove which "
                    "objects 0006 added."
                )

    hb_cols = (
        {c["name"] for c in insp.get_columns("worker_heartbeats")}
        if "worker_heartbeats" in existing
        else set()
    )
    hb_0006_cols_present = [
        name for name, _ in HB_COLUMN_SPECS if name in hb_cols
    ]

    if state is None:
        # Fail closed. Without recorded state there is no proof which
        # objects 0006 added and which pre-date it: guessing destroyed
        # pre-existing heartbeat columns/data and half-downgraded schemas
        # upgraded offline (offline upgrade writes no state). Refuse
        # while anything that could be pre-existing is present; only a
        # database with no 0006 objects at all downgrades as a no-op.
        blockers: list[str] = []
        if "operational_alerts" in existing:
            blockers.append("operational_alerts table")
        if hb_0006_cols_present:
            blockers.append(
                "worker_heartbeats column(s) " + ", ".join(hb_0006_cols_present)
            )
        if blockers:
            raise RuntimeError(
                "Refusing 0006 downgrade before dropping anything: "
                f"{STATE_TABLE} state is absent, so it cannot be proven "
                "which objects 0006 added, and the following could "
                f"pre-date 0006: {'; '.join(blockers)}. This happens after "
                "an offline upgrade (which writes no state) or if the "
                "state table was removed. Restore/reconstruct the state "
                "or downgrade manually; nothing has been dropped."
            )
        if STATE_TABLE in existing:
            op.drop_table(STATE_TABLE)
        return

    # Plan the whole downgrade, preflight the old-index restore, and only
    # then drop anything, so an impossible restore cannot wedge the DB.
    alerts_existed = bool(state.get("operational_alerts_existed", False))
    alert_idx: set[str] = set()
    indexes_to_drop: list[str] = []
    alert_cols_to_drop: list[str] = []
    restore_old_index: dict | None = None
    current_alert_cols: set[str] = set()
    if "operational_alerts" in existing:
        alert_idx = _table_index_names(bind, insp, "operational_alerts")
        current_alert_cols = {
            c["name"] for c in insp.get_columns("operational_alerts")
        }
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
        else:
            indexes_to_drop = [
                idx_name
                for idx_name in reversed(state.get("added_alert_indexes", []))
                if idx_name in alert_idx
            ]
            alert_cols_to_drop = [
                col_name
                for col_name in reversed(state.get("added_alert_cols", []))
                if col_name in current_alert_cols
            ]
            restore_old_index = state.get("dropped_old_unresolved_index")

    hb_cols_to_drop = [
        col_name
        for col_name in reversed(state.get("added_hb_cols", []))
        if col_name in hb_cols
    ]

    if (
        restore_old_index
        and "operational_alerts" in existing
        and "uq_op_alerts_unresolved_key" not in alert_idx
    ):
        _preflight_restore_old_index(
            bind, restore_old_index, alert_cols_to_drop, current_alert_cols
        )

    if "operational_alerts" in existing:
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

    if hb_cols_to_drop:
        with op.batch_alter_table("worker_heartbeats") as batch_op:
            for col_name in hb_cols_to_drop:
                batch_op.drop_column(col_name)

    if STATE_TABLE in existing:
        op.drop_table(STATE_TABLE)
