"""Production observability and operational alerting schema additions.

Revision ID: 0006_observability_alerts
Revises: 0005_durable_ws_delivery
Create Date: 2026-12-09
"""

from alembic import context, op
import sqlalchemy as sa

revision = "0006_observability_alerts"
down_revision = "0005_durable_ws_delivery"
branch_labels = None
depends_on = None


def _table_index_names(bind, insp, table_name: str) -> set[str]:
    if bind.dialect.name == "sqlite":
        rows = bind.execute(
            sa.text(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = :t"
            ),
            {"t": table_name},
        ).fetchall()
        return {str(r[0]) for r in rows if r and r[0]}
    return {i["name"] for i in insp.get_indexes(table_name)}


def upgrade() -> None:
    is_offline = context.is_offline_mode()
    if is_offline:
        existing = {"worker_heartbeats"}
        hb_cols: set[str] = set()
    else:
        bind = op.get_bind()
        insp = sa.inspect(bind)
        existing = set(insp.get_table_names())
        hb_cols = (
            {c["name"] for c in insp.get_columns("worker_heartbeats")}
            if "worker_heartbeats" in existing
            else set()
        )

    if "worker_heartbeats" in existing:
        if "worker_group" not in hb_cols:
            op.add_column(
                "worker_heartbeats",
                sa.Column(
                    "worker_group",
                    sa.String(length=64),
                    nullable=False,
                    server_default="api",
                ),
            )
        if "restart_count" not in hb_cols:
            op.add_column(
                "worker_heartbeats",
                sa.Column(
                    "restart_count",
                    sa.Integer(),
                    nullable=False,
                    server_default="0",
                ),
            )
        if "last_processed_at" not in hb_cols:
            op.add_column(
                "worker_heartbeats",
                sa.Column("last_processed_at", sa.DateTime(), nullable=True),
            )
        if "processing_failures" not in hb_cols:
            op.add_column(
                "worker_heartbeats",
                sa.Column(
                    "processing_failures",
                    sa.Integer(),
                    nullable=False,
                    server_default="0",
                ),
            )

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
        alert_indexes = _table_index_names(bind, insp, "operational_alerts")

    if "uq_op_alerts_unresolved_key" in alert_indexes:
        op.drop_index("uq_op_alerts_unresolved_key", table_name="operational_alerts")
        alert_indexes.discard("uq_op_alerts_unresolved_key")

    for idx_name, cols in (
        ("ix_operational_alerts_alert_key", ["alert_key"]),
        ("ix_operational_alerts_severity", ["severity"]),
        ("ix_operational_alerts_component", ["component"]),
        ("ix_operational_alerts_event_type", ["event_type"]),
        ("ix_operational_alerts_status", ["status"]),
        ("ix_operational_alerts_site_id", ["site_id"]),
        ("ix_operational_alerts_last_seen_at", ["last_seen_at"]),
        ("ix_op_alerts_status_last_seen", ["status", "last_seen_at"]),
        ("ix_op_alerts_key_status", ["alert_key", "status"]),
    ):
        if idx_name not in alert_indexes:
            op.create_index(idx_name, "operational_alerts", cols)

    if "uq_op_alerts_unresolved_scope_key" not in alert_indexes:
        op.create_index(
            "uq_op_alerts_unresolved_scope_key",
            "operational_alerts",
            [sa.text("COALESCE(site_id, '')"), "alert_key"],
            unique=True,
            sqlite_where=sa.text("status IN ('active', 'acknowledged')"),
            postgresql_where=sa.text("status IN ('active', 'acknowledged')"),
        )


def downgrade() -> None:
    if context.is_offline_mode():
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

    if "operational_alerts" in existing:
        alert_idx = _table_index_names(bind, insp, "operational_alerts")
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
        ):
            if idx_name in alert_idx:
                op.drop_index(idx_name, table_name="operational_alerts")
        op.drop_table("operational_alerts")

    if "worker_heartbeats" in existing:
        hb_cols = {c["name"] for c in insp.get_columns("worker_heartbeats")}
        with op.batch_alter_table("worker_heartbeats") as batch_op:
            for col_name in (
                "processing_failures",
                "last_processed_at",
                "restart_count",
                "worker_group",
            ):
                if col_name in hb_cols:
                    batch_op.drop_column(col_name)
