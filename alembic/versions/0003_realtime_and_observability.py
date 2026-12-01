"""Shared realtime event bus, aggregated metrics, and worker heartbeat tables.

Revision ID: 0003_realtime_and_observability
Revises: 0002_distributed_reliability
Create Date: 2026-12-02
"""
from alembic import op
import sqlalchemy as sa

revision = "0003_realtime_and_observability"
down_revision = "0002_distributed_reliability"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    if "realtime_events" not in existing:
        op.create_table(
            "realtime_events",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("event_id", sa.String(length=64), nullable=False),
            sa.Column("event_type", sa.String(length=48), nullable=False, server_default="session.classified"),
            sa.Column("site_id", sa.String(length=64), nullable=True),
            sa.Column("session_id", sa.String(length=64), nullable=True),
            sa.Column("is_alert", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("origin_worker", sa.String(length=80), nullable=False),
            sa.Column("payload", sa.JSON(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_realtime_events_event_id", "realtime_events", ["event_id"], unique=True)
        op.create_index("ix_realtime_events_site_id", "realtime_events", ["site_id"])
        op.create_index("ix_realtime_events_session_id", "realtime_events", ["session_id"])
        op.create_index("ix_realtime_events_is_alert", "realtime_events", ["is_alert"])
        op.create_index("ix_realtime_events_created_at", "realtime_events", ["created_at"])
        op.create_index("ix_rt_created_id", "realtime_events", ["created_at", "id"])
        op.create_index("ix_rt_alert_id", "realtime_events", ["is_alert", "id"])

    if "metric_aggregates" not in existing:
        op.create_table(
            "metric_aggregates",
            sa.Column("metric_key", sa.String(length=160), nullable=False),
            sa.Column("value", sa.Float(), nullable=False, server_default="0"),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("metric_key"),
        )

    if "worker_heartbeats" not in existing:
        op.create_table(
            "worker_heartbeats",
            sa.Column("worker_id", sa.String(length=80), nullable=False),
            sa.Column("pid", sa.Integer(), nullable=False),
            sa.Column("hostname", sa.String(length=128), nullable=False),
            sa.Column("status", sa.String(length=24), nullable=False, server_default="healthy"),
            sa.Column("redis_status", sa.String(length=24), nullable=False, server_default="not_configured"),
            sa.Column("ws_connections", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("started_at", sa.DateTime(), nullable=False),
            sa.Column("last_heartbeat_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("worker_id"),
        )
        op.create_index("ix_worker_heartbeats_last_heartbeat_at", "worker_heartbeats", ["last_heartbeat_at"])


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    for table_name in (
        "worker_heartbeats",
        "metric_aggregates",
        "realtime_events",
    ):
        if table_name in existing:
            op.drop_table(table_name)
