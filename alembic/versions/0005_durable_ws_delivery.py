"""Durable WebSocket event delivery extensions: consumer cursors, ACKs, and retention metadata.

Revision ID: 0005_durable_ws_delivery
Revises: 0004_multi_user_rbac
Create Date: 2026-12-02
"""

from alembic import context, op
import sqlalchemy as sa
from sqlalchemy import text

revision = "0005_durable_ws_delivery"
down_revision = "0004_multi_user_rbac"
branch_labels = None
depends_on = None


def upgrade() -> None:
    is_offline = context.is_offline_mode()
    if is_offline:
        existing = {"realtime_events"}
        rt_cols: set[str] = set()
        rt_idx: set[str] = set()
    else:
        bind = op.get_bind()
        insp = sa.inspect(bind)
        existing = set(insp.get_table_names())
        rt_cols = (
            {c["name"] for c in insp.get_columns("realtime_events")}
            if "realtime_events" in existing
            else set()
        )
        rt_idx = (
            {i["name"] for i in insp.get_indexes("realtime_events")}
            if "realtime_events" in existing
            else set()
        )

    if "realtime_events" in existing:
        if "sequence_key" not in rt_cols:
            op.add_column(
                "realtime_events",
                sa.Column("sequence_key", sa.String(length=160), nullable=True),
            )
        if "commit_seq" not in rt_cols:
            op.add_column(
                "realtime_events",
                sa.Column("commit_seq", sa.BigInteger(), nullable=True),
            )
        if "expires_at" not in rt_cols:
            op.add_column(
                "realtime_events",
                sa.Column("expires_at", sa.DateTime(), nullable=True),
            )
        op.execute(
            text("UPDATE realtime_events SET commit_seq = id WHERE commit_seq IS NULL")
        )
        if "ix_realtime_events_sequence_key" not in rt_idx:
            op.create_index(
                "ix_realtime_events_sequence_key",
                "realtime_events",
                ["sequence_key"],
            )
        if "ix_realtime_events_expires_at" not in rt_idx:
            op.create_index(
                "ix_realtime_events_expires_at",
                "realtime_events",
                ["expires_at"],
            )
        if "ix_rt_site_id_id" not in rt_idx:
            op.create_index(
                "ix_rt_site_id_id",
                "realtime_events",
                ["site_id", "id"],
            )
        if "ix_rt_commit_seq" not in rt_idx:
            op.create_index(
                "ix_rt_commit_seq",
                "realtime_events",
                ["commit_seq"],
                unique=True,
            )
        if "ix_rt_site_commit_seq" not in rt_idx:
            op.create_index(
                "ix_rt_site_commit_seq",
                "realtime_events",
                ["site_id", "commit_seq"],
            )
        if "ix_rt_unpromoted" not in rt_idx:
            op.create_index(
                "ix_rt_unpromoted",
                "realtime_events",
                ["id"],
                postgresql_where=text("commit_seq IS NULL"),
                sqlite_where=text("commit_seq IS NULL"),
            )

    if "realtime_delivery_seq" not in existing:
        op.create_table(
            "realtime_delivery_seq",
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column(
                "last_commit_seq", sa.BigInteger(), nullable=False, server_default="0"
            ),
            sa.Column(
                "updated_at",
                sa.DateTime(),
                nullable=False,
                server_default=sa.func.now(),
            ),
            sa.PrimaryKeyConstraint("id"),
        )
        if "realtime_events" in existing:
            op.execute(
                text(
                    "INSERT INTO realtime_delivery_seq (id, last_commit_seq, updated_at) "
                    "SELECT 1, COALESCE(MAX(commit_seq), 0), CURRENT_TIMESTAMP FROM realtime_events"
                )
            )
        else:
            op.execute(
                text(
                    "INSERT INTO realtime_delivery_seq (id, last_commit_seq, updated_at) "
                    "VALUES (1, 0, CURRENT_TIMESTAMP)"
                )
            )

    if "realtime_consumer_cursors" not in existing:
        op.create_table(
            "realtime_consumer_cursors",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("consumer_key", sa.String(length=160), nullable=False),
            sa.Column("user_id", sa.String(length=64), nullable=True),
            sa.Column("client_id", sa.String(length=80), nullable=False),
            sa.Column(
                "site_scope", sa.String(length=64), nullable=False, server_default="ALL"
            ),
            sa.Column(
                "last_acked_cursor", sa.BigInteger(), nullable=False, server_default="0"
            ),
            sa.Column("last_acked_event_id", sa.String(length=64), nullable=True),
            sa.Column("last_seen_at", sa.DateTime(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(
            "ix_realtime_consumer_cursors_consumer_key",
            "realtime_consumer_cursors",
            ["consumer_key"],
            unique=True,
        )
        op.create_index(
            "ix_realtime_consumer_cursors_user_id",
            "realtime_consumer_cursors",
            ["user_id"],
        )
        op.create_index(
            "ix_realtime_consumer_cursors_last_seen_at",
            "realtime_consumer_cursors",
            ["last_seen_at"],
        )

    if "realtime_event_acks" not in existing:
        op.create_table(
            "realtime_event_acks",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("consumer_key", sa.String(length=160), nullable=False),
            sa.Column("event_id", sa.String(length=64), nullable=False),
            sa.Column(
                "event_cursor", sa.BigInteger(), nullable=False, server_default="0"
            ),
            sa.Column("acked_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint(
                "consumer_key", "event_id", name="uq_rt_ack_consumer_event"
            ),
        )
        op.create_index(
            "ix_realtime_event_acks_consumer_key",
            "realtime_event_acks",
            ["consumer_key"],
        )
        op.create_index(
            "ix_realtime_event_acks_event_id",
            "realtime_event_acks",
            ["event_id"],
        )
        op.create_index(
            "ix_realtime_event_acks_event_cursor",
            "realtime_event_acks",
            ["event_cursor"],
        )
        op.create_index(
            "ix_realtime_event_acks_acked_at",
            "realtime_event_acks",
            ["acked_at"],
        )
        op.create_index(
            "ix_rt_ack_consumer_cursor",
            "realtime_event_acks",
            ["consumer_key", "event_cursor"],
        )

    if "realtime_event_deliveries" not in existing:
        op.create_table(
            "realtime_event_deliveries",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("consumer_key", sa.String(length=160), nullable=False),
            sa.Column("event_id", sa.String(length=64), nullable=False),
            sa.Column(
                "event_cursor", sa.BigInteger(), nullable=False, server_default="0"
            ),
            sa.Column("site_id", sa.String(length=64), nullable=True),
            sa.Column(
                "delivery_channel",
                sa.String(length=16),
                nullable=False,
                server_default="ws",
            ),
            sa.Column("delivered_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint(
                "consumer_key", "event_id", name="uq_rt_deliv_consumer_event"
            ),
        )
        op.create_index(
            "ix_realtime_event_deliveries_consumer_key",
            "realtime_event_deliveries",
            ["consumer_key"],
        )
        op.create_index(
            "ix_realtime_event_deliveries_event_id",
            "realtime_event_deliveries",
            ["event_id"],
        )
        op.create_index(
            "ix_realtime_event_deliveries_event_cursor",
            "realtime_event_deliveries",
            ["event_cursor"],
        )
        op.create_index(
            "ix_realtime_event_deliveries_site_id",
            "realtime_event_deliveries",
            ["site_id"],
        )
        op.create_index(
            "ix_realtime_event_deliveries_delivered_at",
            "realtime_event_deliveries",
            ["delivered_at"],
        )
        op.create_index(
            "ix_rt_deliv_consumer_cursor",
            "realtime_event_deliveries",
            ["consumer_key", "event_cursor"],
        )


def downgrade() -> None:
    if context.is_offline_mode():
        for table_name in (
            "realtime_event_deliveries",
            "realtime_event_acks",
            "realtime_consumer_cursors",
            "realtime_delivery_seq",
        ):
            op.drop_table(table_name)
        for idx_name in (
            "ix_rt_unpromoted",
            "ix_rt_site_commit_seq",
            "ix_rt_commit_seq",
            "ix_rt_site_id_id",
            "ix_realtime_events_expires_at",
            "ix_realtime_events_sequence_key",
        ):
            op.drop_index(idx_name, table_name="realtime_events")
        for col_name in ("expires_at", "commit_seq", "sequence_key"):
            op.drop_column("realtime_events", col_name)
        return

    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    for table_name in (
        "realtime_event_deliveries",
        "realtime_event_acks",
        "realtime_consumer_cursors",
        "realtime_delivery_seq",
    ):
        if table_name in existing:
            op.drop_table(table_name)

    if "realtime_events" in existing:
        rt_cols = {c["name"] for c in insp.get_columns("realtime_events")}
        rt_idx = {i["name"] for i in insp.get_indexes("realtime_events")}
        with op.batch_alter_table("realtime_events") as batch_op:
            for idx_name in (
                "ix_rt_unpromoted",
                "ix_rt_site_commit_seq",
                "ix_rt_commit_seq",
                "ix_rt_site_id_id",
                "ix_realtime_events_expires_at",
                "ix_realtime_events_sequence_key",
            ):
                if idx_name in rt_idx:
                    batch_op.drop_index(idx_name)
            for col_name in ("expires_at", "commit_seq", "sequence_key"):
                if col_name in rt_cols:
                    batch_op.drop_column(col_name)
