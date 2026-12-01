"""Distributed reliability, shared rate limits, replay state, and per-attempt webhook tables.

Revision ID: 0002_distributed_reliability
Revises: 0001_initial_schema
Create Date: 2026-12-01
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_distributed_reliability"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    if "rate_limit_buckets" not in existing:
        op.create_table(
            "rate_limit_buckets",
            sa.Column("namespace", sa.String(length=48), nullable=False),
            sa.Column("bucket_key", sa.String(length=160), nullable=False),
            sa.Column("updated_at_ms", sa.Float(), nullable=False, server_default="0"),
            sa.PrimaryKeyConstraint("namespace", "bucket_key", name="pk_rate_limit_buckets"),
        )

    if "rate_limit_entries" not in existing:
        op.create_table(
            "rate_limit_entries",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("namespace", sa.String(length=48), nullable=False),
            sa.Column("bucket_key", sa.String(length=160), nullable=False),
            sa.Column("created_at_ms", sa.Float(), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_rate_limit_entries_namespace", "rate_limit_entries", ["namespace"])
        op.create_index("ix_rate_limit_entries_bucket_key", "rate_limit_entries", ["bucket_key"])
        op.create_index("ix_rate_limit_entries_created_at_ms", "rate_limit_entries", ["created_at_ms"])
        op.create_index(
            "ix_rl_ns_key_ts",
            "rate_limit_entries",
            ["namespace", "bucket_key", "created_at_ms"],
        )

    if "revoked_session_nonces" not in existing:
        op.create_table(
            "revoked_session_nonces",
            sa.Column("nonce", sa.String(length=64), nullable=False),
            sa.Column("expires_at_ts", sa.Integer(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("nonce"),
        )
        op.create_index("ix_revoked_session_nonces_expires_at_ts", "revoked_session_nonces", ["expires_at_ts"])

    if "replay_trajectories" not in existing:
        op.create_table(
            "replay_trajectories",
            sa.Column("session_id", sa.String(length=64), nullable=False),
            sa.Column("scope", sa.String(length=64), nullable=False, server_default="global"),
            sa.Column("aspect_ratio", sa.Float(), nullable=False, server_default="1"),
            sa.Column("event_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("straightness", sa.Float(), nullable=False, server_default="0"),
            sa.Column("endpoints", sa.JSON(), nullable=False),
            sa.Column("resampled", sa.JSON(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("session_id"),
        )
        op.create_index("ix_replay_trajectories_scope", "replay_trajectories", ["scope"])
        op.create_index("ix_replay_trajectories_created_at", "replay_trajectories", ["created_at"])
        op.create_index("ix_replay_scope_created", "replay_trajectories", ["scope", "created_at"])

    if "runtime_config" not in existing:
        op.create_table(
            "runtime_config",
            sa.Column("key", sa.String(length=64), nullable=False),
            sa.Column("value", sa.JSON(), nullable=False),
            sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("key"),
        )

    if "webhook_deliveries" not in existing:
        op.create_table(
            "webhook_deliveries",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("event_id", sa.String(length=64), nullable=False),
            sa.Column("site_id", sa.String(length=64), nullable=False),
            sa.Column("session_id", sa.String(length=64), nullable=True),
            sa.Column("target_url", sa.String(length=512), nullable=False),
            sa.Column("target_url_redacted", sa.String(length=512), nullable=False),
            sa.Column("event_type", sa.String(length=48), nullable=False, server_default="session.high_risk"),
            sa.Column("payload", sa.JSON(), nullable=False),
            sa.Column("status", sa.String(length=24), nullable=False, server_default="pending"),
            sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="5"),
            sa.Column("next_attempt_at", sa.DateTime(), nullable=True),
            sa.Column("last_attempt_at", sa.DateTime(), nullable=True),
            sa.Column("delivered_at", sa.DateTime(), nullable=True),
            sa.Column("last_http_status", sa.Integer(), nullable=True),
            sa.Column("last_error", sa.Text(), nullable=True),
            sa.Column("response_snippet", sa.Text(), nullable=True),
            sa.Column("locked_by", sa.String(length=64), nullable=True),
            sa.Column("locked_at", sa.DateTime(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
            sa.ForeignKeyConstraint(["session_id"], ["sessions.session_id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["site_id"], ["sites.site_id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_webhook_deliveries_event_id", "webhook_deliveries", ["event_id"], unique=True)
        op.create_index("ix_webhook_deliveries_site_id", "webhook_deliveries", ["site_id"])
        op.create_index("ix_webhook_deliveries_session_id", "webhook_deliveries", ["session_id"])
        op.create_index("ix_webhook_deliveries_status", "webhook_deliveries", ["status"])
        op.create_index("ix_webhook_deliveries_next_attempt_at", "webhook_deliveries", ["next_attempt_at"])
        op.create_index("ix_webhook_deliveries_created_at", "webhook_deliveries", ["created_at"])
        op.create_index("ix_wh_status_next_attempt", "webhook_deliveries", ["status", "next_attempt_at"])
        op.create_index("ix_wh_site_created", "webhook_deliveries", ["site_id", "created_at"])

    if "webhook_delivery_attempts" not in existing:
        op.create_table(
            "webhook_delivery_attempts",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("delivery_id", sa.Integer(), nullable=False),
            sa.Column("attempt_number", sa.Integer(), nullable=False),
            sa.Column("worker_id", sa.String(length=64), nullable=True),
            sa.Column("started_at", sa.DateTime(), nullable=False),
            sa.Column("finished_at", sa.DateTime(), nullable=False),
            sa.Column("duration_ms", sa.Float(), nullable=False, server_default="0"),
            sa.Column("success", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("http_status", sa.Integer(), nullable=True),
            sa.Column("error_code", sa.String(length=64), nullable=True),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column("response_snippet", sa.Text(), nullable=True),
            sa.ForeignKeyConstraint(["delivery_id"], ["webhook_deliveries.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_webhook_delivery_attempts_delivery_id", "webhook_delivery_attempts", ["delivery_id"])
        op.create_index(
            "ix_wh_attempts_delivery_num",
            "webhook_delivery_attempts",
            ["delivery_id", "attempt_number"],
        )


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())

    for table_name in (
        "webhook_delivery_attempts",
        "webhook_deliveries",
        "runtime_config",
        "replay_trajectories",
        "revoked_session_nonces",
        "rate_limit_entries",
        "rate_limit_buckets",
    ):
        if table_name in existing:
            op.drop_table(table_name)
