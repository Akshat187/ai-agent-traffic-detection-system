"""Add shadow_gate_decisions table for Option A shadow-only prevention gate.

Revision ID: 0009_shadow_gate_decisions
Revises: 0008_user_status_length
Create Date: 2027-01-01

Additive migration only: creates ``shadow_gate_decisions`` and its indexes.
No existing tables or columns are modified or dropped.
"""

from alembic import op
import sqlalchemy as sa

revision = "0009_shadow_gate_decisions"
down_revision = "0008_user_status_length"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    existing = set(sa.inspect(bind).get_table_names())
    if "shadow_gate_decisions" in existing:
        return

    op.create_table(
        "shadow_gate_decisions",
        sa.Column("decision_id", sa.String(length=64), primary_key=True, nullable=False),
        sa.Column("site_id", sa.String(length=64), nullable=False),
        sa.Column("session_id", sa.String(length=64), nullable=True),
        sa.Column("http_method", sa.String(length=16), nullable=False, server_default="POST"),
        sa.Column("endpoint", sa.String(length=256), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("user_ctx_hash", sa.String(length=64), nullable=True),
        sa.Column("action_hash", sa.String(length=64), nullable=True),
        sa.Column("mode", sa.String(length=16), nullable=False, server_default="shadow"),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("model_version", sa.String(length=64), nullable=False),
        sa.Column("server_verdict", sa.String(length=32), nullable=False),
        sa.Column("server_risk_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("server_confidence", sa.Float(), nullable=False, server_default="0"),
        sa.Column("shadow_decision", sa.String(length=24), nullable=False),
        sa.Column("probabilities_json", sa.JSON(), nullable=False),
        sa.Column("latency_ms", sa.Float(), nullable=False, server_default="0"),
        sa.Column("fallback_used", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("failure_reason", sa.String(length=256), nullable=True),
        sa.Column("client_label_ignored", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("ignored_client_fields", sa.JSON(), nullable=False),
        sa.Column("outcome_unchanged", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("original_outcome_status", sa.Integer(), nullable=True),
        sa.Column("reason_codes", sa.JSON(), nullable=False),
        sa.Column("protected_action", sa.String(length=128), nullable=True),
        sa.Column("token_nonce_hash", sa.String(length=64), nullable=True),
        sa.Column("token_status", sa.String(length=16), nullable=True),
        sa.Column("token_expires_at", sa.DateTime(), nullable=True),
        sa.Column("redeemed_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("site_id", "endpoint", "idempotency_key", name="uq_shadow_gate_idempotency"),
    )
    op.create_index("ix_shadow_gate_token_nonce", "shadow_gate_decisions", ["token_nonce_hash"])
    op.create_index("ix_shadow_gate_site_id", "shadow_gate_decisions", ["site_id"])
    op.create_index("ix_shadow_gate_session_id", "shadow_gate_decisions", ["session_id"])
    op.create_index("ix_shadow_gate_created_at", "shadow_gate_decisions", ["created_at"])
    op.create_index("ix_shadow_gate_site_created", "shadow_gate_decisions", ["site_id", "created_at"])
    op.create_index("ix_shadow_gate_site_decision", "shadow_gate_decisions", ["site_id", "shadow_decision"])
    op.create_index("ix_shadow_gate_session_created", "shadow_gate_decisions", ["session_id", "created_at"])


def downgrade() -> None:
    bind = op.get_bind()
    existing = set(sa.inspect(bind).get_table_names())
    if "shadow_gate_decisions" not in existing:
        return
    for idx in (
        "ix_shadow_gate_token_nonce",
        "ix_shadow_gate_session_created",
        "ix_shadow_gate_site_decision",
        "ix_shadow_gate_site_created",
        "ix_shadow_gate_created_at",
        "ix_shadow_gate_session_id",
        "ix_shadow_gate_site_id",
    ):
        op.drop_index(idx, table_name="shadow_gate_decisions")
    op.drop_table("shadow_gate_decisions")
