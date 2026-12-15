"""Public sign-up email verification, terms acceptance and site ownership.

Revision ID: 0007_signup_ownership
Revises: 0006_observability_alerts
Create Date: 2026-12-15
"""

from alembic import op
import sqlalchemy as sa

revision = "0007_signup_ownership"
down_revision = "0006_observability_alerts"
branch_labels = None
depends_on = None


def _offline():
    return op.get_context().as_sql


def _columns(bind, table):
    if _offline():
        return set()
    insp = sa.inspect(bind)
    if table not in insp.get_table_names():
        return set()
    return {c["name"] for c in insp.get_columns(table)}


def _add_column_if_missing(bind, table, column):
    if column.name not in _columns(bind, table):
        op.add_column(table, column)


def upgrade() -> None:
    bind = op.get_bind()
    _add_column_if_missing(bind, "users", sa.Column("email_verified_at", sa.DateTime(), nullable=True))
    _add_column_if_missing(bind, "users", sa.Column("terms_accepted_at", sa.DateTime(), nullable=True))
    _add_column_if_missing(bind, "users", sa.Column("terms_version", sa.String(length=32), nullable=True))
    _add_column_if_missing(
        bind,
        "sites",
        sa.Column(
            "ownership_status",
            sa.String(length=32),
            nullable=False,
            server_default="legacy_unverified",
        ),
    )
    _add_column_if_missing(bind, "sites", sa.Column("ownership_verified_at", sa.DateTime(), nullable=True))
    _add_column_if_missing(bind, "sites", sa.Column("ownership_token_hash", sa.String(length=128), nullable=True))
    _add_column_if_missing(bind, "sites", sa.Column("ownership_token_created_at", sa.DateTime(), nullable=True))

    insp = None if _offline() else sa.inspect(bind)
    if _offline() or "email_verification_tokens" not in insp.get_table_names():
        op.create_table(
            "email_verification_tokens",
            sa.Column("id", sa.String(length=64), primary_key=True),
            sa.Column(
                "user_id",
                sa.String(length=64),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("token_hash", sa.String(length=128), nullable=False, unique=True),
            sa.Column("expires_at", sa.DateTime(), nullable=False),
            sa.Column("used_at", sa.DateTime(), nullable=True),
            sa.Column("requested_ip", sa.String(length=64), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
    existing_indexes = (
        set()
        if _offline()
        else {i["name"] for i in sa.inspect(bind).get_indexes("email_verification_tokens")}
    )
    for name, cols in (
        ("ix_email_verification_tokens_user_id", ["user_id"]),
        ("ix_email_verification_tokens_token_hash", ["token_hash"]),
        ("ix_email_verification_tokens_expires_at", ["expires_at"]),
    ):
        if name not in existing_indexes:
            op.create_index(name, "email_verification_tokens", cols)
    site_indexes = (
        set() if _offline() else {i["name"] for i in sa.inspect(bind).get_indexes("sites")}
    )
    if "ix_sites_ownership_status" not in site_indexes:
        op.create_index("ix_sites_ownership_status", "sites", ["ownership_status"])


def downgrade() -> None:
    bind = op.get_bind()
    if _offline():
        op.drop_table("email_verification_tokens")
        op.drop_index("ix_sites_ownership_status", table_name="sites")
    else:
        insp = sa.inspect(bind)
        if "email_verification_tokens" in insp.get_table_names():
            op.drop_table("email_verification_tokens")
        if "sites" in insp.get_table_names():
            site_indexes = {i["name"] for i in sa.inspect(bind).get_indexes("sites")}
            if "ix_sites_ownership_status" in site_indexes:
                op.drop_index("ix_sites_ownership_status", table_name="sites")
    for table, columns in (
        ("sites", ("ownership_token_created_at", "ownership_token_hash", "ownership_verified_at", "ownership_status")),
        ("users", ("terms_version", "terms_accepted_at", "email_verified_at")),
    ):
        present = _columns(bind, table)
        for name in columns:
            if _offline() or name in present:
                op.drop_column(table, name)
