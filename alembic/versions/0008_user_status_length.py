"""Widen users.status for the pending-email-verification status.

Revision ID: 0008_user_status_length
Revises: 0007_signup_ownership
Create Date: 2026-12-16

Public sign-up stores status ``pending_email_verification`` (26 chars)
in ``users.status``, which was VARCHAR(24). SQLite ignores the length,
so local tests passed, but PostgreSQL raises DataError
("value too long for type character varying(24)") and every production
sign-up failed at INSERT. Widen the column to VARCHAR(32).
"""

from alembic import op
import sqlalchemy as sa

revision = "0008_user_status_length"
down_revision = "0007_signup_ownership"
branch_labels = None
depends_on = None


def _users_status_length(bind):
    insp = sa.inspect(bind)
    if "users" not in insp.get_table_names():
        return None
    for column in insp.get_columns("users"):
        if column["name"] == "status":
            return getattr(column["type"], "length", None)
    return None


def _alter_status(length: int) -> None:
    bind = op.get_bind()
    if op.get_context().as_sql:
        # Offline SQL generation: emit the PostgreSQL form.
        op.alter_column(
            "users",
            "status",
            existing_type=sa.String(length=24 if length == 32 else 32),
            type_=sa.String(length=length),
            existing_nullable=False,
            existing_server_default="active",
        )
        return
    current = _users_status_length(bind)
    if current is None or current == length:
        return
    # batch mode recreates the table on SQLite (no ALTER COLUMN there)
    # and is a plain ALTER COLUMN on PostgreSQL.
    with op.batch_alter_table("users") as batch_op:
        batch_op.alter_column(
            "status",
            existing_type=sa.String(length=current),
            type_=sa.String(length=length),
            existing_nullable=False,
            existing_server_default="active",
        )


def upgrade() -> None:
    _alter_status(32)


def downgrade() -> None:
    # Note: fails on PostgreSQL if any user still has the 26-char
    # pending_email_verification status; resolve those rows first.
    _alter_status(24)
