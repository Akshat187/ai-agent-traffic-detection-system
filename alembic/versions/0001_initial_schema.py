"""Initial SentinelTrace schema baseline

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-11-25
"""
from alembic import op
import sqlalchemy as sa

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None

_BASELINE_TABLES = (
    "sites",
    "admin_audit_logs",
    "experiment_records",
    "sessions",
    "consent_records",
    "session_feedback",
    "telemetry_chunks",
    "verdict_history",
    "raw_telemetry",
    "features",
    "detection_verdicts",
)


def upgrade() -> None:
    """Creates only the baseline 0001 SentinelTrace tables across SQLite and PostgreSQL."""
    from packages.database.db import Base
    import packages.database.models  # noqa: F401 - ensure metadata registered

    bind = op.get_bind()
    tables = [Base.metadata.tables[name] for name in _BASELINE_TABLES if name in Base.metadata.tables]
    Base.metadata.create_all(bind=bind, tables=tables, checkfirst=True)


def downgrade() -> None:
    """Reverts baseline schema tables in reverse FK order."""
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing = set(insp.get_table_names())
    for name in reversed(_BASELINE_TABLES):
        if name in existing:
            op.drop_table(name)
