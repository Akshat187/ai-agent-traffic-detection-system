"""Regression: pending sign-up status must fit users.status.

``pending_email_verification`` is 26 characters but ``users.status``
was VARCHAR(24). SQLite ignores VARCHAR lengths, so tests passed
locally while PostgreSQL raised DataError on every production
sign-up INSERT. These tests pin the value length to the column
length and verify migration 0008 widens an existing database.
"""

from pathlib import Path

import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from apps.api.routes.auth import _PENDING_EMAIL_STATUS
from packages.database.models import UserRecord

ROOT = Path(__file__).resolve().parent.parent


def test_pending_email_status_fits_users_status_column():
    column_length = UserRecord.__table__.c.status.type.length
    assert len(_PENDING_EMAIL_STATUS) <= column_length


def test_migration_0008_widens_users_status(tmp_path):
    db_path = tmp_path / "mig.db"
    db_url = f"sqlite:///{db_path}"
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "0007_signup_ownership")
    engine = sa.create_engine(db_url)
    cols = {c["name"]: c for c in sa.inspect(engine).get_columns("users")}
    assert cols["status"]["type"].length == 24
    engine.dispose()

    command.upgrade(cfg, "0008_user_status_length")
    engine = sa.create_engine(db_url)
    cols = {c["name"]: c for c in sa.inspect(engine).get_columns("users")}
    assert cols["status"]["type"].length == 32
    with engine.connect() as conn:
        revision = conn.exec_driver_sql(
            "SELECT version_num FROM alembic_version"
        ).scalar_one()
    assert revision == "0008_user_status_length"
    engine.dispose()

    command.downgrade(cfg, "0007_signup_ownership")
    engine = sa.create_engine(db_url)
    cols = {c["name"]: c for c in sa.inspect(engine).get_columns("users")}
    assert cols["status"]["type"].length == 24
    engine.dispose()
