from logging.config import fileConfig
import os
import sys
from pathlib import Path

from sqlalchemy import engine_from_config, pool
from alembic import context

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from packages.database.db import Base, DATABASE_URL
import packages.database.models  # noqa: F401 - register all SQLAlchemy models

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

# Wire Alembic to explicit programmatic URL first, then env DATABASE_URL / default
configured_url = (config.get_main_option("sqlalchemy.url") or "").strip()
env_url = os.getenv("DATABASE_URL", "").strip()
db_url = configured_url or env_url or DATABASE_URL
# Alembic stores options in ConfigParser, where "%" starts interpolation.
# Escape it for storage; get_main_option()/get_section() unescape back to
# the actual URL (e.g. a "%3D" in a search_path option or password).
config.set_main_option("sqlalchemy.url", db_url.replace("%", "%%"))

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
