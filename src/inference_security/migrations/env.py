"""Alembic environment for inference-security.

URL precedence: programmatic attribute > DATABASE_URL environment variable >
alembic.ini. No URL containing credentials is logged.
"""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool

from inference_security.database import Base

config = context.config

if config.config_file_name is not None and not config.attributes.get("skip_logging"):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def _database_url() -> str:
    url = config.attributes.get("sqlalchemy_url")
    if url:
        return str(url)
    env_url = os.environ.get("SECURITY_DATABASE_URL") or os.environ.get("DATABASE_URL")
    if env_url:
        if env_url.startswith("postgresql://"):
            env_url = "postgresql+psycopg://" + env_url[len("postgresql://") :]
        return env_url
    return str(config.get_main_option("sqlalchemy.url"))


def run_migrations_offline() -> None:
    context.configure(
        url=_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = create_engine(_database_url(), poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()