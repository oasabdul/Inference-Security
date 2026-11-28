"""Programmatic Alembic migration entry point used by the CLI and tests."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config

from .config import SecurityConfig
from .utils import ensure_sqlite_parent


def migration_script_location() -> Path:
    return Path(__file__).resolve().parent / "migrations"


def run_migrations(config: SecurityConfig) -> None:
    url = config.spec.database.url
    ensure_sqlite_parent(url)
    alembic_config = Config()
    alembic_config.set_main_option("script_location", str(migration_script_location()))
    alembic_config.set_main_option("sqlalchemy.url", url)
    alembic_config.attributes["sqlalchemy_url"] = url
    alembic_config.attributes["skip_logging"] = True
    command.upgrade(alembic_config, "head")