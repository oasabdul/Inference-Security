from __future__ import annotations

from sqlalchemy import inspect, select

from inference_security.bootstrap import bootstrap_system, system_principal
from inference_security.database import ApiKeyRow, Base, TenantRow
from inference_security.db_setup import run_migrations
from inference_security.service import build_service


def table_columns(database, table: str) -> set[str]:
    return {column["name"] for column in inspect(database.engine).get_columns(table)}


def test_migrations_create_expected_schema(config_factory):
    config = config_factory("migration")
    run_migrations(config)
    database = build_service(config).database
    try:
        tables = set(inspect(database.engine).get_table_names())
        assert {"tenants", "api_keys", "audit_events", "alembic_version"} <= tables
        assert table_columns(database, "tenants") == {
            "tenant_id",
            "name",
            "status",
            "roles",
            "permissions",
            "model_access",
            "rate_limits",
            "created_at",
            "updated_at",
        }
        assert table_columns(database, "api_keys") == {
            "key_id",
            "tenant_id",
            "name",
            "prefix",
            "key_hash",
            "scopes",
            "model_access",
            "rate_limit_rpm",
            "created_at",
            "expires_at",
            "revoked_at",
            "rotated_at",
            "last_used_at",
            "replaces_key_id",
            "rotated_to_key_id",
        }
        assert table_columns(database, "audit_events") == {
            "event_id",
            "timestamp",
            "actor_type",
            "actor_tenant_id",
            "actor_key_id",
            "action",
            "resource_type",
            "resource_id",
            "resource_tenant_id",
            "result",
            "source_ip",
            "request_id",
            "metadata",
        }
        assert database.has_schema()
    finally:
        database.dispose()


def test_migration_is_idempotent(config_factory):
    config = config_factory("migration")
    run_migrations(config)
    run_migrations(config)
    service = build_service(config)
    try:
        assert service.database.has_schema()
    finally:
        service.close()


def test_migration_creates_sqlite_parent_directory(tmp_path):
    from inference_security.config import SecurityConfig

    config = SecurityConfig.default()
    config.spec.database.url = f"sqlite:///{tmp_path / 'nested' / 'dir' / 'security.db'}"
    run_migrations(config)
    assert (tmp_path / "nested" / "dir" / "security.db").exists()


def test_base_metadata_matches_migration(config_factory):
    config = config_factory("migration")
    run_migrations(config)
    service = build_service(config)
    try:
        inspector = inspect(service.database.engine)
        assert set(Base.metadata.tables) <= set(inspector.get_table_names())
    finally:
        service.close()


def test_bootstrap_admin_key_shown_once(config_factory):
    config = config_factory("bootstrap")
    run_migrations(config)
    service = build_service(config)
    try:
        first = bootstrap_system(config, service)
        assert first.tenant_created is True
        assert first.key_created is True
        assert first.api_key is not None
        second = bootstrap_system(config, service)
        assert second.tenant_created is False
        assert second.key_created is False
        assert second.api_key is None
        assert second.key is not None
        assert second.key.key_id == first.key.key_id
        with service.database.session() as session:
            tenant = session.get(TenantRow, "tenant_system")
            keys = session.scalars(select(ApiKeyRow)).all()
        assert tenant is not None
        assert tenant.roles == ["system_admin"]
        assert len(keys) == 1
        assert first.api_key not in keys[0].key_hash
        context = service.authenticate(first.api_key)
        assert context.principal.is_admin is True
        assert context.model_access == ["*"]
        assert context.rate_limits.rpm is None
    finally:
        service.close()


def test_bootstrap_creates_replacement_when_admin_key_revoked(config_factory):
    config = config_factory("bootstrap")
    run_migrations(config)
    service = build_service(config)
    try:
        first = bootstrap_system(config, service)
        assert first.api_key
        service.revoke_key(system_principal(config), first.key.key_id)
        replacement = bootstrap_system(config, service)
        assert replacement.key_created is True
        assert replacement.api_key is not None
        assert replacement.key.key_id != first.key.key_id
    finally:
        service.close()


def test_bootstrap_can_skip_key_creation(config_factory):
    config = config_factory("bootstrap")
    config.spec.bootstrap.create_admin_key = False
    run_migrations(config)
    service = build_service(config)
    try:
        result = bootstrap_system(config, service)
        assert result.tenant_created is True
        assert result.key is None
        assert result.api_key is None
        with service.database.session() as session:
            assert session.scalars(select(ApiKeyRow)).all() == []
    finally:
        service.close()


def test_system_principal_is_all_actions(config_factory):
    config = config_factory("bootstrap")
    principal = system_principal(config)
    assert principal.is_admin is True
    assert principal.scopes == sorted(principal.scopes) or len(principal.scopes) == 11
    assert "admin:write" in principal.scopes
    assert principal.tenant_id == "tenant_system"