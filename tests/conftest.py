"""Shared fixtures. All tests use SQLite and never require external services."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from inference_security.api.app import create_app
from inference_security.bootstrap import bootstrap_system, system_principal
from inference_security.config import SecurityConfig
from inference_security.db_setup import run_migrations
from inference_security.models import AuthContext, KeyCreationResult, Principal, TenantInfo
from inference_security.service import SecurityService, build_service


def base_config(tmp_path: Path, name: str = "security") -> SecurityConfig:
    config = SecurityConfig.default()
    config.spec.database.url = f"sqlite:///{tmp_path / (name + '.db')}"
    config.spec.auth.argon2_time_cost = 1
    config.spec.auth.argon2_memory_cost_kib = 1024
    config.spec.auth.argon2_parallelism = 1
    config.spec.auth.last_used_update_seconds = 0
    config.spec.rate_limit.enabled = False
    config.spec.logging.level = "warning"
    config.spec.audit.retention_days = 30
    return config


@dataclass
class ApiEnvironment:
    config: SecurityConfig
    service: SecurityService
    app: object
    client: TestClient
    bootstrap: object
    admin_headers: dict[str, str]
    admin_principal: Principal

    @property
    def admin_key(self) -> str:
        return self.bootstrap.api_key


@dataclass
class SeededApi:
    env: ApiEnvironment
    acme_admin: KeyCreationResult
    acme_app: KeyCreationResult
    globex_app: KeyCreationResult
    tenant_acme: TenantInfo
    tenant_globex: TenantInfo


@pytest.fixture
def config_factory(tmp_path):
    def make(name: str = "security") -> SecurityConfig:
        return base_config(tmp_path, name)

    return make


@pytest.fixture
def service(config_factory):
    config = config_factory("service")
    run_migrations(config)
    instance = build_service(config)
    try:
        yield instance
    finally:
        instance.close()


@pytest.fixture
def admin_principal(service):
    return system_principal(service.config)


def create_tenant(
    service: SecurityService,
    tenant_id: str,
    *,
    roles: list[str] | None = None,
    models: list[str] | None = None,
    name: str | None = None,
    permissions: list[str] | None = None,
) -> TenantInfo:
    return service.create_tenant(
        system_principal(service.config),
        tenant_id=tenant_id,
        name=name or tenant_id.replace("tenant_", "").title(),
        roles=roles or ["tenant_admin"],
        permissions=permissions or [],
        model_access=models if models is not None else ["chat", "embeddings"],
    )


def create_key(
    service: SecurityService,
    tenant_id: str,
    *,
    scopes: list[str],
    models: list[str] | None = None,
    name: str = "test-key",
    expires_at=None,
    rate_limit_rpm: int | None = None,
) -> KeyCreationResult:
    return service.create_key(
        system_principal(service.config),
        tenant_id=tenant_id,
        name=name,
        scopes=scopes,
        model_access=models if models is not None else [],
        expires_at=expires_at,
        rate_limit_rpm=rate_limit_rpm,
    )


def authenticate(service: SecurityService, key: str) -> AuthContext:
    return service.authenticate(key, source_ip="127.0.0.1", request_id="req_" + "0" * 32)


@pytest.fixture
def tenant_factory(service):
    def factory(*args, **kwargs):
        return create_tenant(service, *args, **kwargs)

    return factory


@pytest.fixture
def key_factory(service):
    def factory(*args, **kwargs):
        return create_key(service, *args, **kwargs)

    return factory


@pytest.fixture
def make_api_env(tmp_path):
    created: list[ApiEnvironment] = []
    counter = 0

    def factory(config: SecurityConfig | None = None, name: str | None = None) -> ApiEnvironment:
        nonlocal counter
        counter += 1
        resolved = config or base_config(tmp_path, name or f"api{counter}")
        run_migrations(resolved)
        instance = build_service(resolved)
        boot = bootstrap_system(resolved, instance)
        application = create_app(resolved, service=instance)
        client = TestClient(application)
        env = ApiEnvironment(
            config=resolved,
            service=instance,
            app=application,
            client=client,
            bootstrap=boot,
            admin_headers={"Authorization": f"Bearer {boot.api_key}"},
            admin_principal=system_principal(resolved),
        )
        created.append(env)
        return env

    yield factory
    for env in created:
        env.client.close()
        env.service.close()


@pytest.fixture
def api_env(make_api_env):
    return make_api_env()


@pytest.fixture
def key_headers():
    def build(key: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {key}"}

    return build


@pytest.fixture
def seeded_api(api_env):
    acme = create_tenant(
        api_env.service,
        "tenant_acme",
        roles=["tenant_admin"],
        models=["chat", "embeddings"],
        name="Acme",
    )
    globex = create_tenant(
        api_env.service,
        "tenant_globex",
        roles=["tenant_admin"],
        models=["chat"],
        name="Globex",
    )
    acme_admin = create_key(
        api_env.service,
        acme.tenant_id,
        name="acme-admin",
        scopes=[
            "tenant:read",
            "tenant:write",
            "key:read",
            "key:create",
            "key:rotate",
            "key:revoke",
            "audit:read",
            "model:invoke",
            "usage:read",
        ],
        models=["chat", "embeddings"],
    )
    acme_app = create_key(
        api_env.service,
        acme.tenant_id,
        name="acme-app",
        scopes=["tenant:read", "model:invoke", "usage:read"],
        models=["chat", "embeddings"],
    )
    globex_app = create_key(
        api_env.service,
        globex.tenant_id,
        name="globex-app",
        scopes=["tenant:read", "model:invoke", "usage:read"],
        models=["chat"],
    )
    return SeededApi(
        env=api_env,
        acme_admin=acme_admin,
        acme_app=acme_app,
        globex_app=globex_app,
        tenant_acme=acme,
        tenant_globex=globex,
    )