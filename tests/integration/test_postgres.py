from __future__ import annotations

import os
import secrets

import pytest

from inference_security.bootstrap import bootstrap_system
from inference_security.config import SecurityConfig
from inference_security.db_setup import run_migrations
from inference_security.service import build_service

POSTGRES_URL = os.environ.get("SECURITY_TEST_POSTGRES_URL")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not POSTGRES_URL,
        reason="SECURITY_TEST_POSTGRES_URL is not configured with an isolated test database",
    ),
]


def test_postgresql_migrations_bootstrap_and_key_lifecycle():
    config = SecurityConfig.default()
    config.spec.database.url = POSTGRES_URL
    config.spec.auth.argon2_time_cost = 1
    config.spec.auth.argon2_memory_cost_kib = 1024
    config.spec.auth.argon2_parallelism = 1
    config.spec.rate_limit.enabled = False
    run_migrations(config)
    service = build_service(config)
    try:
        boot = bootstrap_system(config, service)
        assert boot.key is not None
        context = service.authenticate(boot.api_key)
        assert context.tenant.tenant_id == "tenant_system"
        tenant_id = "tenant_it" + secrets.token_hex(4)
        tenant = service.create_tenant(
            context.principal,
            tenant_id=tenant_id,
            name="Integration tenant",
            roles=["api_consumer"],
            model_access=["chat"],
        )
        key = service.create_key(
            context.principal,
            tenant_id=tenant.tenant_id,
            name="integration-key",
            scopes=["model:invoke"],
            model_access=["chat"],
        )
        app_context = service.authenticate(key.api_key)
        assert app_context.tenant.tenant_id == tenant.tenant_id
        service.revoke_key(context.principal, key.key.key_id)
        from inference_security.errors import AuthenticationError

        with pytest.raises(AuthenticationError):
            service.authenticate(key.api_key)
    finally:
        service.close()
