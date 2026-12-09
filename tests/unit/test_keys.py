from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from inference_security.database import ApiKeyRow, AuditEventRow
from inference_security.errors import (
    AuthenticationError,
    Conflict,
    PermissionDenied,
    ValidationFailure,
)
from inference_security.models import Resource
from inference_security.utils import utcnow

from ..conftest import authenticate, create_key


def test_create_stores_only_argon2id_hash(service, admin_principal, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(
        service,
        "tenant_acme",
        scopes=["model:invoke"],
        models=["chat"],
        name="app",
    )
    assert result.api_key.startswith(result.key.prefix)
    assert len(result.api_key) >= 40
    with service.database.session() as session:
        row = session.get(ApiKeyRow, result.key.key_id)
        assert row is not None
        assert row.key_hash.startswith("$argon2id$")
        assert result.api_key not in row.key_hash
        assert row.prefix == result.key.prefix
        assert row.scopes == ["model:invoke"]
    assert not hasattr(result.key, "key_hash")
    assert not hasattr(result.key, "api_key")


def test_plaintext_is_not_in_database_file(service, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(service, "tenant_acme", scopes=["model:invoke"], models=["chat"])
    database_path = service.database.url.removeprefix("sqlite:///")
    data = b""
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(database_path + suffix)
        if candidate.exists():
            data += candidate.read_bytes()
    assert result.api_key.encode() not in data
    assert b"$argon2id$" in data


def test_authenticate_sets_last_used_and_audits(service, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(service, "tenant_acme", scopes=["model:invoke"], models=["chat"])
    context = authenticate(service, result.api_key)
    assert context.tenant.tenant_id == "tenant_acme"
    assert context.key.key_id == result.key.key_id
    assert "model:invoke" in context.permissions
    assert context.model_access == ["chat"]
    with service.database.session() as session:
        row = session.get(ApiKeyRow, result.key.key_id)
        assert row is not None and row.last_used_at is not None
    with service.database.session() as session:
        events = session.scalars(
            select(AuditEventRow).where(AuditEventRow.action == "auth:authenticate")
        ).all()
    assert any(event.result == "success" for event in events)


def test_unknown_and_wrong_keys_rejected(service, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(service, "tenant_acme", scopes=["model:invoke"], models=["chat"])
    with pytest.raises(AuthenticationError):
        authenticate(service, "not-a-real-key")
    wrong = result.api_key[:-1] + ("A" if result.api_key[-1] != "A" else "B")
    with pytest.raises(AuthenticationError):
        authenticate(service, wrong)
    with pytest.raises(AuthenticationError):
        authenticate(service, "x" * 1000)
    with service.database.session() as session:
        failures = session.scalars(
            select(AuditEventRow).where(
                AuditEventRow.action == "auth:authenticate",
                AuditEventRow.result == "failure",
            )
        ).all()
    assert len(failures) == 3
    assert all(result.api_key not in str(event.event_metadata) for event in failures)


def test_expired_key_rejected(service, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(
        service,
        "tenant_acme",
        scopes=["model:invoke"],
        models=["chat"],
        expires_at=utcnow() + timedelta(days=1),
    )
    with service.database.session() as session:
        row = session.get(ApiKeyRow, result.key.key_id)
        assert row is not None
        row.expires_at = utcnow() - timedelta(seconds=1)
    with pytest.raises(AuthenticationError):
        authenticate(service, result.api_key)
    with service.database.session() as session:
        event = session.scalars(
            select(AuditEventRow)
            .where(AuditEventRow.result == "failure")
            .order_by(AuditEventRow.timestamp.desc())
        ).first()
    assert event is not None
    assert event.event_metadata["reason"] == "key_expired"


def test_revocation_is_immediate(service, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(service, "tenant_acme", scopes=["model:invoke"], models=["chat"])
    authenticate(service, result.api_key)
    revoked = service.revoke_key(
        system_admin(service), result.key.key_id
    )
    assert revoked.revoked_at is not None
    with pytest.raises(AuthenticationError):
        authenticate(service, result.api_key)
    revoked_again = service.revoke_key(system_admin(service), result.key.key_id)
    assert revoked_again.revoked_at == revoked.revoked_at


def system_admin(service):
    from inference_security.bootstrap import system_principal

    return system_principal(service.config)


def test_rotation_zero_grace_invalidates_old_key(service, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(service, "tenant_acme", scopes=["model:invoke"], models=["chat"])
    rotated = service.rotate_key(system_admin(service), result.key.key_id, grace_seconds=0)
    assert rotated.api_key != result.api_key
    assert rotated.old_key.rotated_at is not None
    assert rotated.new_key.key_id != result.key.key_id
    assert rotated.new_key.scopes == result.key.scopes
    with pytest.raises(AuthenticationError):
        authenticate(service, result.api_key)
    context = authenticate(service, rotated.api_key)
    assert context.key.key_id == rotated.new_key.key_id
    with service.database.session() as session:
        old = session.get(ApiKeyRow, result.key.key_id)
        new = session.get(ApiKeyRow, rotated.new_key.key_id)
        assert old is not None and new is not None
        assert old.rotated_to_key_id == new.key_id
        assert new.replaces_key_id == old.key_id
        assert old.key_hash != new.key_hash


def test_rotation_with_grace_keeps_old_key_working(service, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(service, "tenant_acme", scopes=["model:invoke"], models=["chat"])
    rotated = service.rotate_key(
        system_admin(service), result.key.key_id, grace_seconds=120
    )
    assert authenticate(service, result.api_key).key.key_id == result.key.key_id
    assert authenticate(service, rotated.api_key).key.key_id == rotated.new_key.key_id


def test_rotation_of_revoked_key_conflicts(service, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(service, "tenant_acme", scopes=["model:invoke"], models=["chat"])
    service.revoke_key(system_admin(service), result.key.key_id)
    with pytest.raises(Conflict):
        service.rotate_key(system_admin(service), result.key.key_id)


def test_rotation_of_expired_key_conflicts(service, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(service, "tenant_acme", scopes=["model:invoke"], models=["chat"])
    with service.database.session() as session:
        row = session.get(ApiKeyRow, result.key.key_id)
        assert row is not None
        row.expires_at = utcnow() - timedelta(seconds=1)
    with pytest.raises(Conflict) as exc:
        service.rotate_key(system_admin(service), result.key.key_id)
    assert exc.value.code == "key_expired"
    keys = service.list_keys(system_admin(service), tenant_id="tenant_acme")
    assert [key.key_id for key in keys] == [result.key.key_id]


def test_key_lifetime_validation(service, tenant_factory):
    tenant_factory("tenant_acme")
    with pytest.raises(ValidationFailure):
        create_key(
            service,
            "tenant_acme",
            scopes=["model:invoke"],
            models=["chat"],
            expires_at=utcnow() - timedelta(days=1),
        )
    with pytest.raises(ValidationFailure):
        create_key(
            service,
            "tenant_acme",
            scopes=["model:invoke"],
            models=["chat"],
            expires_at=utcnow() + timedelta(days=4000),
        )
    default = create_key(service, "tenant_acme", scopes=["model:invoke"], models=["chat"])
    assert default.key.expires_at is not None


def test_invalid_scopes_rejected(service, tenant_factory):
    tenant_factory("tenant_acme")
    with pytest.raises(ValidationFailure):
        create_key(service, "tenant_acme", scopes=["nonsense:action"], models=["chat"])
    with pytest.raises(ValidationFailure):
        create_key(service, "tenant_acme", scopes=[], models=["chat"])


def test_suspended_tenant_revokes_authentication(service, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(service, "tenant_acme", scopes=["model:invoke"], models=["chat"])
    service.update_tenant(system_admin(service), "tenant_acme", {"status": "suspended"})
    with pytest.raises(AuthenticationError):
        authenticate(service, result.api_key)
    service.update_tenant(system_admin(service), "tenant_acme", {"status": "active"})
    assert authenticate(service, result.api_key).tenant.tenant_id == "tenant_acme"


def test_key_scopes_limit_delegation(service, tenant_factory):
    tenant_factory("tenant_acme", roles=["tenant_admin"])
    creator = create_key(
        service,
        "tenant_acme",
        scopes=["tenant:read", "key:create"],
        models=["chat"],
        name="creator",
    )
    context = authenticate(service, creator.api_key)
    with pytest.raises(PermissionDenied):
        service.create_key(
            context.principal,
            tenant_id="tenant_acme",
            name="escalated",
            scopes=["admin:write"],
            model_access=["chat"],
        )
    with pytest.raises(PermissionDenied):
        service.create_key(
            context.principal,
            tenant_id="tenant_globex",
            name="cross",
            scopes=["tenant:read"],
            model_access=["chat"],
        )
    with pytest.raises(PermissionDenied):
        service.create_key(
            context.principal,
            tenant_id="tenant_acme",
            name="too-wide",
            scopes=["model:invoke"],
            model_access=["chat"],
        )


def test_model_delegation_requires_actor_model_access(service, tenant_factory):
    tenant_factory("tenant_acme", roles=["tenant_admin"])
    creator = create_key(
        service,
        "tenant_acme",
        scopes=["key:create", "model:invoke"],
        models=[],
        name="management-only",
    )
    principal = authenticate(service, creator.api_key).principal
    with pytest.raises(PermissionDenied) as exc:
        service.create_key(
            principal,
            tenant_id="tenant_acme",
            name="app",
            scopes=["model:invoke"],
            model_access=["chat"],
        )
    assert exc.value.code == "model_scope_escalation"


def test_cross_tenant_tenant_and_key_access_denied(service, tenant_factory):
    tenant_factory("tenant_acme")
    tenant_factory("tenant_globex", roles=["tenant_admin"], models=["chat"])
    acme_key = create_key(
        service,
        "tenant_acme",
        scopes=["tenant:read", "tenant:write", "key:read", "key:revoke"],
        models=["chat"],
        name="acme-operator",
    )
    globex_key = create_key(
        service,
        "tenant_globex",
        scopes=["tenant:read"],
        models=["chat"],
        name="globex-app",
    )
    context = authenticate(service, acme_key.api_key)
    assert service.get_tenant(context.principal, "tenant_acme").tenant_id == "tenant_acme"
    with pytest.raises(PermissionDenied):
        service.get_tenant(context.principal, "tenant_globex")
    with pytest.raises(PermissionDenied):
        service.update_tenant(
            context.principal, "tenant_globex", {"name": "Stolen"}
        )
    with pytest.raises(PermissionDenied):
        service.list_keys(context.principal, tenant_id="tenant_globex")
    with pytest.raises(PermissionDenied):
        service.revoke_key(context.principal, globex_key.key.key_id)
    with pytest.raises(PermissionDenied):
        service.rotate_key(context.principal, globex_key.key.key_id)


def test_tenant_admin_cannot_escalate_roles(service, tenant_factory):
    tenant_factory("tenant_acme", roles=["tenant_admin"])
    key = create_key(
        service,
        "tenant_acme",
        scopes=["tenant:read", "tenant:write"],
        models=["chat"],
        name="admin",
    )
    principal = authenticate(service, key.api_key).principal
    with pytest.raises(PermissionDenied) as exc:
        service.update_tenant(principal, "tenant_acme", {"roles": ["system_admin"]})
    assert exc.value.code == "role_escalation"
    with pytest.raises(PermissionDenied):
        service.update_tenant(principal, "tenant_acme", {"roles": ["infra_operator"]})
    assert service.get_tenant(principal, "tenant_acme").roles == ["tenant_admin"]


def test_audit_never_contains_plaintext_or_hash(service, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(service, "tenant_acme", scopes=["model:invoke"], models=["chat"])
    authenticate(service, result.api_key)
    service.revoke_key(system_admin(service), result.key.key_id)
    events = service.query_audit(system_admin(service), limit=1000)
    dump = str([event.model_dump(mode="json") for event in events])
    assert result.api_key not in dump
    assert "$argon2" not in dump
    assert result.key.prefix in dump


def test_rate_limits_merge_tenant_and_key(service, tenant_factory):
    tenant_factory("tenant_acme")
    tenant = service.get_tenant(system_admin(service), "tenant_acme")
    service.update_tenant(
        system_admin(service), tenant.tenant_id, {"rate_limits": {"rpm": 60}}
    )
    result = create_key(
        service,
        "tenant_acme",
        scopes=["model:invoke"],
        models=["chat"],
        rate_limit_rpm=5,
    )
    context = authenticate(service, result.api_key)
    assert context.rate_limits.rpm == 5
    assert context.rate_limits.daily_requests is None


def test_service_policy_denies_modelless_key(service, tenant_factory):
    tenant_factory("tenant_acme")
    result = create_key(service, "tenant_acme", scopes=["model:invoke"], models=[])
    context = authenticate(service, result.api_key)
    decision = service.policy.evaluate(
        context.principal,
        "model:invoke",
        Resource(type="model", tenant_id="tenant_acme", model="chat"),
    )
    assert decision.allowed is False
    assert decision.reason == "model_not_allowed"