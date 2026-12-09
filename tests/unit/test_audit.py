from __future__ import annotations

import json
import tempfile
from datetime import timedelta

import pytest
from sqlalchemy import select

from inference_security.audit import (
    REDACTED,
    AuditService,
    redact_string,
    redact_value,
    sanitize_metadata,
)
from inference_security.config import AuditSettings
from inference_security.database import AuditEventRow
from inference_security.errors import ConfigurationError
from inference_security.models import Actor, Resource
from inference_security.utils import utcnow


def actor() -> Actor:
    return Actor(type="api_key", tenant_id="tenant_acme", key_id="key_" + "a" * 32)


def resource() -> Resource:
    return Resource(type="key", tenant_id="tenant_acme", id="key_" + "a" * 32)


def test_redact_value_handles_nested_sensitive_keys():
    secret = "sk-live-abcdefghijklmnop"
    cleaned = redact_value(
        {
            "api_key": secret,
            "nested": {"password": "hunter2", "safe": "visible"},
            "list": [{"access_token": "abc"}, {"note": "ok"}],
            "authorization": "Bearer verysecret",
            "prompt": "tell me a secret",
            "completion": "the secret is...",
            "model": "chat",
        }
    )
    assert cleaned["api_key"] == REDACTED
    assert cleaned["nested"]["password"] == REDACTED
    assert cleaned["nested"]["safe"] == "visible"
    assert cleaned["list"][0]["access_token"] == REDACTED
    assert cleaned["authorization"] == REDACTED
    assert cleaned["prompt"] == REDACTED
    assert cleaned["completion"] == REDACTED
    assert cleaned["model"] == "chat"
    assert secret not in json.dumps(cleaned)


def test_redact_strings_detect_common_credentials():
    assert "secret-token" not in redact_string("Authorization: Bearer secret-token")
    argon = "$argon2id$v=19$m=65536,t=3,p=2$abc$def"
    assert argon not in redact_string(argon)
    assert "hunter2" not in redact_string("password=hunter2")
    assert "AKIAABCDEFGHIJKLMNOP" not in redact_string("key AKIAABCDEFGHIJKLMNOP")
    assert "ghp_abcdefghijklmnopqrstuvwxyz" not in redact_string(
        "token ghp_abcdefghijklmnopqrstuvwxyz"
    )


def test_sanitize_metadata_size_limit():
    cleaned = sanitize_metadata({"data": "x" * 5000}, max_bytes=512)
    assert cleaned == {"truncated": True, "reason": "metadata_size_limit"}


def test_database_audit_record_and_filters(service):
    audit = service.audit
    first = audit.record(
        actor=actor(),
        action="key:create",
        resource=resource(),
        result="success",
        source_ip="127.0.0.1",
        request_id="req_" + "1" * 32,
        metadata={"key_prefix": "abcd1234", "nested": {"password": "hunter2"}},
    )
    second = audit.record(
        actor=actor(),
        action="model:invoke",
        resource=Resource(type="model", tenant_id="tenant_other", model="chat"),
        result="deny",
        source_ip="127.0.0.1",
    )
    events = audit.query(tenant_id="tenant_acme")
    assert [event.event_id for event in events] == [first.event_id]
    assert first.metadata["nested"]["password"] == REDACTED
    assert second.event_id not in {event.event_id for event in events}
    assert audit.query(action="model:invoke")[0].event_id == second.event_id
    assert audit.query(result="deny")[0].event_id == second.event_id
    assert audit.query(since=utcnow() - timedelta(minutes=1), tenant_id="tenant_acme")
    assert audit.query(until=utcnow() - timedelta(minutes=1)) == []


def test_audit_retention_purge_and_cutoff(service):
    audit = service.audit
    event = audit.record(
        actor=actor(), action="key:create", resource=resource(), result="success"
    )
    with service.database.session() as session:
        row = session.get(AuditEventRow, event.event_id)
        assert row is not None
        row.timestamp = utcnow() - timedelta(days=100)
    cutoff = audit.retention_cutoff()
    assert cutoff is not None
    removed = audit.purge_before(cutoff)
    assert removed == 1
    with service.database.session() as session:
        rows = session.scalars(select(AuditEventRow)).all()
    assert rows == []


def test_jsonl_audit_backend(tmp_path):
    path = tmp_path / "audit.jsonl"
    audit = AuditService(AuditSettings(backend="jsonl", jsonl_path=str(path)))
    event = audit.record(
        actor=actor(),
        action="key:create",
        resource=resource(),
        result="success",
        metadata={"api_key": "plaintext-should-not-appear", "safe": "value"},
    )
    text = path.read_text(encoding="utf-8")
    assert "plaintext-should-not-appear" not in text
    assert "safe" in text
    assert path.stat().st_mode & 0o777 == 0o600
    events = audit.query(tenant_id="tenant_acme")
    assert events[0].event_id == event.event_id
    assert events[0].metadata["api_key"] == REDACTED
    assert audit.query(tenant_id="tenant_other") == []
    assert audit.query(action="key:create")[0].event_id == event.event_id
    assert audit.query(result="deny") == []


def test_jsonl_retention_unsupported(tmp_path):
    audit = AuditService(
        AuditSettings(backend="jsonl", jsonl_path=str(tmp_path / "audit.jsonl"))
    )
    with pytest.raises(ConfigurationError):
        audit.purge_before(utcnow())


def test_database_backend_requires_database():
    with pytest.raises(ConfigurationError):
        AuditService(AuditSettings(backend="database"))


def test_audit_service_has_no_mutation_api():
    assert not hasattr(AuditService, "update")
    assert not hasattr(AuditService, "delete")
    assert hasattr(AuditService, "purge_before")


def test_source_ip_truncated_and_no_control_output():
    with tempfile.TemporaryDirectory() as directory:
        path = f"{directory}/audit.jsonl"
        audit = AuditService(AuditSettings(backend="jsonl", jsonl_path=path))
        event = audit.record(
            actor=actor(),
            action="key:create",
            resource=resource(),
            result="success",
            source_ip="1" * 100,
        )
    assert event.source_ip is not None
    assert len(event.source_ip) == 64


def test_record_rejects_invalid_result(service):
    from inference_security.errors import InvalidRequest

    with pytest.raises(InvalidRequest):
        service.audit.record(
            actor=actor(), action="key:create", resource=resource(), result="maybe"
        )


def test_record_rejects_invalid_action(service):
    from inference_security.errors import InvalidRequest

    with pytest.raises(InvalidRequest) as exc:
        service.audit.record(
            actor=actor(), action="x" * 65, resource=resource(), result="success"
        )
    assert exc.value.code == "invalid_audit_action"
    with pytest.raises(InvalidRequest):
        service.audit.record(
            actor=actor(), action="", resource=resource(), result="success"
        )


def test_audit_event_storage_respects_tenant_isolation(service):
    service.audit.record(
        actor=actor(),
        action="tenant:write",
        resource=Resource(type="tenant", tenant_id="tenant_globex", id="tenant_globex"),
        result="success",
    )
    assert service.audit.query(tenant_id="tenant_acme") == []
    assert len(service.audit.query(tenant_id="tenant_globex")) == 1