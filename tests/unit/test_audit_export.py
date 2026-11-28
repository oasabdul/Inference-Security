from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest

from inference_security.bootstrap import system_principal
from inference_security.errors import InvalidRequest, PermissionDenied
from inference_security.export import CSV_COLUMNS, export_audit, iter_audit_events
from inference_security.models import Actor, Resource
from inference_security.utils import utcnow

from ..conftest import authenticate, create_key, create_tenant


def record_event(service, tenant_id: str, metadata=None):
    suffix = "a" if tenant_id.endswith("acme") else "b"
    return service.audit.record(
        actor=Actor(type="api_key", tenant_id=tenant_id, key_id="key_" + suffix * 32),
        action="key:create",
        resource=Resource(type="key", tenant_id=tenant_id, id="key_" + suffix * 32),
        result="success",
        metadata=metadata,
    )


def test_admin_export_includes_multiple_tenants(tmp_path: Path, service):
    acme = create_tenant(service, "tenant_acme", roles=["tenant_admin"], models=["chat"])
    globex = create_tenant(service, "tenant_globex", roles=["tenant_admin"], models=["chat"])
    acme_event = record_event(service, acme.tenant_id)
    globex_event = record_event(service, globex.tenant_id)

    target = tmp_path / "audit.json"
    count = export_audit(
        service,
        system_principal(service.config),
        output_format="json",
        output_path=target,
    )

    payload = json.loads(target.read_text(encoding="utf-8"))
    event_ids = {event["event_id"] for event in payload["events"]}
    assert payload["schema_version"] == 1
    assert payload["format"] == "inference-security.audit-export"
    assert payload["redacted"] is True
    assert payload["tenant_scope"] is None
    assert payload["count"] == len(payload["events"]) == count
    assert {acme_event.event_id, globex_event.event_id} <= event_ids


def test_tenant_scoped_export_only_sees_own_tenant(tmp_path: Path, service):
    acme = create_tenant(service, "tenant_acme", roles=["tenant_admin"], models=["chat"])
    globex = create_tenant(service, "tenant_globex", roles=["tenant_admin"], models=["chat"])
    acme_event = record_event(service, acme.tenant_id)
    globex_event = record_event(service, globex.tenant_id)
    key = create_key(
        service,
        acme.tenant_id,
        scopes=["audit:read", "tenant:read"],
        models=["chat"],
    )
    principal = authenticate(service, key.api_key).principal

    target = tmp_path / "own.json"
    count = export_audit(
        service, principal, output_format="json", output_path=target
    )
    payload = json.loads(target.read_text(encoding="utf-8"))
    event_ids = {event["event_id"] for event in payload["events"]}
    assert payload["tenant_scope"] == acme.tenant_id
    assert payload["count"] == len(payload["events"]) == count
    assert acme_event.event_id in event_ids
    assert globex_event.event_id not in event_ids
    assert {event["resource_tenant_id"] for event in payload["events"]} == {
        acme.tenant_id
    }

    own = tmp_path / "own-explicit.json"
    export_audit(
        service,
        principal,
        output_format="json",
        output_path=own,
        tenant_id=acme.tenant_id,
    )
    assert json.loads(own.read_text(encoding="utf-8"))["tenant_scope"] == acme.tenant_id

    denied = tmp_path / "cross.json"
    with pytest.raises(PermissionDenied):
        export_audit(
            service,
            principal,
            output_format="json",
            output_path=denied,
            tenant_id=globex.tenant_id,
        )
    assert not denied.exists()


def test_csv_header_is_stable_and_empty_exports_are_valid(tmp_path: Path, service):
    target = tmp_path / "empty.csv"
    count = export_audit(
        service,
        system_principal(service.config),
        output_format="csv",
        output_path=target,
        tenant_id="tenant_empty",
    )

    assert count == 0
    assert target.read_text(encoding="utf-8") == ",".join(CSV_COLUMNS) + "\n"
    assert target.stat().st_mode & 0o777 == 0o600
    assert not list(tmp_path.glob(".empty.csv.*"))


def test_json_envelope_is_documented_and_empty_exports_are_valid(
    tmp_path: Path, service
):
    since = utcnow() - timedelta(days=1)
    target = tmp_path / "empty.json"
    count = export_audit(
        service,
        system_principal(service.config),
        output_format="json",
        output_path=target,
        tenant_id="tenant_empty",
        since=since,
    )

    text = target.read_text(encoding="utf-8")
    assert text.startswith(
        '{"schema_version": 1, "format": "inference-security.audit-export", '
        '"redacted": true, "tenant_scope": "tenant_empty", '
        f'"since": "{since.isoformat()}", "events": ['
    )
    payload = json.loads(text)
    assert payload == {
        "schema_version": 1,
        "format": "inference-security.audit-export",
        "redacted": True,
        "tenant_scope": "tenant_empty",
        "since": since.isoformat(),
        "events": [],
        "count": count,
    }
    assert count == 0


def test_csv_and_json_exports_redact_sensitive_values(tmp_path: Path, service):
    tenant = create_tenant(
        service, "tenant_acme", roles=["tenant_admin"], models=["chat"]
    )
    secret = "sk-live-abcdefghijklmnop"
    prompt = "private prompt content"
    completion = "private completion content"
    argon = "$argon2id$v=19$m=65536,t=3,p=2$abc$def"
    record_event(
        service,
        tenant.tenant_id,
        metadata={
            "api_key": secret,
            "prompt": prompt,
            "completion": completion,
            "password": "hunter2",
            "hash": argon,
            "note": "Authorization: Bearer topsecret",
            "safe": "visible-operation",
        },
    )

    csv_target = tmp_path / "redacted.csv"
    json_target = tmp_path / "redacted.json"
    export_audit(
        service,
        system_principal(service.config),
        output_format="csv",
        output_path=csv_target,
        tenant_id=tenant.tenant_id,
    )
    export_audit(
        service,
        system_principal(service.config),
        output_format="json",
        output_path=json_target,
        tenant_id=tenant.tenant_id,
    )

    combined = csv_target.read_text(encoding="utf-8") + json_target.read_text(
        encoding="utf-8"
    )
    for value in (secret, prompt, completion, "hunter2", argon, "topsecret"):
        assert value not in combined
    assert "[REDACTED]" in combined
    assert "visible-operation" in combined


def test_invalid_format_and_future_window_are_rejected(tmp_path: Path, service):
    principal = system_principal(service.config)
    bad_format = tmp_path / "bad.txt"
    with pytest.raises(InvalidRequest) as exc:
        export_audit(
            service, principal, output_format="xml", output_path=bad_format
        )
    assert exc.value.code == "invalid_export_format"
    assert not bad_format.exists()

    future = tmp_path / "future.csv"
    with pytest.raises(InvalidRequest) as exc:
        export_audit(
            service,
            principal,
            output_format="csv",
            output_path=future,
            since=utcnow() + timedelta(days=1),
        )
    assert exc.value.code == "invalid_export_window"
    assert not future.exists()


def test_export_paginates_without_duplicates(tmp_path: Path, service):
    tenant = create_tenant(
        service, "tenant_acme", roles=["tenant_admin"], models=["chat"]
    )
    expected = {
        record_event(service, tenant.tenant_id).event_id for _ in range(5)
    }

    events = list(
        iter_audit_events(
            service,
            system_principal(service.config),
            tenant_id=tenant.tenant_id,
            page_size=2,
        )
    )

    event_ids = [event.event_id for event in events]
    assert len(event_ids) == len(set(event_ids))
    assert expected <= set(event_ids)
