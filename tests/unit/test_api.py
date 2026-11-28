from __future__ import annotations

import json
import re
from datetime import timedelta

from fastapi.testclient import TestClient

from inference_security.api.app import create_app
from inference_security.service import build_service
from inference_security.utils import utcnow

from ..conftest import create_key, create_tenant


def err(response):
    return response.json()["error"]


def test_health_ready_metrics_and_security_headers(api_env):
    client = api_env.client
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["version"] == "0.1.0"
    ready = client.get("/ready")
    assert ready.status_code == 200
    assert ready.json()["components"]["database"] == "ok"
    assert ready.json()["components"]["policy"] == "ok"
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "pai_security_api_requests_total" in metrics.text
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["cache-control"] == "no-store"
    assert re.fullmatch(r"req_[0-9a-f]{32}", health.headers["x-request-id"])
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_request_id_echo_and_replacement(api_env):
    valid = "req_" + "a" * 32
    response = api_env.client.get("/health", headers={"X-Request-ID": valid})
    assert response.headers["X-Request-ID"] == valid
    invalid = "not-a-request-id"
    response = api_env.client.get("/health", headers={"X-Request-ID": invalid})
    assert response.headers["X-Request-ID"] != invalid
    assert re.fullmatch(r"req_[0-9a-f]{32}", response.headers["X-Request-ID"])


def test_admin_authentication_failures(api_env):
    client = api_env.client
    response = client.get("/v1/tenants")
    assert response.status_code == 401
    assert err(response)["code"] == "invalid_credentials"
    assert response.headers["www-authenticate"] == "Bearer"
    assert re.fullmatch(r"req_[0-9a-f]{32}", err(response)["request_id"])

    malformed = client.get("/v1/tenants", headers={"Authorization": "Basic abc"})
    assert malformed.status_code == 401

    invalid = client.get(
        "/v1/tenants", headers={"Authorization": "Bearer definitely-not-a-key"}
    )
    assert invalid.status_code == 401
    assert "definitely-not-a-key" not in invalid.text

    events = api_env.service.query_audit(
        api_env.admin_principal, action="auth:authenticate", result="failure"
    )
    assert len(events) >= 1


def test_tenant_crud_and_admin_listing(api_env):
    client = api_env.client
    headers = api_env.admin_headers
    created = client.post(
        "/v1/tenants",
        headers=headers,
        json={
            "tenant_id": "acme",
            "name": "Acme",
            "roles": ["tenant_admin"],
            "permissions": ["key:read"],
            "model_access": ["chat", "embeddings"],
            "rate_limits": {"rpm": 60},
        },
    )
    assert created.status_code == 201
    assert created.json()["tenant"]["tenant_id"] == "tenant_acme"
    tenant_id = created.json()["tenant"]["tenant_id"]

    duplicate = client.post(
        "/v1/tenants", headers=headers, json={"tenant_id": "acme", "name": "Again"}
    )
    assert duplicate.status_code == 409
    assert err(duplicate)["code"] == "tenant_exists"

    listed = client.get("/v1/tenants", headers=headers, params={"limit": 10})
    assert listed.status_code == 200
    ids = {tenant["tenant_id"] for tenant in listed.json()["tenants"]}
    assert {"tenant_system", "tenant_acme"} <= ids

    one = client.get(f"/v1/tenants/{tenant_id}", headers=headers)
    assert one.status_code == 200
    assert one.json()["tenant"]["roles"] == ["tenant_admin"]

    patched = client.patch(
        f"/v1/tenants/{tenant_id}",
        headers=headers,
        json={"name": "Acme Renamed", "permissions": ["key:read", "audit:read"]},
    )
    assert patched.status_code == 200
    assert patched.json()["tenant"]["name"] == "Acme Renamed"
    assert patched.json()["tenant"]["permissions"] == ["key:read", "audit:read"]

    events = api_env.service.query_audit(
        api_env.admin_principal, tenant_id=tenant_id, action="tenant:write"
    )
    update_event = [event for event in events if event.metadata.get("operation") == "tenant_updated"]
    assert update_event
    assert "permissions_changed" in update_event[0].metadata


def test_tenant_validation_errors_do_not_echo_input(api_env):
    response = api_env.client.post(
        "/v1/tenants",
        headers=api_env.admin_headers,
        json={
            "tenant_id": "acme",
            "name": "Acme",
            "api_key": "super-secret-key-material",
        },
    )
    assert response.status_code == 422
    assert err(response)["code"] == "validation_error"
    assert "super-secret-key-material" not in response.text
    invalid_id = api_env.client.post(
        "/v1/tenants",
        headers=api_env.admin_headers,
        json={"tenant_id": "../etc/passwd", "name": "Bad"},
    )
    assert invalid_id.status_code == 400
    assert err(invalid_id)["code"] == "invalid_tenant_id"


def test_tenant_admin_cross_tenant_reads_and_writes_denied(seeded_api):
    env = seeded_api.env
    headers = {"Authorization": f"Bearer {seeded_api.acme_admin.api_key}"}
    acme = seeded_api.tenant_acme.tenant_id
    globex = seeded_api.tenant_globex.tenant_id

    assert env.client.get(f"/v1/tenants/{acme}", headers=headers).status_code == 200
    own_patch = env.client.patch(
        f"/v1/tenants/{acme}", headers=headers, json={"name": "Acme Updated"}
    )
    assert own_patch.status_code == 200
    assert own_patch.json()["tenant"]["name"] == "Acme Updated"
    create_new = env.client.post(
        "/v1/tenants",
        headers=headers,
        json={"tenant_id": "tenant_new", "name": "New"},
    )
    assert create_new.status_code == 403
    cross_get = env.client.get(f"/v1/tenants/{globex}", headers=headers)
    assert cross_get.status_code == 403
    assert err(cross_get)["code"] == "forbidden"
    listed = env.client.get("/v1/tenants", headers=headers)
    assert listed.status_code == 200
    assert {tenant["tenant_id"] for tenant in listed.json()["tenants"]} == {acme}

    cross_patch = env.client.patch(
        f"/v1/tenants/{globex}", headers=headers, json={"name": "Taken"}
    )
    assert cross_patch.status_code == 403

    cross_keys = env.client.get(
        "/v1/keys", headers=headers, params={"tenant_id": globex}
    )
    assert cross_keys.status_code == 403

    globex_key_id = seeded_api.globex_app.key.key_id
    assert env.client.post(f"/v1/keys/{globex_key_id}/revoke", headers=headers).status_code == 403
    assert env.client.post(f"/v1/keys/{globex_key_id}/rotate", headers=headers).status_code == 403

    cross_create = env.client.post(
        "/v1/keys",
        headers=headers,
        json={
            "tenant_id": globex,
            "name": "cross",
            "scopes": ["model:invoke"],
            "model_access": ["chat"],
        },
    )
    assert cross_create.status_code == 403

    own_keys = env.client.get("/v1/keys", headers=headers)
    assert own_keys.status_code == 200
    assert {key["tenant_id"] for key in own_keys.json()["keys"]} == {acme}


def test_tenant_admin_cannot_escalate_roles_via_api(seeded_api):
    env = seeded_api.env
    headers = {"Authorization": f"Bearer {seeded_api.acme_admin.api_key}"}
    response = env.client.patch(
        f"/v1/tenants/{seeded_api.tenant_acme.tenant_id}",
        headers=headers,
        json={"roles": ["system_admin"]},
    )
    assert response.status_code == 403
    assert err(response)["code"] == "role_escalation"
    current = env.client.get(
        f"/v1/tenants/{seeded_api.tenant_acme.tenant_id}", headers=headers
    )
    assert current.json()["tenant"]["roles"] == ["tenant_admin"]


def test_api_consumer_denied_key_and_audit_access(seeded_api):
    env = seeded_api.env
    headers = {"Authorization": f"Bearer {seeded_api.acme_app.api_key}"}
    assert env.client.get("/v1/keys", headers=headers).status_code == 403
    assert env.client.get("/v1/audit", headers=headers).status_code == 403
    create = env.client.post(
        "/v1/keys",
        headers=headers,
        json={"name": "nope", "scopes": ["model:invoke"], "model_access": ["chat"]},
    )
    assert create.status_code == 403
    assert env.client.get(
        f"/v1/tenants/{seeded_api.tenant_acme.tenant_id}", headers=headers
    ).status_code == 200


def test_infra_operator_reads_all_but_audit_own(seeded_api):
    service = seeded_api.env.service
    ops_tenant = create_tenant(
        service, "tenant_ops", roles=["infra_operator"], models=["chat"]
    )
    ops_key = create_key(
        service,
        ops_tenant.tenant_id,
        name="ops",
        scopes=["tenant:read", "key:read", "audit:read", "model:invoke", "usage:read"],
        models=["chat"],
    )
    headers = {"Authorization": f"Bearer {ops_key.api_key}"}
    tenants = seeded_api.env.client.get("/v1/tenants", headers=headers)
    assert tenants.status_code == 200
    assert {tenant["tenant_id"] for tenant in tenants.json()["tenants"]} >= {
        "tenant_acme",
        "tenant_globex",
        "tenant_ops",
    }
    keys = seeded_api.env.client.get("/v1/keys", headers=headers)
    assert keys.status_code == 200
    assert len(keys.json()["keys"]) >= 4
    audit_own = seeded_api.env.client.get("/v1/audit", headers=headers)
    assert audit_own.status_code == 200
    assert audit_own.json()["tenant_scope"] == "tenant_ops"
    audit_other = seeded_api.env.client.get(
        "/v1/audit", headers=headers, params={"tenant_id": "tenant_acme"}
    )
    assert audit_other.status_code == 403


def test_monitoring_readonly_scope(seeded_api):
    service = seeded_api.env.service
    monitoring = create_tenant(
        service, "tenant_monitor", roles=["monitoring_readonly"], models=["chat"]
    )
    key = create_key(
        service,
        monitoring.tenant_id,
        name="monitor",
        scopes=["tenant:read", "model:invoke", "usage:read"],
        models=["chat"],
    )
    headers = {"Authorization": f"Bearer {key.api_key}"}
    listed = seeded_api.env.client.get("/v1/tenants", headers=headers)
    assert listed.status_code == 200
    assert {tenant["tenant_id"] for tenant in listed.json()["tenants"]} == {"tenant_monitor"}
    assert seeded_api.env.client.get("/v1/keys", headers=headers).status_code == 403
    assert seeded_api.env.client.get("/v1/audit", headers=headers).status_code == 403


def test_key_lifecycle_api_and_no_hash(api_env):
    client = api_env.client
    headers = api_env.admin_headers
    tenant = create_tenant(api_env.service, "tenant_acme", roles=["tenant_admin"])
    created = client.post(
        "/v1/keys",
        headers=headers,
        json={
            "tenant_id": tenant.tenant_id,
            "name": "app",
            "scopes": ["tenant:read", "model:invoke"],
            "model_access": ["chat"],
            "rate_limit_rpm": 10,
        },
    )
    assert created.status_code == 201
    body = created.json()
    assert set(body) == {"key", "api_key"}
    assert "key_hash" not in json.dumps(body)
    api_key = body["api_key"]
    key_id = body["key"]["key_id"]
    assert body["key"]["prefix"] == api_key[:8]
    assert body["key"]["rate_limit_rpm"] == 10

    listed = client.get("/v1/keys", headers=headers)
    assert listed.status_code == 200
    text = json.dumps(listed.json())
    assert api_key not in text
    assert "key_hash" not in text
    assert key_id in text

    authenticated = client.post("/v1/authenticate", json={"api_key": api_key})
    assert authenticated.status_code == 200
    auth_body = authenticated.json()
    assert auth_body["tenant"]["tenant_id"] == tenant.tenant_id
    assert auth_body["key"]["key_id"] == key_id
    assert "key_hash" not in json.dumps(auth_body)
    assert authenticated.headers["cache-control"] == "no-store"

    revoked = client.post(f"/v1/keys/{key_id}/revoke", headers=headers)
    assert revoked.status_code == 200
    assert revoked.json()["revoked_at"] is not None
    assert client.post("/v1/authenticate", json={"api_key": api_key}).status_code == 401

    rotated = client.post(
        f"/v1/keys/{key_id}/rotate", headers=headers, json={"grace_seconds": 0}
    )
    assert rotated.status_code == 409
    assert err(rotated)["code"] == "key_revoked"


def test_rotation_and_grace_period_api(api_env):
    client = api_env.client
    headers = api_env.admin_headers
    tenant = create_tenant(api_env.service, "tenant_acme")
    created = client.post(
        "/v1/keys",
        headers=headers,
        json={
            "tenant_id": tenant.tenant_id,
            "name": "app",
            "scopes": ["model:invoke"],
            "model_access": ["chat"],
        },
    ).json()
    old_key = created["api_key"]
    old_id = created["key"]["key_id"]
    rotated = client.post(
        f"/v1/keys/{old_id}/rotate", headers=headers, json={"grace_seconds": 60}
    )
    assert rotated.status_code == 200
    body = rotated.json()
    assert body["old_key"]["rotated_at"] is not None
    assert body["new_key"]["key_id"] != old_id
    assert body["api_key"] != old_key
    assert client.post("/v1/authenticate", json={"api_key": old_key}).status_code == 200
    assert client.post("/v1/authenticate", json={"api_key": body["api_key"]}).status_code == 200

    new_id = body["new_key"]["key_id"]
    revoked = client.post(f"/v1/keys/{new_id}/revoke", headers=headers)
    assert revoked.status_code == 200


def test_key_expiry_and_scope_validation_api(api_env):
    client = api_env.client
    headers = api_env.admin_headers
    tenant = create_tenant(api_env.service, "tenant_acme")
    expired = client.post(
        "/v1/keys",
        headers=headers,
        json={
            "tenant_id": tenant.tenant_id,
            "name": "expired",
            "scopes": ["model:invoke"],
            "model_access": ["chat"],
            "expires_at": (utcnow() - timedelta(days=1)).isoformat(),
        },
    )
    assert expired.status_code == 422
    unknown = client.post(
        "/v1/keys",
        headers=headers,
        json={
            "tenant_id": tenant.tenant_id,
            "name": "bad",
            "scopes": ["root:everything"],
        },
    )
    assert unknown.status_code == 422
    assert "root:everything" in unknown.text  # schema field name is not a secret
    too_long = client.post(
        "/v1/keys",
        headers=headers,
        json={
            "tenant_id": tenant.tenant_id,
            "name": "long",
            "scopes": ["model:invoke"],
            "expires_at": (utcnow() + timedelta(days=4000)).isoformat(),
        },
    )
    assert too_long.status_code == 422


def test_authenticate_header_and_body_and_suspended(api_env):
    tenant = create_tenant(api_env.service, "tenant_acme")
    result = create_key(
        api_env.service,
        tenant.tenant_id,
        scopes=["model:invoke"],
        models=["chat"],
        name="app",
    )
    client = api_env.client
    body = client.post("/v1/authenticate", json={"api_key": result.api_key})
    assert body.status_code == 200
    header = client.post(
        "/v1/authenticate", headers={"Authorization": f"Bearer {result.api_key}"}
    )
    assert header.status_code == 200
    assert header.json()["key"]["key_id"] == result.key.key_id

    api_env.service.update_tenant(
        api_env.admin_principal, tenant.tenant_id, {"status": "suspended"}
    )
    suspended = client.post("/v1/authenticate", json={"api_key": result.api_key})
    assert suspended.status_code == 401
    assert result.api_key not in suspended.text


def test_authorize_endpoint_self_and_on_behalf(seeded_api):
    env = seeded_api.env
    acme_headers = {"Authorization": f"Bearer {seeded_api.acme_app.api_key}"}
    allow = env.client.post(
        "/v1/authorize",
        headers=acme_headers,
        json={
            "action": "model:invoke",
            "resource": {"type": "model", "tenant_id": "tenant_acme", "model": "chat"},
        },
    )
    assert allow.status_code == 200
    assert allow.json()["allowed"] is True
    assert allow.json()["actor_tenant_id"] == "tenant_acme"

    cross = env.client.post(
        "/v1/authorize",
        headers=acme_headers,
        json={
            "action": "tenant:read",
            "resource": {"type": "tenant", "tenant_id": "tenant_globex"},
        },
    )
    assert cross.status_code == 200
    assert cross.json()["allowed"] is False
    assert cross.json()["reason"] == "cross_tenant_denied"

    unknown = env.client.post(
        "/v1/authorize",
        headers=acme_headers,
        json={"action": "nope", "resource": {"type": "tenant", "tenant_id": "tenant_acme"}},
    )
    assert unknown.status_code == 200
    assert unknown.json()["allowed"] is False
    assert unknown.json()["reason"] == "unknown_action"

    globex_admin = {"Authorization": f"Bearer {seeded_api.globex_app.api_key}"}
    forbidden = env.client.post(
        "/v1/authorize",
        headers=globex_admin,
        json={
            "action": "tenant:read",
            "resource": {"type": "tenant", "tenant_id": "tenant_acme"},
            "key_id": seeded_api.acme_app.key.key_id,
        },
    )
    assert forbidden.status_code == 403

    on_behalf = env.client.post(
        "/v1/authorize",
        headers=env.admin_headers,
        json={
            "action": "model:invoke",
            "resource": {
                "type": "model",
                "tenant_id": "tenant_globex",
                "model": "embeddings",
            },
            "key_id": seeded_api.globex_app.key.key_id,
        },
    )
    assert on_behalf.status_code == 200
    assert on_behalf.json()["allowed"] is False
    assert on_behalf.json()["reason"] == "model_not_allowed"

    env.client.post(
        f"/v1/keys/{seeded_api.globex_app.key.key_id}/revoke",
        headers=env.admin_headers,
    )
    inactive = env.client.post(
        "/v1/authorize",
        headers=env.admin_headers,
        json={
            "action": "tenant:read",
            "resource": {"type": "tenant", "tenant_id": "tenant_globex"},
            "key_id": seeded_api.globex_app.key.key_id,
        },
    )
    assert inactive.status_code == 200
    assert inactive.json()["allowed"] is False
    assert inactive.json()["reason"] == "target_key_inactive"


def test_audit_query_scope_filters_and_cross_tenant(seeded_api):
    env = seeded_api.env
    admin_events = env.client.get("/v1/audit", headers=env.admin_headers)
    assert admin_events.status_code == 200
    assert admin_events.json()["tenant_scope"] is None
    assert admin_events.json()["count"] >= 3

    acme_headers = {"Authorization": f"Bearer {seeded_api.acme_admin.api_key}"}
    own = env.client.get("/v1/audit", headers=acme_headers)
    assert own.status_code == 200
    assert own.json()["tenant_scope"] == "tenant_acme"
    assert all(
        event["resource_tenant_id"] in {None, "tenant_acme"}
        for event in own.json()["events"]
    )
    scoped = env.client.get(
        "/v1/audit", headers=acme_headers, params={"tenant_id": "tenant_acme"}
    )
    assert scoped.status_code == 200
    cross = env.client.get(
        "/v1/audit", headers=acme_headers, params={"tenant_id": "tenant_globex"}
    )
    assert cross.status_code == 403

    filtered = env.client.get(
        "/v1/audit",
        headers=env.admin_headers,
        params={"action": "key:create", "result": "success", "limit": 5},
    )
    assert filtered.status_code == 200
    assert all(event["action"] == "key:create" for event in filtered.json()["events"])
    assert all(event["result"] == "success" for event in filtered.json()["events"])
    since = (utcnow() - timedelta(days=1)).isoformat()
    recent = env.client.get(
        "/v1/audit", headers=env.admin_headers, params={"since": since}
    )
    assert recent.status_code == 200
    bad_date = env.client.get(
        "/v1/audit", headers=env.admin_headers, params={"since": "not-a-date"}
    )
    assert bad_date.status_code == 400
    events_dump = env.client.get("/v1/audit", headers=env.admin_headers).text
    assert seeded_api.acme_app.api_key not in events_dump
    assert "$argon2" not in events_dump


def test_audit_read_is_audited(seeded_api):
    env = seeded_api.env
    acme_headers = {"Authorization": f"Bearer {seeded_api.acme_admin.api_key}"}
    env.client.get("/v1/audit", headers=acme_headers)
    events = env.service.query_audit(
        env.admin_principal, tenant_id="tenant_acme", action="audit:read"
    )
    assert events
    assert events[0].result == "success"


def test_body_size_limit(config_factory, make_api_env):
    config = config_factory("bodylimit")
    config.spec.service.max_body_bytes = 512
    env = make_api_env(config)
    huge = json.dumps(
        {"tenant_id": "acme", "name": "A" * 2000}
    )
    response = env.client.post(
        "/v1/tenants",
        content=huge,
        headers={"Content-Type": "application/json", **env.admin_headers},
    )
    assert response.status_code == 413
    assert err(response)["code"] == "payload_too_large"
    assert "X-Request-ID" in response.headers


def test_tls_requirement(config_factory, make_api_env):
    config = config_factory("tls")
    config.spec.service.require_tls = True
    env = make_api_env(config)
    response = env.client.get("/health")
    assert response.status_code == 400
    assert err(response)["code"] == "tls_required"


def test_admin_cidr_allowlist(config_factory, make_api_env):
    config = config_factory("cidr")
    config.spec.security.admin_allowed_cidrs = ["127.0.0.1/32"]
    env = make_api_env(config)
    denied = env.client.get("/v1/tenants", headers=env.admin_headers)
    assert denied.status_code == 403
    assert err(denied)["code"] == "admin_network_denied"
    allowed_client = TestClient(env.app, client=("127.0.0.1", 54321))
    allowed = allowed_client.get("/v1/tenants", headers=env.admin_headers)
    assert allowed.status_code == 200
    allowed_client.close()


def test_rate_limiting_per_key_and_authentication_ip(config_factory, make_api_env):
    config = config_factory("ratelimit")
    config.spec.rate_limit.enabled = True
    config.spec.rate_limit.unauthenticated_rpm = 1
    config.spec.rate_limit.default_rpm = 100
    env = make_api_env(config)
    tenant = create_tenant(env.service, "tenant_acme")
    limited = create_key(
        env.service,
        tenant.tenant_id,
        name="limited",
        scopes=["tenant:read"],
        models=[],
        rate_limit_rpm=2,
    )
    headers = {"Authorization": f"Bearer {limited.api_key}"}
    assert env.client.get("/v1/tenants", headers=headers).status_code == 200
    assert env.client.get("/v1/tenants", headers=headers).status_code == 200
    limited_response = env.client.get("/v1/tenants", headers=headers)
    assert limited_response.status_code == 429
    assert limited_response.headers["retry-after"]
    assert err(limited_response)["code"] == "rate_limited"

    # The unauthenticated endpoint has its own IP limit (1/min in this config).
    first = env.client.post("/v1/authenticate", json={"api_key": "nope"})
    assert first.status_code == 401
    second = env.client.post("/v1/authenticate", json={"api_key": "nope"})
    assert second.status_code == 429


def test_failed_admin_attempts_share_ip_limit(config_factory, make_api_env):
    config = config_factory("admin-ratelimit")
    config.spec.rate_limit.enabled = True
    config.spec.rate_limit.unauthenticated_rpm = 1
    env = make_api_env(config)
    first = env.client.get(
        "/v1/tenants", headers={"Authorization": "Bearer wrong-one"}
    )
    assert first.status_code == 401
    second = env.client.get(
        "/v1/tenants", headers={"Authorization": "Bearer wrong-two"}
    )
    assert second.status_code == 429
    assert err(second)["code"] == "rate_limited"


def test_system_tenant_protection(api_env):
    client = api_env.client
    suspended = client.patch(
        "/v1/tenants/tenant_system", headers=api_env.admin_headers, json={"status": "suspended"}
    )
    assert suspended.status_code == 409
    assert err(suspended)["code"] == "system_tenant_protected"
    demoted = client.patch(
        "/v1/tenants/tenant_system",
        headers=api_env.admin_headers,
        json={"roles": ["api_consumer"]},
    )
    assert demoted.status_code == 409
    assert err(demoted)["code"] == "system_tenant_protected"


def test_ready_reports_missing_schema(config_factory):
    config = config_factory("noschema")
    service = build_service(config, create_schema=False)
    app = create_app(config, service=service)
    client = TestClient(app)
    try:
        assert client.get("/health").status_code == 200
        ready = client.get("/ready")
        assert ready.status_code == 503
        assert ready.json()["components"]["schema"] == "error"
    finally:
        client.close()
        service.close()


def test_unknown_route_envelope(api_env):
    response = api_env.client.get("/v1/does-not-exist")
    assert response.status_code == 404
    assert err(response)["code"] == "not_found"
    assert re.fullmatch(r"req_[0-9a-f]{32}", err(response)["request_id"])


def test_metrics_count_authentication_and_decisions(seeded_api):
    env = seeded_api.env
    acme_headers = {"Authorization": f"Bearer {seeded_api.acme_app.api_key}"}
    env.client.get("/v1/tenants", headers=acme_headers)
    env.client.post(
        "/v1/authorize",
        headers=acme_headers,
        json={
            "action": "model:invoke",
            "resource": {"type": "model", "tenant_id": "tenant_acme", "model": "chat"},
        },
    )
    metrics = env.client.get("/metrics").text
    assert "pai_security_authentication_total" in metrics
    assert "pai_security_authorization_total" in metrics
    assert "pai_security_api_requests_total" in metrics


def test_config_change_audit_event_is_admin_only(api_env):
    admin = api_env.client.post(
        "/v1/admin/config-changes",
        headers=api_env.admin_headers,
        json={
            "change": "vault-token-rotated",
            "reference": "change-ticket-42",
        },
    )
    assert admin.status_code == 201
    event = admin.json()
    assert event["action"] == "admin:write"
    assert event["result"] == "success"
    assert event["metadata"]["change"] == "vault-token-rotated"
    assert event["metadata"]["reference"] == "change-ticket-42"

    tenant = create_tenant(api_env.service, "tenant_acme")
    key = create_key(
        api_env.service,
        tenant.tenant_id,
        scopes=["tenant:read"],
        models=[],
        name="tenant-user",
    )
    denied = api_env.client.post(
        "/v1/admin/config-changes",
        headers={"Authorization": f"Bearer {key.api_key}"},
        json={"change": "pretend-rotation"},
    )
    assert denied.status_code == 403


def test_plaintext_key_not_in_audit_via_api(api_env):
    client = api_env.client
    tenant = create_tenant(api_env.service, "tenant_acme")
    created = client.post(
        "/v1/keys",
        headers=api_env.admin_headers,
        json={
            "tenant_id": tenant.tenant_id,
            "name": "app",
            "scopes": ["model:invoke"],
            "model_access": ["chat"],
        },
    ).json()
    api_key = created["api_key"]
    client.post("/v1/authenticate", json={"api_key": api_key})
    events = client.get("/v1/audit", headers=api_env.admin_headers)
    assert api_key not in events.text
    assert "$argon2" not in events.text