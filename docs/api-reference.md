# API reference

Base URL in examples: `http://127.0.0.1:8443`. In production, put the service
behind TLS. Interactive OpenAPI/Swagger pages are disabled (`/docs`,
`/openapi.json` return 404) to avoid exposing the admin schema anonymously.

## Authentication

Admin and tenant endpoints require:

```http
Authorization: Bearer <api-key>
```

`POST /v1/authenticate` also accepts `{"api_key": "..."}` in the body, so a
gateway can validate a key without constructing an admin header. Keys are
prefix-indexed, verified with Argon2id, and rejected if revoked, expired, or the
tenant is suspended. Responses never contain a hash or plaintext key.

## Error envelope

All error responses use:

```json
{
  "error": {
    "type": "permission_error",
    "code": "forbidden",
    "message": "Action is not permitted by policy",
    "request_id": "req_0123456789abcdef0123456789abcdef"
  }
}
```

| HTTP | `type` | Common `code`s |
|---|---|---|
| 400 | `invalid_request_error` | `invalid_tenant_id`, `validation_error` at 422, `tls_required`, `invalid_timestamp` |
| 401 | `authentication_error` | `invalid_credentials` |
| 403 | `permission_error` | `forbidden`, `admin_network_denied` (tenant/key/audit/admin management paths only), `role_escalation`, `scope_escalation` |
| 404 | `not_found_error` | `tenant_not_found`, `key_not_found`, `not_found` |
| 409 | `conflict_error` | `tenant_exists`, `tenant_suspended`, `key_revoked`, `key_expired`, `system_tenant_protected` |
| 413 | `invalid_request_error` | `payload_too_large` |
| 422 | `invalid_request_error` | `validation_error` |
| 429 | `rate_limit_error` | `rate_limited` |
| 500 | `internal_error` | `internal_error` |
| 503 | `service_unavailable_error` | dependency errors; `/ready` uses a separate body |

Request IDs are `req_<32 lowercase hex>`. A valid incoming `X-Request-ID` is
echoed; otherwise one is generated. Errors never echo request bodies, keys,
password fields, or raw headers. Validation details include field locations and
messages but not input values.

## Health

### `GET /health`

No authentication. Liveness only; does not check dependencies.

```json
{"status": "ok", "service": "inference-security", "version": "0.1.0"}
```

### `GET /ready`

No authentication. Checks database connectivity, schema presence, and the policy
engine. Returns 200 when all are `ok`, 503 otherwise:

```json
{
  "status": "ok",
  "service": "inference-security",
  "version": "0.1.0",
  "components": {
    "database": "ok",
    "schema": "ok",
    "policy": "ok",
    "policy_detail": "python policy engine loaded"
  }
}
```

For OPA, `policy` is `error` when OPA health is unavailable. Vault and scanners
are optional and are not part of readiness.

### `GET /metrics`

No authentication, Prometheus text format. Restrict network access at the proxy.
Metrics use the `pai_` prefix:

- `pai_security_api_requests_total{method,path,status}`
- `pai_security_authentication_total{result}`
- `pai_security_authorization_total{result,source}` — explicit `/v1/authorize` decisions
- `pai_security_audit_events_total{result}` — audit writes through this process
- `pai_security_rate_limited_total{limiter}`

Labels are bounded route templates, not tenant IDs or request IDs.

## Tenants

### `POST /v1/tenants`

Requires `tenant:write` for the target tenant. Effectively system administrators
can create tenants; a tenant admin's own-scope grant does not allow creating a
new tenant ID.

```json
{
  "tenant_id": "acme",
  "name": "Acme Research",
  "status": "active",
  "roles": ["tenant_admin"],
  "permissions": [],
  "model_access": ["chat", "embeddings"],
  "rate_limits": {"rpm": 60, "daily_requests": null}
}
```

Returns `201` with `{"tenant": {...}}`. `tenant_id` may omit the `tenant_` prefix.
Unknown roles/actions, malformed slugs, admin actions in explicit permissions,
or duplicate IDs are rejected.

### `GET /v1/tenants?limit=100&offset=0`

Requires `tenant:read`. Returns only records in scope: system admins and
`infra_operator` see all; other roles see their own tenant. Response:

```json
{"tenants": [/* ... */], "count": 1}
```

### `GET /v1/tenants/{tenant_id}`

Requires `tenant:read` for that tenant. Cross-tenant access returns 403.

### `PATCH /v1/tenants/{tenant_id}`

Requires `tenant:write` for that tenant. Accepts any subset of `name`, `status`,
`roles`, `permissions`, `model_access`, `rate_limits`. Only system
administrators may change roles. Admin actions cannot be granted through
`permissions`. The bootstrap system tenant cannot be suspended or lose
`system_admin` while protection is enabled. Updates emit `tenant:write` audit
events with changed field names.

## API keys

### `POST /v1/keys`

Requires `key:create` for the target tenant. Body:

```json
{
  "tenant_id": "tenant_acme",
  "name": "acme-app",
  "scopes": ["tenant:read", "model:invoke"],
  "model_access": ["chat"],
  "expires_at": "2027-01-31T00:00:00Z",
  "rate_limit_rpm": 60
}
```

`tenant_id` defaults to the caller's tenant. `scopes` defaults to
`["model:invoke"]`. At least one scope is required. Returns `201`:

```json
{
  "key": {
    "key_id": "key_...",
    "tenant_id": "tenant_acme",
    "name": "acme-app",
    "prefix": "abcd1234",
    "scopes": ["tenant:read", "model:invoke"],
    "model_access": ["chat"],
    "rate_limit_rpm": 60,
    "created_at": "2026-11-28T00:00:00Z",
    "expires_at": "2027-01-31T00:00:00Z",
    "revoked_at": null,
    "rotated_at": null,
    "last_used_at": null
  },
  "api_key": "<plaintext shown once>"
}
```

The `key` object never includes `key_hash`. Cache-Control is `no-store`. Callers
must not delegate scopes or models they do not hold; admin scopes require the
`system_admin` role.

### `GET /v1/keys?tenant_id=...&limit=100&offset=0`

Requires `key:read` for the tenant. With no `tenant_id`, system admins/
`infra_operator` see all keys, while a tenant admin sees only its own. API
consumers do not have `key:read` and receive 403.

### `POST /v1/keys/{key_id}/revoke`

Requires `key:revoke`. Sets `revoked_at` immediately; repeated revoke is
idempotent. Returns the key record without a hash. Revocation invalidates the
key even if a rotation grace period was active.

### `POST /v1/keys/{key_id}/rotate`

Requires `key:rotate`. Optional body `{"grace_seconds": 0}` (0 to 30 days).
Creates a new key with the same scopes/model access/rpm and returns:

```json
{
  "old_key": { /* lifecycle fields updated */ },
  "new_key": { /* ... */ },
  "api_key": "<new plaintext shown once>"
}
```

The old key's expiry becomes `min(original expiry, now + grace)`. With zero
grace, the old key is immediately expired. Rotation of a revoked/expired key
returns 409. `key:rotate` and `key:create` audit events are both recorded.

## Authenticate

### `POST /v1/authenticate`

No bearer admin principal required; the candidate key is the credential.

```json
{"api_key": "<candidate>"}
```

or send `Authorization: Bearer <candidate>`. Returns:

```json
{
  "tenant": { /* tenant record */ },
  "key": { /* key lifecycle record, no hash */ },
  "permissions": ["model:invoke", "tenant:read"],
  "model_access": ["chat"],
  "rate_limits": {"rpm": 60, "daily_requests": null},
  "is_admin": false
}
```

Failure is always 401 with `invalid_credentials`; the reason (unknown, revoked,
expired, suspended) is recorded only in audit metadata. The endpoint is subject
to a per-IP unauthenticated rate limit and an additional per-key limit after
successful verification. Failed bearer attempts on admin management endpoints
share the same per-IP window.

## Authorize

### `POST /v1/authorize`

Requires an authenticated bearer key. Body:

```json
{
  "action": "model:invoke",
  "resource": {
    "type": "model",
    "tenant_id": "tenant_acme",
    "id": "chat",
    "model": "chat",
    "attributes": {"kind": "inference"}
  },
  "key_id": null
}
```

`key_id` is optional. Evaluating a different key requires `admin:read` and the
target key must not be revoked, expired, or under a suspended tenant. Non-admin
callers receive 403. Response is 200 for allow and policy-deny:

```json
{
  "allowed": false,
  "reason": "cross_tenant_denied",
  "policy_source": "python",
  "action": "tenant:read",
  "actor_tenant_id": "tenant_acme",
  "actor_key_id": "key_...",
  "evaluated_key_id": "key_..."
}
```

Unknown actions, resource type mismatches, missing resource tenant IDs, missing
key scopes, model mismatch, health-only role limits, and aggregate-only usage
limits all deny. See authorization-policies.md.

## Audit

### `GET /v1/audit`

Requires `audit:read` for the selected scope.

Query parameters: `tenant_id`, `action`, `result` (`allow`, `deny`, `success`,
`failure`), `since`, `until` (ISO 8601), `limit` (1–1000), `offset`.

System admins may query all events. Other roles are tenant-scoped:
`tenant_admin` and `api_consumer` are own (if they hold the scope), and
`infra_operator` has own-scope audit access. Requesting another tenant returns
403. Response:

```json
{
  "events": [
    {
      "event_id": "evt_...",
      "timestamp": "2026-11-28T00:00:00Z",
      "actor_type": "api_key",
      "actor_tenant_id": "tenant_acme",
      "actor_key_id": "key_...",
      "action": "key:create",
      "resource_type": "key",
      "resource_id": "key_...",
      "resource_tenant_id": "tenant_acme",
      "result": "success",
      "source_ip": "127.0.0.1",
      "request_id": "req_...",
      "metadata": {"key_prefix": "abcd1234"}
    }
  ],
  "count": 1,
  "tenant_scope": "tenant_acme"
}
```

`metadata` is recursively redacted. Accessing the audit API is itself audited.
Retention pruning is a service-level operator action, not this endpoint.

## Declared config changes

### `POST /v1/admin/config-changes`

Requires `admin:write` (system admin only). Records an authenticated audit event
for a secret/config rotation or deployment change. This endpoint does **not**
observe Vault or Kubernetes; it records a change already performed by deployment
tooling. Body:

```json
{"change": "vault-token-rotated", "reference": "change-ticket-42"}
```

Returns `201` with the audit event. Do not put secret values in either field.

## Status code summary

- `200` success/decision; `201` created; `400` malformed path/timestamp/TLS;
- `401` missing/invalid key; `403` permission/cross-tenant/network;
- `404` unknown route or record; `409` state conflict; `413` oversized body;
- `422` schema validation; `429` rate limit; `500` unexpected internal error;
- `503` readiness failure.