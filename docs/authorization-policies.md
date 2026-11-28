# Authorization policies

The policy engine is deny-by-default. An action is allowed only when every
dimension matches: known action, key scope, role or explicit tenant permission,
resource tenant scope, resource type, model access, and admin restriction.

## Actions and resource types

| Action | Resource type(s) |
|---|---|
| `tenant:read`, `tenant:write` | `tenant` |
| `key:read`, `key:create`, `key:rotate`, `key:revoke` | `key` |
| `audit:read` | `audit` |
| `model:invoke` | `model` or `runtime_health` |
| `usage:read` | `usage` |
| `admin:read`, `admin:write` | `admin` |

The brief's action vocabulary is extended with `key:read` and `key:rotate`. The
role matrix requires reading key records and safe rotation; representing those
as create/revoke alone would be misleading. All other actions match the brief.

Every resource must carry a `tenant_id`. Missing tenant IDs deny. A mismatched
resource type (for example `key:read` on a model) denies.

## Role matrix

| Role | Tenants | Keys | Audit | Models | Usage | Admin |
|---|---|---|---|---|---|---|
| `system_admin` | all | all | all | all | all | yes |
| `tenant_admin` | own read/write | own read/create/rotate/revoke | own | own allowed models | own | no |
| `infra_operator` | read all | read all | read own | runtime health only, all tenants | aggregate all | no |
| `monitoring_readonly` | read own | none | none | runtime health only, own | aggregate own | no |
| `api_consumer` | read own | none | none | own allowed models | own | no |

`system_admin` is the only role with `admin:read`/`admin:write`. It still must
have the action in the key's scopes; a limited system-admin key is limited by its
scopes. This is intentional.

### Scope semantics

- **all**: any tenant.
- **own**: resource tenant equals the principal tenant.
- **health_all**: only resources marked as runtime health.
- **health_own**: runtime health and own tenant.
- **aggregate_all**: usage resources with `attributes.aggregate == true`, any
  tenant.
- **aggregate_own**: aggregate usage, own tenant.

`infra_operator` does not get general model invocation; it gets health checks.
`monitoring_readonly` does not get key or audit access. `tenant_admin` can manage
its own tenant and keys but cannot change tenant roles (role changes are
system-admin only, to prevent adding `system_admin` to itself).

## Explicit tenant permissions

A tenant may receive extra non-admin actions through the `permissions` list.
These permissions are always own-tenant-only and cannot include admin actions.
They still require the action in the key's scopes. They are useful for granting
`key:read` or `audit:read` to an API consumer role without inventing a new role.

Configured roles are the only source of cross-tenant, health, aggregate, or admin
scope. Explicit permissions never widen tenant scope.

## Model access

Tenant and key each carry `model_access`. At authentication, effective access is:

- `["*"]` for a verified `system_admin` principal;
- the intersection of tenant and key lists for everyone else;
- empty lists on either side yield no model access (health checks still use the
  role's health-only action);
- wildcards in tenant/key lists are expanded only inside the intersection.

A model `model:invoke` requires the resource's model in effective access.
`runtime_health` checks are exempt from model allow-listing. This lets
operators/monitoring inspect health without access to inference data.

## Examples

Allowed: a tenant admin key with scope `tenant:read` reads its own tenant.

Denied: the same key reads `tenant_globex`. Reason `cross_tenant_denied`.

Denied: an API consumer key reads keys. It has no `key:read` role action; even
if a scope were present, role permission is required.

Denied: an `infra_operator` invokes an inference model. Infra has health-only
model action.

Denied: a key scoped only `tenant:read` calls `tenant:write`, even if its tenant
role is `system_admin`. Reason `action_outside_key_scopes`.

Denied: a spoofed principal with `is_admin=true` but role `api_consumer` calls
admin actions. The flag is convenience metadata; roles and scopes are
authoritative.

## Python engine

`inference_security.policy.PythonPolicyEngine` is the reference implementation.
It returns a `Decision(allowed, reason, policy_source)`. It has no network
dependency and is always available. Readiness reports `ok`.

## OPA

`policies/authz.rego` mirrors the matrix. Configure:

```yaml
policy:
  engine: opa
  opa_url: http://127.0.0.1:8181
  opa_decision_path: pai/authz/decision
```

The client posts:

```json
{"input": {"principal": {...}, "action": "...", "resource": {...}}}
```

and expects `{"result": {"allow": true|false, "reason": "..."}}`. A non-200
response, timeout, invalid JSON, or missing/invalid result is a **deny** with
`opa_unavailable_fail_closed`. The Python engine is never silently used when OPA
is configured.

`inference-security policy test` uses local `opa eval` when installed. Otherwise
it warns and evaluates the input with the Python engine; this does not test the
Rego file. CI installs OPA and runs `opa test policies/`.

## Testing the matrix

`tests/unit/test_policy.py` contains an independently written expected matrix and
iterates every role × action × own/other × health/non-health ×
aggregate/non-aggregate × allowed/disallowed model combination. Cross-tenant
denial is also exercised through service and API tests. Rego tests cover key
cases, and an integration test starts local OPA and compares every matrix
combination's allow decision with Python when OPA is installed.

## What policy does not do

- It does not filter prompts/completions or moderate content.
- It does not enforce GPU memory, process, or network isolation.
- It does not make an inference gateway safe by itself; the gateway must apply
  the decisions and model/rate information.
- It does not make OPA highly available; deploy OPA appropriately and monitor
  fail-closed denials.