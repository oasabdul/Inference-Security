package pai.authz

import rego.v1

# Deny by default. This policy mirrors inference_security.policy.PythonPolicyEngine.
# It is intentionally explicit: every role/action grant is enumerated here.

all_actions := {
    "tenant:read",
    "tenant:write",
    "key:read",
    "key:create",
    "key:rotate",
    "key:revoke",
    "audit:read",
    "model:invoke",
    "usage:read",
    "admin:read",
    "admin:write",
}

role_actions := {
    "system_admin": all_actions,
    "tenant_admin": {
        "tenant:read",
        "tenant:write",
        "key:read",
        "key:create",
        "key:rotate",
        "key:revoke",
        "audit:read",
        "model:invoke",
        "usage:read",
    },
    "infra_operator": {
        "tenant:read",
        "key:read",
        "audit:read",
        "model:invoke",
        "usage:read",
    },
    "monitoring_readonly": {"tenant:read", "model:invoke", "usage:read"},
    "api_consumer": {"tenant:read", "model:invoke", "usage:read"},
}

role_scopes := {
    "system_admin": {"*": "all"},
    "tenant_admin": {"*": "own"},
    "infra_operator": {
        "tenant:read": "all",
        "key:read": "all",
        "audit:read": "own",
        "model:invoke": "health_all",
        "usage:read": "aggregate_all",
    },
    "monitoring_readonly": {
        "tenant:read": "own",
        "model:invoke": "health_own",
        "usage:read": "aggregate_own",
    },
    "api_consumer": {"*": "own"},
}

resource_types := {
    "tenant:read": {"tenant"},
    "tenant:write": {"tenant"},
    "key:read": {"key"},
    "key:create": {"key"},
    "key:rotate": {"key"},
    "key:revoke": {"key"},
    "audit:read": {"audit"},
    "model:invoke": {"model", "runtime_health"},
    "usage:read": {"usage"},
    "admin:read": {"admin"},
    "admin:write": {"admin"},
}

default decision := {"allow": false, "reason": "deny_by_default"}

principal := object.get(input, "principal", {})
action := object.get(input, "action", "")
resource := object.get(input, "resource", {})
roles := object.get(principal, "roles", [])
permissions := {p | some p in object.get(principal, "permissions", [])}
scopes := {s | some s in object.get(principal, "scopes", [])}
model_access := object.get(principal, "model_access", [])
resource_tenant := object.get(resource, "tenant_id", null)
resource_type := object.get(resource, "type", "")
attributes := object.get(resource, "attributes", {})
same_tenant if {
    resource_tenant != null
    resource_tenant == object.get(principal, "tenant_id", "")
}

is_health if resource_type == "runtime_health"

is_health if object.get(attributes, "kind", "") == "health"

is_aggregate if object.get(attributes, "aggregate", false) == true

role_scope(role) := scope if {
    scopes_for_role := object.get(role_scopes, role, {})
    scope := object.get(scopes_for_role, action, object.get(scopes_for_role, "*", ""))
}

role_candidates contains role if {
    some role in roles
    some granted_action in object.get(role_actions, role, [])
    granted_action == action
}

scope_ok(role) if role_scope(role) == "all"

scope_ok(role) if {
    role_scope(role) == "own"
    same_tenant
}

scope_ok(role) if {
    role_scope(role) == "health_all"
    is_health
}

scope_ok(role) if {
    role_scope(role) == "health_own"
    is_health
    same_tenant
}

scope_ok(role) if {
    role_scope(role) == "aggregate_all"
    is_aggregate
}

scope_ok(role) if {
    role_scope(role) == "aggregate_own"
    is_aggregate
    same_tenant
}

resource_type_ok if {
    some allowed_type in object.get(resource_types, action, set())
    allowed_type == resource_type
}

role_grant if {
    some role in role_candidates
    scope_ok(role)
}

explicit_grant if {
    action in permissions
    not startswith(action, "admin:")
    same_tenant
}

granted if role_grant

granted if explicit_grant

model_ok if action != "model:invoke"

model_ok if {
    action == "model:invoke"
    is_health
}

model_ok if {
    action == "model:invoke"
    not is_health
    model := object.get(resource, "model", null)
    model != null
    "*" in model_access
}

model_ok if {
    action == "model:invoke"
    not is_health
    model := object.get(resource, "model", null)
    model != null
    model in model_access
}

allow if {
    action in all_actions
    action in scopes
    resource_type_ok
    resource_tenant != null
    granted
    model_ok
}

decision := {"allow": true, "reason": "allowed_by_opa"} if allow