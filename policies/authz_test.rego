package pai.authz_test

import rego.v1

import data.pai.authz

tenant_admin_own := {
    "principal": {
        "tenant_id": "tenant_acme",
        "key_id": "key_0123456789abcdef0123456789abcdef",
        "roles": ["tenant_admin"],
        "permissions": [],
        "scopes": ["tenant:read", "key:create", "model:invoke"],
        "model_access": ["chat"],
        "is_admin": false,
    },
    "action": "tenant:read",
    "resource": {"type": "tenant", "tenant_id": "tenant_acme", "id": "tenant_acme"},
}

tenant_admin_cross := {
    "principal": tenant_admin_own.principal,
    "action": "tenant:read",
    "resource": {"type": "tenant", "tenant_id": "tenant_globex", "id": "tenant_globex"},
}

api_consumer_key_read := {
    "principal": {
        "tenant_id": "tenant_acme",
        "key_id": "key_0123456789abcdef0123456789abcdef",
        "roles": ["api_consumer"],
        "permissions": [],
        "scopes": ["tenant:read", "key:read", "model:invoke"],
        "model_access": ["chat"],
        "is_admin": false,
    },
    "action": "key:read",
    "resource": {"type": "key", "tenant_id": "tenant_acme"},
}

system_admin_write := {
    "principal": {
        "tenant_id": "tenant_system",
        "key_id": "key_0123456789abcdef0123456789abcdef",
        "roles": ["system_admin"],
        "permissions": [],
        "scopes": [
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
        ],
        "model_access": ["*"],
        "is_admin": true,
    },
    "action": "admin:write",
    "resource": {"type": "admin", "tenant_id": "tenant_acme"},
}

scope_limited := {
    "principal": {
        "tenant_id": "tenant_acme",
        "key_id": "key_0123456789abcdef0123456789abcdef",
        "roles": ["system_admin"],
        "permissions": [],
        "scopes": ["tenant:read"],
        "model_access": ["*"],
        "is_admin": true,
    },
    "action": "tenant:write",
    "resource": {"type": "tenant", "tenant_id": "tenant_acme"},
}

model_denied := {
    "principal": {
        "tenant_id": "tenant_globex",
        "key_id": "key_0123456789abcdef0123456789abcdef",
        "roles": ["api_consumer"],
        "permissions": [],
        "scopes": ["model:invoke"],
        "model_access": ["chat"],
        "is_admin": false,
    },
    "action": "model:invoke",
    "resource": {"type": "model", "tenant_id": "tenant_globex", "model": "embeddings"},
}

test_tenant_admin_own_tenant_allowed if {
    decision := authz.decision with input as tenant_admin_own
    decision.allow == true
}

test_tenant_admin_cross_tenant_denied if {
    decision := authz.decision with input as tenant_admin_cross
    decision.allow == false
}

test_api_consumer_cannot_read_keys if {
    decision := authz.decision with input as api_consumer_key_read
    decision.allow == false
}

test_system_admin_can_write_admin if {
    decision := authz.decision with input as system_admin_write
    decision.allow == true
}

test_key_scope_limits_system_admin if {
    decision := authz.decision with input as scope_limited
    decision.allow == false
}

test_model_access_denied if {
    decision := authz.decision with input as model_denied
    decision.allow == false
}

test_unknown_action_denied if {
    decision := authz.decision with input as {
        "principal": system_admin_write.principal,
        "action": "root:everything",
        "resource": {"type": "admin", "tenant_id": "tenant_acme"},
    }
    decision.allow == false
}

test_missing_key_scope_denied if {
    decision := authz.decision with input as {
        "principal": tenant_admin_own.principal,
        "action": "key:revoke",
        "resource": {"type": "key", "tenant_id": "tenant_acme"},
    }
    decision.allow == false
}