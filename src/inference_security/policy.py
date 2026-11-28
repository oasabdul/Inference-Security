"""Deny-by-default role and resource policy engine.

The Python engine is the reference implementation. ``policies/authz.rego``
mirrors the same matrix for organizations that run OPA. Scope semantics:

- ``all``: any tenant.
- ``own``: only the principal's tenant.
- ``health_all`` / ``health_own``: runtime health resources only.
- ``aggregate_all`` / ``aggregate_own``: usage resources explicitly marked
  aggregate. Aggregation is a query property; this engine does not compute
  aggregate usage and does not expose per-tenant usage across tenants.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from .models import (
    ACTION_RESOURCE_TYPES,
    ADMIN_ACTION_VALUES,
    ALL_ACTION_VALUES,
    Action,
    Decision,
    Principal,
    Resource,
    Role,
)

ROLE_ACTIONS: dict[str, frozenset[str]] = {
    Role.SYSTEM_ADMIN.value: frozenset(ALL_ACTION_VALUES),
    Role.TENANT_ADMIN.value: frozenset(
        {
            Action.TENANT_READ.value,
            Action.TENANT_WRITE.value,
            Action.KEY_READ.value,
            Action.KEY_CREATE.value,
            Action.KEY_ROTATE.value,
            Action.KEY_REVOKE.value,
            Action.AUDIT_READ.value,
            Action.MODEL_INVOKE.value,
            Action.USAGE_READ.value,
        }
    ),
    Role.INFRA_OPERATOR.value: frozenset(
        {
            Action.TENANT_READ.value,
            Action.KEY_READ.value,
            Action.AUDIT_READ.value,
            Action.MODEL_INVOKE.value,
            Action.USAGE_READ.value,
        }
    ),
    Role.MONITORING_READONLY.value: frozenset(
        {
            Action.TENANT_READ.value,
            Action.MODEL_INVOKE.value,
            Action.USAGE_READ.value,
        }
    ),
    Role.API_CONSUMER.value: frozenset(
        {
            Action.TENANT_READ.value,
            Action.MODEL_INVOKE.value,
            Action.USAGE_READ.value,
        }
    ),
}

# Per-action scope. "*" applies to actions not listed for the role.
ROLE_SCOPES: dict[str, dict[str, str]] = {
    Role.SYSTEM_ADMIN.value: {"*": "all"},
    Role.TENANT_ADMIN.value: {"*": "own"},
    Role.INFRA_OPERATOR.value: {
        Action.TENANT_READ.value: "all",
        Action.KEY_READ.value: "all",
        Action.AUDIT_READ.value: "own",
        Action.MODEL_INVOKE.value: "health_all",
        Action.USAGE_READ.value: "aggregate_all",
    },
    Role.MONITORING_READONLY.value: {
        Action.TENANT_READ.value: "own",
        Action.MODEL_INVOKE.value: "health_own",
        Action.USAGE_READ.value: "aggregate_own",
    },
    Role.API_CONSUMER.value: {"*": "own"},
}


@runtime_checkable
class PolicyEngine(Protocol):
    def evaluate(self, principal: Principal, action: str, resource: Resource) -> Decision: ...

    def ready(self) -> tuple[bool, str]: ...


def is_system_admin(roles: list[str]) -> bool:
    return Role.SYSTEM_ADMIN.value in roles


def effective_permissions(
    roles: list[str], tenant_permissions: list[str], key_scopes: list[str]
) -> list[str]:
    """Actions granted by roles plus explicit tenant permissions, bounded by key scopes."""
    allowed: set[str] = set()
    for role in roles:
        allowed.update(ROLE_ACTIONS.get(role, frozenset()))
    for permission in tenant_permissions:
        if permission in ALL_ACTION_VALUES and permission not in ADMIN_ACTION_VALUES:
            allowed.add(permission)
    allowed.intersection_update(key_scopes)
    return sorted(allowed)


def action_is_granted_by_role(roles: list[str], action: str) -> bool:
    return any(action in ROLE_ACTIONS.get(role, frozenset()) for role in roles)


def _scope_for(role: str, action: str) -> str | None:
    mapping = ROLE_SCOPES.get(role)
    if not mapping:
        return None
    return mapping.get(action, mapping.get("*"))


def _scope_allows(scope: str, principal: Principal, resource: Resource) -> bool:
    own = resource.tenant_id == principal.tenant_id
    if scope == "all":
        return True
    if scope == "own":
        return own
    if scope == "health_all":
        return resource.is_health
    if scope == "health_own":
        return resource.is_health and own
    if scope == "aggregate_all":
        return resource.is_aggregate
    if scope == "aggregate_own":
        return resource.is_aggregate and own
    return False


def _scope_failure_reason(scope: str | None, principal: Principal, resource: Resource) -> str:
    own = resource.tenant_id == principal.tenant_id
    if scope in {"own", "health_own", "aggregate_own"} and not own:
        return "cross_tenant_denied"
    if scope in {"health_all", "health_own"}:
        return "health_resource_required"
    if scope in {"aggregate_all", "aggregate_own"}:
        return "aggregated_usage_required"
    if scope == "own":
        return "tenant_scope_required"
    return "scope_not_permitted"


def _model_allowed(principal: Principal, resource: Resource) -> bool:
    if resource.is_health:
        return True
    model = resource.model
    if not model:
        return False
    if "*" in principal.model_access:
        return True
    return model in principal.model_access


class PythonPolicyEngine:
    """Reference policy engine. Denies unless an explicit grant matches."""

    source = "python"

    def evaluate(self, principal: Principal, action: str, resource: Resource) -> Decision:
        if action not in ALL_ACTION_VALUES:
            return Decision(allowed=False, reason="unknown_action", policy_source=self.source)
        allowed_types = ACTION_RESOURCE_TYPES.get(action, frozenset())
        if resource.type not in allowed_types:
            return Decision(
                allowed=False, reason="resource_type_mismatch", policy_source=self.source
            )
        if not resource.tenant_id:
            return Decision(
                allowed=False, reason="resource_tenant_required", policy_source=self.source
            )
        if action not in principal.scopes:
            return Decision(
                allowed=False, reason="action_outside_key_scopes", policy_source=self.source
            )

        recognized_roles = [role for role in principal.roles if role in ROLE_ACTIONS]
        tenant_permissions = [
            permission
            for permission in principal.permissions
            if permission in ALL_ACTION_VALUES and permission not in ADMIN_ACTION_VALUES
        ]
        if not recognized_roles and not tenant_permissions:
            reason = "unknown_role" if principal.roles else "no_roles"
            return Decision(allowed=False, reason=reason, policy_source=self.source)

        role_grants = [
            role
            for role in recognized_roles
            if action in ROLE_ACTIONS.get(role, frozenset())
        ]
        for role in role_grants:
            scope = _scope_for(role, action)
            if scope and _scope_allows(scope, principal, resource):
                if action == Action.MODEL_INVOKE.value and not _model_allowed(principal, resource):
                    return Decision(
                        allowed=False, reason="model_not_allowed", policy_source=self.source
                    )
                return Decision(
                    allowed=True,
                    reason=f"allowed_by_role:{role}",
                    policy_source=self.source,
                )

        if action in tenant_permissions:
            if resource.tenant_id == principal.tenant_id:
                if action == Action.MODEL_INVOKE.value and not _model_allowed(principal, resource):
                    return Decision(
                        allowed=False, reason="model_not_allowed", policy_source=self.source
                    )
                return Decision(
                    allowed=True,
                    reason="allowed_by_explicit_permission",
                    policy_source=self.source,
                )
            return Decision(
                allowed=False, reason="cross_tenant_denied", policy_source=self.source
            )

        if action in ADMIN_ACTION_VALUES:
            return Decision(
                allowed=False,
                reason="admin_actions_require_system_admin",
                policy_source=self.source,
            )

        if role_grants:
            first_scope = _scope_for(role_grants[0], action)
            return Decision(
                allowed=False,
                reason=_scope_failure_reason(first_scope, principal, resource),
                policy_source=self.source,
            )

        return Decision(
            allowed=False, reason="action_not_permitted_for_role", policy_source=self.source
        )

    def ready(self) -> tuple[bool, str]:
        return True, "python policy engine loaded"