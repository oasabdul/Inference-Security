"""Domain models shared by the service, API, policy engine, and CLI."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class TenantStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"


class Role(StrEnum):
    SYSTEM_ADMIN = "system_admin"
    TENANT_ADMIN = "tenant_admin"
    INFRA_OPERATOR = "infra_operator"
    MONITORING_READONLY = "monitoring_readonly"
    API_CONSUMER = "api_consumer"


ROLE_VALUES: tuple[str, ...] = tuple(role.value for role in Role)


class Action(StrEnum):
    TENANT_READ = "tenant:read"
    TENANT_WRITE = "tenant:write"
    KEY_READ = "key:read"
    KEY_CREATE = "key:create"
    KEY_ROTATE = "key:rotate"
    KEY_REVOKE = "key:revoke"
    AUDIT_READ = "audit:read"
    MODEL_INVOKE = "model:invoke"
    USAGE_READ = "usage:read"
    ADMIN_READ = "admin:read"
    ADMIN_WRITE = "admin:write"


ALL_ACTIONS: tuple[Action, ...] = tuple(Action)
ALL_ACTION_VALUES: tuple[str, ...] = tuple(action.value for action in Action)
ADMIN_ACTION_VALUES: tuple[str, ...] = (
    Action.ADMIN_READ.value,
    Action.ADMIN_WRITE.value,
)

ACTION_RESOURCE_TYPES: dict[str, frozenset[str]] = {
    Action.TENANT_READ.value: frozenset({"tenant"}),
    Action.TENANT_WRITE.value: frozenset({"tenant"}),
    Action.KEY_READ.value: frozenset({"key"}),
    Action.KEY_CREATE.value: frozenset({"key"}),
    Action.KEY_ROTATE.value: frozenset({"key"}),
    Action.KEY_REVOKE.value: frozenset({"key"}),
    Action.AUDIT_READ.value: frozenset({"audit"}),
    Action.MODEL_INVOKE.value: frozenset({"model", "runtime_health"}),
    Action.USAGE_READ.value: frozenset({"usage"}),
    Action.ADMIN_READ.value: frozenset({"admin"}),
    Action.ADMIN_WRITE.value: frozenset({"admin"}),
}


class RateLimits(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rpm: int | None = Field(default=None, ge=1, le=1_000_000)
    daily_requests: int | None = Field(default=None, ge=1, le=1_000_000_000)

    def merged_with(self, rpm: int | None) -> RateLimits:
        return RateLimits(
            rpm=rpm if rpm is not None else self.rpm,
            daily_requests=self.daily_requests,
        )


class TenantInfo(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    tenant_id: str
    name: str
    status: TenantStatus
    roles: list[str]
    permissions: list[str]
    model_access: list[str]
    rate_limits: RateLimits
    created_at: datetime
    updated_at: datetime


class ApiKeyInfo(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    key_id: str
    tenant_id: str
    name: str
    prefix: str
    scopes: list[str]
    model_access: list[str]
    rate_limit_rpm: int | None
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    rotated_at: datetime | None
    last_used_at: datetime | None


class Actor(BaseModel):
    type: str = "api_key"
    tenant_id: str | None = None
    key_id: str | None = None


class Principal(BaseModel):
    """Authenticated security subject used by policy evaluation."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    key_id: str | None = None
    roles: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)
    model_access: list[str] = Field(default_factory=list)
    is_admin: bool = False

    def actor(self) -> Actor:
        return Actor(
            type="api_key" if self.key_id else "cli",
            tenant_id=self.tenant_id,
            key_id=self.key_id,
        )


class Resource(BaseModel):
    """A policy resource. Referenced data is scoped by ``tenant_id``."""

    model_config = ConfigDict(extra="forbid")

    type: str
    tenant_id: str | None = None
    id: str | None = None
    model: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)

    @property
    def is_health(self) -> bool:
        return self.type == "runtime_health" or self.attributes.get("kind") == "health"

    @property
    def is_aggregate(self) -> bool:
        return self.attributes.get("aggregate") is True


class Decision(BaseModel):
    allowed: bool
    reason: str
    policy_source: str = "python"


class AuthContext(BaseModel):
    tenant: TenantInfo
    key: ApiKeyInfo
    principal: Principal
    permissions: list[str]
    model_access: list[str]
    rate_limits: RateLimits


class AuditEvent(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: str
    timestamp: datetime
    actor_type: str
    actor_tenant_id: str | None
    actor_key_id: str | None
    action: str
    resource_type: str | None
    resource_id: str | None
    resource_tenant_id: str | None
    result: str
    source_ip: str | None
    request_id: str | None
    metadata: dict[str, Any] = Field(default_factory=dict)


class KeyCreationResult(BaseModel):
    key: ApiKeyInfo
    api_key: str


class RotationResult(BaseModel):
    old_key: ApiKeyInfo
    new_key: ApiKeyInfo
    api_key: str


class TenantCreationResult(BaseModel):
    tenant: TenantInfo