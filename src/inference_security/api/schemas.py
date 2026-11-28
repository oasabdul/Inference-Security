"""HTTP request and response schemas.

Responses never contain key hashes, plaintext keys after the creation/rotation
response, or raw authorization headers. Plaintext keys appear only in
``KeyCreatedResponse`` and ``RotationResponse`` with a one-time contract.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..models import (
    ALL_ACTION_VALUES,
    ApiKeyInfo,
    AuditEvent,
    RateLimits,
    Resource,
    TenantInfo,
    TenantStatus,
)


class TenantCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=128)
    status: TenantStatus = TenantStatus.ACTIVE
    roles: list[str] = Field(default_factory=lambda: ["api_consumer"])
    permissions: list[str] = Field(default_factory=list)
    model_access: list[str] = Field(default_factory=list)
    rate_limits: RateLimits = Field(default_factory=RateLimits)


class TenantUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    status: TenantStatus | None = None
    roles: list[str] | None = None
    permissions: list[str] | None = None
    model_access: list[str] | None = None
    rate_limits: RateLimits | None = None


class KeyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = None
    name: str = Field(min_length=1, max_length=128)
    scopes: list[str] = Field(default_factory=lambda: ["model:invoke"], min_length=1)
    model_access: list[str] = Field(default_factory=list)
    expires_at: datetime | None = None
    rate_limit_rpm: int | None = Field(default=None, ge=1, le=1_000_000)

    @field_validator("scopes")
    @classmethod
    def _known_scopes(cls, values: list[str]) -> list[str]:
        unknown = sorted(set(values) - set(ALL_ACTION_VALUES))
        if unknown:
            raise ValueError("unknown scope(s): " + ", ".join(unknown))
        return list(dict.fromkeys(values))


class KeyCreatedResponse(BaseModel):
    key: ApiKeyInfo
    api_key: str = Field(description="Plaintext key. Shown exactly once; not stored.")


class RotationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    grace_seconds: int = Field(default=0, ge=0, le=30 * 24 * 3600)


class RotationResponse(BaseModel):
    old_key: ApiKeyInfo
    new_key: ApiKeyInfo
    api_key: str = Field(description="New plaintext key. Shown exactly once; not stored.")


class AuthenticateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api_key: str | None = Field(default=None, max_length=512)


class AuthenticateResponse(BaseModel):
    tenant: TenantInfo
    key: ApiKeyInfo
    permissions: list[str]
    model_access: list[str]
    rate_limits: RateLimits
    is_admin: bool


class AuthorizeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=1, max_length=64)
    resource: Resource
    key_id: str | None = Field(
        default=None,
        description="Evaluate on behalf of another key. Requires admin:read.",
    )


class AuthorizeResponse(BaseModel):
    allowed: bool
    reason: str
    policy_source: str
    action: str
    actor_tenant_id: str
    actor_key_id: str | None
    evaluated_key_id: str | None


class ConfigChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    change: str = Field(min_length=1, max_length=128)
    reference: str | None = Field(default=None, max_length=256)


class AuditListResponse(BaseModel):
    events: list[AuditEvent]
    count: int
    tenant_scope: str | None


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str


class ReadyResponse(BaseModel):
    status: str
    service: str
    version: str
    components: dict[str, Any]


class TenantInfoResponse(BaseModel):
    tenant: TenantInfo


class TenantListResponse(BaseModel):
    tenants: list[TenantInfo]
    count: int


class KeyListResponse(BaseModel):
    keys: list[ApiKeyInfo]
    count: int