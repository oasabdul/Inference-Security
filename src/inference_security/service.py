"""Service layer: tenant scope, key lifecycle, authentication, and audit.

Every tenant-scoped operation evaluates the policy against a resource that
carries the target tenant. Resource lookups do not bypass the policy even when
the caller knows an identifier. This is logical control-plane isolation; it is
not process or GPU isolation.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from .audit import AuditService
from .config import SecurityConfig
from .database import ApiKeyRow, Database, TenantRow
from .errors import (
    AuthenticationError,
    Conflict,
    NotFound,
    PermissionDenied,
    ValidationFailure,
)
from .hashing import KeyHasher, generate_api_key, key_prefix
from .models import (
    ADMIN_ACTION_VALUES,
    ALL_ACTION_VALUES,
    Actor,
    ApiKeyInfo,
    AuthContext,
    Decision,
    KeyCreationResult,
    Principal,
    RateLimits,
    Resource,
    RotationResult,
    TenantInfo,
    TenantStatus,
)
from .opa import build_policy_engine
from .policy import (
    PolicyEngine,
    effective_permissions,
    is_system_admin,
)
from .utils import (
    MODEL_ID_RE,
    ensure_utc,
    new_key_id,
    normalize_tenant_id,
    parse_datetime,
    utcnow,
    validate_permissions,
    validate_roles,
)


@dataclass(frozen=True)
class OperationContext:
    source_ip: str | None = None
    request_id: str | None = None


_EMPTY_CONTEXT = OperationContext()


def _validate_name(value: str, field: str = "name") -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationFailure(f"{field} must not be empty")
    if len(value) > 128:
        raise ValidationFailure(f"{field} must be at most 128 characters")
    return value.strip()


def _validate_model_access(values: Sequence[str] | None) -> list[str]:
    if values is None:
        return []
    result: list[str] = []
    for item in values:
        text = str(item).strip()
        if text == "*":
            result.append("*")
            continue
        if not text or not MODEL_ID_RE.fullmatch(text):
            raise ValidationFailure(f"Invalid model identifier: {item}")
        result.append(text)
    return list(dict.fromkeys(result))


def _validate_scope_values(values: Sequence[str] | None) -> list[str]:
    if not values:
        raise ValidationFailure("An API key requires at least one scope")
    unknown = sorted(set(values) - set(ALL_ACTION_VALUES))
    if unknown:
        raise ValidationFailure("Unknown scope(s): " + ", ".join(unknown))
    return list(dict.fromkeys(values))


def _tenant_status(value: str) -> str:
    try:
        return TenantStatus(str(value)).value
    except ValueError as exc:
        raise ValidationFailure(
            "status must be 'active' or 'suspended'", code="invalid_tenant_status"
        ) from exc


def _rate_limits(value: RateLimits | dict[str, Any] | None) -> RateLimits:
    if isinstance(value, RateLimits):
        return value
    try:
        return RateLimits.model_validate(value or {})
    except ValidationError as exc:
        raise ValidationFailure("Invalid rate limits", code="invalid_rate_limits") from exc


def tenant_info(row: TenantRow) -> TenantInfo:
    return TenantInfo(
        tenant_id=row.tenant_id,
        name=row.name,
        status=TenantStatus(row.status),
        roles=list(row.roles or []),
        permissions=list(row.permissions or []),
        model_access=list(row.model_access or []),
        rate_limits=RateLimits.model_validate(row.rate_limits or {}),
        created_at=ensure_utc(row.created_at) or utcnow(),
        updated_at=ensure_utc(row.updated_at) or utcnow(),
    )


def key_info(row: ApiKeyRow) -> ApiKeyInfo:
    return ApiKeyInfo(
        key_id=row.key_id,
        tenant_id=row.tenant_id,
        name=row.name,
        prefix=row.prefix,
        scopes=list(row.scopes or []),
        model_access=list(row.model_access or []),
        rate_limit_rpm=row.rate_limit_rpm,
        created_at=ensure_utc(row.created_at) or utcnow(),
        expires_at=ensure_utc(row.expires_at),
        revoked_at=ensure_utc(row.revoked_at),
        rotated_at=ensure_utc(row.rotated_at),
        last_used_at=ensure_utc(row.last_used_at),
    )


def effective_model_access(
    tenant_models: Sequence[str], key_models: Sequence[str], *, admin: bool
) -> list[str]:
    if admin:
        return ["*"]
    tenant = list(tenant_models or [])
    key = list(key_models or [])
    if not key or not tenant:
        return []
    if "*" in tenant and "*" in key:
        return ["*"]
    if "*" in tenant:
        return list(dict.fromkeys(key))
    if "*" in key:
        return list(dict.fromkeys(tenant))
    allowed = set(tenant)
    return [model for model in dict.fromkeys(key) if model in allowed]


class _AuditedService:
    def __init__(self, config: SecurityConfig, policy: PolicyEngine, audit: AuditService) -> None:
        self.config = config
        self.policy = policy
        self.audit = audit

    def _deny(
        self,
        actor: Principal,
        action: str,
        resource: Resource,
        decision: Decision,
        context: OperationContext,
    ) -> None:
        self.audit.record(
            actor=actor.actor(),
            action=action,
            resource=resource,
            result="deny",
            source_ip=context.source_ip,
            request_id=context.request_id,
            metadata={"reason": decision.reason, "policy_source": decision.policy_source},
        )

    def _check(
        self,
        actor: Principal,
        action: str,
        resource: Resource,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> Decision:
        decision = self.policy.evaluate(actor, action, resource)
        if not decision.allowed:
            self._deny(actor, action, resource, decision, context)
            raise PermissionDenied(
                "Action is not permitted by policy",
                code="forbidden",
                details={"reason": decision.reason},
            )
        return decision

    def _audit_success(
        self,
        session: Session,
        *,
        actor: Principal,
        action: str,
        resource: Resource,
        context: OperationContext,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.audit.record(
            actor=actor.actor(),
            action=action,
            resource=resource,
            result="success",
            source_ip=context.source_ip,
            request_id=context.request_id,
            metadata=metadata,
            session=session,
        )


class TenantService(_AuditedService):
    def create(
        self,
        session: Session,
        actor: Principal,
        *,
        tenant_id: str,
        name: str,
        status: str = "active",
        roles: Sequence[str] | None = None,
        permissions: Sequence[str] | None = None,
        model_access: Sequence[str] | None = None,
        rate_limits: RateLimits | dict[str, Any] | None = None,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> TenantInfo:
        normalized = normalize_tenant_id(tenant_id)
        resource = Resource(type="tenant", tenant_id=normalized, id=normalized)
        self._check(actor, "tenant:write", resource, context)
        if session.get(TenantRow, normalized) is not None:
            raise Conflict("Tenant already exists", code="tenant_exists")
        display_name = _validate_name(name)
        status_value = _tenant_status(status)
        role_values = validate_roles(list(roles or ["api_consumer"]))
        permission_values = validate_permissions(list(permissions or []))
        models = _validate_model_access(model_access)
        limits = _rate_limits(rate_limits)
        now = utcnow()
        row = TenantRow(
            tenant_id=normalized,
            name=display_name,
            status=status_value,
            roles=role_values,
            permissions=permission_values,
            model_access=models,
            rate_limits=limits.model_dump(mode="json"),
            created_at=now,
            updated_at=now,
        )
        session.add(row)
        session.flush()
        self._audit_success(
            session,
            actor=actor,
            action="tenant:write",
            resource=resource,
            context=context,
            metadata={
                "operation": "tenant_created",
                "roles": role_values,
                "permissions": permission_values,
                "model_access_count": len(models),
            },
        )
        return tenant_info(row)

    def get(
        self,
        session: Session,
        actor: Principal,
        tenant_id: str,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> TenantInfo:
        normalized = normalize_tenant_id(tenant_id)
        resource = Resource(type="tenant", tenant_id=normalized, id=normalized)
        self._check(actor, "tenant:read", resource, context)
        row = session.get(TenantRow, normalized)
        if row is None:
            raise NotFound("Tenant not found", code="tenant_not_found")
        return tenant_info(row)

    def _can_read_all(self, actor: Principal, action: str) -> bool:
        probe = Resource(type="tenant", tenant_id="tenant_probe_other", id="tenant_probe_other")
        return self.policy.evaluate(actor, action, probe).allowed

    def list(
        self,
        session: Session,
        actor: Principal,
        *,
        limit: int = 100,
        offset: int = 0,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> list[TenantInfo]:
        limit = max(1, min(limit, 1000))
        offset = max(0, offset)
        if self._can_read_all(actor, "tenant:read"):
            statement = select(TenantRow).order_by(TenantRow.tenant_id).limit(limit).offset(offset)
        else:
            own = Resource(type="tenant", tenant_id=actor.tenant_id, id=actor.tenant_id)
            self._check(actor, "tenant:read", own, context)
            statement = (
                select(TenantRow)
                .where(TenantRow.tenant_id == actor.tenant_id)
                .order_by(TenantRow.tenant_id)
                .limit(limit)
                .offset(offset)
            )
        return [tenant_info(row) for row in session.scalars(statement).all()]

    def update(
        self,
        session: Session,
        actor: Principal,
        tenant_id: str,
        changes: dict[str, Any],
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> TenantInfo:
        normalized = normalize_tenant_id(tenant_id)
        resource = Resource(type="tenant", tenant_id=normalized, id=normalized)
        self._check(actor, "tenant:write", resource, context)
        row = session.get(TenantRow, normalized)
        if row is None:
            raise NotFound("Tenant not found", code="tenant_not_found")
        allowed_fields = {
            "name",
            "status",
            "roles",
            "permissions",
            "model_access",
            "rate_limits",
        }
        unknown = sorted(set(changes) - allowed_fields)
        if unknown:
            raise ValidationFailure("Unsupported tenant field(s): " + ", ".join(unknown))
        before = {
            "name": row.name,
            "status": row.status,
            "roles": list(row.roles or []),
            "permissions": list(row.permissions or []),
            "model_access": list(row.model_access or []),
            "rate_limits": dict(row.rate_limits or {}),
        }
        if "name" in changes and changes["name"] is not None:
            row.name = _validate_name(changes["name"])
        if "status" in changes and changes["status"] is not None:
            row.status = _tenant_status(str(changes["status"]))
        if "roles" in changes and changes["roles"] is not None:
            new_roles = validate_roles(list(changes["roles"]))
            if new_roles != list(row.roles or []) and not is_system_admin(actor.roles):
                decision = Decision(
                    allowed=False,
                    reason="role_change_requires_system_admin",
                    policy_source=self.policy.source
                    if hasattr(self.policy, "source")
                    else "python",
                )
                self._deny(actor, "tenant:write", resource, decision, context)
                raise PermissionDenied(
                    "Only system administrators may change tenant roles",
                    code="role_escalation",
                )
            row.roles = new_roles
        if "permissions" in changes and changes["permissions"] is not None:
            row.permissions = validate_permissions(list(changes["permissions"]))
        if "model_access" in changes and changes["model_access"] is not None:
            row.model_access = _validate_model_access(list(changes["model_access"]))
        if "rate_limits" in changes and changes["rate_limits"] is not None:
            row.rate_limits = _rate_limits(changes["rate_limits"]).model_dump(mode="json")

        if (
            self.config.spec.security.protect_system_tenant
            and normalized == self.config.spec.bootstrap.admin_tenant_id
        ):
            if row.status != TenantStatus.ACTIVE.value:
                raise Conflict(
                    "The bootstrap system tenant cannot be suspended",
                    code="system_tenant_protected",
                )
            if "system_admin" not in (row.roles or []):
                raise Conflict(
                    "The bootstrap system tenant must retain system_admin",
                    code="system_tenant_protected",
                )

        row.updated_at = utcnow()
        session.flush()
        after = {
            "name": row.name,
            "status": row.status,
            "roles": list(row.roles or []),
            "permissions": list(row.permissions or []),
            "model_access": list(row.model_access or []),
            "rate_limits": dict(row.rate_limits or {}),
        }
        changed_fields = sorted(
            field for field in allowed_fields if before[field] != after[field]
        )
        self._audit_success(
            session,
            actor=actor,
            action="tenant:write",
            resource=resource,
            context=context,
            metadata={
                "operation": "tenant_updated",
                "changed_fields": changed_fields,
                "permissions_changed": "permissions" in changed_fields
                or "roles" in changed_fields,
            },
        )
        return tenant_info(row)


class KeyService(_AuditedService):
    def __init__(
        self,
        config: SecurityConfig,
        policy: PolicyEngine,
        audit: AuditService,
        hasher: KeyHasher,
    ) -> None:
        super().__init__(config, policy, audit)
        self.hasher = hasher

    def create(
        self,
        session: Session,
        actor: Principal,
        *,
        tenant_id: str,
        name: str,
        scopes: Sequence[str] | None,
        model_access: Sequence[str] | None = None,
        expires_at: str | datetime | None = None,
        rate_limit_rpm: int | None = None,
        context: OperationContext = _EMPTY_CONTEXT,
        replaces_key_id: str | None = None,
    ) -> KeyCreationResult:
        normalized = normalize_tenant_id(tenant_id)
        resource = Resource(type="key", tenant_id=normalized)
        self._check(actor, "key:create", resource, context)
        tenant = session.get(TenantRow, normalized)
        if tenant is None:
            raise NotFound("Tenant not found", code="tenant_not_found")
        if tenant.status != TenantStatus.ACTIVE.value:
            raise Conflict("Cannot create a key for a suspended tenant", code="tenant_suspended")
        display_name = _validate_name(name)
        scope_values = _validate_scope_values(list(scopes or []))
        actor_actions = set(
            effective_permissions(actor.roles, actor.permissions, actor.scopes)
        )
        excess = sorted(set(scope_values) - actor_actions)
        if excess:
            raise PermissionDenied(
                "Cannot delegate scopes the caller does not hold",
                code="scope_escalation",
                details={"scopes": excess},
            )
        if set(scope_values) & set(ADMIN_ACTION_VALUES) and not is_system_admin(actor.roles):
            raise PermissionDenied(
                "Admin scopes require the system_admin role", code="admin_scope_not_delegable"
            )
        requested_models = _validate_model_access(model_access)
        tenant_models = list(tenant.model_access or [])
        if requested_models and "*" not in tenant_models:
            outside = sorted(set(requested_models) - set(tenant_models) - {"*"})
            if outside:
                raise ValidationFailure(
                    "Model access exceeds the tenant's model access: " + ", ".join(outside)
                )
        if not is_system_admin(actor.roles):
            if "*" in requested_models:
                raise PermissionDenied(
                    "Wildcard model access is reserved for system administrators",
                    code="model_scope_escalation",
                )
            outside_actor = sorted(
                set(requested_models) - set(actor.model_access)
            )
            if outside_actor:
                raise PermissionDenied(
                    "Cannot delegate models the caller cannot access",
                    code="model_scope_escalation",
                    details={"models": outside_actor},
                )
        if rate_limit_rpm is not None and not (1 <= int(rate_limit_rpm) <= 1_000_000):
            raise ValidationFailure("rate_limit_rpm must be between 1 and 1,000,000")

        parsed_expiry = parse_datetime(expires_at)
        now = utcnow()
        if parsed_expiry is None:
            default_days = self.config.spec.auth.default_key_lifetime_days
            parsed_expiry = now + timedelta(days=default_days) if default_days else None
        if parsed_expiry is not None:
            if parsed_expiry <= now:
                raise ValidationFailure("expires_at must be in the future")
            max_expiry = now + timedelta(days=self.config.spec.auth.max_key_lifetime_days)
            if parsed_expiry > max_expiry:
                raise ValidationFailure(
                    "expires_at exceeds the configured maximum key lifetime",
                    code="key_lifetime_too_long",
                )

        plaintext = generate_api_key()
        prefix = key_prefix(plaintext, self.config.spec.auth.key_prefix_length)
        row = ApiKeyRow(
            key_id=new_key_id(),
            tenant_id=normalized,
            name=display_name,
            prefix=prefix,
            key_hash=self.hasher.hash(plaintext),
            scopes=scope_values,
            model_access=requested_models,
            rate_limit_rpm=rate_limit_rpm,
            created_at=now,
            expires_at=parsed_expiry,
            replaces_key_id=replaces_key_id,
        )
        session.add(row)
        session.flush()
        key_resource = Resource(type="key", tenant_id=normalized, id=row.key_id)
        self._audit_success(
            session,
            actor=actor,
            action="key:create",
            resource=key_resource,
            context=context,
            metadata={
                "key_prefix": prefix,
                "scopes": scope_values,
                "model_access_count": len(requested_models),
                "expires_at": parsed_expiry.isoformat() if parsed_expiry else None,
                "rate_limit_rpm": rate_limit_rpm,
                "rotated_from": replaces_key_id,
            },
        )
        return KeyCreationResult(key=key_info(row), api_key=plaintext)

    def list(
        self,
        session: Session,
        actor: Principal,
        *,
        tenant_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> list[ApiKeyInfo]:
        limit = max(1, min(limit, 1000))
        offset = max(0, offset)
        if tenant_id is not None:
            normalized = normalize_tenant_id(tenant_id)
            self._check(
                actor, "key:read", Resource(type="key", tenant_id=normalized), context
            )
            statement = (
                select(ApiKeyRow)
                .where(ApiKeyRow.tenant_id == normalized)
                .order_by(ApiKeyRow.created_at.desc(), ApiKeyRow.key_id.desc())
                .limit(limit)
                .offset(offset)
            )
        else:
            probe = Resource(type="key", tenant_id="tenant_probe_other")
            if self.policy.evaluate(actor, "key:read", probe).allowed:
                statement = (
                    select(ApiKeyRow)
                    .order_by(ApiKeyRow.created_at.desc(), ApiKeyRow.key_id.desc())
                    .limit(limit)
                    .offset(offset)
                )
            else:
                own = Resource(type="key", tenant_id=actor.tenant_id)
                self._check(actor, "key:read", own, context)
                statement = (
                    select(ApiKeyRow)
                    .where(ApiKeyRow.tenant_id == actor.tenant_id)
                    .order_by(ApiKeyRow.created_at.desc(), ApiKeyRow.key_id.desc())
                    .limit(limit)
                    .offset(offset)
                )
        return [key_info(row) for row in session.scalars(statement).all()]

    def _row(
        self, session: Session, key_id: str, actor: Principal, action: str, context: OperationContext
    ) -> ApiKeyRow:
        row = session.get(ApiKeyRow, key_id)
        if row is None:
            raise NotFound("API key not found", code="key_not_found")
        self._check(
            actor,
            action,
            Resource(type="key", tenant_id=row.tenant_id, id=row.key_id),
            context,
        )
        return row

    def revoke(
        self,
        session: Session,
        actor: Principal,
        key_id: str,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> ApiKeyInfo:
        row = self._row(session, key_id, actor, "key:revoke", context)
        already = row.revoked_at is not None
        if row.revoked_at is None:
            row.revoked_at = utcnow()
            session.flush()
        self._audit_success(
            session,
            actor=actor,
            action="key:revoke",
            resource=Resource(type="key", tenant_id=row.tenant_id, id=row.key_id),
            context=context,
            metadata={"key_prefix": row.prefix, "already_revoked": already},
        )
        return key_info(row)

    def rotate(
        self,
        session: Session,
        actor: Principal,
        key_id: str,
        *,
        grace_seconds: int = 0,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> RotationResult:
        if grace_seconds < 0 or grace_seconds > 30 * 24 * 3600:
            raise ValidationFailure("grace_seconds must be between 0 and 30 days")
        old = self._row(session, key_id, actor, "key:rotate", context)
        now = utcnow()
        old_expiry = ensure_utc(old.expires_at)
        if old.revoked_at is not None:
            raise Conflict("Cannot rotate a revoked key", code="key_revoked")
        if old_expiry is not None and old_expiry <= now:
            raise Conflict("Cannot rotate an expired key", code="key_expired")
        replacement_expiry = old_expiry
        if replacement_expiry is None:
            default_days = self.config.spec.auth.default_key_lifetime_days
            replacement_expiry = now + timedelta(days=default_days) if default_days else None
        plaintext = generate_api_key()
        prefix = key_prefix(plaintext, self.config.spec.auth.key_prefix_length)
        new_row = ApiKeyRow(
            key_id=new_key_id(),
            tenant_id=old.tenant_id,
            name=old.name,
            prefix=prefix,
            key_hash=self.hasher.hash(plaintext),
            scopes=list(old.scopes or []),
            model_access=list(old.model_access or []),
            rate_limit_rpm=old.rate_limit_rpm,
            created_at=now,
            expires_at=replacement_expiry,
            replaces_key_id=old.key_id,
        )
        session.add(new_row)
        old.rotated_at = now
        old.rotated_to_key_id = new_row.key_id
        grace_expiry = now + timedelta(seconds=grace_seconds)
        effective_old_expiry = (
            min(old_expiry, grace_expiry) if old_expiry else grace_expiry
        )
        old.expires_at = effective_old_expiry
        session.flush()
        old_resource = Resource(type="key", tenant_id=old.tenant_id, id=old.key_id)
        self._audit_success(
            session,
            actor=actor,
            action="key:rotate",
            resource=old_resource,
            context=context,
            metadata={
                "new_key_id": new_row.key_id,
                "key_prefix": prefix,
                "grace_seconds": grace_seconds,
                "old_expires_at": effective_old_expiry.isoformat(),
            },
        )
        self._audit_success(
            session,
            actor=actor,
            action="key:create",
            resource=Resource(type="key", tenant_id=new_row.tenant_id, id=new_row.key_id),
            context=context,
            metadata={
                "key_prefix": prefix,
                "rotated_from": old.key_id,
                "scopes": list(new_row.scopes or []),
            },
        )
        return RotationResult(
            old_key=key_info(old), new_key=key_info(new_row), api_key=plaintext
        )


class SecurityService:
    def __init__(
        self,
        config: SecurityConfig,
        database: Database,
        *,
        policy: PolicyEngine | None = None,
        audit: AuditService | None = None,
        hasher: KeyHasher | None = None,
    ) -> None:
        self.config = config
        self.database = database
        self.policy: PolicyEngine = policy or build_policy_engine(config.spec.policy)
        self.audit = audit or AuditService(config.spec.audit, database=database)
        self.hasher = hasher or KeyHasher.from_settings(config.spec.auth)
        self.tenants = TenantService(config, self.policy, self.audit)
        self.keys = KeyService(config, self.policy, self.audit, self.hasher)

    def close(self) -> None:
        if hasattr(self.policy, "client"):
            try:
                self.policy.client.close()  # type: ignore[attr-defined]
            except Exception:
                pass
        self.database.dispose()

    def ready(self) -> tuple[bool, dict[str, str]]:
        components: dict[str, str] = {}
        try:
            self.database.ping()
            components["database"] = "ok"
        except Exception:
            components["database"] = "error"
        try:
            components["schema"] = "ok" if self.database.has_schema() else "error"
        except Exception:
            components["schema"] = "error"
        policy_ok, policy_detail = self.policy.ready()
        components["policy"] = "ok" if policy_ok else "error"
        components["policy_detail"] = policy_detail
        ready = (
            components["database"] == "ok"
            and components["schema"] == "ok"
            and policy_ok
        )
        return ready, components

    # ---- tenant and key wrappers -------------------------------------------------

    def create_tenant(
        self,
        actor: Principal,
        *,
        tenant_id: str,
        name: str,
        status: str = "active",
        roles: Sequence[str] | None = None,
        permissions: Sequence[str] | None = None,
        model_access: Sequence[str] | None = None,
        rate_limits: RateLimits | dict[str, Any] | None = None,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> TenantInfo:
        with self.database.session() as session:
            return self.tenants.create(
                session,
                actor,
                tenant_id=tenant_id,
                name=name,
                status=status,
                roles=roles,
                permissions=permissions,
                model_access=model_access,
                rate_limits=rate_limits,
                context=context,
            )

    def list_tenants(
        self,
        actor: Principal,
        *,
        limit: int = 100,
        offset: int = 0,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> list[TenantInfo]:
        with self.database.session() as session:
            return self.tenants.list(
                session, actor, limit=limit, offset=offset, context=context
            )

    def get_tenant(
        self,
        actor: Principal,
        tenant_id: str,
        *,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> TenantInfo:
        with self.database.session() as session:
            return self.tenants.get(session, actor, tenant_id, context)

    def update_tenant(
        self,
        actor: Principal,
        tenant_id: str,
        changes: dict[str, Any],
        *,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> TenantInfo:
        with self.database.session() as session:
            return self.tenants.update(session, actor, tenant_id, changes, context)

    def create_key(
        self,
        actor: Principal,
        *,
        tenant_id: str,
        name: str,
        scopes: Sequence[str] | None,
        model_access: Sequence[str] | None = None,
        expires_at: str | datetime | None = None,
        rate_limit_rpm: int | None = None,
        context: OperationContext = _EMPTY_CONTEXT,
        replaces_key_id: str | None = None,
    ) -> KeyCreationResult:
        with self.database.session() as session:
            return self.keys.create(
                session,
                actor,
                tenant_id=tenant_id,
                name=name,
                scopes=scopes,
                model_access=model_access,
                expires_at=expires_at,
                rate_limit_rpm=rate_limit_rpm,
                context=context,
                replaces_key_id=replaces_key_id,
            )

    def list_keys(
        self,
        actor: Principal,
        *,
        tenant_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> list[ApiKeyInfo]:
        with self.database.session() as session:
            return self.keys.list(
                session,
                actor,
                tenant_id=tenant_id,
                limit=limit,
                offset=offset,
                context=context,
            )

    def revoke_key(
        self,
        actor: Principal,
        key_id: str,
        *,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> ApiKeyInfo:
        with self.database.session() as session:
            return self.keys.revoke(session, actor, key_id, context)

    def rotate_key(
        self,
        actor: Principal,
        key_id: str,
        *,
        grace_seconds: int = 0,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> RotationResult:
        with self.database.session() as session:
            return self.keys.rotate(
                session, actor, key_id, grace_seconds=grace_seconds, context=context
            )

    # ---- authentication ----------------------------------------------------------

    def _failure_audit(
        self,
        *,
        token_prefix: str,
        reason: str,
        source_ip: str | None,
        request_id: str | None,
        tenant_id: str | None = None,
        key_id: str | None = None,
    ) -> None:
        self.audit.record(
            actor=Actor(
                type="api_key" if key_id else "anonymous",
                tenant_id=tenant_id,
                key_id=key_id,
            ),
            action="auth:authenticate",
            resource=Resource(type="key", tenant_id=tenant_id, id=key_id)
            if tenant_id
            else None,
            result="failure",
            source_ip=source_ip,
            request_id=request_id,
            metadata={"reason": reason, "key_prefix": token_prefix},
        )

    def authenticate(
        self, token: str, *, source_ip: str | None = None, request_id: str | None = None
    ) -> AuthContext:
        prefix_length = self.config.spec.auth.key_prefix_length
        if not token or len(token) > 512:
            self._failure_audit(
                token_prefix=token[:prefix_length] if token else "",
                reason="malformed_token",
                source_ip=source_ip,
                request_id=request_id,
            )
            raise AuthenticationError()
        prefix = key_prefix(token, prefix_length)
        now = utcnow()
        with self.database.session() as session:
            candidates = session.scalars(
                select(ApiKeyRow).where(ApiKeyRow.prefix == prefix)
            ).all()
            matched: ApiKeyRow | None = None
            for row in candidates:
                if self.hasher.verify(row.key_hash, token):
                    matched = row
                    break
            if matched is None:
                self.hasher.verify(self.hasher.dummy_hash, token)
                session.rollback()
                self._failure_audit(
                    token_prefix=prefix,
                    reason="invalid_key",
                    source_ip=source_ip,
                    request_id=request_id,
                )
                raise AuthenticationError()

            tenant = session.get(TenantRow, matched.tenant_id)
            expires_at = ensure_utc(matched.expires_at)
            inactive_reason: str | None = None
            if tenant is None:
                inactive_reason = "tenant_missing"
            elif tenant.status != TenantStatus.ACTIVE.value:
                inactive_reason = "tenant_suspended"
            elif matched.revoked_at is not None:
                inactive_reason = "key_revoked"
            elif expires_at is not None and expires_at <= now:
                inactive_reason = "key_expired"
            if inactive_reason is not None:
                session.rollback()
                self._failure_audit(
                    token_prefix=prefix,
                    reason=inactive_reason,
                    source_ip=source_ip,
                    request_id=request_id,
                    tenant_id=matched.tenant_id,
                    key_id=matched.key_id,
                )
                raise AuthenticationError()

            assert tenant is not None
            if (
                matched.last_used_at is None
                or (now - (ensure_utc(matched.last_used_at) or now)).total_seconds()
                >= self.config.spec.auth.last_used_update_seconds
            ):
                matched.last_used_at = now
            if self.hasher.needs_rehash(matched.key_hash):
                matched.key_hash = self.hasher.hash(token)

            admin = is_system_admin(list(tenant.roles or []))
            model_access = effective_model_access(
                list(tenant.model_access or []),
                list(matched.model_access or []),
                admin=admin,
            )
            permissions = effective_permissions(
                list(tenant.roles or []),
                list(tenant.permissions or []),
                list(matched.scopes or []),
            )
            principal = Principal(
                tenant_id=tenant.tenant_id,
                key_id=matched.key_id,
                roles=list(tenant.roles or []),
                permissions=list(tenant.permissions or []),
                scopes=list(matched.scopes or []),
                model_access=model_access,
                is_admin=admin,
            )
            limits = RateLimits.model_validate(tenant.rate_limits or {}).merged_with(
                matched.rate_limit_rpm
            )
            self.audit.record(
                actor=principal.actor(),
                action="auth:authenticate",
                resource=Resource(type="key", tenant_id=tenant.tenant_id, id=matched.key_id),
                result="success",
                source_ip=source_ip,
                request_id=request_id,
                metadata={"key_prefix": prefix, "effective_permissions": permissions},
                session=session,
            )
            return AuthContext(
                tenant=tenant_info(tenant),
                key=key_info(matched),
                principal=principal,
                permissions=permissions,
                model_access=model_access,
                rate_limits=limits,
            )

    def load_principal_for_key(self, key_id: str) -> Principal | None:
        """Load an active key's principal for admin-mediated policy evaluation."""
        now = utcnow()
        with self.database.session() as session:
            row = session.get(ApiKeyRow, key_id)
            if row is None or row.revoked_at is not None:
                return None
            expires = ensure_utc(row.expires_at)
            if expires is not None and expires <= now:
                return None
            tenant = session.get(TenantRow, row.tenant_id)
            if tenant is None or tenant.status != TenantStatus.ACTIVE.value:
                return None
            admin = is_system_admin(list(tenant.roles or []))
            return Principal(
                tenant_id=tenant.tenant_id,
                key_id=row.key_id,
                roles=list(tenant.roles or []),
                permissions=list(tenant.permissions or []),
                scopes=list(row.scopes or []),
                model_access=effective_model_access(
                    list(tenant.model_access or []),
                    list(row.model_access or []),
                    admin=admin,
                ),
                is_admin=admin,
            )

    # ---- explicit policy decisions ----------------------------------------------

    def decide(
        self,
        actor: Principal,
        action: str,
        resource: Resource,
        *,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> Decision:
        decision = self.policy.evaluate(actor, action, resource)
        self.audit.record(
            actor=actor.actor(),
            action=action,
            resource=resource,
            result="allow" if decision.allowed else "deny",
            source_ip=context.source_ip,
            request_id=context.request_id,
            metadata={"reason": decision.reason, "policy_source": decision.policy_source},
        )
        return decision

    def decide_for_key(
        self,
        caller: Principal,
        key_id: str,
        action: str,
        resource: Resource,
        *,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> Decision:
        """Evaluate a policy decision for a caller or, for admins, another key.

        Admin delegation requires ``admin:read`` on an admin resource. Both the
        admin check denial and the final decision are audited with the caller as
        actor; the evaluated identity is recorded in metadata.
        """
        if caller.key_id == key_id:
            return self.decide(caller, action, resource, context=context)
        admin_decision = self.policy.evaluate(
            caller,
            "admin:read",
            Resource(type="admin", tenant_id=caller.tenant_id, id=key_id),
        )
        if not admin_decision.allowed:
            self.audit.record(
                actor=caller.actor(),
                action="admin:read",
                resource=Resource(type="admin", tenant_id=caller.tenant_id, id=key_id),
                result="deny",
                source_ip=context.source_ip,
                request_id=context.request_id,
                metadata={
                    "reason": admin_decision.reason,
                    "policy_source": admin_decision.policy_source,
                    "operation": "authorize_on_behalf",
                },
            )
            raise PermissionDenied(
                "Evaluating another key requires admin:read", code="forbidden"
            )
        target = self.load_principal_for_key(key_id)
        if target is None:
            decision = Decision(
                allowed=False, reason="target_key_inactive", policy_source="target"
            )
        else:
            decision = self.policy.evaluate(target, action, resource)
        self.audit.record(
            actor=caller.actor(),
            action=action,
            resource=resource,
            result="allow" if decision.allowed else "deny",
            source_ip=context.source_ip,
            request_id=context.request_id,
            metadata={
                "reason": decision.reason,
                "policy_source": decision.policy_source,
                "operation": "authorize_on_behalf",
                "evaluated_tenant_id": target.tenant_id if target else None,
                "evaluated_key_id": key_id,
            },
        )
        return decision

    def record_config_change(
        self,
        actor: Principal,
        *,
        change: str,
        reference: str | None = None,
        context: OperationContext = _EMPTY_CONTEXT,
    ):
        """Record a declared config/secret rotation event.

        This does not observe Vault or Kubernetes. It gives deployment tooling
        an authenticated, tenant-attributed audit record for changes it made.
        """
        resource = Resource(type="admin", tenant_id=actor.tenant_id, id="config")
        self.tenants._check(actor, "admin:write", resource, context)
        return self.audit.record(
            actor=actor.actor(),
            action="admin:write",
            resource=resource,
            result="success",
            source_ip=context.source_ip,
            request_id=context.request_id,
            metadata={
                "operation": "config_change_declared",
                "change": change[:128],
                "reference": reference[:256] if reference else None,
            },
        )

    # ---- audit -------------------------------------------------------------------

    def query_audit(
        self,
        actor: Principal,
        *,
        tenant_id: str | None = None,
        action: str | None = None,
        result: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
        context: OperationContext = _EMPTY_CONTEXT,
    ) -> list:
        if tenant_id is not None:
            normalized = normalize_tenant_id(tenant_id)
            self.tenants._check(
                actor, "audit:read", Resource(type="audit", tenant_id=normalized), context
            )
            effective_tenant: str | None = normalized
        else:
            probe = Resource(type="audit", tenant_id="tenant_probe_other")
            if self.policy.evaluate(actor, "audit:read", probe).allowed:
                effective_tenant = None
            else:
                self.tenants._check(
                    actor,
                    "audit:read",
                    Resource(type="audit", tenant_id=actor.tenant_id),
                    context,
                )
                effective_tenant = actor.tenant_id
        events = self.audit.query(
            tenant_id=effective_tenant,
            action=action,
            result=result,
            since=since,
            until=until,
            limit=limit,
            offset=offset,
        )
        self.audit.record(
            actor=actor.actor(),
            action="audit:read",
            resource=Resource(type="audit", tenant_id=effective_tenant or actor.tenant_id),
            result="success",
            source_ip=context.source_ip,
            request_id=context.request_id,
            metadata={
                "tenant_filter": effective_tenant,
                "action_filter": action,
                "result_filter": result,
                "limit": limit,
                "offset": offset,
            },
        )
        return events


def build_service(
    config: SecurityConfig,
    *,
    database: Database | None = None,
    create_schema: bool | None = None,
    policy: PolicyEngine | None = None,
    audit: AuditService | None = None,
) -> SecurityService:
    if database is None:
        schema = config.spec.database.auto_create if create_schema is None else create_schema
        database = Database(
            config.spec.database.url,
            echo=config.spec.database.echo,
            create_schema=schema,
            pool_pre_ping=config.spec.database.pool_pre_ping,
        )
    return SecurityService(config, database, policy=policy, audit=audit)