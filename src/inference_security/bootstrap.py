"""Bootstrap the system administration tenant and first admin key.

The CLI ``migrate`` command invokes this after schema creation. The plaintext
admin key is returned only when a new key is created and is printed exactly
once by the CLI. Subsequent invocations find an existing active admin key and
do not mint another.
"""

from __future__ import annotations

from sqlalchemy import select

from .config import SecurityConfig
from .database import ApiKeyRow, Database, TenantRow
from .models import (
    ALL_ACTION_VALUES,
    ApiKeyInfo,
    Principal,
    TenantInfo,
)
from .service import KeyCreationResult, SecurityService, TenantService, key_info, tenant_info
from .utils import ensure_utc, normalize_tenant_id, utcnow


class BootstrapResult:
    def __init__(
        self,
        *,
        tenant: TenantInfo,
        key: ApiKeyInfo | None,
        api_key: str | None,
        tenant_created: bool,
        key_created: bool,
    ) -> None:
        self.tenant = tenant
        self.key = key
        self.api_key = api_key
        self.tenant_created = tenant_created
        self.key_created = key_created


def system_principal(config: SecurityConfig) -> Principal:
    """Trusted local operator principal for CLI commands.

    The CLI is authorized by local filesystem access to configuration and the
    database. It is not a substitute for API authentication.
    """
    return Principal(
        tenant_id=normalize_tenant_id(config.spec.bootstrap.admin_tenant_id),
        key_id=None,
        roles=["system_admin"],
        permissions=[],
        scopes=list(ALL_ACTION_VALUES),
        model_access=["*"],
        is_admin=True,
    )


def _active_admin_key(database: Database, tenant_id: str) -> ApiKeyRow | None:
    now = utcnow()
    with database.session() as session:
        rows = session.scalars(
            select(ApiKeyRow).where(
                ApiKeyRow.tenant_id == tenant_id,
                ApiKeyRow.revoked_at.is_(None),
            )
        ).all()
    for row in rows:
        expiry = ensure_utc(row.expires_at)
        if expiry is not None and expiry <= now:
            continue
        if set(row.scopes or []) >= set(ALL_ACTION_VALUES):
            return row
    return None


def bootstrap_system(config: SecurityConfig, service: SecurityService) -> BootstrapResult:
    actor = system_principal(config)
    tenant_id = actor.tenant_id
    tenant_created = False
    with service.database.session() as session:
        existing = session.get(TenantRow, tenant_id)
        if existing is None:
            tenant = TenantService(config, service.policy, service.audit).create(
                session,
                actor,
                tenant_id=tenant_id,
                name="System administration",
                roles=["system_admin"],
                model_access=["*"],
                rate_limits={"rpm": None},
            )
            tenant_created = True
        else:
            tenant = tenant_info(existing)

    if not config.spec.bootstrap.create_admin_key:
        return BootstrapResult(
            tenant=tenant,
            key=None,
            api_key=None,
            tenant_created=tenant_created,
            key_created=False,
        )
    existing_key = _active_admin_key(service.database, tenant_id)
    if existing_key is not None:
        return BootstrapResult(
            tenant=tenant,
            key=key_info(existing_key),
            api_key=None,
            tenant_created=tenant_created,
            key_created=False,
        )

    result: KeyCreationResult = service.create_key(
        actor,
        tenant_id=tenant_id,
        name=config.spec.bootstrap.admin_key_name,
        scopes=list(ALL_ACTION_VALUES),
        model_access=["*"],
    )
    return BootstrapResult(
        tenant=tenant,
        key=result.key,
        api_key=result.api_key,
        tenant_created=tenant_created,
        key_created=True,
    )