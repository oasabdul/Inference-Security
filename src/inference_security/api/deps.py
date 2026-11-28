"""FastAPI dependencies for service access, authentication, and rate limits."""

from __future__ import annotations

import ipaddress
from typing import Annotated

from fastapi import Depends, Request

from ..config import SecurityConfig
from ..errors import AuthenticationError, PermissionDenied, RateLimited
from ..models import AuthContext, Resource
from ..service import OperationContext, SecurityService


def get_service(request: Request) -> SecurityService:
    return request.app.state.service


def get_config(request: Request) -> SecurityConfig:
    return request.app.state.config


def get_metrics(request: Request):
    return request.app.state.metrics


def get_request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "")


def get_client_ip(request: Request) -> str:
    config: SecurityConfig = request.app.state.config
    if config.spec.service.trust_forwarded_for:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def operation_context(request: Request) -> OperationContext:
    return OperationContext(
        source_ip=get_client_ip(request), request_id=get_request_id(request)
    )


def _check_cidrs(request: Request, service: SecurityService, auth: AuthContext) -> None:
    networks = service.config.spec.security.admin_allowed_cidrs
    if not networks:
        return
    client_ip = get_client_ip(request)
    try:
        address = ipaddress.ip_address(client_ip)
        permitted = any(
            address in ipaddress.ip_network(network, strict=False) for network in networks
        )
    except ValueError:
        permitted = False
    if permitted:
        return
    service.audit.record(
        actor=auth.principal.actor(),
        action="admin:read",
        resource=Resource(type="admin", tenant_id=auth.tenant.tenant_id),
        result="deny",
        source_ip=client_ip,
        request_id=get_request_id(request),
        metadata={"reason": "admin_network_denied"},
    )
    raise PermissionDenied(
        "Client address is not allowed for the admin API", code="admin_network_denied"
    )


def _extract_bearer(request: Request) -> str:
    header = request.headers.get("authorization")
    if not header:
        raise AuthenticationError("Missing bearer token")
    parts = header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise AuthenticationError("Malformed Authorization header")
    token = parts[1].strip()
    if len(token) > 512:
        raise AuthenticationError("Malformed Authorization header")
    return token


def _authenticate(
    request: Request, service: SecurityService, token: str
) -> AuthContext:
    metrics = get_metrics(request)
    try:
        result = service.authenticate(
            token,
            source_ip=get_client_ip(request),
            request_id=get_request_id(request),
        )
    except AuthenticationError:
        metrics.record_auth(False)
        raise
    metrics.record_auth(True)
    route = request.scope.get("route")
    route_path = getattr(route, "path", request.url.path)
    admin_management_path = str(route_path).startswith(
        ("/v1/tenants", "/v1/keys", "/v1/audit", "/v1/admin")
    )
    if admin_management_path:
        _check_cidrs(request, service, result)
    limiter = request.app.state.rate_limiter
    decision = limiter.check(f"key:{result.key.key_id}", result.rate_limits.rpm)
    if not decision.allowed:
        metrics.rate_limited.labels(limiter="key").inc()
        raise RateLimited(
            "API key rate limit exceeded", retry_after=decision.retry_after
        )
    return result


def authenticate_bearer(
    request: Request,
    service: Annotated[SecurityService, Depends(get_service)],
) -> AuthContext:
    try:
        token = _extract_bearer(request)
        return _authenticate(request, service, token)
    except AuthenticationError:
        # Count failed admin attempts against the same per-IP window used by
        # /v1/authenticate. A successful request is limited by its key rpm.
        check_unauthenticated_rate(request, f"ip:{get_client_ip(request)}")
        raise


def authenticate_payload(
    request: Request,
    service: Annotated[SecurityService, Depends(get_service)],
    token: str,
) -> AuthContext:
    return _authenticate(request, service, token)


def check_unauthenticated_rate(request: Request, identifier: str) -> None:
    limiter = request.app.state.rate_limiter
    settings = request.app.state.config.spec.rate_limit
    decision = limiter.check(identifier, settings.unauthenticated_rpm)
    if not decision.allowed:
        get_metrics(request).rate_limited.labels(limiter="ip").inc()
        raise RateLimited("Authentication rate limit exceeded", retry_after=decision.retry_after)


AuthDependency = Annotated[AuthContext, Depends(authenticate_bearer)]
ServiceDependency = Annotated[SecurityService, Depends(get_service)]
OperationContextDependency = Annotated[OperationContext, Depends(operation_context)]