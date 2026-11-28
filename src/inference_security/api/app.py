"""FastAPI application for the inference-security admin/auth service."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import APIRouter, Body, FastAPI, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response as StarletteResponse

from .. import __version__
from ..config import SecurityConfig, load_config
from ..errors import SecurityError
from ..metrics import SecurityMetrics
from ..models import Decision, Resource
from ..ratelimit import RateLimiter
from ..service import SecurityService, build_service
from ..utils import REQUEST_ID_RE, new_request_id, normalize_tenant_id, parse_datetime
from . import schemas
from .deps import (
    AuthDependency,
    OperationContextDependency,
    ServiceDependency,
    _extract_bearer,
    authenticate_payload,
    check_unauthenticated_rate,
    get_client_ip,
    get_metrics,
)

logger = logging.getLogger(__name__)


def _envelope(
    error_type: str, code: str, message: str, request_id: str
) -> dict[str, object]:
    return {
        "error": {
            "type": error_type,
            "code": code,
            "message": message,
            "request_id": request_id,
        }
    }


def _request_id(request: Request) -> str:
    return getattr(request.state, "request_id", None) or new_request_id()


class RequestIDMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> StarletteResponse:
        supplied = request.headers.get("x-request-id", "")
        request.state.request_id = supplied if REQUEST_ID_RE.fullmatch(supplied) else new_request_id()
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, *, hsts: bool, enabled: bool) -> None:
        super().__init__(app)
        self.hsts = hsts
        self.enabled = enabled

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> StarletteResponse:
        response = await call_next(request)
        if self.enabled:
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("X-Frame-Options", "DENY")
            response.headers.setdefault("Referrer-Policy", "no-referrer")
            response.headers.setdefault(
                "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
            )
            response.headers.setdefault(
                "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
            )
        response.headers.setdefault("Cache-Control", "no-store")
        if self.hsts:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response


class BodyLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, *, max_bytes: int) -> None:
        super().__init__(app)
        self.max_bytes = max_bytes

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> StarletteResponse:
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                length = int(content_length)
            except ValueError:
                length = 0
            if length > self.max_bytes:
                return JSONResponse(
                    status_code=413,
                    content=_envelope(
                        "invalid_request_error",
                        "payload_too_large",
                        f"Request body exceeds {self.max_bytes} bytes",
                        getattr(request.state, "request_id", new_request_id()),
                    ),
                )
        return await call_next(request)


class TransportSecurityMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, *, require_tls: bool, trust_forwarded: bool) -> None:
        super().__init__(app)
        self.require_tls = require_tls
        self.trust_forwarded = trust_forwarded

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> StarletteResponse:
        if self.require_tls:
            scheme = request.url.scheme
            if self.trust_forwarded:
                forwarded = request.headers.get("x-forwarded-proto", "").split(",")[0].strip()
                if forwarded:
                    scheme = forwarded
            if scheme != "https":
                return JSONResponse(
                    status_code=400,
                    content=_envelope(
                        "invalid_request_error",
                        "tls_required",
                        "This service requires HTTPS",
                        getattr(request.state, "request_id", new_request_id()),
                    ),
                )
        return await call_next(request)


class MetricsMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, *, metrics: SecurityMetrics) -> None:
        super().__init__(app)
        self.metrics = metrics

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> StarletteResponse:
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:
            route = request.scope.get("route")
            path = getattr(route, "path", "unmatched")
            self.metrics.api_requests.labels(
                method=request.method, path=path, status=str(status)
            ).inc()


async def _security_error_handler(request: Request, exc: SecurityError) -> JSONResponse:
    headers = dict(exc.headers)
    headers["X-Request-ID"] = _request_id(request)
    return JSONResponse(
        status_code=exc.status_code,
        content=_envelope(exc.error_type, exc.code, exc.message, _request_id(request)),
        headers=headers,
    )


async def _validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    errors = []
    for error in exc.errors():
        errors.append(
            {
                "location": [str(part) for part in error.get("loc", [])],
                "message": str(error.get("msg", "invalid value")),
                "type": str(error.get("type", "value_error")),
            }
        )
    body = _envelope(
        "invalid_request_error",
        "validation_error",
        "Request validation failed",
        _request_id(request),
    )
    body["error"]["details"] = errors  # type: ignore[index]
    return JSONResponse(status_code=422, content=body)


async def _http_error_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    code = {404: "not_found", 405: "method_not_allowed"}.get(
        exc.status_code, "http_error"
    )
    message = str(exc.detail) if exc.detail else "Request failed"
    return JSONResponse(
        status_code=exc.status_code,
        content=_envelope("invalid_request_error", code, message, _request_id(request)),
        headers={"X-Request-ID": _request_id(request)},
    )


async def _unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.error(
        "unhandled_exception",
        extra={
            "request_id": _request_id(request),
            "error_type": type(exc).__name__,
        },
    )
    return JSONResponse(
        status_code=500,
        content=_envelope(
            "internal_error",
            "internal_error",
            "An internal error occurred",
            _request_id(request),
        ),
        headers={"X-Request-ID": _request_id(request)},
    )


def create_app(
    config: SecurityConfig | None = None,
    *,
    service: SecurityService | None = None,
    metrics: SecurityMetrics | None = None,
) -> FastAPI:
    resolved_config = config or load_config()
    owns_service = service is None
    service = service or build_service(
        resolved_config, create_schema=resolved_config.spec.database.auto_create
    )
    security_metrics = metrics or SecurityMetrics()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        if owns_service:
            service.close()

    app = FastAPI(
        title="inference-security",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.config = resolved_config
    app.state.service = service
    app.state.metrics = security_metrics
    app.state.rate_limiter = RateLimiter(resolved_config.spec.rate_limit)
    service.audit.on_event = lambda event: security_metrics.audit_events.labels(
        result=event.result
    ).inc()

    app.add_exception_handler(
        SecurityError, _security_error_handler  # type: ignore[arg-type]
    )
    app.add_exception_handler(
        RequestValidationError, _validation_error_handler  # type: ignore[arg-type]
    )
    app.add_exception_handler(
        StarletteHTTPException, _http_error_handler  # type: ignore[arg-type]
    )
    app.add_exception_handler(Exception, _unhandled_error_handler)

    # Last added is outermost. Request IDs must wrap every response/error.
    app.add_middleware(
        TransportSecurityMiddleware,
        require_tls=resolved_config.spec.service.require_tls,
        trust_forwarded=resolved_config.spec.service.trust_forwarded_for,
    )
    app.add_middleware(
        BodyLimitMiddleware, max_bytes=resolved_config.spec.service.max_body_bytes
    )
    app.add_middleware(MetricsMiddleware, metrics=security_metrics)
    app.add_middleware(
        SecurityHeadersMiddleware,
        hsts=resolved_config.spec.service.hsts_enabled,
        enabled=resolved_config.spec.service.security_headers,
    )
    app.add_middleware(RequestIDMiddleware)

    router = APIRouter()

    @router.get("/health", response_model=schemas.HealthResponse)
    def health() -> schemas.HealthResponse:
        return schemas.HealthResponse(
            status="ok", service=resolved_config.spec.service.name, version=__version__
        )

    @router.get("/ready", response_model=schemas.ReadyResponse)
    def ready() -> StarletteResponse:
        is_ready, components = service.ready()
        payload = schemas.ReadyResponse(
            status="ok" if is_ready else "error",
            service=resolved_config.spec.service.name,
            version=__version__,
            components=components,
        ).model_dump(mode="json")
        return JSONResponse(status_code=200 if is_ready else 503, content=payload)

    @router.get("/metrics")
    def metrics_endpoint() -> Response:
        return Response(content=security_metrics.render(), media_type=CONTENT_TYPE_LATEST)

    @router.post(
        "/v1/tenants",
        response_model=schemas.TenantInfoResponse,
        status_code=201,
    )
    def create_tenant(
        body: schemas.TenantCreate,
        auth: AuthDependency,
        context: OperationContextDependency,
        service: ServiceDependency,
    ) -> schemas.TenantInfoResponse:
        tenant = service.create_tenant(
            auth.principal,
            tenant_id=body.tenant_id,
            name=body.name,
            status=body.status.value,
            roles=body.roles,
            permissions=body.permissions,
            model_access=body.model_access,
            rate_limits=body.rate_limits,
            context=context,
        )
        return schemas.TenantInfoResponse(tenant=tenant)

    @router.get("/v1/tenants", response_model=schemas.TenantListResponse)
    def list_tenants(
        auth: AuthDependency,
        context: OperationContextDependency,
        service: ServiceDependency,
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
    ) -> schemas.TenantListResponse:
        tenants = service.list_tenants(
            auth.principal, limit=limit, offset=offset, context=context
        )
        return schemas.TenantListResponse(tenants=tenants, count=len(tenants))

    @router.get("/v1/tenants/{tenant_id}", response_model=schemas.TenantInfoResponse)
    def get_tenant(
        tenant_id: str,
        auth: AuthDependency,
        context: OperationContextDependency,
        service: ServiceDependency,
    ) -> schemas.TenantInfoResponse:
        return schemas.TenantInfoResponse(
            tenant=service.get_tenant(auth.principal, tenant_id, context=context)
        )

    @router.patch("/v1/tenants/{tenant_id}", response_model=schemas.TenantInfoResponse)
    def update_tenant(
        tenant_id: str,
        body: schemas.TenantUpdate,
        auth: AuthDependency,
        context: OperationContextDependency,
        service: ServiceDependency,
    ) -> schemas.TenantInfoResponse:
        changes = body.model_dump(exclude_unset=True, mode="json")
        tenant = service.update_tenant(
            auth.principal, tenant_id, changes, context=context
        )
        return schemas.TenantInfoResponse(tenant=tenant)

    @router.post("/v1/keys", response_model=schemas.KeyCreatedResponse, status_code=201)
    def create_key(
        body: schemas.KeyCreate,
        auth: AuthDependency,
        context: OperationContextDependency,
        service: ServiceDependency,
    ) -> schemas.KeyCreatedResponse:
        tenant_id = body.tenant_id or auth.principal.tenant_id
        result = service.create_key(
            auth.principal,
            tenant_id=tenant_id,
            name=body.name,
            scopes=body.scopes,
            model_access=body.model_access,
            expires_at=body.expires_at,
            rate_limit_rpm=body.rate_limit_rpm,
            context=context,
        )
        return schemas.KeyCreatedResponse(key=result.key, api_key=result.api_key)

    @router.get("/v1/keys", response_model=schemas.KeyListResponse)
    def list_keys(
        auth: AuthDependency,
        context: OperationContextDependency,
        service: ServiceDependency,
        tenant_id: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
    ) -> schemas.KeyListResponse:
        keys = service.list_keys(
            auth.principal,
            tenant_id=tenant_id,
            limit=limit,
            offset=offset,
            context=context,
        )
        return schemas.KeyListResponse(keys=keys, count=len(keys))

    @router.post("/v1/keys/{key_id}/revoke", response_model=schemas.ApiKeyInfo)
    def revoke_key(
        key_id: str,
        auth: AuthDependency,
        context: OperationContextDependency,
        service: ServiceDependency,
    ) -> schemas.ApiKeyInfo:
        return service.revoke_key(auth.principal, key_id, context=context)

    @router.post("/v1/keys/{key_id}/rotate", response_model=schemas.RotationResponse)
    def rotate_key(
        key_id: str,
        auth: AuthDependency,
        context: OperationContextDependency,
        service: ServiceDependency,
        body: schemas.RotationRequest | None = Body(default=None),
    ) -> schemas.RotationResponse:
        result = service.rotate_key(
            auth.principal,
            key_id,
            grace_seconds=body.grace_seconds if body else 0,
            context=context,
        )
        return schemas.RotationResponse(
            old_key=result.old_key, new_key=result.new_key, api_key=result.api_key
        )

    @router.post("/v1/authenticate", response_model=schemas.AuthenticateResponse)
    def authenticate(
        request: Request,
        service: ServiceDependency,
        body: schemas.AuthenticateRequest | None = Body(default=None),
    ) -> StarletteResponse:
        check_unauthenticated_rate(request, f"ip:{get_client_ip(request)}")
        token = body.api_key if body and body.api_key else ""
        if not token:
            header = request.headers.get("authorization")
            if header:
                try:
                    token = _extract_bearer(request)
                except SecurityError:
                    token = ""
        context = authenticate_payload(request, service, token)
        payload = schemas.AuthenticateResponse(
            tenant=context.tenant,
            key=context.key,
            permissions=context.permissions,
            model_access=context.model_access,
            rate_limits=context.rate_limits,
            is_admin=context.principal.is_admin,
        )
        response = JSONResponse(
            status_code=200, content=payload.model_dump(mode="json")
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    @router.post("/v1/authorize", response_model=schemas.AuthorizeResponse)
    def authorize(
        request: Request,
        body: schemas.AuthorizeRequest,
        auth: AuthDependency,
        context: OperationContextDependency,
        service: ServiceDependency,
    ) -> schemas.AuthorizeResponse:
        target_key = body.key_id or auth.principal.key_id or ""
        decision: Decision = service.decide_for_key(
            auth.principal,
            target_key,
            body.action,
            body.resource,
            context=context,
        )
        get_metrics(request).record_decision(decision.allowed, decision.policy_source)
        return schemas.AuthorizeResponse(
            allowed=decision.allowed,
            reason=decision.reason,
            policy_source=decision.policy_source,
            action=body.action,
            actor_tenant_id=auth.tenant.tenant_id,
            actor_key_id=auth.principal.key_id,
            evaluated_key_id=body.key_id or auth.principal.key_id,
        )

    @router.post(
        "/v1/admin/config-changes",
        response_model=schemas.AuditEvent,
        status_code=201,
    )
    def record_config_change(
        body: schemas.ConfigChangeRequest,
        auth: AuthDependency,
        context: OperationContextDependency,
        service: ServiceDependency,
    ) -> schemas.AuditEvent:
        return service.record_config_change(
            auth.principal,
            change=body.change,
            reference=body.reference,
            context=context,
        )

    @router.get("/v1/audit", response_model=schemas.AuditListResponse)
    def query_audit(
        auth: AuthDependency,
        context: OperationContextDependency,
        service: ServiceDependency,
        tenant_id: str | None = Query(default=None),
        action: str | None = Query(default=None, max_length=64),
        result: Literal["allow", "deny", "success", "failure"] | None = Query(default=None),
        since: str | None = Query(default=None),
        until: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
    ) -> schemas.AuditListResponse:
        since_dt = parse_datetime(since) if since else None
        until_dt = parse_datetime(until) if until else None
        events = service.query_audit(
            auth.principal,
            tenant_id=tenant_id,
            action=action,
            result=result,
            since=since_dt,
            until=until_dt,
            limit=limit,
            offset=offset,
            context=context,
        )
        scope: str | None
        if tenant_id:
            scope = normalize_tenant_id(tenant_id)
        else:
            probe = Resource(type="audit", tenant_id="tenant_probe_other")
            scope = (
                None
                if service.policy.evaluate(auth.principal, "audit:read", probe).allowed
                else auth.principal.tenant_id
            )
        return schemas.AuditListResponse(events=events, count=len(events), tenant_scope=scope)

    app.include_router(router)
    return app