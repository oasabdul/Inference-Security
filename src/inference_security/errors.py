"""Typed errors that map onto the shared HTTP error envelope."""

from __future__ import annotations

from typing import Any


class SecurityError(Exception):
    """Base class for expected, safe-to-report errors.

    Messages must never contain tokens, hashes, secret values, prompts, or raw
    authorization headers. API handlers add the request ID at the boundary.
    """

    status_code: int = 400
    error_type: str = "invalid_request_error"
    default_code: str = "invalid_request"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        details: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.default_code
        self.details = details or {}
        self.headers = headers or {}


class ConfigurationError(SecurityError):
    status_code = 500
    error_type = "configuration_error"
    default_code = "invalid_configuration"


class InvalidRequest(SecurityError):
    status_code = 400
    error_type = "invalid_request_error"
    default_code = "invalid_request"


class ValidationFailure(SecurityError):
    status_code = 422
    error_type = "invalid_request_error"
    default_code = "validation_error"


class AuthenticationError(SecurityError):
    status_code = 401
    error_type = "authentication_error"
    default_code = "invalid_credentials"

    def __init__(self, message: str = "Invalid or inactive API key", **kwargs: Any) -> None:
        headers = kwargs.pop("headers", None) or {}
        headers.setdefault("WWW-Authenticate", "Bearer")
        super().__init__(message, headers=headers, **kwargs)


class PermissionDenied(SecurityError):
    status_code = 403
    error_type = "permission_error"
    default_code = "forbidden"


class NotFound(SecurityError):
    status_code = 404
    error_type = "not_found_error"
    default_code = "not_found"


class Conflict(SecurityError):
    status_code = 409
    error_type = "conflict_error"
    default_code = "conflict"


class RateLimited(SecurityError):
    status_code = 429
    error_type = "rate_limit_error"
    default_code = "rate_limited"

    def __init__(self, message: str, *, retry_after: int = 1) -> None:
        super().__init__(message, headers={"Retry-After": str(max(1, retry_after))})


class ServiceUnavailable(SecurityError):
    status_code = 503
    error_type = "service_unavailable_error"
    default_code = "dependency_unavailable"


class PolicyUnavailable(SecurityError):
    status_code = 503
    error_type = "service_unavailable_error"
    default_code = "policy_engine_unavailable"


class ExternalToolError(SecurityError):
    status_code = 502
    error_type = "upstream_error"
    default_code = "external_tool_error"