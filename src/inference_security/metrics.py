"""Prometheus metrics with bounded labels and an isolated registry."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, generate_latest

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


class SecurityMetrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.api_requests = Counter(
            "pai_security_api_requests_total",
            "Admin API requests by method, route template, and status",
            ["method", "path", "status"],
            registry=self.registry,
        )
        self.authentication = Counter(
            "pai_security_authentication_total",
            "API-key authentication attempts",
            ["result"],
            registry=self.registry,
        )
        self.authorization = Counter(
            "pai_security_authorization_total",
            "Explicit /v1/authorize decisions by result and policy source",
            ["result", "source"],
            registry=self.registry,
        )
        self.audit_events = Counter(
            "pai_security_audit_events_total",
            "Audit events by result",
            ["result"],
            registry=self.registry,
        )
        self.rate_limited = Counter(
            "pai_security_rate_limited_total",
            "Rate-limited requests by limiter type",
            ["limiter"],
            registry=self.registry,
        )

    def record_auth(self, success: bool) -> None:
        self.authentication.labels(result="success" if success else "failure").inc()

    def record_decision(self, allowed: bool, source: str) -> None:
        self.authorization.labels(result="allow" if allowed else "deny", source=source).inc()

    def render(self) -> bytes:
        return generate_latest(self.registry)