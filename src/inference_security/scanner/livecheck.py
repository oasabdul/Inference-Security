"""Optional live HTTP security checks for explicitly configured targets.

Targets must be localhost/private unless ``allow_public`` is explicitly enabled
in configuration. Redirects are not followed, so a target cannot redirect the
scanner to a third-party host. No third-party hosts are contacted in tests or
the demo.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urljoin, urlsplit

import httpx

from ..errors import InvalidRequest
from .models import Finding, Severity


def _validate_target(url: str, *, allow_public: bool) -> None:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise InvalidRequest("Live check target must be an http(s) URL", code="invalid_target")
    host = parts.hostname.lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        public = address.is_global
    elif host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        public = False
    else:
        public = True
    if public and not allow_public:
        raise InvalidRequest(
            "Refusing to scan a public host without an explicit allow-public setting",
            code="public_target_refused",
        )


def check_live_url(
    url: str,
    *,
    allow_public: bool = False,
    timeout: float = 5.0,
    client: httpx.Client | None = None,
) -> list[Finding]:
    _validate_target(url, allow_public=allow_public)
    owns_client = client is None
    http_client = client or httpx.Client(timeout=timeout, follow_redirects=False)
    findings: list[Finding] = []
    try:
        parts = urlsplit(url)
        if parts.scheme == "http":
            findings.append(
                Finding(
                    check_id="live.plaintext_http",
                    severity=Severity.HIGH,
                    message="Endpoint is served over plaintext HTTP",
                    path=url,
                    remediation="Terminate TLS and redirect HTTP to HTTPS.",
                )
            )
        try:
            response = http_client.get(url)
        except httpx.HTTPError:
            findings.append(
                Finding(
                    check_id="live.unreachable",
                    severity=Severity.MEDIUM,
                    message="Endpoint could not be reached during the live check",
                    path=url,
                    remediation="Verify the target and network path; this is not proof of a secure deployment.",
                )
            )
            return findings

        headers = {key.lower(): value for key, value in response.headers.items()}
        if parts.scheme == "https" and "strict-transport-security" not in headers:
            findings.append(
                Finding(
                    check_id="live.hsts_missing",
                    severity=Severity.MEDIUM,
                    message="HTTPS endpoint does not set Strict-Transport-Security",
                    path=url,
                    remediation="Set HSTS after confirming all subdomains support HTTPS.",
                )
            )
        if "x-content-type-options" not in headers:
            findings.append(
                Finding(
                    check_id="live.content_type_options_missing",
                    severity=Severity.LOW,
                    message="Response does not set X-Content-Type-Options",
                    path=url,
                    remediation="Set X-Content-Type-Options: nosniff.",
                )
            )
        if "x-frame-options" not in headers and "frame-ancestors" not in headers.get(
            "content-security-policy", ""
        ):
            findings.append(
                Finding(
                    check_id="live.clickjacking_header_missing",
                    severity=Severity.LOW,
                    message="Response has no clickjacking protection header",
                    path=url,
                    remediation="Set X-Frame-Options: DENY or a CSP frame-ancestors directive.",
                )
            )

        admin_url = urljoin(url, "/v1/tenants")
        try:
            admin_response = http_client.get(admin_url)
        except httpx.HTTPError:
            admin_status = None
        else:
            admin_status = admin_response.status_code
            if admin_status == 200:
                findings.append(
                    Finding(
                        check_id="live.unauthenticated_admin",
                        severity=Severity.CRITICAL,
                        message="Admin tenant listing is accessible without authentication",
                        path=admin_url,
                        evidence="HTTP 200 from GET /v1/tenants",
                        remediation="Require an authenticated admin principal and restrict network access.",
                    )
                )
            elif admin_status is not None and 500 <= admin_status < 600:
                findings.append(
                    Finding(
                        check_id="live.admin_error",
                        severity=Severity.MEDIUM,
                        message=f"Admin path returned HTTP {admin_status}",
                        path=admin_url,
                        evidence=f"HTTP {admin_status}",
                    )
                )
    finally:
        if owns_client:
            http_client.close()
    return findings