# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `inference-security audit export --format csv|json [--output FILE]
  [--tenant TENANT] [--since DATE]` with a stable CSV header or documented JSON
  envelope, tenant-scoped and admin authorization through the existing audit
  query path, serialization-time redaction, atomic 0600 file writes, stdout
  support, validated formats/windows, and `--token-stdin` for tenant-scoped keys.

### Changed

- Expanded the offline test suite to cover rotation of an expired key and
  rejection of malformed audit actions, without creating replacement key rows.
- Clarified `key create` help and the empty `--models` validation message with
  an example and the system-admin wildcard rule.

## [0.1.0] - 2026-11-28

### Added

- Tenant records with active/suspended state, roles, non-admin explicit
  permissions, model access, rate limits, and system-tenant protection. Tenant
  IDs use the collection form `tenant_<3-63 character slug>`.
- API keys generated with `secrets.token_urlsafe(32)` and stored only as
  Argon2id hashes, with one-time plaintext display, prefix identification,
  expiry, immediate revocation, rotation with grace, last-used tracking, and
  scope/model delegation checks.
- Deny-by-default Python RBAC engine with a full role/action/resource matrix,
  tenant scope, health-only and aggregate-only scopes, model allow-lists, and
  admin restriction.
- Equivalent OPA Rego policy, tests, HTTP decision integration, local `opa eval`,
  and fail-closed behavior when OPA is unavailable.
- FastAPI service for tenants, keys, authentication, authorization, audit,
  health, readiness, metrics, and declared config changes, with the shared error
  envelope, request IDs, security headers, body limits, optional TLS/CIDR checks,
  and in-process rate limiting.
- Append-only audit events with recursive redaction, tenant-scoped/admin queries,
  retention helpers, and a JSONL fallback.
- Optional Vault KV v2 read client with environment token and no value logging.
- Dockerfile/Compose/TLS scanner checks, live HTTP checks, optional Trivy and
  cosign adapters with fake-runner tests, and redacted evidence.
- SQLAlchemy schema for SQLite/PostgreSQL, Alembic migrations, bootstrap admin
  key, CLI with all required commands, and a deterministic offline demo.
- Documentation including API reference, tenant isolation, API keys,
  authorization, secrets, network isolation, container hardening, audit,
  threat model, incident response, and explicit security limitations.
- Deployment examples for Docker Compose, Kubernetes (including NetworkPolicy,
  External Secrets, ingress), nginx TLS, ufw/nftables, examples, CI, Makefile,
  lockfile, and tests.

### Security

- API keys are never stored or logged in plaintext; audit and API responses omit
  hashes.
- OPA outages fail closed; missing Trivy/cosign is not reported as a clean scan.
- Logical tenant isolation is explicitly documented as distinct from GPU,
  process, memory, and physical isolation. No such guarantees are claimed.

[Unreleased]: https://github.com/oasabdul/Inference-Security/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/oasabdul/Inference-Security/releases/tag/v0.1.0