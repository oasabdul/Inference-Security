# Security

This page summarizes the security model. The detailed, binding descriptions are
in `docs/threat-model.md`, `docs/tenant-isolation.md`,
`docs/security-limitations.md`, `docs/audit-logging.md`, and
`docs/secrets-management.md`.

## Security properties implemented

- **Key storage**: API keys generated with 256 bits of randomness and stored only
  as salted Argon2id hashes. Verification is constant-time; plaintext is returned
  once on create/rotate and never persisted or included in audit/query responses.
- **Lifecycle**: expiry, immediate revocation, rotation with explicit grace,
  last-used throttling, tenant suspension checks.
- **Authorization**: deny-by-default role/action/resource engine; key scopes,
  tenant scope, model access, health-only and aggregate-only role scopes; admin
  actions reserved to `system_admin`; system-admin role changes protected.
- **Tenant data scoping**: every tenant-scoped query filters by the authenticated
  principal's tenant unless the role explicitly has all-tenant scope. Tests cover
  cross-tenant reads/writes for tenants, keys, audit, and authorization.
- **Audit**: application-level append-only events for auth, decisions, key/tenant
  changes, audit access, and declared config changes; recursive redaction; scoped
  queries; optional JSONL with 0600 permissions.
- **Secrets**: environment injection; optional Vault KV v2 read client that never
  logs values; no secrets in committed configuration/examples; `.env.example`
  contains placeholders only.
- **Transport/deployment**: loopback binding default, security headers, body size
  limit, optional TLS requirement/CIDR allow-list, hardened Docker/Kubernetes
  examples, TLS proxy example, firewall/NetworkPolicy templates.
- **CI**: ruff, offline tests on Python 3.11–3.13, package build, Rego tests, and
  a scan of the hardened deployment example.

## Explicit non-properties

- Logical tenant isolation is **not** physical isolation. There is no GPU,
  process, memory, kernel, or side-channel isolation.
- The scanner is heuristic and can miss risks; optional Trivy/cosign are only
  evidence when they actually run with a trust policy.
- Application audit is not cryptographically immutable; a database administrator
  can alter it. Export to independent WORM storage for stronger integrity.
- Rate limiting is single-process and not a billing/quota system.
- No MFA/SSO, prompt moderation, model artifact verification, or data-plane
  enforcement.
- No image scan results are claimed; no image was published by this build.
- OPA outages fail closed and can cause denial of service.
- The local CLI is a trusted administrator equivalent.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability, leaked credential, or
tenant-isolation bypass. Use GitHub private vulnerability reporting on the
repository once published, or contact the repository owner through GitHub
(`oasabdul`) with a minimal reproduction and impact statement. Do not include
live secrets or production tenant data in a report; use synthetic values.

See `SECURITY.md` for the disclosure policy.

## Deployment checklist

- [ ] TLS proxy with TLS 1.2+ and private admin network/firewall.
- [ ] Admin API not publicly reachable; `/metrics` restricted.
- [ ] PostgreSQL with TLS, least-privilege credentials, backups.
- [ ] Secrets from a manager, not Git/CI variables/logs.
- [ ] Bootstrap admin key captured once and stored securely; rotate as required.
- [ ] OPA (if used) highly available and monitored; decision path tested.
- [ ] Audit export to a SIEM with independent retention; pruning tested.
- [ ] Argon2 costs sized and load-tested.
- [ ] Vault AppRole/Kubernetes auth scoped to read-only paths.
- [ ] Container non-root, read-only, dropped caps, no privileged/host network.
- [ ] NetworkPolicy/firewall applied and tested from tenant networks.
- [ ] Dedicated GPU/host for high-assurance tenants; no isolation claim otherwise.
- [ ] Incident runbook and key-rotation drill exercised.

## Secure development

Run `uv run ruff check .`, `uv run pytest -m "not integration" -q`, and
`./scripts/test-rego.sh`. Tests must include a denial case for every new
permission path. Never weaken deny-by-default, tenant filters, secret redaction,
or plaintext-key handling without a documented design review.

## Supported versions

0.1.x is the initial alpha line. Security fixes will target the newest 0.1.x
release. There is no long-term-support commitment yet.