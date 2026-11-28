# Threat model

This is a control-plane threat model for `inference-security`. It covers tenant
and key administration, authentication/authorization, and audit. It does not
claim to model the entire inference stack, GPU driver, hypervisor, or physical
host.

## Assets

- Tenant records, roles, model allow-lists, and rate limits.
- API key hashes, key prefixes, scopes, lifecycle timestamps.
- Bootstrap/admin key and administrator access.
- Audit records (integrity, confidentiality, availability).
- Database credentials, Vault token, OPA availability, configuration.
- Control-plane availability (fail-closed authorization can deny inference).
- Secret material read through Vault by integrating services.
- Model access decisions and tenant identity used by the gateway/metering.

## Trust boundaries

1. Internet/tenant clients ↔ TLS proxy.
2. Proxy/admin network ↔ inference-security API.
3. API ↔ PostgreSQL (and optional OPA/Vault).
4. Local CLI operator ↔ configuration/database (fully trusted).
5. Control plane ↔ inference runtime/GPU (**outside effective control**).
6. Build/CI ↔ images and dependencies.

## Threats and controls

### 1. Compromised tenant API key

**Threat:** attacker uses a leaked key to invoke the tenant's models, read its
tenant metadata, or exhaust quota/GPU capacity.

Controls: Argon2id storage, prefix-only lookup, expiry, immediate revocation,
rotation, tenant/key scopes, model allow-list, rate limits, audit of auth and
authorization failures, tenant suspension. The key is bound to one tenant and
cannot be used for cross-tenant resources by policy.

Residual: attacker has legitimate access until detection/revocation; can exhaust
the tenant's allowed models/rate; GPU resource exhaustion affects co-tenants.
Revoke, rotate, suspend if needed; review audit and gateway logs.

### 2. Malicious model artifact or runtime

**Threat:** a model or inference container executes malicious code, steals
secrets, or affects other tenants.

Controls outside this service: artifact signing/scanning, model provenance,
container scanning (optional Trivy), runtime isolation. This service can gate
model invocation by name but does not inspect model contents or prompts.

Residual: high. Use signed artifacts, isolated runtime, dedicated hardware for
untrusted models. `inference-security` is not an artifact scanner.

### 3. Side-channel and resource exhaustion on shared GPU

**Threat:** timing/cache/memory-bandwidth interference, GPU memory exhaustion,
KV-cache sharing, scheduling starvation, driver vulnerabilities.

Controls: none at GPU level. This service's rate limits are control-plane and
tenant-scoped; the runtime/gateway must enforce concurrency and GPU scheduling.
Dedicated GPUs/hosts reduce shared-resource exposure but do not fix driver or
physical attacks.

Residual: explicitly not addressed. See `docs/tenant-isolation.md`.

### 4. Admin compromise

**Threat:** an attacker with a system-admin key can manage all tenants and keys,
query all audit, or mint credentials.

Controls: admin actions only via `system_admin` role and key scopes, endpoint
authentication, optional CIDR allow-list, audit, admin key rotation, bootstrap
one-time key. No MFA/SSO or two-person approval is implemented.

Residual: high impact. Store admin keys in a secrets manager, restrict network,
rotate, monitor admin audit. A compromised DB with write access can also insert
malicious key hashes or alter audit; database controls are critical.

### 5. Network exposure

**Threat:** admin API, metrics, database, OPA, Vault, or scanner endpoints are
reachable from untrusted networks.

Controls: loopback defaults, deployment examples (proxy only, internal
networks, NetworkPolicy, firewall templates), security headers, TLS proxy
guidance. The service does not program network controls.

Residual: misconfiguration can expose the API; `/metrics` is unauthenticated by
design and must be network-restricted.

### 6. Secret leakage

**Threat:** API keys, DB passwords, Vault tokens, or bearer headers leak through
logs, audit metadata, errors, config files, images, or CI.

Controls: plaintext keys returned once and never stored; Argon2 hashes; no
token/hash in API responses; audit redaction; JSON log redaction; Vault client
never logs values or response bodies; `.env.example` placeholders; no secrets
in examples; trusted proxy must not log create/rotate bodies.

Residual: client/proxy capture, process memory, host compromise, regex misses.
Rotate exposed secrets immediately.

### 7. Supply chain

**Threat:** compromised PyPI dependency, base image, OPA policy, Trivy/cosign
binary, or CI action.

Controls: `uv.lock`, version ranges, CI lint/tests/build, optional image scanning
and cosign verification with an explicit trust policy, OPA policy tests, small
dependency surface. The repository does not publish an image or claim scan
results.

Residual: dependency compromise is possible; pin digests, verify signatures, use
a private registry and SBOM tooling. Installing Trivy/cosign does not make their
outputs trustworthy by itself.

### 8. Prompt/completion logging

**Threat:** sensitive prompts or completions are retained in logs/audit.

Controls: this service never accepts or logs prompts/completions and redacts
fields with those names. It cannot control the gateway, model server, tracing,
or proxy.

Residual: other components may log content. Configure them separately.

### 9. Audit tampering or loss

**Threat:** attacker with database/operator access deletes or alters audit;
retention removes needed evidence; audit backend unavailable.

Controls: no API update/delete, independent failure audits, JSONL mode 0600 with
fsync, audit query is itself audited, retention is explicit. Application-level
append-only is not cryptographic immutability.

Residual: DB superuser can modify; backups/SIEM export and least privilege are
required. Audit availability depends on the DB; if audit writes fail, operations
should fail.

### 10. Authorization bypass / tenant escape

**Threat:** policy bug, missing SQL filter, role escalation, spoofed principal
fields, key-scope confusion.

Controls: deny-by-default engine, role/scope intersection, resource type checks,
own-tenant scope, explicit permissions are non-admin/own-only, role changes
system-admin-only, full matrix tests, cross-tenant API/service tests, OPA mirror,
fail-closed OPA. `is_admin` is not trusted without roles.

Residual: implementation bugs. Review policy changes, run tests, use OPA tests,
monitor denials. A system-admin key is intentionally all-tenant.

### 11. Availability / fail-closed DoS

**Threat:** OPA outage, database outage, or expensive Argon2 verification denies
inference or exhausts CPU/memory.

Controls: readiness, bounded timeouts, Argon2 tuning, optional key rate limits,
health endpoints. Fail-closed is deliberate for OPA. There is no built-in HA,
queue, or circuit breaker.

Residual: an attacker with many authentication attempts can consume Argon2 CPU;
per-IP limits help only in one process. Use gateway/network protection and
capacity planning.

### 12. Brute force / key enumeration

**Threat:** guessing keys or exploiting prefix collision/timing.

Controls: 256-bit random tokens, Argon2id, constant-time verify, prefix lookup,
dummy verification when no prefix matches, generic errors, per-IP limits.
Prefixes are not secrets. No account lockout.

Residual: distributed brute force is infeasible at 256 bits but timing/prefix
metadata can aid targeted attacks; monitor failures.

## Assumptions

- The host, kernel, database, proxy, and optional services are operated by a
  trusted administrator.
- TLS terminates correctly and private networks are enforced outside the app.
- API keys are delivered over TLS and stored by clients appropriately.
- Inference runtimes enforce the model and rate decisions they receive; this
  service is not inline with inference traffic.
- Time synchronization is adequate for audit/expiry (use NTP).

## Out of scope

- GPU memory/process isolation, physical tenancy, hypervisor attacks.
- Prompt filtering, content moderation, DLP, model safety.
- Token billing and usage calculations.
- Vault/OPA/Kubernetes/Trivy/cosign implementation security and HA.
- Legal retention requirements and jurisdiction-specific incident notification.

## Residual risk statement

Even with all controls configured, logical tenant isolation is not physical
isolation. The highest-risk residual threats are malicious code on shared GPU
hardware, administrator/database compromise, secret leakage through clients or
other infrastructure, and supply-chain compromise. Deploy dedicated hardware and
independent network/audit boundaries for high-assurance tenants.