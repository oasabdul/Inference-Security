# Roadmap

This roadmap describes near-term improvements that fit the project's current
scope: a small, auditable control plane for tenant identity, hashed API keys,
deny-by-default authorization, and audit logging. It is **not** a promise of
dates, releases, or compatibility. Items can change or be dropped if they would
require claiming a guarantee the code does not enforce. Contributions that match
[`CONTRIBUTING.md`](../CONTRIBUTING.md) are welcome.

Priorities are ordered by risk reduction and operator usefulness, not by
marketing value.

## Near term

### Test and verification depth

- Cover the remaining authentication, key-lifecycle, audit, policy, and scanner
  error paths, including rotation of an expired key, malformed audit actions,
  and database failures during audit writes.
- Add property-style tests for the tenant-ID, model-ID, and policy matrix rules
  so refactors cannot silently widen access.
- Keep Python/Rego parity tests independent of `policy.py` so both
  implementations can fail separately.

### Audit operations

- Provide a documented, dry-run-first retention command that reports how many
  rows would be removed before deleting anything.
- Define export/rotation guidance for the JSONL backend, which currently has no
  retention purge. Any implementation must remain single-host and must not
  imply cryptographic immutability.
- Add explicit tests that audit query filters cannot be used to read another
  tenant's events through API or CLI paths.

### Key and tenant operations

- Add a read-only `key list`/`key show` CLI parity command for the existing
  `key:read` service path, with tenant scoping and no hash/plaintext exposure.
- Document and test key-prefix collision behavior when multiple rows share a
  prefix.
- Consider a guarded tenant deletion workflow only if it can preserve audit
  attribution and document the data-residency consequences. This is not
  currently implemented and may remain out of scope.

### Policy and OPA

- Publish guidance for signing and loading OPA bundles, without adding a bundle
  server to this repository.
- Add a policy-simulation example that runs the same input through Python and
  OPA and explains a mismatch, while keeping fail-closed behavior when OPA is
  unreachable.
- Expand cross-tenant deny fixtures for explicit permissions and limited
  `system_admin` keys.

### Rate limiting and multi-replica operation

- Evaluate a shared rate-limit backend behind the existing optional `redis`
  extra. If added, it must fail closed or clearly document degradation; the
  current in-memory limiter is per process and resets on restart.
- Add a repeatable load test for Argon2 verification and audit writes before
  making any high-availability claim. PostgreSQL replicas are possible today,
  but HA is not certified.

### Secrets and integrations

- Keep the Vault client read-only and document AppRole/Kubernetes auth through
  Vault Agent, the Secrets Operator, or CSI rather than implementing login
  flows in this service.
- Add tests for Vault transport errors and malformed KV v2 payloads if any
  response-shape gaps remain.

### Scanner

- Add Kubernetes workload checks as a separate, explicitly heuristic rule set.
- Add SARIF or another machine-readable output that downstream CI can consume,
  without changing the rule that missing Trivy/cosign results are never clean.
- Broaden unsafe fixtures for privileged containers, writable filesystems, and
  secret-like environment variables.

### Packaging and supply chain

- Publish a container image with SBOM and provenance attestations as part of a
  release process, and document how to verify them. No image or scan result is
  claimed today.
- Pin example base images by digest and keep Dependabot updates reviewed.

## Later or exploratory

- A documented backup/restore procedure and encryption-at-rest guidance for the
  database, without implying the service provides either.
- Metrics for audit-write failures and policy-engine latency, with SLO guidance.
- A supported migration path and compatibility policy for future schema
  revisions.
- Optional structured logging redaction tests shared with the audit redactor.

## Explicit non-goals

- Claiming physical, process, container, GPU, or GPU-memory isolation. This
  project provides logical control-plane isolation only.
- Becoming an inference proxy, prompt/completion filter, DLP system, or model
  runtime.
- Cryptographic audit immutability, WORM storage, or an HSM-backed key escrow.
- MFA, SSO, or two-person approval for administrative actions in the current
  bearer-key design.
- Guaranteeing vulnerability-free images or treating heuristic scanner output as
  a security certification.

## How to propose a change

Open a security feature request using the issue form, describe the threat and
the enforcement point, and note which documented limitation would still apply.
Changes that affect policy need allow and deny tests, including cross-tenant
cases. See [`docs/security-limitations.md`](security-limitations.md) before
proposing a guarantee.
