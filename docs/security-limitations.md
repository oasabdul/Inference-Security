# Security limitations

This file is intentionally blunt. Do not market or describe this software as
providing guarantees it does not implement.

## Isolation

- **Logical isolation only.** Tenant scope is enforced in the control-plane
  policy and database queries. It is **not** physical isolation and must not be
  described as equivalent to physical isolation.
- **No GPU isolation.** No separate GPU memory, MIG configuration, SM partitioning,
  KV-cache isolation, scheduling isolation, or protection from GPU side channels.
  Co-tenants on one GPU may affect and observe each other through the runtime,
  driver, or shared memory.
- **No process/container/VM isolation.** Keys and tenants do not create sandboxes.
- **No host/kernel/hypervisor protection.** A compromised host or administrator
  can read secrets, alter the database, and bypass policy.
- **No network isolation enforcement.** Firewall and NetworkPolicy files are
  templates; the service does not apply them.
- **No data-plane enforcement.** The service returns decisions; an inference
  gateway must enforce them. A gateway that ignores the result remains insecure.

## Authentication and authorization

- **No MFA, SSO, or two-person approval.** Admin authentication is a bearer key.
- **No account lockout.** Per-IP/per-key rate limits are single-process sliding
  windows and reset on restart; distributed brute force is handled only by
  network/gateway controls.
- **Key prefixes are not secrets.** They narrow lookup and appear in audit/list
  responses.
- **A local CLI operator is effectively a system administrator.** Filesystem
  access to config/database/backup is full control.
- **No local hash-file gateway mode is implemented in 0.1.0.** The supported
  integration is the `/v1/authenticate` and `/v1/authorize` API. Do not assume a
  keys-file export exists.
- **Audit redaction is heuristic.** Unrecognized secret formats can leak into
  metadata/logs if callers put them there.
- **Config-change audit is declarative.** `POST /v1/admin/config-changes` records
  a change an operator says happened; it does not observe Vault/Kubernetes.
- **No secret values are returned by Vault integration endpoints** because none
  are exposed; the Vault client is library code.

## Audit

- Application-level append-only: no API update/delete, but a DB superuser can
  modify rows. There is no hash chain, WORM storage, or cryptographic proof.
- Retention pruning deletes old events when an operator runs it.
- JSONL fallback is single-host, lacks retention purge, and uses best-effort file
  locking.
- Audit availability depends on the database. If audit writes fail during an
  operation, the operation fails; failure audits attempt an independent commit
  but cannot be guaranteed if the database is down.
- Audit does not include prompts/completions and cannot prove what the inference
  runtime logged.

## External integrations

- **Vault**: optional read-only KV v2 client; no login, lease renewal, dynamic
  credentials, token caching, or write. Missing token fails closed. The Vault
  server's audit/HA/security are your responsibility.
- **OPA**: optional; a configured unavailable OPA denies all decisions. There is
  no automatic fallback to Python. OPA availability is a hard dependency when
  selected. Policy bundle signing/loading is outside this repo.
- **Trivy/cosign**: optional; absence is `unavailable`/`skipped`, never clean.
  Cosign requires an explicit trust policy; verification does not imply absence
  of vulnerabilities. Trivy output depends on its database and configuration.
- **Live checks**: shallow, explicitly targeted, no redirects, restricted to
  private targets unless configured; not an authenticated penetration test.
- **Scanner**: Docker/Compose/TLS heuristics only. It can miss vulnerabilities,
  secret formats, privileged constructs under other names, and runtime
  misconfigurations. It does not scan Kubernetes manifests or image layers.
- **Redis extra**: declared optional but not used; no distributed cache is part
  of correctness.

## Reliability and scale

- Single-server initial product. PostgreSQL can support multiple API replicas,
  but no load test/HA certification is included.
- Rate limits are in-memory per process.
- SQLite is for local/small deployments; WAL concurrency has limits. JSONL audit
  is local only.
- Argon2 verification is intentionally expensive; unauthenticated request floods
  can consume CPU/memory. Plan capacity and front with rate limiting.
- The app-level body limit is enforced from `Content-Length`. A reverse proxy
  must enforce limits for chunked/streamed bodies as well; do not treat the 1 MiB
  default as the only body-size control.
- No backup/restore automation, encryption at rest, HSM integration, or key
  escrow.

## Supply chain and deployment

- No image has been published or scanned as part of this repository build. No
  scan result is claimed.
- Base images use tags in examples; pin digests for production. Dependencies are
  locked in `uv.lock` but not proven vulnerability-free.
- TLS, HSTS, firewall, and NetworkPolicy examples must be reviewed and applied by
  operators; they are not applied automatically.
- Docker/Kubernetes files are examples, not a hardened platform.

## Content and model safety

- No prompt/completion filtering, moderation, DLP, PII detection, jailbreak
  detection, or model output validation.
- No model artifact verification; model provenance/prompt safety belong to other
  systems.
- No tenant data deletion or residency guarantees for GPUs, caches, model
  weights, or external systems.

## What can be claimed

Reasonably, after testing your deployment:

- API keys are stored as Argon2id hashes and verified in constant time by this
  service.
- The control plane enforces the documented RBAC matrix and tenant-scoped
  queries, as covered by tests.
- Audit events are created for the documented actions and redacted as described.
- The static scanner reports the listed heuristic checks.
- OPA/Python decisions are compared in tests when OPA is installed.

Do not claim "secure multi-tenant GPU isolation", "sandboxing", "confidential
computing", "immutable audit", or "vulnerability-free images" based on this
project.