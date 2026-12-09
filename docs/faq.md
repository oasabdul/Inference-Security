# Frequently asked questions

Short answers to questions that come up when evaluating, deploying, or
operating `inference-security`. Detailed behavior lives in the linked documents;
where this FAQ and the code disagree, the code and tests win.

## What is this project?

`inference-security` is a small control plane for tenant identity, hashed API
keys, deny-by-default authorization, and audit logging. It runs as a CLI,
Python library, and optional FastAPI service next to a private inference stack.
It does **not** proxy prompts or completions and does not run models. An
inference gateway calls `/v1/authenticate` and `/v1/authorize`, then enforces the
returned tenant, model, and rate-limit information itself.

## Does it isolate tenants on a shared GPU?

No, not physically. Tenant scope is enforced in policy and in tenant-filtered
database queries. Two tenants served by the same GPU still share GPU memory,
caches, and scheduling, and may affect each other through side channels outside
this software's control. Separate processes, GPUs, or hosts are required for
stronger separation. See [tenant isolation](tenant-isolation.md) and
[security limitations](security-limitations.md).

## How are tenant IDs formed?

A tenant ID is `tenant_` followed by a 3–63 character lowercase slug using
letters, digits, and single hyphens, with no leading or trailing hyphen. The CLI
and API accept the bare slug and add the prefix, so `acme` becomes
`tenant_acme`. Invalid separators, uppercase characters, and path-like values
are rejected before any lookup.

## Can a tenant admin change its own roles?

No. `tenant_admin` can manage its own tenant record and keys, but changing the
`roles` list requires `system_admin`. This prevents a tenant from granting
itself `system_admin` or moving into an operator role. An attempted change is
denied and audited with `role_escalation`.

## How are API keys stored?

A key is generated with `secrets.token_urlsafe(32)`. Only an Argon2id hash is
stored. The first characters are stored separately as a non-secret prefix to
narrow lookup, and the prefix appears in key listings and audit metadata.
Plaintext is returned exactly once by create or rotate. It is never written to
the database, logs, audit events, or API list responses. See
[API-key management](api-keys.md).

## A key was lost. Can it be recovered?

No. The service cannot recover plaintext from the hash. Create a new key for the
tenant, distribute it through your secrets manager, and revoke the old key. If
you still have the old key, rotate it and use the optional grace period to avoid
an abrupt outage.

## What does rotation with a grace period do?

Rotation creates a replacement key with the same scopes, model access, and rate
limit, links the old and new records, and sets the old key's expiry to the grace
deadline (or its earlier existing expiry). With `grace_seconds: 0` the old key
stops working immediately. A revoked or already expired key cannot be rotated.
See [rotation and grace](api-keys.md#rotation-and-grace).

## Why do all authentication failures return the same error?

Responses intentionally do not reveal whether a key was missing, revoked,
expired, or attached to a suspended tenant. The CLI and API return a generic
authentication error; the internal reason and key prefix are recorded in the
audit event for operators. This limits probing by an unauthenticated caller.

## What is the difference between the Python policy engine and OPA?

The Python engine is the reference implementation and the default. The Rego
policy in `policies/authz.rego` mirrors the same role/action/resource matrix for
deployments that already run OPA. Policy parity is covered by tests. If you
choose OPA and it is unavailable, decisions fail closed as deny; there is no
automatic fallback to Python. See [authorization policies](authorization-policies.md).

## How do I test a policy change?

Run the Python and Rego suites, including cross-tenant deny cases:

```bash
uv run pytest tests/unit/test_policy.py -q
./scripts/test-rego.sh          # requires opa
uv run inference-security policy test --policy policies/authz.rego --data input.json
```

Without `opa` installed, the CLI warns and evaluates the input with the Python
engine only; that does not validate the Rego file. Changes to the role matrix
must update `policies/authz.rego`, its tests, and the independent matrix test in
`tests/unit/test_policy.py`.

## Does it integrate with Vault?

There is an optional read-only KV v2 client. The token comes from the
environment variable named by `vault.token_env` (commonly `VAULT_TOKEN`); the
client does not log in, renew leases, write secrets, or cache values. A missing
token fails closed. AppRole and Kubernetes auth are deployment patterns to be
handled by Vault Agent, the Secrets Operator, or a CSI driver, not by this
service. See [secrets management](secrets-management.md).

## Where are audit events stored?

By default in the `audit_events` table of the configured SQLite or PostgreSQL
database. A single-host JSONL fallback is available. The service exposes insert
and scoped query plus a deliberate retention purge; there is no API to update or
delete an individual event. That is application-level append-only behavior, not
cryptographic immutability: a database superuser can still modify rows. See
[audit logging](audit-logging.md).

## What is redacted from audit metadata?

Sensitive key names (API keys, tokens, secrets, passwords, authorization
headers, hashes, prompts, completions, messages), common credential string
patterns (Bearer tokens, Argon2 hashes, JWTs, AWS/GitHub/`sk-` key shapes), and
binary values. Nesting, list length, string length, and total metadata size are
bounded. Redaction is heuristic: do not put secrets or prompt content into audit
metadata in the first place.

## Why do audit events from CLI commands show `source_ip: "cli"`?

The CLI does not have a network peer. It records the literal marker `"cli"` in
`source_ip` and `request_id` so operators can distinguish local administrative
actions from API requests. The `actor_type` is `cli` for the trusted local
operator principal and `api_key` for authenticated API keys. CLI access is
authorized by filesystem access to the configuration and database; it is not a
remote authentication mechanism.

## How do I export audit events?

Use `audit export --format csv|json`, optionally with `--tenant`, `--since`, and
`--output`. The local operator is an all-tenant administrator. With
`--token-stdin`, a tenant-scoped key can export only its own tenant, and the
normal `audit:read` authorization path is evaluated. Exports reuse
serialization-time redaction and write files atomically with mode `0600`.

## Missing Trivy or cosign results: is the image clean?

No. A tool that is not installed or not requested is reported as `unavailable`
or `skipped`, never as a passing scan. Cosign verification also requires an
explicit trust policy and does not imply the absence of vulnerabilities. The
built-in scanner is a set of Dockerfile, Compose, TLS, and optional live HTTP
heuristics; it is not a certification and does not scan Kubernetes manifests or
image layers. See [security limitations](security-limitations.md).

## Are rate limits distributed?

No. Rate limits are in-memory sliding windows per process and reset on restart.
With multiple API replicas each process enforces its own limit. Use gateway or
network controls for distributed limits, and size Argon2 capacity for
unauthenticated request floods.

## Can I run multiple replicas?

PostgreSQL can support multiple API replicas, but this release does not include
a load test or HA certification. SQLite is intended for local and small
deployments. Audit retention and migrations are operator actions. See
[installation](installation.md) and [architecture](architecture.md).

## What claims are safe to make about this software?

After testing your deployment, it is reasonable to say that keys are stored as
Argon2id hashes and verified in constant time by this service, that the
documented RBAC matrix and tenant-scoped queries are enforced by the control
plane, that the documented audit events are emitted and redacted, and that the
static scanner reports its listed heuristic checks. Do not claim secure
multi-tenant GPU isolation, sandboxing, confidential computing, immutable audit,
or vulnerability-free images. See
[what can be claimed](security-limitations.md#what-can-be-claimed).

## How do I report a vulnerability?

Use the private GitHub security advisory flow described in
[`SECURITY.md`](../SECURITY.md). Do not open a public issue with exploit details,
keys, hashes, or tenant data. For ordinary bugs, use the issue form and include
redacted diagnostics.
