# Architecture

## Components

```text
src/inference_security/
  api/            FastAPI app, dependencies, request/response schemas
  config.py       strict YAML configuration, environment interpolation
  database.py     SQLAlchemy models and SQLite/PostgreSQL connection layer
  migrations/     Alembic environment and initial schema
  hashing.py      Argon2id hashing and key generation
  policy.py       reference deny-by-default RBAC engine
  opa.py          OPA HTTP engine and local `opa eval` evaluator
  audit.py        redaction, append-only DB/JSONL audit store
  service.py      tenant/key lifecycle, authentication, decisions, audit
  ratelimit.py    single-process sliding-window limiter
  vault.py        optional KV v2 read client
  scanner/        Docker/Compose/TLS/live checks and Trivy/cosign adapters
  cli.py          Typer CLI
  demo.py         offline deterministic demonstration
  bootstrap.py    first system tenant and admin key
```

The service is a modular monolith. There is one process by default; PostgreSQL
is the only shared dependency required for multiple API replicas. There is no
Redis dependency in the authorization path. The optional `redis` extra is
reserved and not used for key or audit correctness.

## Request flow: admin API

1. Reverse proxy terminates TLS and forwards to the loopback service.
2. Request ID middleware validates or generates `req_<32 hex>`.
3. Body limit and security-header middleware apply.
4. The bearer key is verified against Argon2id hashes (prefix lookup, constant-time
   hash comparison).
5. Tenant status, key revocation, and expiry are checked.
6. Principal = tenant roles + explicit permissions + key scopes + effective
   model access.
7. The policy engine evaluates the action against a resource carrying the target
   tenant.
8. Tenant-scoped SQL filters are applied independently of policy evaluation.
9. Successful mutations and denied decisions are written to the audit store.

Both the policy check and the SQL scope are required. A missing policy check
would fail closed; a missing SQL filter would be a cross-tenant bug. Tests cover
both.

## Request flow: authentication and authorization

`POST /v1/authenticate` is designed for an inference gateway. It accepts a key
in a JSON body or `Authorization: Bearer`. It returns tenant and key metadata,
effective permissions, model access, and rate limits. It never returns hashes or
the plaintext key. Failures are generic and audited with an internal reason.

`POST /v1/authorize` evaluates an action/resource for the authenticated principal.
A system administrator with `admin:read` can pass `key_id` to evaluate another
active key; tenant administrators cannot. Results are `200` with `allowed` and
`reason` because a policy denial is a normal decision. The action being evaluated
is audited as allow/deny.

## Data model

| Table | Purpose |
|---|---|
| `tenants` | ID, name, status, roles, explicit permissions, model allow-list, rate limits |
| `api_keys` | Key ID, tenant, name, prefix, Argon2id hash, scopes, model allow-list, rpm, lifecycle timestamps |
| `audit_events` | Event ID, timestamp, actor, action, resource, result, source IP, request ID, redacted metadata |
| `alembic_version` | Schema revision |

Foreign key from `api_keys.tenant_id` to `tenants.tenant_id` uses `ON DELETE
CASCADE`. There is no tenant-delete API. Audit rows intentionally have no foreign
keys so lifecycle events survive key deletion.

SQLite stores timezone-aware timestamps without offsets; the service normalizes
all timestamps to UTC on read. PostgreSQL retains timezone-aware values. WAL is
enabled on file-backed SQLite so the independent failure-audit connection can
commit while a request transaction holds a read snapshot.

## Trust boundaries

| Boundary | Trusted? | Notes |
|---|---|---|
| Reverse proxy/client network | No | Treat headers as untrusted unless `trust_forwarded_for` is enabled for a known proxy |
| API key holder | Tenant-scoped | A key is only as strong as its storage and transport |
| Local CLI operator | Fully trusted | Filesystem access to DB/config is equivalent to administrative access |
| PostgreSQL | Infrastructure dependency | Protect credentials and network; contents include hashes and audit data |
| OPA | Policy decision point | Configured-but-unavailable denies; OPA is not a tenant data store |
| Vault | Secret store | Read-only from this client; token value is never logged |
| Trivy/cosign | Optional evidence | Missing tools produce "unavailable"/"skipped", not "clean" |
| GPU runtime | Outside this software | No isolation guarantee; see tenant-isolation.md |

## Failure behavior

- **Database unavailable**: admin writes fail; readiness returns `503`. Health
  remains `200` because liveness does not require dependencies.
- **OPA unavailable when configured**: authorization denies; `/ready` reports
  policy error.
- **Vault token missing**: Vault reads fail; no fallback to environment secrets
  is attempted.
- **Audit write fails**: the operation fails rather than silently succeeding
  without an audit record. Authentication failures attempt an independent audit
  commit; if the audit store is unavailable, the failure response still occurs
  but the missing event is an operational incident.
- **Rate limiter state lost**: limits reset on restart. This reduces protection
  but does not grant a policy permission.

## Why a monolith

The control plane needs atomic tenant/key state and audit writes. A single
service with a relational store is easier to reason about and test than a
network of microservices. OPA, Vault, PostgreSQL, and scanners are external only
where they already have operational ownership.

## Non-goals

- No inference proxying, token accounting, prompt filtering, moderation, GPU
  scheduling, or physical tenancy.
- No replacement for Vault, OPA, Trivy, Sigstore, Kubernetes, or PostgreSQL.
- No claim that logical isolation prevents side channels, GPU memory sharing, or
  resource exhaustion in shared runtimes.