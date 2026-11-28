# Troubleshooting

## Configuration and startup

### `Configuration file not found`

`--config` was not passed and no `SECURITY_CONFIG_FILE`/`PAI_CONFIG_FILE` exists,
or the path is wrong. Run with an explicit path or use built-in defaults.

### `Invalid configuration: ...`

Strict validation rejected an unknown key or invalid value. The error names the
dotted location. Use `validate --json` for a redacted effective view. A `${VAR}`
without a default fails closed if the variable is unset.

### `database_not_initialized`

Run migrations:

```bash
inference-security migrate --config config.yaml
```

`migrate` also bootstraps `tenant_system` and the first admin key if none active
exists. `serve` does not create tables. Do not use `database.auto_create` in
production.

### `tls_required`

`service.require_tls: true` but the service sees HTTP. Either terminate TLS at a
trusted proxy and set `trust_forwarded_for: true` (only for a trusted proxy), or
disable the requirement when TLS is handled elsewhere at a boundary you trust.
Do not trust arbitrary forwarded headers.

### `admin_network_denied`

The client is not in `security.admin_allowed_cidrs`. Verify the proxy's source
address; when `trust_forwarded_for` is enabled, verify it supplies a trusted
`X-Forwarded-For`. TestClient's default host is `testclient`, not loopback.

## Authentication and policy

### 401 `invalid_credentials`

All invalid, expired, revoked, suspended, or malformed keys intentionally return
this generic error. Check the audit event's internal metadata reason. Common
causes:

- key expired (`key_expired`) — rotate/create new;
- revoked (`key_revoked`) — issue new key;
- tenant suspended — re-enable only after review;
- prefix mismatch/wrong key — verify the plaintext source;
- rotated with zero grace — old key is immediately expired.

Do not log or paste the key while debugging.

### 403 `forbidden` / `access_denied`

The policy denied the action. Check:

- Does the key scope include the action? (`permissions` from `/v1/authenticate`)
- Does the tenant role grant it? See `docs/authorization-policies.md`.
- Is the resource tenant the caller's tenant for own-scope roles?
- Is the model in both tenant and key model allow-lists?
- Is the resource type correct (`tenant:read` requires resource type `tenant`)?
- For admin actions, is the caller `system_admin` and does the key have
  `admin:read`/`admin:write`?
- For `key:read`, does the role have key access? API consumers do not.

`GET /v1/authorize` returns reasons such as `cross_tenant_denied`,
`action_outside_key_scopes`, `model_not_allowed`, `health_resource_required`.

### 403 `role_escalation`

Only system administrators may change tenant roles. A tenant admin cannot grant
itself `system_admin` or cross-tenant roles. Ask a system admin.

### OPA denies everything / `/ready` policy error

With `policy.engine: opa`, an unreachable OPA is a fail-closed deny. Check
`OPA_URL`, network policy, TLS, OPA health, and the policy data path. Verify:

```bash
curl -sS http://opa:8181/health
curl -sS -X POST http://opa:8181/v1/data/pai/authz/decision \
  -H 'Content-Type: application/json' \
  -d '{"input":{"principal":{"tenant_id":"tenant_acme","roles":["api_consumer"],"scopes":["tenant:read"]},"action":"tenant:read","resource":{"type":"tenant","tenant_id":"tenant_acme"}}}'
```

The service never silently falls back to Python while OPA is selected.

### Suspended system tenant / `system_tenant_protected`

`protect_system_tenant` prevents suspending `tenant_system` or removing
`system_admin`. This prevents accidental lockout. If you truly need to change it,
disable protection deliberately in config and review the audit/backup plan.

## Keys and Argon2

### Authentication is slow

Argon2id is intentionally memory- and CPU-intensive. The defaults are 64 MiB,
time cost 3, parallelism 2. Lower only for tests/demos. Increase container memory
limits; concurrent auth requests multiply memory use. Front unauthenticated
endpoints with network rate limits.

### Rotation returns 409

Rotating a revoked or expired key is not allowed. Create a new key. Rotation is
idempotent only for active keys. With zero grace, the old key is expired
immediately; if you need overlap, use a positive grace and revoke after cutover.

### Plaintext key lost

There is no recovery. Rotate the key and distribute the new one-time plaintext
securely. Never store plaintext in config, CI variables, or issue trackers.

### Rate limit 429

The response includes `Retry-After`. Limits are in-memory and per process. Check
key rpm, tenant rpm, `rate_limit.default_rpm`, and `/v1/authenticate`'s
per-IP limiter. Restarting clears state. This is not a distributed quota.

## Database

### SQLite `database is locked`

Use a file-backed SQLite path (WAL is enabled), not an environment where multiple
hosts share the file, and avoid long-running ad-hoc transactions. For production
use PostgreSQL. Ensure file permissions are restrictive.

### PostgreSQL connection errors

Check URL (`postgresql+psycopg://`), network policy, TLS, role privileges, and
`/ready`. The service does not create databases/roles. Use `pool_pre_ping` and a
connection pool appropriate to your environment.

### Alembic errors

Run the CLI migration with the same URL as the service. The CLI sets
`script_location` programmatically. For standard Alembic use, `alembic.ini`
points at the package migrations and reads `DATABASE_URL` unless a URL is set
programmatically. Back up before upgrades.

## Audit

### Audit query is empty

Check tenant scope and filters. Non-admin roles only see their own tenant.
`audit:read` is required; API consumers do not have it unless explicitly granted
(a key scope is also required). Audit reads themselves generate an event after
the query and are not included in that response.

### Audit backend write failure

A failed audit write fails the operation rather than succeeding silently. Check
database connectivity and disk space. JSONL mode requires a writable directory
and is single-host. Do not disable audit to work around an outage; restore the
store.

### Retention did not run

There is no background scheduler. Invoke `purge_before` with
`retention_cutoff()` from a maintenance job after exporting evidence. `0` disables
the cutoff.

## Vault

### `vault_token_missing`

Vault is enabled but the environment variable named by `vault.token_env` is
unset. Inject a short-lived token with the agent/sidecar. There is no fallback.

### `vault_read_failed` / `vault_transport_error`

Check address, TLS verification, token policy, KV v2 mount, path, and network.
Error messages intentionally omit the response body/values. Check Vault's audit
device without copying secret values.

### Secret not found / not a string

KV v2 path should be without `data/` (client adds `/data/`). A reference key must
exist and be a string. Missing key fails closed.

## Scanner

### `trivy binary not found` / tool unavailable

The tool was requested but not installed; no scan happened. Install it or omit
`--trivy`. The report does not claim a clean scan.

### cosign `skipped`

Cosign requires `scan.cosign_public_key` or both certificate identity and issuer.
Without a trust policy, verification is not meaningful and is reported skipped.
`unverified` means the verify command failed; inspect cosign output and image
signature provenance.

### Unexpected findings / false positives

Checks are heuristics based on filenames, YAML structure, Dockerfile stages, and
string patterns. Inspect the reported path/line. Add a narrowly scoped
`--exit-zero` in CI only for accepted, documented findings; do not weaken the
scanner globally.

### Live check refuses a target

Public hosts are rejected unless `scan.allow_public_targets` is enabled. Only
scan hosts you own or are authorized to test. Redirects are not followed.

## Service operation

### `/health` is 200 but `/ready` is 503

Liveness does not check dependencies. Read components: database/schema/policy.
Run migrations, restore DB, or fix OPA. Don't route traffic until ready.

### 413 payload too large

The request exceeds `service.max_body_bytes` (1 MiB default). Reduce the payload;
tenant/key bodies should be small. Do not raise the limit globally without a
proxy limit and a reason.

### Metrics missing

`/metrics` is unauthenticated but may be blocked by proxy/NetworkPolicy. Scrape
the service's port; restrict network access. Labels are route templates, so do
not expect tenant IDs.

### Graceful shutdown seems slow

Uvicorn handles SIGTERM/SIGINT. The CLI closes the service after the server
stops; in-flight requests are allowed to finish. Check proxy drain timeouts and
long database operations.

## Still stuck

Collect: version, config redacted via `validate --json`, `/health`/`/ready`
output, audit `request_id`, and the exact command. Never include API keys,
tokens, hashes, prompts, completions, or production tenant data.