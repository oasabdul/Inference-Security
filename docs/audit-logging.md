# Audit logging

Audit events are generated for authentication, authorization decisions, key
lifecycle, tenant changes, admin actions, and declared config/secret changes.
They are designed to answer who did what to which tenant resource, and whether it
was allowed.

## Event schema

| Field | Meaning |
|---|---|
| `event_id` | `evt_<32 lowercase hex>` |
| `timestamp` | UTC RFC 3339 |
| `actor_type` | `api_key`, `cli`, `anonymous` |
| `actor_tenant_id` | Actor's tenant, when known |
| `actor_key_id` | Actor's key ID, when known |
| `action` | Action or auth event, e.g. `key:create`, `auth:authenticate` |
| `resource_type` | `tenant`, `key`, `audit`, `model`, `usage`, `admin`, or null |
| `resource_id` | Resource identifier, when known |
| `resource_tenant_id` | Tenant owning the resource, when known |
| `result` | `allow`, `deny`, `success`, `failure` |
| `source_ip` | Client address as seen by the service (proxy-aware only if configured) |
| `request_id` | Validated/generated `req_...` |
| `metadata` | Redacted JSON object, size-limited |

Actions recorded include `tenant:write` (create/update with changed fields and
permission-change flag), `key:create`, `key:rotate`, `key:revoke`,
`auth:authenticate`, `auth` decisions, `audit:read`, and `admin:write` for
declared config changes. Authentication failure metadata includes an internal
reason (`invalid_key`, `key_revoked`, `key_expired`, `tenant_suspended`,
`malformed_token`) and the stored prefix.

## Redaction

Redaction runs before any event is persisted or returned:

- sensitive key names: api_key/apikey, authorization, bearer, token, secret,
  password/passwd, credential, private_key, key_hash/hash, prompt(s),
  completion(s), messages, auth, cookie;
- string patterns: `Bearer ...`, Argon2 hashes, JWT-shaped values, AWS access key
  IDs, GitHub tokens, `sk-...` API-key shapes, `token=...`/`secret=...` patterns;
- binary values are replaced; nesting depth, list length, and string length are
  bounded; oversized metadata becomes `{"truncated":true,...}`.

Redaction is defense in depth. Do not put secrets or prompt content in audit
metadata. Pattern-based filtering cannot guarantee detection of every secret
format.

No plaintext API key, hash, prompt, completion, `Authorization` header, or Vault
value is written. Tests inspect persisted events and API responses for generated
keys/hashes.

## Storage backends

### Database (default)

SQLAlchemy `audit_events` table in SQLite/PostgreSQL. The service exposes insert
and scoped query, plus a deliberate retention purge. There is no API to update or
delete an individual event. This is *application-level* append-only behavior:
a database superuser can still modify rows. Restrict UPDATE/DELETE grants,
enable backups/WAL archiving, and export to an independent SIEM for stronger
immutability.

Independent failure audits (e.g. invalid authentication) use a separate short
transaction so they are not rolled back with a rejected request. SQLite WAL is
enabled for file databases to support this.

### JSONL fallback (local)

`audit.backend: jsonl` appends one JSON object per line to `jsonl_path`, with
mode 0600, `fsync`, and a POSIX file lock. It is intended for single-host local
mode. Query reads and filters the file. It has no multi-host coordination and
retention purge is unsupported. For production, use the database backend and SIEM
shipping.

## Querying

HTTP `GET /v1/audit` requires `audit:read` for the selected tenant scope. System
admins query all. Tenant admins query their own; `infra_operator` has own-scope
audit access; monitoring and API consumers have none by default. Cross-tenant
requests are denied. Querying audit is itself audited as `audit:read` success.

Filters: `tenant_id`, `action`, `result`, `since`, `until`, `limit` (max 1000),
`offset`. Results are newest-first.

CLI:

```bash
inference-security audit query --config config.yaml --tenant tenant_acme --json
```

The CLI local operator is an all-tenant administrative principal. Tenant-scoped
principals reach the same authorization path through the HTTP API or through
`audit export --token-stdin`, which authenticates the supplied key but cannot
export another tenant.

### Export

```bash
inference-security audit export --config config.yaml --format csv \
  --tenant tenant_acme --since 2026-01-01 --output audit-tenant_acme.csv

inference-security audit export --config config.yaml --format json \
  --tenant tenant_acme > audit-tenant_acme.json
```

CSV has a stable header:
`event_id,timestamp,actor_type,actor_tenant_id,actor_key_id,action,resource_type,resource_id,resource_tenant_id,result,source_ip,request_id,metadata`.
The metadata field is compact, key-sorted JSON. Empty exports still emit the
header. JSON uses the envelope documented in `docs/usage.md`:
`schema_version`, `format`, `redacted`, `tenant_scope`, `since`, `events`, and
`count`. File output is atomic (temporary file in the destination directory,
0600, `fsync`, replace). Metadata is re-redacted at serialization time; exports
do not contain plaintext API keys, hashes, prompts, completions, or credential
patterns.

## Retention

`audit.retention_days` defaults to 90. It is not an automatic background timer.
Run retention deliberately against a backed-up database:

```python
service = build_service(config)
cutoff = service.audit.retention_cutoff()
if cutoff:
    removed = service.audit.purge_before(cutoff)
```

Export events required for compliance to a SIEM/immutable archive first. Record
the maintenance action in your platform's change-management system. `0` disables
the cutoff.

## SIEM export

Audit data is not prompts or completions. Export via:

- database read replica/logical replication to a SIEM pipeline;
- JSONL file shipping (Fluent Bit/Vector/Filebeat) with read-only permissions;
- periodic `inference-security audit export` into an append-only store, or
  `GET /v1/audit` with your own serializer.

Do not give the shipping identity the ability to modify audit storage. Protect
export credentials as secrets. Verify that redaction is enabled before shipping;
metadata can still contain operational details even after redaction.

## Incident use

Use `event_id` and `request_id` to correlate with proxy/application logs. Search
for repeated failures, cross-tenant denials, admin changes, unusual source IPs,
and key rotations. See `docs/incident-response.md`.

## Limitations

- Application-level append-only is not cryptographic immutability; a DB admin can
  alter rows.
- The audit store is in the same database as tenant/key state, so database
  compromise affects both.
- Audit retention is operator-driven.
- Redaction is heuristic.
- The JSONL backend is single-host.
- This service does not log prompts/completions and cannot prevent other systems
  from doing so.