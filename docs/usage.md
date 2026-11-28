# Usage

The CLI and API share the same service layer. The local CLI uses a trusted
system-admin principal derived from filesystem access; it is not an alternative
authentication mechanism for remote users.

## CLI overview

```text
inference-security serve --config CONFIG [--host HOST] [--port PORT]
inference-security migrate --config CONFIG [--no-bootstrap] [--json]
inference-security validate --config CONFIG [--json]
inference-security tenant create --id TENANT --name NAME [--roles ...] [--models ...] [--json]
inference-security tenant list [--config CONFIG] [--json]
inference-security key create --tenant TENANT --name NAME --models chat,embeddings [--scopes ...] [--expires-at DATE] [--json]
inference-security key revoke KEY_ID [--config CONFIG]
inference-security key rotate KEY_ID [--grace-seconds N] [--config CONFIG]
inference-security authenticate [--token-stdin] [--config CONFIG] [--json]
inference-security policy test --policy POLICY.rego --data DATA.json [--json]
inference-security audit query --tenant TENANT [--since DATE] [--result ...] [--json]
inference-security audit export --format csv|json [--output FILE] [--tenant TENANT] [--since DATE] [--token-stdin]
inference-security scan --path DIR [--format text|json] [--trivy] [--cosign] [--live-url URL]
inference-security demo [--output DIR]
inference-security version
```

Every command has `--help`. `--config` is optional when `SECURITY_CONFIG_FILE`
or `PAI_CONFIG_FILE` is set, or when built-in defaults are acceptable. Most
commands require an initialized schema.

## Tenants

```bash
inference-security tenant create \
  --config config.yaml \
  --id acme \
  --name "Acme Research" \
  --roles tenant_admin \
  --models chat,embeddings \
  --json
```

`--id acme` is normalized to `tenant_acme`. Existing IDs are rejected. Tenant
admins may update their own name, status, explicit permissions, model access,
and rate limits through the API. Only system administrators may change tenant
roles; this prevents role-scope escalation.

## API keys

```bash
inference-security key create \
  --config config.yaml \
  --tenant tenant_acme \
  --name acme-app \
  --models chat,embeddings \
  --scopes model:invoke,tenant:read,usage:read \
  --expires-at 2027-01-31
```

The command prints the key ID and plaintext key **once**. A key has at least one
scope; a requested scope must be held by the requesting principal, and a tenant
admin cannot delegate admin actions or models outside their access. If
`--expires-at` is omitted, the configured default lifetime applies (90 days by
default). Expiry must be in the future and within `max_key_lifetime_days`.

Revocation is immediate:

```bash
inference-security key revoke key_<32hex> --config config.yaml
```

Rotation creates a new secret and optionally leaves the old key usable for a
grace period:

```bash
inference-security key rotate key_<32hex> --grace-seconds 3600 --config config.yaml
```

With `--grace-seconds 0` (default), the old key's expiry is set to now and it
cannot authenticate. With a positive grace, the old key remains usable until the
earlier of its original expiry and `now + grace`. `rotated_at` and
`rotated_to_key_id` record the link. Rotation of a revoked or expired key fails.

The plaintext key is never stored. Database files contain Argon2id hashes, not
plaintext. Do not log or paste keys into shell history; use `--token-stdin`.

## Authentication

```bash
printf '%s' "$SECURITY_KEY" | inference-security authenticate --token-stdin --json
```

Output includes tenant, key ID/prefix, permissions, model access, rate limits,
and admin flag. There is no hash or plaintext key in the response. A suspended
tenant, revoked key, expired key, or unknown token all produce the same generic
401 error with a different internal audit reason.

## Authorization tests

```bash
inference-security policy test \
  --policy policies/authz.rego \
  --data policies/examples/tenant-admin-own.json \
  --json
```

If `opa` is installed, the Rego file is evaluated with `opa eval`. If it is not,
the command clearly warns and evaluates the same input with the Python engine.
The fallback does **not** execute or validate the Rego file. Use
`./scripts/test-rego.sh` or CI to test Rego.

For the HTTP API:

```bash
curl -sS http://127.0.0.1:8443/v1/authorize \
  -H "Authorization: Bearer $SECURITY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
    "action": "model:invoke",
    "resource": {"type": "model", "tenant_id": "tenant_acme", "model": "chat"}
  }'
```

A policy denial returns HTTP 200 with `"allowed": false`. Authentication failure
returns 401; a caller attempting to evaluate another key without `admin:read`
returns 403.

## Audit

```bash
inference-security audit query \
  --config config.yaml \
  --tenant tenant_acme \
  --since 2026-01-01 \
  --result deny \
  --json
```

The CLI local principal can query all tenants. The HTTP API scopes non-admin
keys to their own tenant and rejects cross-tenant queries. Audit access itself is
audited. Metadata is redacted before storage; never rely on metadata for secret
storage.

### Audit export

```bash
# Stable CSV on stdout: header plus one row per event.
inference-security audit export \
  --config config.yaml \
  --format csv \
  --tenant tenant_acme \
  --since 2026-01-01

# JSON envelope written atomically to a 0600 file.
inference-security audit export \
  --config config.yaml \
  --format json \
  --tenant tenant_acme \
  --output audit-tenant_acme.json

# Export only the caller's tenant with a tenant-scoped key.
inference-security audit export \
  --config config.yaml \
  --format json \
  --token-stdin < acme-exporter.key
```

The local CLI principal is an all-tenant administrator. With `--token-stdin`,
the supplied key is authenticated normally and the export uses that principal:
a tenant-scoped key may export only its own tenant, and `--tenant` for another
tenant is denied. Omit `--output` (or use `--output -`) for stdout.

CSV columns are fixed and ordered:
`event_id,timestamp,actor_type,actor_tenant_id,actor_key_id,action,resource_type,resource_id,resource_tenant_id,result,source_ip,request_id,metadata`.
`metadata` is compact JSON with sorted keys. Empty results still produce the
header.

JSON uses this envelope (events are newest-first):

```json
{
  "schema_version": 1,
  "format": "inference-security.audit-export",
  "redacted": true,
  "tenant_scope": "tenant_acme",
  "since": "2026-01-01T00:00:00+00:00",
  "events": [],
  "count": 0
}
```

Exports call the same tenant-scoped audit query and authorization path as
`audit query`. Metadata is re-redacted at serialization time, so plaintext API
keys, hashes, prompts, completions, and credential patterns are not included.
`--since` must be a valid ISO 8601 date/datetime and must not be in the future.
File output is written to a temporary file in the destination directory and
atomically replaced; partial exports are not left behind. Export pagination uses
a fixed high-water mark so the `audit:read` events generated by the export do
not shift the result window.

## Scanning

```bash
# Intentionally insecure fixture: exits 1 because of high/critical findings.
inference-security scan --path examples/scan-fixture --format text

# JSON for automation; exit zero if you only want a report.
inference-security scan --path examples/scan-fixture --format json --exit-zero

# Optional external tools, if installed and configured.
inference-security scan --path deploy/docker --trivy --cosign

# Explicit live checks. Public hosts are refused unless configured.
inference-security scan --path . --live-url https://127.0.0.1:8443
```

Text output includes severity, check ID, relative path/line, and redacted
evidence. JSON output includes summary and tool status. Trivy/cosign absence is
reported as unavailable/skipped, never as a clean result.

## Demo

```bash
inference-security demo
inference-security demo --output /tmp/inference-security-demo
```

The demo uses temporary SQLite and reduced Argon2 costs for speed. It prints
plaintext keys only as clearly marked ephemeral demo credentials. The summary
and audit store contain no plaintext keys. `--output` keeps the fixtures,
database (hashes only), and `demo-summary.json`.

## Scheduling and retention

There is no built-in scheduler. Run retention as an operator job against a
tested backup:

```python
from inference_security.config import load_config
from inference_security.service import build_service

config = load_config("config.yaml")
service = build_service(config)
try:
    cutoff = service.audit.retention_cutoff()
    if cutoff:
        print(service.audit.purge_before(cutoff))
finally:
    service.close()
```

Deleting old audit events is deliberate and should itself be logged in your
platform's change-management system. Export required events to a SIEM before
pruning. Database audit records are append-only through the service API; there
is no API to edit or delete an individual event.

## Exit codes

- `0`: success; scans with no high/critical findings.
- `1`: handled error, authentication failure, invalid export format/window, or
  scan with high/critical findings (unless `--exit-zero`).
- Click usage errors use its normal exit code (usually 2).