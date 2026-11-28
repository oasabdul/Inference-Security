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
- `1`: handled error, authentication failure, or scan with high/critical
  findings (unless `--exit-zero`).
- Click usage errors use its normal exit code (usually 2).