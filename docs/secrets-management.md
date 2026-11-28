# Secrets management

Secrets must never be committed to Git, baked into images, or written into
configuration. This project accepts secret **references** and injects values at
runtime. Configuration has no field for a Vault token value: `vault.token_env`
names the environment variable that holds it.

## Environment injection

The simplest supported pattern is environment variables:

```bash
export SECURITY_DATABASE_URL='postgresql+psycopg://security:<password>@db:5432/security'
export VAULT_TOKEN='<from-vault-agent-or-secrets-manager>'
inference-security serve --config config.yaml
```

Rules:

- use `.env.example` only for names and placeholders; copy to `.env` locally and
  keep it git-ignored;
- inject secrets from the platform's secret manager, not from a shell profile;
- avoid passing tokens as CLI arguments (shell history, process listings); use
  `--token-stdin` for API keys;
- API request bodies and headers are never logged by this service.

## Vault KV v2 client

The optional client reads `data.data` from KV v2 over HTTP:

```python
from inference_security.config import load_config
from inference_security.vault import VaultClient

config = load_config("config.yaml")
client = VaultClient(
    "https://vault.example.internal",
    token_env="VAULT_TOKEN",
    mount="secret",
    timeout_seconds=5,
)
try:
    values = client.read_kv_v2("inference-security/database")
    # Use values in-process. Do not log or put them in audit metadata.
finally:
    client.close()
```

Requirements:

- `VAULT_TOKEN` must be present; a missing token raises `vault_token_missing`.
  There is no fallback to an unauthenticated or cached value.
- Non-200 responses, transport errors, invalid JSON, and malformed KV v2 payloads
  raise a safe error containing the path/status but not the response body or
  secret value.
- Read-only. This client does not write, renew leases, or log in.

`inference_security.vault.resolve_secret_reference` resolves
`vault://path/to/secret#key` for local tooling. It is not used by the API and
should not be used to expose secret values over HTTP.

### AppRole and Kubernetes auth

This repository does not implement Vault login flows. In deployment:

- **Kubernetes**: use the Vault Agent Injector, Vault Secrets Operator, or CSI
  driver to authenticate with the pod's service account and render
  `VAULT_TOKEN`/database credentials into the pod environment or a file. This
  service reads only the environment variable named by `token_env`.
- **AppRole**: authenticate in a sidecar/init step using a wrapped `role_id` and
  `secret_id`, then deliver a short-lived token to the service environment.
- **Vault**: use short TTLs, response wrapping, and audit devices. Restrict the
  policy to `read` on the exact KV paths and versions needed.
- **Kubernetes Secrets**: examples are in `deploy/kubernetes/`. Secrets committed
  as examples use `REPLACE_ME` placeholders and must not be applied as-is.
  External Secrets Operator is preferred over long-lived committed secrets.

The `deploy/kubernetes/configmap.yaml` holds only a `${SECURITY_DATABASE_URL}`
reference; the actual URL is in a Secret. The container runs as non-root and
does not mount a service-account token.

## Secret rotation

Suggested sequence:

1. Create the new secret in the secret manager with an overlap window.
2. Update the deployment/agent reference; roll pods or restart the process.
3. Verify readiness and authentication.
4. Revoke the old secret.
5. Record a change event through `POST /v1/admin/config-changes` (system admin),
   e.g. `{"change":"database-password-rotated","reference":"CHG-1234"}`. This
   endpoint records a declared change; it does not itself rotate anything and
   does not inspect Vault.
6. Confirm Vault/Kubernetes audit logs and this service's audit events in the SIEM.

Specific guidance:

- **API keys**: use `key rotate --grace-seconds` then revoke the old key after
  cutover. Never reuse a key across tenants.
- **Bootstrap admin key**: rotate immediately after first use if your policy
  requires; store in a secrets manager, not in CI variables.
- **Database password**: rotate with overlapping roles, then update
  `SECURITY_DATABASE_URL`; restart. The service does not pool across credentials.
- **Vault token**: short-lived tokens; restart/agent refresh. Missing token means
  Vault reads fail, not fallback.
- **OPA**: policy bundles should be signed/versioned by your OPA deployment; this
  service only queries decisions.
- **TLS certificates**: renew through the proxy/ingress; HSTS is enabled only
  after all subdomains are ready.

Audit events for tenant/key/config changes never contain values. Secret values
must not be placed in `change` or `reference` fields.

## Logging and errors

- Vault values are not logged or included in exceptions.
- `SecurityError` messages are safe to return; internal failure logging records
  only an error type and request ID at the API boundary.
- JSON logging applies string redaction as defense in depth, but do not rely on
  it as the primary control.
- Audit redaction covers credential-like keys (token, password, secret,
  authorization, api_key, hash, credentials), bearer tokens, Argon2 strings,
  JWTs, GitHub/AWS-style tokens, and prompt/completion fields. It is pattern
  based, not a guarantee that arbitrary secret-shaped values are recognized.

## Limitations

This project does not replace Vault, Kubernetes Secrets, External Secrets, or
cloud secret managers. It does not implement encryption at rest, HSMs, secret
scanning of the entire filesystem, or dynamic database credentials. Environment
variables are visible to a process with sufficient host/kernel access. A
compromised host can read injected secrets. Use OS/container isolation and secret
managers appropriate to your threat model.