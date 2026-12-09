# inference-security

Tenant identity, hashed API keys, deny-by-default authorization, audit logging,
optional secrets-manager integration, and container security checks for private
AI inference. It is intended to sit behind a private inference gateway or
reverse proxy and to be embedded in deployment and metering workflows.

> **Isolation scope.** This project provides *logical* tenant isolation in an
> administration and policy control plane. It does **not** create separate
> processes, containers, GPUs, GPU memory partitions, or physical hosts. Two
> tenants served by the same GPU can share GPU memory, caches, and scheduling
> resources, and can be exposed to side-channel or resource-exhaustion attacks
> outside this software's control. For high-assurance separation, use dedicated
> GPUs or servers and independent network boundaries. See
> [`docs/tenant-isolation.md`](docs/tenant-isolation.md) and
> [`docs/security-limitations.md`](docs/security-limitations.md).

## Overview

`inference-security` is a single-server security service, Python library, and
CLI. It owns the tenant and API-key records used by inferencing systems, answers
authentication and authorization questions, and emits audit events. It does not
proxy inference traffic; a gateway calls it (or uses its exported key records)
and enforces the returned tenant, model, and rate-limit information.

The service is deliberately small enough to run beside a private inference
stack. SQLite is the local default; PostgreSQL is supported through psycopg 3
and Alembic migrations. Vault, OPA, Trivy, cosign, Redis, Docker, and GPUs are
optional and are not required to install, test, or run the demo.

## Features

- Tenant records with `active`/`suspended` state, roles, explicit non-admin
  permissions, model allow-lists, and rate-limit configuration.
- API keys generated with `secrets.token_urlsafe(32)`, stored only as Argon2id
  hashes, and shown in plaintext exactly once on creation or rotation.
- Key lifecycle: expiry, immediate revocation, rotation with an optional grace
  period, last-used timestamps, prefix-based identification, and audit events.
- Deny-by-default RBAC for `system_admin`, `tenant_admin`, `infra_operator`,
  `monitoring_readonly`, and `api_consumer`, with tenant scope, health-only
  model access, aggregate-only usage scope, and model allow-lists.
- Python policy engine as the default, plus equivalent OPA Rego policies and
  HTTP / local `opa eval` integration. A configured but unavailable OPA fails
  closed.
- Append-only database audit events with recursive redaction, tenant-scoped
  queries, admin queries, configurable retention, and an optional JSONL fallback.
- Tenant-scoped audit export to stable CSV or a documented JSON envelope, with
  atomic file writes and a local-admin or tenant-key authorization path.
- FastAPI service exposing tenant, key, authentication, authorization, audit,
  health, readiness, metrics, and declared config-change endpoints.
- Optional Vault KV v2 read client with token from environment; values are never
  logged. AppRole and Kubernetes auth are deployment guidance, not implemented
  login flows.
- Static checks for Dockerfiles, Compose files, TLS configuration, and optional
  live HTTP targets. Optional Trivy and cosign adapters use bounded subprocesses
  and never claim a scan or verification that did not happen.
- YAML configuration with strict unknown-key rejection and `${VAR}` /
  `${VAR:-default}` interpolation; secrets are injected from the environment.
- Alembic migrations, a deterministic offline demo, tests, examples, deploy
  examples, and CI.

## Architecture

```text
 inference gateway / clients            administrators / CLI
             |                                  |
             |  Bearer API key                  | Bearer admin key (API)
             v                                  v
      +---------------------------------------------------+
      |  TLS reverse proxy (example)                       |
      +---------------------------------------------------+
                              |
                              v
      +---------------------------------------------------+
      | FastAPI: /v1/authenticate  /v1/authorize            |
      |          /v1/tenants /v1/keys /v1/audit            |
      |          /health /ready /metrics                   |
      |                                                   |
      |  Auth -> Argon2id verify -> tenant/key checks      |
      |  RBAC -> Python engine or OPA HTTP (fail closed)   |
      |  Audit -> redaction -> SQLite/PostgreSQL or JSONL  |
      +----------------------+----------------------------+
                             |
             +---------------+----------------+
             |                                |
        SQLite / PostgreSQL             optional Vault KV v2,
        tenant/key/audit state           Trivy, cosign, live checks
```

The Python engine is the reference implementation. `policies/authz.rego`
mirrors its matrix for organizations running OPA. Audit events are
application-level append-only: the service exposes no update or delete
operation; retention pruning is a deliberate operator action.

## Quick start

```bash
cd inference-security
uv venv
uv pip install -e '.[dev]'

# Deterministic demo: temporary SQLite, two tenants, keys, allow/deny,
# revocation, audit query, and an intentionally insecure scan fixture.
uv run inference-security demo

# Validate the example configuration, migrate, and serve on loopback.
uv run inference-security validate --config examples/config/security.yaml
uv run inference-security migrate --config examples/config/security.yaml
uv run inference-security serve --config examples/config/security.yaml
```

`migrate` creates the system tenant and a bootstrap admin key. The plaintext key
is printed once and is never stored. Store it in a secrets manager immediately.
Do not paste keys into shell history: the CLI supports
`--token-stdin` for authentication.

Run the offline test suite:

```bash
uv run ruff check .
uv run pytest -m "not integration" -q
```

## Installation

Requirements: Python 3.11+, `uv`, and (for PostgreSQL) a reachable PostgreSQL
server. No GPU, Docker, Vault, OPA, Trivy, cosign, or Redis is required.

```bash
uv venv
uv pip install -e '.[dev]'         # development, tests, lint
uv pip install -e .                # runtime only
```

For a container image, see [`deploy/docker/Dockerfile`](deploy/docker/Dockerfile)
and build from the repository root:

```bash
docker build -f deploy/docker/Dockerfile -t inference-security:0.1.0 .
```

Detailed steps, PostgreSQL setup, and service operation are in
[`docs/installation.md`](docs/installation.md).

## Configuration

Human-authored configuration is YAML under the collection contract:

```yaml
apiVersion: pai/v1
kind: SecurityConfig
metadata:
  name: production
spec:
  database:
    url: ${SECURITY_DATABASE_URL}
  policy:
    engine: opa
    opa_url: http://opa:8181
  audit:
    retention_days: 90
  rate_limit:
    enabled: true
```

`${VAR}` and `${VAR:-default}` are interpolated from the environment. Precedence
is CLI flag > environment variable > configuration file > built-in default.
Unknown keys are rejected. Secrets must come from environment variables, files
with restrictive permissions, or a secrets manager; never commit them.

See [`docs/configuration.md`](docs/configuration.md) for every setting and
environment variable, and [`.env.example`](.env.example) for safe placeholders.

## Usage

Create a tenant and key, then authenticate without exposing the key in shell
history:

```bash
uv run inference-security tenant create \
  --config examples/config/security.yaml \
  --id acme --name "Acme Research" --roles tenant_admin --models chat,embeddings

uv run inference-security key create \
  --config examples/config/security.yaml \
  --tenant acme --name acme-app --models chat,embeddings \
  --scopes model:invoke,tenant:read

# The key is printed once. Feed it on stdin, never as an argument.
uv run inference-security authenticate --config examples/config/security.yaml --token-stdin
```

Authorize an action:

```bash
curl -sS http://127.0.0.1:8443/v1/authorize \
  -H "Authorization: Bearer $SECURITY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"action":"model:invoke","resource":{"type":"model","tenant_id":"tenant_acme","model":"chat"}}'
```

Scan an intentionally insecure fixture (expected non-zero exit):

```bash
uv run inference-security scan --path examples/scan-fixture --format text
```

Demo artifacts can be kept with `--output DIR`. Plaintext demo keys appear only
in the demo output and are explicitly ephemeral; they are not written to the
summary or audit files.

All endpoints and error envelopes are documented in
[`docs/api-reference.md`](docs/api-reference.md). The full command reference is
in [`docs/usage.md`](docs/usage.md).

## Integration

- **Inference gateway**: validate bearer keys with `POST /v1/authenticate` and
  ask `POST /v1/authorize` for model decisions. The response contains the tenant,
  key ID, effective permissions, model access, rate limits, and admin flag—never
  a hash.
- **Metering**: use `tenant_id` and `key_id` from authentication in usage events.
  This service does not compute billing or usage aggregates.
- **OPA**: ship `policies/authz.rego`, configure `policy.engine: opa`, and keep
  the decision path `pai/authz/decision`. OPA outages fail closed.
- **Vault**: read KV v2 values through the optional client; AppRole/Kubernetes
  auth terminates at Vault and is not implemented here.
- **Observability and deployment kit**: scrape `/metrics`, export audit events to
  a SIEM, and place the service behind the private gateway/admin network.

See [`docs/integration.md`](docs/integration.md) and the collection-level
`INTEGRATION.md`.

## Testing

```bash
uv run pytest -m "not integration" -q     # offline unit/API/CLI suite
uv run pytest -q                            # integration tests skip unless configured
./scripts/test-rego.sh                      # OPA tests when `opa` is installed
```

Tests use SQLite, FastAPI `TestClient`, mock HTTP servers, injected subprocess
runners, and temporary directories. Integration tests are marked `integration`
and skip by default; they require explicitly supplied PostgreSQL, Vault, OPA,
Trivy, or cosign resources. See [`docs/testing.md`](docs/testing.md).

## Troubleshooting

- **`database_not_initialized`** — run `inference-security migrate --config ...`.
- **Argon2 verification is slow** — lower `auth.argon2_*` only for tests, never
  production.
- **OPA requests denied** — with `policy.engine: opa`, an unreachable OPA is a
  fail-closed deny. Check `/ready`, OPA health, and the decision path.
- **Vault token missing** — the client fails closed; set `VAULT_TOKEN` in the
  environment or disable/skip Vault.
- **Scan reports tool unavailable** — it did not run; install Trivy/cosign or
  accept that no external scan result exists.
- **Keys rejected** — check expiry, revocation, tenant status, prefix, and
  scopes; responses intentionally do not reveal which check failed.

More in [`docs/troubleshooting.md`](docs/troubleshooting.md) and the
[FAQ](docs/faq.md).

## Security

API keys are hashed with Argon2id and verified in constant time; plaintext is
shown once and never persisted or logged. Tenant scope is enforced in policy
and in tenant-filtered queries. Audit metadata is recursively redacted for
credentials, bearer tokens, hashes, prompts, and completions. Administrative
endpoints require an authenticated admin principal and are not exposed publicly
by the example deployments.

**This software does not guarantee physical isolation or GPU memory isolation.**
Logical tenant isolation is not equivalent to physical isolation. The scanner
checks are heuristics, not a security certification. Optional tools and live
checks are only used when explicitly configured. There are no fabricated scan
results or guarantees. Read:

- [`docs/security.md`](docs/security.md)
- [`docs/security-limitations.md`](docs/security-limitations.md)
- [`docs/threat-model.md`](docs/threat-model.md)
- [`SECURITY.md`](SECURITY.md)

## Contributing

Contributions are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`docs/development.md`](docs/development.md). Current priorities and explicit
non-goals are listed in [`docs/roadmap.md`](docs/roadmap.md). Do not add real
credentials, claim isolation the code does not provide, or weaken
deny-by-default behavior without tests.

## Licence

Apache License 2.0. See [`LICENSE`](LICENSE).