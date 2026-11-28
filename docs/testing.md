# Testing

## Commands

```bash
# Default offline suite: no PostgreSQL, Redis, Vault, OPA, Trivy, cosign,
# Docker, or GPU required.
uv run pytest -m "not integration" -q

# The same suite via Makefile.
make test

# Everything; integration modules still skip unless their env is configured.
uv run pytest -q

# Lint/build.
uv run ruff check .
uv build
```

The offline suite uses SQLite files in pytest temporary directories, FastAPI
`TestClient`, httpx mock transports, temporary JSONL files, and injected fake
subprocess runners.

## Markers

- `integration`: requires external services/binaries or explicitly enabled
  external checks. Every integration module also has a `skipif` condition, so
  plain `pytest` skips them unless configured.
- `gpu`: reserved for hardware tests. This repository has no required GPU tests.

The default command excludes `integration`. CI runs it on Python 3.11/3.12/3.13.

## Test coverage map

| Area | Tests |
|---|---|
| Configuration | strict keys, interpolation, precedence, redaction, validation |
| Key lifecycle | create/hash/prefix, plaintext non-persistence, auth, last-used, expiry, revoke, rotate/grace, delegation limits |
| Tenant isolation | tenant/key/audit cross-tenant service and API denial |
| RBAC | independent full role × action × resource matrix, scopes, model access, explicit permissions, admin restriction |
| OPA | mocked HTTP allow/deny/fail-closed/health, local evaluator; real OPA integration |
| Audit | redaction patterns, size/depth, filtering, retention purge, JSONL mode/permissions, no keys/hashes |
| Vault | mock KV v2 reads, header/token behavior, missing token, non-200/invalid payload/timeouts, no value logging |
| Scanner | every Docker/Compose/TLS check, secret redaction, clean fixture, file bounds |
| Trivy/cosign | fake runners, argv/timeouts/unavailable/unverified/skipped/trust policy, scanner integration |
| Live checks | mock HTTP, private/public target policy, plaintext, unauthenticated admin, headers |
| API | health/ready/metrics, error envelopes, admin auth, RBAC, tenant/key lifecycle, rotation, audit scope, on-behalf authorization, rate limits, body limit, TLS, CIDR, config-change audit |
| CLI | all required commands, stdin key handling, exit codes, demo offline, policy fallback, scan JSON |
| Migrations | schema columns, idempotent upgrade, SQLite parent creation, bootstrap once/replacement |

Tests assert denial at multiple layers. Add a negative/denial test with every new
permission path and a redaction test with every new metadata shape.

## Integration prerequisites

### PostgreSQL

Use an isolated test database; the test applies migrations and adds uniquely
named tenants/keys but does **not** drop tables.

```bash
export SECURITY_TEST_POSTGRES_URL='postgresql+psycopg://security:<pw>@127.0.0.1:5432/security_test'
uv run pytest tests/integration/test_postgres.py -q -m integration
```

### Vault

```bash
export VAULT_ADDR='https://vault.example.internal'
export VAULT_TOKEN='<short-lived-test-token>'
export VAULT_TEST_PATH='inference-security/test'   # KV v2 path, no data/ prefix
uv run pytest tests/integration/test_vault.py -q -m integration
```

The test does not print secret values. Use non-production test secrets.

### OPA

```bash
# Install opa 1.x, then:
./scripts/test-rego.sh
uv run pytest tests/integration/test_opa.py -q -m integration
```

This runs `opa test policies/` and starts local OPA to compare every
role × action × resource combination with the Python engine. If `OPA_URL` points
at a loaded policy server, the HTTP decision test runs too. OPA is installed in
CI via a pinned static binary.

### Trivy / cosign

```bash
export SECURITY_TEST_EXTERNAL_TOOLS=1
export SECURITY_TEST_COSIGN_IMAGE='ghcr.io/org/image@sha256:<digest>'
uv run pytest tests/integration/test_external_tools.py -q -m integration
```

These tests only run installed binaries with explicit enablement. They may use
network/DBs. Do not treat their absence as a clean scan.

## Rego testing

`policies/authz_test.rego` covers own-tenant allow, cross-tenant deny, API
consumer key denial, system-admin admin write, key-scope limits, model access,
unknown action, and missing scope. CI runs `opa test policies/`.

## Test design rules

- No network by default: mock `httpx` transports and subprocesses.
- No real secrets in fixtures; scanner tests use clearly fake strings.
- No reliance on execution order or shared mutable global state.
- Every external integration must be injectable (client or runner).
- Test plaintext non-persistence by inspecting the database and audit store, not
  only API schemas.
- Test the shared error envelope and request IDs for new errors.
- Test tenant filters by attempting cross-tenant reads and writes, not only list
  output shape.

## What is not measured

- No coverage threshold is enforced.
- No load/performance/GPU tests are included.
- The scanner tests validate heuristics, not real image vulnerability coverage.
- There is no claim that passing tests proves production security.