# Development

## Environment

```bash
uv venv
uv pip install -e '.[dev]'
uv run inference-security version
```

Python 3.11 is the minimum; CI covers 3.11, 3.12, and 3.13. The project uses a
`src/` layout. Tests import the installed editable package.

## Commands

```bash
uv run ruff check .          # required
uv run ruff format .         # auto-format
uv run pytest -m "not integration" -q
uv run pytest -q             # integration tests skip unless configured
uv run mypy src              # optional type check target
uv build                     # package build
./scripts/test-rego.sh       # OPA tests if installed
```

## Layout

| Path | Role |
|---|---|
| `src/inference_security/api/` | FastAPI factory, dependencies, schemas, routes |
| `src/inference_security/service.py` | Tenant/key lifecycle, auth, decisions, audit |
| `src/inference_security/policy.py` | Reference RBAC engine and matrix |
| `src/inference_security/opa.py` | OPA HTTP engine and local evaluator |
| `src/inference_security/audit.py` | Redaction and audit store |
| `src/inference_security/database.py` | SQLAlchemy models/connection |
| `src/inference_security/migrations/` | Alembic environment/revisions |
| `src/inference_security/scanner/` | Static checks, adapters, live checks |
| `src/inference_security/cli.py` | Typer commands |
| `src/inference_security/demo.py` | Offline demo |
| `policies/` | Rego policy and tests |
| `tests/unit/` | Offline tests (default) |
| `tests/integration/` | External-service tests, skipped by default |
| `deploy/`, `examples/`, `docs/` | Deployment examples, usage examples, docs |

## Code conventions

- Python 3.11+, type annotations on public functions, no mutable default state.
- Deny by default. New actions need role-scope tests and a Rego mirror.
- Every tenant-scoped query must have an explicit tenant filter unless the
  policy grant is genuinely all-tenant. Tests must prove cross-tenant denial.
- Never return or log plaintext keys, hashes, Vault values, bearer headers,
  prompts, or completions. Audit metadata goes through redaction.
- Use `SecurityError` subclasses for safe API/CLI messages; unexpected exceptions
  become a generic 500 with a request ID.
- External processes use argv lists and timeouts. Never use `shell=True`.
- External integrations are optional and must be injectable for fake runners.
- Do not introduce a dependency on PostgreSQL, Vault, OPA, Docker, Trivy,
  cosign, Redis, or a GPU into the default test/demo path.

## Database changes

Models live in `database.py`; Alembic is authoritative. For a schema change:

```bash
uv run alembic revision -m "describe change"
# edit the revision in src/inference_security/migrations/versions/
uv run inference-security migrate --config examples/config/security.yaml
```

Update the initial revision only for pre-release development if there are no
deployments; otherwise add a new revision. Keep SQLite and PostgreSQL compatible
types. Add migration tests (`tests/unit/test_migrations_bootstrap.py`) and verify
`upgrade head` on a fresh database.

There is no automatic migration at service startup. `auto_create` is a test/demo
convenience.

## Policy changes

1. Update `policy.py` role matrix/scopes.
2. Update `policies/authz.rego` with identical semantics.
3. Update the independent expected matrix in `tests/unit/test_policy.py`.
4. Add a deny case through the service/API for any new cross-tenant path.
5. Run `./scripts/test-rego.sh` if OPA is available.
6. Run the OPA integration test.

Only `system_admin` may hold admin actions. Explicit tenant permissions remain
non-admin and own-tenant-only. Never add a wildcard bypass.

## Scanner changes

- Add a deterministic check with a check ID and severity.
- Redact evidence; never include a literal secret value.
- Add fixture-based tests, including a safe case.
- Keep optional tools behind adapters and injected runners; missing tools are
  `unavailable`, not silently clean.
- Update `docs/container-hardening.md` with the check and its limits.

## CLI changes

Use Typer sub-apps and `handle_errors`. CLI JSON should be machine-readable on
stdout; warnings go to stderr. Plaintext key material may appear only in the
create/rotate command output and demo panel, clearly marked. Add `CliRunner`
tests, including error exit codes.

## Frontend/API changes

Admin/Swagger docs are disabled. If you add an endpoint:

- require authentication and an explicit action;
- enforce tenant scope in the service, not just the route;
- add request/response schemas without sensitive fields;
- add error-envelope tests, audit tests, and cross-tenant tests;
- update `docs/api-reference.md`.

## Secrets and test data

- Use synthetic values only. Never commit real API keys, tokens, passwords, or
  private keys. Test scanners use deliberately fake credential-shaped strings
  inside clearly marked fixtures.
- Do not add `.env`, database files, audit logs, or demo outputs to Git.
- Run `git diff` before committing to look for accidental secrets.

## Releases

1. Update `VERSION`, `pyproject.toml`, `__init__.py`, and `CHANGELOG.md`.
2. Run lint, offline tests, package build, Rego tests, demo.
3. Review security limitations and docs for new behavior.
4. Commit and tag `v0.1.0` locally when release authorization exists. This build
   intentionally does not create a remote or push.

## Commit style

Small, scoped commits with tests. Do not reformat unrelated code. Describe
security-relevant behavior changes in the message. Follow the repository's
existing identity configuration; do not change global Git config.