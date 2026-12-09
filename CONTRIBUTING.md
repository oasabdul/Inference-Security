# Contributing

Contributions are welcome under the Apache License 2.0. By submitting a change
you agree it may be distributed under that licence.

## Before you start

- Read `README.md`, `docs/security-limitations.md`, and `CONVENTIONS.md` (collection).
- For a security-sensitive change, open a private security report rather than a
  public issue (see `SECURITY.md`).
- Do not include real credentials, production tenant data, prompts, or images
  you do not have rights to.

## Development setup

```bash
uv venv
uv pip install -e '.[dev]'
uv run ruff check .
uv run pytest -m "not integration" -q
uv run inference-security demo
```

Optional:

```bash
./scripts/test-rego.sh          # requires opa
uv run mypy src
uv build
```

### Pre-commit hooks

`.pre-commit-config.yaml` runs `ruff check --fix` and `ruff format` on staged
Python files. It is optional and not required to contribute, because CI runs the
same lint check without modifying files. To enable it locally:

```bash
uvx pre-commit install
uvx pre-commit run --all-files
```

The hooks format only the files you stage; they do not reformat the whole
repository. Do not commit unrelated formatting churn in a focused change.

## What a change needs

1. **Tests.** New permissions need allow and deny tests, including cross-tenant
   attempts. New audit metadata needs a redaction test. New scanner checks need
   safe and unsafe fixtures. External services must be injectable/mockable.
2. **Docs.** Update configuration, API reference, usage, and security
   limitations if behavior or guarantees change. Never introduce a guarantee the
   code does not provide.
3. **Policy parity.** If the role/action matrix changes, update
   `policies/authz.rego`, its tests, and the independent matrix test in
   `tests/unit/test_policy.py`.
4. **Migration.** Schema changes need a new Alembic revision and migration tests.
5. **No secrets.** Use synthetic values; test scanner fixtures are clearly
   marked. `.env` and database files stay ignored.
6. **Scope discipline.** Do not touch other repositories in the collection or
   change global Git configuration.

## Security invariants

- Deny by default; no wildcard bypass.
- Admin actions only through `system_admin`; explicit permissions are non-admin
  and own-tenant-only.
- Every tenant query is scoped unless the role explicitly has all-tenant scope.
- Plaintext keys and hashes never appear in logs, audit, list/query responses, or
  config. Plaintext is shown once by create/rotate only.
- OPA configured but unavailable denies; no silent fallback.
- Missing Trivy/cosign results are unavailable/skipped, not clean.
- Application-level audit append-only is not described as cryptographic
  immutability.
- Logical isolation is never described as physical/GPU isolation.

## Style

- Ruff with the repository configuration; line length 100.
- Type annotations on public functions; avoid untyped `Any` where a model fits.
- Keep CLI JSON on stdout and warnings on stderr.
- Preserve the shared error envelope and request IDs.
- Use `SecurityError` subclasses with safe messages.
- Subprocesses use argv lists and timeouts; never shell interpolation of user
  input.

## Tests

```bash
uv run pytest -m "not integration" -q
uv run pytest tests/unit/test_policy.py -q
uv run pytest tests/unit/test_api.py -q
```

Integration tests are skipped by default and must not become required for basic
contribution. Configure PostgreSQL/Vault/OPA/Trivy as described in
`docs/testing.md`. Use dedicated test resources.

## Pull requests

- Small, focused changes; explain the security impact and tests.
- Include commands run and their results. Integration results must be real; do
  not fabricate scan output.
- Update `CHANGELOG.md` under "Unreleased" for user-visible changes.
- Do not bump the version or tag a release unless asked.

## Review checklist

- [ ] Lint/tests/build pass; demo works offline.
- [ ] Cross-tenant denial tested at policy, service, and API layers where
      applicable.
- [ ] Error responses use the envelope and do not echo secrets/inputs.
- [ ] Audit redaction and tenant scoping preserved.
- [ ] OPA/Python policies consistent.
- [ ] Migration reversible/tested (or intentionally documented).
- [ ] Deploy examples remain non-root by default and contain no secrets.
- [ ] Documentation is honest about limitations.

## Reporting bugs

Include version, command, redacted config (`validate --json`), `/health`/`/ready`
output, and a `request_id` if available. Never include API keys, hashes, Vault
values, prompts, or tenant production data.