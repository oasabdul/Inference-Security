## Summary

Describe the change and the problem it solves in one or two sentences.

## Motivation and scope

Why is this change needed? What is intentionally out of scope?

## Security impact

- [ ] No change to authentication, authorization, tenant scope, key handling, audit redaction, or scanner guarantees.
- [ ] Security-relevant change; describe the threat model impact and the enforcement point below.

If security-relevant, explain what is now allowed or denied, which layer enforces
it, and which limitation (if any) still applies. Do not claim physical, process,
GPU, or cryptographic immutability guarantees that the code does not implement.

## Type of change

- [ ] Bug fix
- [ ] Security hardening
- [ ] New feature or command
- [ ] Policy change (Python and Rego kept in parity)
- [ ] Documentation only
- [ ] Tests or CI only

## Testing

List the commands you ran and their real results. Do not paste fabricated
integration or scan output.

```text
uv run ruff check .
uv run pytest -m "not integration" -q
uv run mypy src
# Optional, when the relevant tool is installed:
./scripts/test-rego.sh
uv run pytest -q
```

## Checklist

- [ ] Cross-tenant denial is covered at the policy, service, and/or API layer where applicable.
- [ ] Error responses use the shared envelope and do not echo secrets or request bodies.
- [ ] Audit redaction and tenant scoping are preserved; new metadata has a redaction test.
- [ ] Python and OPA policies remain consistent, with allow and deny tests.
- [ ] Scanner changes include safe and unsafe fixtures; missing external tools stay `unavailable`/`skipped`, never clean.
- [ ] Schema changes include a new Alembic revision and migration tests.
- [ ] Documentation is updated honestly, without new isolation or immutability claims.
- [ ] `CHANGELOG.md` is updated for user-visible code or test changes.
- [ ] No secrets, real tenant data, or prompt content are included.

## Related issues

Closes #
