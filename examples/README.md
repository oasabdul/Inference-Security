# Examples

- `config/security.yaml` — local SQLite configuration, valid offline.
- `config/postgres-opa.yaml` — PostgreSQL plus OPA; requires environment-injected
  secrets before production use.
- `python/check_policy.py` — call `/v1/authorize` with a key read from the
  environment. Never hard-code keys.
- `scan-fixture/` — intentionally insecure Dockerfile/Compose pair for trying
  `inference-security scan --path examples/scan-fixture`. It contains fake
  credential-shaped values only. Do not deploy it.

Validate configuration:

```bash
uv run inference-security validate --config examples/config/security.yaml --json
```

Scan the intentionally insecure fixture:

```bash
uv run inference-security scan --path examples/scan-fixture --format text
```

That scan exits non-zero because it finds critical/high issues. That is expected.

Never commit real credentials to examples or configuration. Use environment
variables, mounted files with restrictive permissions, or a secrets manager.