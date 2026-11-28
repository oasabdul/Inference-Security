# Configuration

Configuration is a strict YAML document:

```yaml
apiVersion: pai/v1
kind: SecurityConfig
metadata:
  name: production
spec: {}
```

Unknown keys are rejected. `apiVersion` must be `pai/v1` and `kind` must be
`SecurityConfig`. Human-authored configuration is YAML; machine state such as
audit metadata is JSON.

## Precedence and interpolation

Precedence: CLI flag > environment variable > configuration file > built-in
default.

`${VAR}` and `${VAR:-default}` are expanded from the process environment. A
missing `${VAR}` without a default is an error; it does not become an empty
string. A missing `${VAR:-}` explicitly defaults to empty.

```yaml
spec:
  database:
    url: ${SECURITY_DATABASE_URL}
  policy:
    opa_url: ${OPA_URL:-http://127.0.0.1:8181}
```

Never put a secret literal in YAML. Reference an environment variable or a
secrets manager. The configuration has no `token` field for Vault; it has
`vault.token_env`, the *name* of the environment variable that holds the token.

## Environment variables

| Variable | Effect |
|---|---|
| `SECURITY_CONFIG_FILE` / `PAI_CONFIG_FILE` | Default configuration path when `--config` is omitted |
| `SECURITY_DATABASE_URL` / `DATABASE_URL` | Overrides `database.url`; `SECURITY_` wins |
| `SECURITY_HOST`, `SECURITY_PORT` | Service bind address overrides |
| `SECURITY_POLICY_ENGINE` | `python` or `opa` |
| `SECURITY_OPA_URL` / `OPA_URL` | OPA base URL |
| `SECURITY_VAULT_ADDR` / `VAULT_ADDR` | Enables Vault client and sets address |
| `VAULT_TOKEN` | Read by the Vault client at call time; never stored in config |
| `SECURITY_AUDIT_BACKEND`, `SECURITY_AUDIT_JSONL_PATH` | Audit backend overrides |
| `SECURITY_REQUIRE_TLS` | Boolean; requires HTTPS at the service boundary |
| `SECURITY_TRUST_FORWARDED_FOR` | Trust `X-Forwarded-For` / `X-Forwarded-Proto`; only behind a trusted proxy |
| `SECURITY_ADMIN_ALLOWED_CIDRS` | Comma-separated CIDRs allowed to use the API |
| `SECURITY_LOG_LEVEL` / `PAI_LOG_LEVEL` | `debug`, `info`, `warning`, `error` |
| `PAI_LOG_FORMAT` | `json` or `text` |
| `TRIVY_BIN`, `COSIGN_BIN` | Optional scanner binaries |
| `COSIGN_PUBLIC_KEY`, `COSIGN_CERTIFICATE_IDENTITY`, `COSIGN_CERTIFICATE_OIDC_ISSUER` | Cosign trust policy |
| `SECURITY_SCAN_ALLOW_PUBLIC_TARGETS` | Boolean; live checks may target public hosts |

See `.env.example` for safe placeholder values.

## `spec.service`

| Key | Default | Meaning |
|---|---|---|
| `name` | `inference-security` | Service name in health/logs |
| `host` | `127.0.0.1` | Bind address; loopback by default |
| `port` | `8443` | Bind port |
| `max_body_bytes` | `1048576` | Maximum JSON request body from `Content-Length` (1 MiB); the proxy must bound chunked bodies |
| `security_headers` | `true` | Add CSP, nosniff, frame, referrer, permissions headers |
| `hsts_enabled` | `false` | Add HSTS; enable only when HTTPS is guaranteed |
| `require_tls` | `false` | Reject requests not seen as HTTPS (respects trusted forwarded proto) |
| `trust_forwarded_for` | `false` | Use forwarded client/proto headers; enable only behind a trusted proxy |

## `spec.database`

| Key | Default | Meaning |
|---|---|---|
| `url` | `sqlite:///./inference-security.db` | SQLite or PostgreSQL URL |
| `echo` | `false` | SQLAlchemy SQL echo; keep false in production |
| `auto_create` | `false` | Test/demo convenience; production uses Alembic |
| `pool_pre_ping` | `true` | PostgreSQL connection pre-ping |

`auto_create` bypasses migrations. Never enable it as a substitute for
`inference-security migrate` in production.

## `spec.auth`

| Key | Default | Meaning |
|---|---|---|
| `key_prefix_length` | `8` | Prefix chars stored for identification |
| `argon2_time_cost` | `3` | Argon2id time cost |
| `argon2_memory_cost_kib` | `65536` | Argon2id memory (64 MiB) |
| `argon2_parallelism` | `2` | Argon2id lanes |
| `argon2_hash_len` | `32` | Hash length in bytes |
| `argon2_salt_len` | `16` | Salt length in bytes |
| `last_used_update_seconds` | `60` | Throttle for last-used writes; `0` writes every auth |
| `max_key_lifetime_days` | `365` | Maximum allowed explicit expiry |
| `default_key_lifetime_days` | `90` | Expiry applied when none is supplied |

Lowering Argon2 costs is for tests and demos only. The demo uses reduced costs
with ephemeral keys; examples and production configuration leave the defaults.

## `spec.security`

| Key | Default | Meaning |
|---|---|---|
| `admin_allowed_cidrs` | `[]` | If non-empty, only these client networks may call tenant/key/audit/admin management endpoints. `/v1/authenticate` and `/v1/authorize` remain reachable for the gateway by network policy. |
| `protect_system_tenant` | `true` | Prevent suspending the system tenant or removing its admin role |

`admin_allowed_cidrs` is defense in depth, not a replacement for network
policy. Behind a proxy, set `trust_forwarded_for` only when untrusted clients
cannot set those headers.

## `spec.audit`

| Key | Default | Meaning |
|---|---|---|
| `backend` | `database` | `database` or `jsonl` |
| `jsonl_path` | none | Required for JSONL; parent directories are created |
| `retention_days` | `90` | Used by retention maintenance; `0` disables cutoff |
| `max_metadata_bytes` | `8192` | Oversized metadata becomes a truncation marker |

The database backend is append-only through the API. The JSONL backend is a
local fallback; file locking is best-effort and multi-host JSONL is unsupported.

## `spec.policy`

| Key | Default | Meaning |
|---|---|---|
| `engine` | `python` | `python` reference engine or `opa` |
| `opa_url` | `http://127.0.0.1:8181` | OPA base URL |
| `opa_decision_path` | `pai/authz/decision` | HTTP data path |
| `opa_timeout_seconds` | `5` | Per-decision timeout |

There is no fail-open option. If OPA is configured and unavailable, the decision
is deny.

## `spec.vault`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Enables construction of the client |
| `addr` | none | Required if enabled |
| `token_env` | `VAULT_TOKEN` | Name of environment variable holding the token |
| `mount` | `secret` | KV v2 mount |
| `timeout_seconds` | `5` | HTTP timeout |
| `verify_tls` | `true` | Verify Vault TLS |

Token login and AppRole/Kubernetes auth are not implemented; see
`docs/secrets-management.md`.

## `spec.rate_limit`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Enforce in-process limits |
| `default_rpm` | `120` | Used when tenant/key has no rpm |
| `unauthenticated_rpm` | `60` | Per-IP limit for `/v1/authenticate` and failed bearer attempts |
| `max_tracked_principals` | `10000` | In-memory window cap |

This is a single-process limiter. It is not a distributed quota and it is not a
billing mechanism.

## `spec.bootstrap`

| Key | Default | Meaning |
|---|---|---|
| `admin_tenant_id` | `tenant_system` | Bootstrap tenant ID |
| `admin_key_name` | `bootstrap-admin` | Name of first admin key |
| `create_admin_key` | `true` | Allow `migrate` to mint the first key |

## `spec.scan`

| Key | Default | Meaning |
|---|---|---|
| `trivy_binary` | `trivy` | Trivy executable name or path |
| `cosign_binary` | `cosign` | cosign executable name or path |
| `cosign_public_key` | none | Trusted public key for cosign |
| `cosign_certificate_identity` | none | Keyless identity constraint |
| `cosign_certificate_oidc_issuer` | none | Keyless issuer constraint |
| `timeout_seconds` | `120` | Subprocess/live-check timeout |
| `allow_public_targets` | `false` | Allow live checks against public hosts |
| `max_files`, `max_file_bytes` | `500`, `1 MiB` | Scan bounds |

Cosign without a trust policy is reported as skipped, not verified.

## `spec.logging`

| Key | Default | Meaning |
|---|---|---|
| `level` | `info` | Log level |
| `format` | `json` | JSON Lines (production) or text |

## Validation

```bash
inference-security validate --config config.yaml --json
```

Validation checks schema shape, types, supported URLs, Argon2 bounds, audit
backend consistency, Vault address/token-name rules, ports, and scan bounds. It
does not connect to the database, Vault, OPA, or binaries. `/ready` checks the
database schema and policy engine at runtime.