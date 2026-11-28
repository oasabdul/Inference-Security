# Installation

## Requirements

- Python 3.11, 3.12, or 3.13.
- `uv` for the documented development workflow.
- SQLite for local mode (included with Python).
- PostgreSQL 14+ with psycopg 3 for production.
- Optional: Vault, OPA, Trivy, cosign, Docker, Prometheus. None is required for
  the basic service, tests, or demo.

No GPU is required at any point. The service does not inspect or manage GPUs.

## Local installation with uv

```bash
git clone <repository-url> inference-security
cd inference-security
uv venv
uv pip install -e '.[dev]'
uv run inference-security version
```

The repository itself is intentionally not published to a remote by this
build. Use the local checkout.

The console script is `inference-security`; the import package is
`inference_security`. Version 0.1.0 requires `>=3.11`.

## Validate configuration

```bash
uv run inference-security validate --config examples/config/security.yaml
uv run inference-security validate --config examples/config/security.yaml --json
```

`--json` emits a redacted effective configuration. It never prints database
passwords embedded in URLs or Vault tokens (tokens are not valid config fields).

## Migrate and bootstrap

```bash
uv run inference-security migrate --config examples/config/security.yaml
```

This runs Alembic to the latest revision and creates:

- tenant `tenant_system` with the `system_admin` role;
- one bootstrap admin API key.

The plaintext admin key is printed **exactly once** and is not stored. Put it in
a secrets manager before continuing. Running `migrate` again does not create
another admin key while an active all-scope admin key exists. The system tenant
is protected from suspension or removal of its admin role by default.

SQLite creates `inference-security.db` relative to the current directory unless
the URL is absolute. The example uses `sqlite:///./inference-security.db`.

## PostgreSQL

Create a database and role separately. The service does not create database
roles or superusers.

```sql
CREATE ROLE security LOGIN PASSWORD '<from-secret-manager>';
CREATE DATABASE security OWNER security;
```

Set an isolated URL:

```bash
export SECURITY_DATABASE_URL='postgresql+psycopg://security:<password>@db:5432/security'
uv run inference-security migrate --config config.yaml
```

The URL in configuration can be `${SECURITY_DATABASE_URL}`. Do not put the
password in YAML. The driver is psycopg 3 (`postgresql+psycopg://`); plain
`postgresql://` is normalized to psycopg.

Run PostgreSQL with TLS, private networking, and backups you have tested. This
repository does not install or back up PostgreSQL.

## Run the service

```bash
uv run inference-security serve --config config.yaml --host 127.0.0.1 --port 8443
```

The default binding is loopback. Terminate TLS at a reverse proxy (see
`deploy/nginx/nginx.conf`) or enable `service.require_tls` when TLS is
terminated locally. Do not expose `/metrics` or the admin API publicly; see
`docs/network-isolation.md`.

`serve` does not auto-create tables and does not mint keys. Run migrations
first. SIGTERM/SIGINT are handled by uvicorn for graceful shutdown.

## Docker

```bash
docker build -f deploy/docker/Dockerfile -t inference-security:0.1.0 .
```

The image runs as UID/GID 10001. For Compose, read
`deploy/docker/docker-compose.yml` first. It deliberately has no credentials.
Migrations and bootstrap are **not** run automatically by the container, to
avoid printing a one-time admin key into container logs.

## Kubernetes

The examples under `deploy/kubernetes/` are templates, not an installer. They
assume:

- an ingress controller;
- a PostgreSQL service reachable by the NetworkPolicy you adapt;
- a Secret created out-of-band or through External Secrets;
- a TLS certificate Secret.

See `deploy/kubernetes/README.md`. The initial product is a single-server
service; the manifest runs one replica. Scaling would require shared PostgreSQL
and would make the in-process rate limit per pod; it has not been load-tested as
a high-availability deployment.

## Upgrades

1. Read `CHANGELOG.md`.
2. Back up the database.
3. Install the new version.
4. Run `inference-security migrate --config ...`.
5. Verify `/ready` and run the test suite.

Migrations are additive in 0.1.x. There is no downgrade support in the CLI; use
Alembic deliberately if you need to roll back a development database.

## Uninstall

Stop the service, remove the container or virtual environment, and remove the
database only after exporting audit records and confirming retention/legal
requirements. Audit records are not automatically deleted by uninstalling the
software.