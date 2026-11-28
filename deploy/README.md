# Deploy

Examples only. Review every file against your environment; the repository does
not apply these manifests or claim they are production-hardened.

- `docker/Dockerfile` — multi-stage non-root image, UID/GID 10001.
- `docker/config.container.yaml` — in-image configuration; database URL can be
  overridden with `SECURITY_DATABASE_URL`.
- `docker/docker-compose.yml` — PostgreSQL + API example. No credentials are
  committed; `POSTGRES_PASSWORD` is required from the environment. The admin
  port is published on loopback only.
- `kubernetes/` — namespace, ConfigMap, ServiceAccount, Deployment, Service,
  ingress, NetworkPolicy, ExternalSecret/Secret templates, and migration notes.
  The image is referenced as `ghcr.io/oasabdul/inference-security:0.1.0`; no image
  has been published or scanned as part of this build.
- `nginx/nginx.conf` — TLS 1.2/1.3 reverse proxy with HSTS and operator CIDRs.
- `firewall/` — ufw and nftables host templates.

## Important operational rules

1. Run `inference-security migrate` before serving. The CLI prints a one-time
   admin key; capture it in a secrets manager, not shared logs.
2. Never expose port 8443, PostgreSQL, OPA, Vault, or `/metrics` publicly.
3. TLS terminates at a trusted proxy; do not trust `X-Forwarded-*` from
   untrusted clients.
4. Pin image digests for production. Example tags are mutable.
5. Set secrets via environment/secret manager; do not commit them.
6. The examples do not include database backups, certificate issuance, log
   shipping, or high availability.
7. The security service does not make GPU/tenant physical isolation true. Use
   dedicated hardware for high-assurance tenants.

Validate Compose (with required env set) and scan the hardened example:

```bash
POSTGRES_PASSWORD=change-me docker compose -f deploy/docker/docker-compose.yml config
uv run inference-security scan --path deploy/docker --format text
```

No external scan result is claimed by this repository.