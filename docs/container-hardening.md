# Container hardening

Containers in this repository are examples. They are not certified images and no
scan is claimed unless a tool actually ran and its output is cited.

## Principles

- Run as a non-root UID/GID (10001 in the example image).
- Use a read-only root filesystem where practical; mount only required writable
  paths (`/tmp`, database volume).
- Drop all Linux capabilities and add none unless a specific device/capability
  is required and documented.
- Set `no-new-privileges`.
- Do not use `privileged: true` or host networking for the security service.
- Do not mount `/var/run/docker.sock` into application containers.
- Pin base images and application images by digest for production; at minimum
  avoid `:latest`.
- Do not bake secrets into images or environment defaults. Inject at runtime.
- Publish admin ports only on loopback/private interfaces.
- Scan images and filesystems with Trivy; verify provenance with cosign when a
  trust policy exists.

## Example image

`deploy/docker/Dockerfile` is multi-stage, installs a built wheel, creates UID
10001, uses a pinned Python base tag, and declares a health check. The Compose
example adds:

```yaml
user: "10001:10001"
read_only: true
cap_drop: [ALL]
security_opt: ["no-new-privileges:true"]
tmpfs: ["/tmp:size=16m,mode=1777"]
ports: ["127.0.0.1:8443:8443"]
```

`AUTH_MODE` in the Compose file is a deployment marker recognized by the static
scanner. It is not consumed by the service and cannot disable authentication.

Pin base images by digest for reproducible/trusted builds:

```dockerfile
FROM python:3.12.7-slim-bookworm@sha256:<digest>
```

A tag alone is mutable; a digest is immutable but must be refreshed deliberately.

## Static scanner

`inference-security scan --path DIR` checks:

| Check | Severity |
|---|---|
| Final Dockerfile stage has no `USER` | high |
| Final stage `USER` is root/0 | high |
| Compose `privileged: true` | critical |
| Compose `cap_add` includes `SYS_ADMIN` or `ALL` | high |
| Compose `network_mode: host` | high |
| Compose explicit root user | high |
| Mutable Dockerfile `FROM` tag / no tag / `:latest` | medium |
| Mutable Compose image tag / no tag / `:latest` | medium |
| Literal secret-like environment values (Dockerfile ENV/ARG and Compose) | high/medium |
| Admin/dependency port published on all interfaces | high |
| Explicit authentication disabled in Compose | critical |
| Security-facing service with no recognizable auth marker | medium |
| Docker socket mount | high |
| Obsolete TLS protocols in configs (`TLSv1`, `TLSv1.0`, `TLSv1.1`, `SSLv3`) | high |

Evidence is redacted; scanner never prints the literal secret value it detected.

Limitations:

- YAML/Dockerfile heuristics, not a policy compiler.
- Secret detection is name/pattern-based; a secret under an innocuous name is
  missed, and a placeholder may be flagged.
- Admin service detection is name-based (`admin`, `security`, `prometheus`,
  `grafana`, `postgres`, `redis`, `opa`, `vault`).
- The TLS check scans textual config files, not live negotiated protocols.
- It does not inspect image layers or running containers. Use Trivy for that.

`scan` exits 1 on high/critical findings unless `--exit-zero`. JSON output is
intended for CI.

## Optional Trivy

```bash
inference-security scan --path deploy/docker --trivy --format json
```

The adapter runs `trivy fs --format json --quiet --scanners vuln,misconfig PATH`
through an argv subprocess with a timeout. If Trivy is missing, the report says
`unavailable`; it never reports a clean scan. Findings are mapped from Trivy
severity; raw messages are redacted string-wise.

This does not scan container images unless you point it at an image-related
target and configure that workflow outside this CLI. A filesystem scan is not an
image vulnerability guarantee.

## Optional cosign

Cosign verification is opt-in and requires a trust policy:

- `scan.cosign_public_key`, or
- both `scan.cosign_certificate_identity` and
  `scan.cosign_certificate_oidc_issuer`.

Without a policy, the adapter reports `skipped`. With a policy, it runs
`cosign verify` with the configured trust arguments and reports `verified` only
on exit 0. Missing cosign reports `unavailable`; network failures/keyless
verification are external dependencies and may fail. Cosign verifies signatures;
it does not prove the image has no vulnerabilities.

## Supply chain

- Build from a reviewed commit; run lint/tests and package build.
- Scan the built image with Trivy in CI with a pinned DB mirror if required.
- Sign the image digest (cosign) and verify it at deploy time with identity/issuer
  or public-key constraints.
- Use a private registry with immutable tags.
- Generate an SBOM with your build tooling; this repo does not generate one.
- Pin Python dependencies with `uv.lock` and review updates.

## What is not claimed

A passing example scan does not make a deployment secure. The scan checks a
small set of configuration risks and does not cover kernel/GPU/driver
vulnerabilities, image layer contents, network policy effectiveness, secret
manager configuration, or runtime behavior. The repository does not include scan
results for `ghcr.io/oasabdul/inference-security` because no image has been
published or scanned here.