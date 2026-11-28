# Security policy

## Supported versions

`0.1.x` is the initial alpha line. Security fixes target the newest published
`0.1.x` release. There is no long-term-support or backport commitment yet.

## Reporting a vulnerability

Do **not** open a public issue for a suspected vulnerability, tenant-isolation
bypass, authentication bypass, key leak, audit tampering, or deployment escape.

Use GitHub's private vulnerability reporting for the repository when published.
If that is not available, contact the repository owner through GitHub
(`oasabdul`) with:

- affected version/commit;
- a minimal reproduction using synthetic data;
- impact and affected trust boundary;
- any suggested fix;
- whether you need credit and how.

Never include live API keys, hashes, Vault values, prompts/completions, or
production tenant data. If you must demonstrate a key issue, generate a
throwaway key in a local SQLite database.

We will acknowledge reports on a best-effort basis, investigate, and coordinate
disclosure. No bug bounty or response-time guarantee is offered.

## Scope

In scope:

- key generation, hashing, storage, verification, expiry, revocation, rotation;
- authentication/authorization logic, role/scope matrix, cross-tenant access;
- tenant-scoped SQL filtering and audit isolation;
- audit redaction and API response leakage;
- service request handling (headers, body limits, error envelope, rate limits);
- Vault/OPA/Trivy/cosign client handling of secrets or fail-open behavior;
- container/deployment examples that are materially insecure contrary to
  documentation;
- dependency vulnerabilities with a practical exploit path in this service.

Out of scope or explicitly not claimed:

- GPU, process, memory, kernel, hypervisor, or physical isolation;
- prompt filtering, moderation, or model safety;
- vulnerabilities in Vault/OPA/PostgreSQL/Kubernetes/Trivy/cosign themselves;
- operational misconfiguration outside provided examples (public admin API,
  weak TLS, leaked env);
- denial of service from unauthenticated Argon2 floods without a realistic
  deployment boundary (report as hardening if you have a concrete amplification);
- social engineering, physical access, or compromised administrator hosts.

**This software does not provide physical isolation or GPU memory isolation.**
Reports that assume logical tenant scoping equals hardware isolation are based on
a false premise; see `docs/tenant-isolation.md` and
`docs/security-limitations.md`.

## Safe testing

- Test only systems you own or are explicitly authorized to test.
- Use local SQLite and synthetic tenant/key data.
- Do not scan third-party hosts; the live checker refuses public targets unless
  explicitly enabled.
- Do not access, modify, or exfiltrate other tenants' data.
- Stop and report if you encounter real credentials or personal data.

## Handling of secrets

If you accidentally disclose a real credential in a report or issue, revoke it
immediately and tell the maintainers; do not wait for triage. The project will
not reproduce with live secrets.

## Security updates

Security fixes are documented in `CHANGELOG.md`. Operators should watch the
repository, subscribe to release notifications, and re-run tests/scans after
upgrades. This project does not publish CVE IDs itself.

## No guarantee

Passing tests, scans, or examples does not prove a deployment is secure. See
`docs/security.md` and `docs/security-limitations.md` for the implemented
properties and explicit non-properties.