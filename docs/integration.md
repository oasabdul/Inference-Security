# Integration guide

`inference-security` is a control plane. It owns tenants and key lifecycle,
answers authentication/authorization, and records audit. It does not proxy
inference and cannot enforce decisions on a system that ignores them.

## Inference gateway (supported mode: service API)

1. Gateway receives a tenant request with `Authorization: Bearer <key>`.
2. Gateway calls:

```http
POST /v1/authenticate
Content-Type: application/json

{"api_key": "<key>"}
```

3. On 200, use `tenant.tenant_id`, `key.key_id`, `permissions`, `model_access`,
   and `rate_limits`. Never forward or store the key.
4. For a model call, ask:

```http
POST /v1/authorize
Authorization: Bearer <key>

{"action":"model:invoke",
 "resource":{"type":"model","tenant_id":"tenant_acme","model":"chat"}}
```

5. Enforce `allowed`, `model`, and rate limits at the gateway. A 403 means the
   calling key lacks access; a 200 with `allowed:false` is a policy denial. Do
   not confuse the two.
6. Use the `request_id` from `X-Request-ID` in gateway logs and metering events.

Caching auth/authz results is possible but risky: revocation is immediate, tenant
suspension and policy/model changes must propagate. If you cache, use very short
TTLs tied to revocation requirements and document it. There is **no local
hash-file gateway mode implemented in 0.1.0**; do not assume an exported key
file.

The gateway must be on the private admin network and authenticate the security
service with TLS/proxy controls. `/v1/authenticate` rate limits are per-IP and
per-key; gateway traffic can consume them.

## Usage metering

Include `tenant_id`, `key_id`, `model`, and token counts in metering events. The
security service does not compute usage or billing. It never stores prompts or
completions.

```json
{
  "event_id": "evt_...",
  "request_id": "req_...",
  "tenant_id": "tenant_acme",
  "api_key_id": "key_...",
  "model": "chat",
  "input_tokens": 128,
  "output_tokens": 256,
  "status": "success"
}
```

Do not send raw API keys or authorization headers in usage events. Metering
tenant scoping is the metering service's responsibility; this repo only provides
identity.

## OPA

- Ship `policies/authz.rego` with OPA.
- Configure `policy.engine: opa`; `/ready` includes OPA health.
- The decision path is `pai/authz/decision`.
- OPA outage = deny, no fallback. Monitor fail-closed error metrics and
  alerts.
- Policy bundle signing/distribution is an OPA deployment concern.

The Python engine can be used standalone; it also serves as a test oracle.

## Vault

- Enable `vault` in config, set `addr`, and inject `VAULT_TOKEN` via an agent or
  secrets manager.
- The client reads KV v2 only and never logs values.
- AppRole/Kubernetes auth happens outside this service (agent/injector/sidecar).
- Rotate tokens and record declared changes via `/v1/admin/config-changes`.
- Missing token/path fails closed; there is no plaintext fallback.

## Audit shipping

- Ship audit events to a SIEM with read-only credentials.
- Include `event_id`, `request_id`, `tenant_id`, `actor_key_id`, action, result.
- Do not ship prompts/completions or secrets; redaction is applied, but avoid
  putting sensitive content in metadata.
- Preserve audit under a retention policy independent of this service's prune job.

## Deployment kit

- Define `SECURITY_DATABASE_URL` and secret references in the deployment kit's
  environment; never inline credentials.
- Run `inference-security migrate` once; capture the one-time bootstrap key in a
  secrets manager, not container/CI logs.
- Put the service on private admin networks; only the gateway/proxy reaches it.
- Scrape `/metrics`; route `/ready` to load balancers.
- Ship the hardened container/Compose/Kubernetes examples after review.

## Runtime manager and model catalog

The security service does not schedule models. Use the runtime manager's model
aliases in authorization resources and model allow-lists. The catalogue's model
identity/revision can be used by the gateway to select upstreams; the security
service only allows the alias string you configure.

## Observability

- Scrape metrics; alert on authentication failure rates, authorization denies by
  reason/source, rate limiting, audit write failures (from DB metrics/logs), and
  `/ready` failures.
- Correlate `request_id` with proxy logs and gateway logs.
- Do not label metrics with keys or tenant IDs.

## Demo/offline contract

The `demo` command works without any external service. Integration tests are
marked and skipped unless configured. Neither claims that optional tools ran.
No image or remote is published by this build.

## Isolation reminder

Integrating this control plane into a gateway does not create GPU or process
isolation between tenants. If two tenants can send requests to the same GPU
runtime, they share that runtime's risks. See `docs/tenant-isolation.md`.