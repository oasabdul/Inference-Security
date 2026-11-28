# Network isolation

The admin/authentication API and its database must not be exposed like a public
inference endpoint. This guide provides templates; the service does not program
firewalls or Kubernetes NetworkPolicies.

## Network zones

```text
 public / tenant clients
        |
        v
 [ TLS reverse proxy ]  :443 only
        |
        v
 [ admin network ]  inference-security API :8443 (proxy/admin only)
        |                    |
        |                    +--> [ OPA ] :8181 (private)
        |                    +--> [ Vault ] :8200 (private)
        v
 [ internal/backend ] PostgreSQL :5432, Redis (if used) :6379
        |
        v
 [ inference network ] gateway/runtimes (separate from admin)
```

Rules of thumb:

- Only the TLS proxy publishes a public port (443). Redirect HTTP to HTTPS.
- Bind inference-security to loopback or a private admin network. In Compose,
  publish as `127.0.0.1:8443:8443`, never `0.0.0.0:8443:8443`.
- Do not publish PostgreSQL, Redis, OPA, Vault, Prometheus, or Grafana. They are
  reachable only from their consumers.
- Keep `/metrics` private; the endpoint itself is unauthenticated.
- Put gateway inference traffic on a different network from the admin database.
- Use separate network policies for ingress-nginx, monitoring, and the service.

The repository's Compose example uses an internal `backend` network for
PostgreSQL and an `admin` network for the API. `deploy/kubernetes/networkpolicy.yaml`
contains default-deny ingress/egress plus explicit DNS, proxy, monitoring, and
PostgreSQL rules. Adapt namespace labels and the PostgreSQL selector.

## TLS

Terminate TLS at a trusted proxy (nginx, Traefik, Envoy, ingress-nginx):

- minimum TLS 1.2; prefer TLS 1.3;
- disable SSLv3, TLS 1.0, TLS 1.1;
- modern ECDHE ciphers, disabled session tickets where appropriate;
- HSTS (after all relevant hostnames are HTTPS-ready);
- request body limit 1 MiB matching the service;
- no request/response body logging for key-creation/rotation endpoints;
- preserve `X-Request-ID` only if you trust clients to supply well-formed IDs;
- pass a trusted `X-Forwarded-For`/`X-Forwarded-Proto` only from the proxy.

`deploy/nginx/nginx.conf` is a working template with TLS 1.2/1.3, HSTS, body
limits, and an operator CIDR allow-list. The Ingress example has TLS and
proxy-body-size annotations. Validate with `nginx -t` and test with
`openssl s_client`/an external scanner you are authorized to use.

If the service is not behind a proxy, set `service.require_tls: true` and
provide TLS termination locally. The service itself does not implement TLS; it
relies on uvicorn/proxy termination.

## Firewalls

`deploy/firewall/ufw.rules` and `deploy/firewall/nftables.conf` are host
templates. They:

- deny inbound by default;
- allow SSH only from an operator network;
- allow public 443 for the proxy;
- keep 8443/5432 private;
- log rejected traffic.

Review interface names and CIDRs before applying. Firewall rules do not protect
against a compromised host.

## Kubernetes

Use:

- ingress with TLS and a private ingress class;
- ClusterIP service, not NodePort/LoadBalancer, for the API;
- NetworkPolicy default-deny, explicit DNS egress, ingress from the ingress
  controller and monitoring namespace, egress to PostgreSQL (and Vault if used);
- pod security restricted, non-root, read-only root filesystem, dropped caps;
- no service-account token automount;
- External Secrets or a Vault agent for database/Vault credentials.

The example `deploy/kubernetes/networkpolicy.yaml` allows ingress from both
`ingress-nginx` and `monitoring`; narrow it to your actual labels. The
`whitelist-source-range` annotation is a defense-in-depth example, not a
substitute for NetworkPolicy.

## Live checks

`inference-security scan --live-url URL` performs explicit, bounded checks:

- rejects public hosts unless `scan.allow_public_targets` is enabled;
- does not follow redirects, so a target cannot redirect to a third party;
- checks plaintext HTTP, HSTS, basic security headers, and unauthenticated
  `GET /v1/tenants`;
- does not probe paths beyond the admin listing and the supplied URL.

These checks are shallow. Do not scan third-party hosts. A clean live check is
not proof of network security.

## What this does not do

- It does not configure TLS certificates, DNS, proxies, or cloud security groups.
- It does not perform authenticated vulnerability scans.
- It does not isolate GPU inference networks; that belongs to the gateway and
  deployment platform.
- It does not prevent an administrator or compromised host from bypassing
  network controls.