# Kubernetes examples

These manifests are templates. They assume you have an ingress controller, a
PostgreSQL service, a TLS certificate, and a secret delivery mechanism. The image
tag `ghcr.io/oasabdul/inference-security:0.1.0` is a placeholder; no image has
been published or scanned by this build.

## 1. Namespace and configuration

```bash
kubectl apply -f deploy/kubernetes/namespace.yaml
kubectl apply -f deploy/kubernetes/serviceaccount.yaml
kubectl apply -f deploy/kubernetes/configmap.yaml
```

The ConfigMap contains `${SECURITY_DATABASE_URL}`, which is resolved from the
environment at startup. The ConfigMap holds no credentials.

## 2. Database

Provision PostgreSQL separately with TLS and restricted network access. The
NetworkPolicy example expects a pod labeled `app.kubernetes.io/name: postgres` in
the same namespace; adapt the selector if your database is external or in another
namespace. The service does not create databases or roles.

## 3. Secrets

Create the secret out of band (the committed `secret.example.yaml` has
`REPLACE_ME` placeholders and must not be applied):

```bash
kubectl -n inference-security create secret generic inference-security-secrets \
  --from-literal=SECURITY_DATABASE_URL='postgresql+psycopg://...' \
  --from-literal=VAULT_TOKEN='...'
```

Or use External Secrets Operator with `external-secret.yaml` after configuring a
`ClusterSecretStore` and Vault policy. The service never writes secrets to
ConfigMaps, logs, or audit metadata.

## 4. Migrate and bootstrap

Run migration before starting the Deployment. The simplest local workflow uses a
one-off pod with the same config and secret mounts. `migrate-job.example.yaml`
runs **without** bootstrap so no one-time key is printed into Job logs.

```bash
kubectl apply -f deploy/kubernetes/migrate-job.example.yaml
kubectl -n inference-security logs job/security-migrate
```

Apply the Deployment and wait for the pod to start (it may be not-ready because
no tenant/admin key exists yet, but the container runs). Then create the system
tenant/admin key **interactively** with `kubectl exec`, so the plaintext key goes
to your terminal and not to container/Job logs. Capture it directly into a
secrets manager and clear terminal scrollback:

```bash
kubectl apply -f deploy/kubernetes/deployment.yaml
kubectl -n inference-security rollout status deployment/inference-security --timeout=120s

kubectl -n inference-security exec -it deploy/inference-security -- \
  inference-security tenant create \
    --config /etc/inference-security/config.yaml \
    --id tenant_system --name "System administration" \
    --roles system_admin --models '*'

kubectl -n inference-security exec -it deploy/inference-security -- \
  inference-security key create \
    --config /etc/inference-security/config.yaml \
    --tenant tenant_system --name bootstrap-admin --models '*' \
    --scopes 'tenant:read,tenant:write,key:read,key:create,key:rotate,key:revoke,audit:read,model:invoke,usage:read,admin:read,admin:write'
```

Alternatively, run `inference-security migrate` interactively from a trusted
operator host with the same database/secret and immediately store the printed
bootstrap key. Never run bootstrap in shared CI logs.

## 5. Deploy the API

```bash
kubectl apply -f deploy/kubernetes/deployment.yaml
kubectl apply -f deploy/kubernetes/service.yaml
kubectl apply -f deploy/kubernetes/networkpolicy.yaml
kubectl apply -f deploy/kubernetes/ingress.yaml
kubectl -n inference-security rollout status deployment/inference-security
```

The Deployment runs non-root with a read-only root filesystem, dropped
capabilities, no service-account token, and probes. It mounts the ConfigMap and
an emptyDir for `/tmp`.

## 6. Ingress and TLS

Update the hostname and TLS Secret in `ingress.yaml`. Terminate TLS at the ingress
(TLS 1.2/1.3) and talk HTTP to the service; the service trusts forwarded headers
only because it is behind the trusted ingress. Restrict source ranges to your
operator/admin networks. `/metrics` is unauthenticated and must stay private;
scrape it only from the monitoring namespace allowed by NetworkPolicy.

## 7. OPA (optional)

If enabling OPA, deploy it on the private network, load `policies/authz.rego`,
update `policy.engine: opa` and `opa_url` in the ConfigMap, and add an egress
NetworkPolicy rule. An unavailable OPA denies authorization. Do not disable
fail-closed behavior.

## 8. Vault (optional)

Enable `vault.enabled` and set `vault.addr`; inject `VAULT_TOKEN` via Vault Agent
Injector/External Secrets. Add egress to the Vault namespace. AppRole/Kubernetes
auth is performed by Vault tooling, not this service.

## 9. Verification

```bash
kubectl -n inference-security get pods,svc,networkpolicy,ingress
kubectl -n inference-security port-forward svc/inference-security 8443:8443
curl -s http://127.0.0.1:8443/health
curl -s http://127.0.0.1:8443/ready
```

Do not call `/v1/authenticate` with real production keys in shell history; use
stdin/curl config from a secret. A passing rollout does not prove isolation or
security. See `docs/security-limitations.md`.

## Known limitations

- The examples are not a complete platform: no Postgres deployment, backup,
  certificate automation, log shipping, or HA testing.
- The initial product is single-server (one replica). If you scale it, shared
  PostgreSQL is required and in-process rate limits become per pod; effective
  quotas are higher and state is not coordinated.
- The Deployment references an image that is not published here; build and scan
  your own image, then pin its digest.
- NetworkPolicies must be adapted to your namespace labels and external database.
- Migrations are not automatic; readiness remains 503 until they run.