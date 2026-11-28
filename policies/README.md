# OPA policies

`authz.rego` is the OPA mirror of the Python reference engine in
`src/inference_security/policy.py`. It denies by default and requires all of:

1. a known action;
2. the action in the key's scopes;
3. a role or explicit tenant permission grant;
4. the role's tenant scope (own, all, runtime-health-only, or aggregate-only);
5. a matching resource type;
6. model access for inference (health checks are exempt);
7. admin actions only through the `system_admin` role.

The action vocabulary includes `key:read` and `key:rotate` in addition to the
actions named in the brief, because the role matrix includes reading keys and
rotation cannot be represented safely by create or revoke alone.

## Local evaluation

```bash
opa test policies/
opa eval --format=pretty \
  --data policies/authz.rego \
  --input policies/examples/tenant-admin-own.json \
  'data.pai.authz.decision'
```

The service's OPA HTTP integration uses `/v1/data/pai/authz/decision`. Configure:

```yaml
spec:
  policy:
    engine: opa
    opa_url: http://127.0.0.1:8181
    opa_decision_path: pai/authz/decision
```

If OPA is selected but unreachable, authorization fails closed. The Python
engine is not silently substituted.

OPA reasons are intentionally coarser than the Python engine's. The decision
(`allow`) is the security-relevant contract; logs and API responses record the
reason for operations. Tests compare allow decisions between engines.