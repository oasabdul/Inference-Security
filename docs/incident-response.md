# Incident response

These runbooks assume the service is deployed and audit export is working. They
are operational guidance, not legal advice. Preserve evidence before destructive
cleanup.

## First 15 minutes

1. **Classify**: suspected key leak, tenant compromise, admin compromise,
   database/audit compromise, secret leak, or control-plane outage.
2. **Preserve**: export relevant audit events, proxy logs, gateway logs, and
   database audit logs to a separate read-only location. Note UTC timestamps,
   `event_id`, `request_id`, tenant IDs, and key IDs.
3. **Contain**: revoke/rotate affected keys; suspend a tenant only if all its
   credentials are suspect; restrict admin network access.
4. **Notify**: follow your organization's incident process. Do not post key
   material or tenant data in public tickets/chat.
5. **Record**: use `POST /v1/admin/config-changes` for declared containment
   changes (no secret values), and document actions outside the system.

## Suspected tenant API-key leak

```bash
# Identify the key from tenant-scoped audit/records.
inference-security audit query --config config.yaml --tenant tenant_acme --json

# Revoke immediately (fastest containment).
inference-security key revoke key_<32hex> --config config.yaml

# Or rotate with zero/limited grace while revoking the old key.
inference-security key rotate key_<32hex> --grace-seconds 0 --config config.yaml
```

Then:

- Review `auth:authenticate` and authorization events for the key/tenant, source
  IPs, model invocations, and denied cross-tenant attempts.
- Check gateway/metering logs for the key ID and tenant.
- If the tenant itself is compromised, set `status: suspended`; all keys stop
  authenticating. Re-enable only after credential replacement.
- Notify affected model/data owners; inference outputs may already have leaked
  outside this control plane.

## Suspected administrator compromise

1. Assume all tenants/keys/audit are exposed.
2. Restrict the admin API at the proxy/firewall to your incident network.
3. Revoke **all** keys belonging to the system tenant, then create new admin keys
   through the local trusted CLI while network access is restricted.
4. Rotate database credentials, Vault tokens, TLS certificates, and any secrets
   reachable from the service host.
5. Export audit immediately. Check `admin:write`, `key:*`, `tenant:write`, and
   `audit:read` events, especially outside expected hours/IPs.
6. Check for new tenants/keys, role changes, model allow-list changes, and config
   change declarations.
7. If the database is writable by the attacker, treat key hashes and audit as
   untrusted. Restore from a known-good backup and compare.

There is no MFA or dual-control in 0.1.0; network controls and secret management
are the primary admin protections.

## Database compromise

- Rotate database credentials and restrict network.
- Assume API-key hashes and audit records are readable; Argon2id protects
  plaintext keys only against offline guessing, not against a determined
  attacker with weak/custom keys.
- If write access is suspected, revoke all keys, recreate credentials, and
  restore audit from an independent SIEM/backup.
- Do not claim audit integrity until you verify against exports.

## Audit integrity concern

1. Stop retention pruning.
2. Snapshot the database and export logs.
3. Compare with SIEM copies and application/proxy request IDs.
4. Check for gaps in `evt_` sequence (event IDs are random, so use timestamps,
   request IDs, and DB logs; there is no hash chain).
5. If tampering is confirmed, treat all control-plane decisions as suspect.

Application-level append-only does not prevent a DB superuser from editing rows.
For stronger guarantees, ship audit to WORM/immutable storage.

## Secret leakage (logs/config/image)

1. Revoke/rotate the leaked credential; do not just delete the log line.
2. Purge unauthorized copies per policy; preserve a sanitized hash/evidence copy.
3. Audit access to the leaked location.
4. Check whether API plaintext keys appeared in proxy logs; rotate all exposed
   key IDs.
5. Review redaction gaps and add tests for any pattern missed.

## OPA or Vault outage

- OPA configured but unavailable: authorization denies (`fail closed`). Check
  `/ready`, OPA health, network, certificates, and policy bundles. Do not switch
  to Python while OPA is the intended policy source without a documented
  emergency change; the service has no fail-open switch.
- Vault unavailable/missing token: dependent integrations that read secrets fail.
  This service's core auth does not require Vault; do not weaken secret handling
  to restore convenience.
- Database outage: admin API writes and readiness fail; `/health` may stay 200.
  Restore PostgreSQL, verify migrations, and replay audit expectations.

## Scanner finding or false positive

- A finding is a heuristic, not proof. Reproduce with the exact file/line.
- For a high/critical finding, patch the configuration or document an accepted
  risk with an owner and expiry.
- If Trivy/cosign was unavailable, do not record a clean result; rerun when the
  tool is available and capture the actual output.

## Post-incident

- Add regression tests for the failure.
- Rotate all credentials exposed by the same path.
- Update detection queries (failed auth bursts, cross-tenant denials, admin
  changes, unusual IPs, new keys).
- Review whether dedicated GPU/host isolation is required for affected tenants.
- Update this runbook with what worked and what was missing.

## What not to do

- Do not paste plaintext keys or Vault values into tickets, chat, or commit
  messages.
- Do not delete the database/audit before exporting evidence.
- Do not assume logical tenant isolation contained GPU side effects.
- Do not claim the service detected or prevented an incident beyond the events it
  actually recorded.