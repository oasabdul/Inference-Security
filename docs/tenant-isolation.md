# Tenant isolation

> **Short version:** `inference-security` enforces logical tenant scope in its
> control plane (tenant IDs, keys, policy decisions, SQL filters, audit). It does
> **not** provide physical isolation, separate GPU memory, separate processes,
> CPU/memory bandwidth isolation, cache isolation, or side-channel protection.
> Logical isolation is not equivalent to physical isolation.

## What is enforced

| Surface | Enforcement |
|---|---|
| Tenant records | Read/write policy checks target tenant; lists are SQL-filtered |
| API keys | Key belongs to exactly one tenant; cross-tenant key actions deny |
| Authentication | Tenant suspension and key state checked on every request |
| Authorization | Policy compares resource tenant to principal tenant for own scope |
| Model access | Tenant/key allow-list intersection; health exempt |
| Audit | Queries filter by resource tenant; non-admin scope is own |
| Rate limits | Key/tenant limits returned; admin API applies key rpm |
| Admin actions | Only `system_admin` role, plus key scope and `admin:read` for on-behalf checks |

Both layers matter: policy grants nothing outside its role/scope; SQL queries
filter to the authenticated tenant even when an ID is guessed. Tests cover
cross-tenant reads/writes for tenants, keys, audit, and authorization, plus a
full role/action/resource matrix.

## What is not enforced

- **GPU memory.** If two models or tenants run on the same GPU, the runtime may
  share device memory, KV cache, allocator pools, and scheduling. This software
  has no GPU driver or allocator control and cannot prevent one workload from
  observing or exhausting another.
- **Process/container isolation.** Tenant keys do not create containers or
  namespaces. Use runtime manager/deployment controls if workloads must be
  separated.
- **Timing and side channels.** Cache timing, memory bandwidth contention, PCIe
  topology, and speculative-execution effects are outside this software.
- **Prompt/completion confidentiality.** This software never stores prompts or
  completions, but the inference runtime, gateway, logs, tracing, and model may.
  It cannot prevent those systems from logging or leaking content.
- **Network isolation.** The service API is private by deployment, but the
  software does not program firewalls or Kubernetes NetworkPolicies. Those
  examples are templates in `deploy/`.
- **Data residency and deletion.** No tenant data-deletion guarantees are made
  for model weights, caches, GPU memory, or external systems.
- **Physical tenancy.** Shared CPU, RAM, disk, kernel, GPU driver, and hypervisor
  attacks are not addressed.

## Deployment patterns

### Pattern A: logical multi-tenant (convenience)

One service, one database, one inference runtime/GPU pool. Keys are scoped,
audit is separated, policy is enforced. Appropriate for trusted teams or
low-sensitivity workloads. **Do not describe this as a sandbox or physical
isolation.**

### Pattern B: dedicated GPU per high-assurance tenant

Use the control plane for identity and policy, but schedule each tenant on a
dedicated GPU via the runtime manager. GPU memory is not shared with other
tenants, though the driver/host may still be shared. Verify with the runtime
provider that no co-tenancy occurs.

### Pattern C: dedicated host or VM

For the strongest separation, use a dedicated host/VM and network segment per
tenant. The control plane still centralizes keys and audit, but the inference
workloads do not share a kernel or GPU. Even here, side channels within the host
remain the provider's responsibility.

### MIG / partitioning

If the underlying GPU/runtime exposes MIG or memory partitioning, it may reduce
some interference. This project does not configure, verify, or guarantee MIG
isolation. Treat vendor claims and validation as separate work. A shared driver
and PCIe fabric can remain.

## Recommendations for high-assurance tenants

1. Use dedicated GPUs or hosts; do not co-schedule high-assurance and untrusted
   tenants.
2. Enforce network policies/firewalls for inference, admin, database, and
   monitoring paths; do not rely on the application alone.
3. Keep admin keys and the security database off tenant networks.
4. Use per-tenant model artifacts with integrity checks; scan/sign supply chain
   artifacts separately.
5. Apply gateway rate and concurrency limits per tenant; this service's limiter
   is not a GPU scheduler.
6. Export audit to an independent SIEM with restricted deletion rights.
7. Test cross-tenant attempts and failure modes before onboarding.

## Threat boundary statement

A tenant with a valid API key is authorized for its tenant's allowed actions.
The software does not protect the GPU or inference process from a malicious
tenant that already controls code executed in that process. It also does not
protect a compromised host, hypervisor, GPU driver, or administrator. See
`docs/threat-model.md` and `docs/security-limitations.md`.

## Never claim

- "Tenant-isolated GPU memory" unless the runtime/hardware actually provides and
  you have verified it.
- "Sandboxed model execution" from API-key scoping.
- "Confidential inference" from this control plane.
- "Immutable audit" without describing the storage-level controls and retention
  policy you actually deployed.