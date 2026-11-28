"""Deterministic offline demo.

The demo uses temporary SQLite, generates throwaway keys, exercises allow/deny
decisions, revokes a key, shows authentication failure, queries audit events,
and scans an intentionally insecure fixture. It never requires PostgreSQL,
Vault, OPA, Redis, Trivy, cosign, Docker, or a GPU.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .bootstrap import system_principal
from .config import SecurityConfig
from .errors import AuthenticationError
from .models import Principal, Resource
from .scanner import scan_target
from .service import SecurityService, build_service
from .utils import new_request_id

INSECURE_DOCKERFILE = """\
# Intentionally insecure fixture used only by `inference-security demo`.
FROM python:3.12-slim AS builder
ENV API_TOKEN="demo-token-not-a-real-secret"
RUN pip install --no-cache-dir example-package

FROM python:3.12-slim
USER root
WORKDIR /app
COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
CMD ["python", "-m", "http.server", "8080"]
"""

INSECURE_COMPOSE = """\
# Intentionally insecure fixture used only by `inference-security demo`.
services:
  security-api:
    image: ghcr.io/example/security-api:latest
    privileged: true
    network_mode: host
    environment:
      DB_PASSWORD: demo-password-not-a-real-secret
      SECURITY_DATABASE_URL: sqlite:////data/security.db
    ports:
      - "0.0.0.0:8443:8443"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
"""


def _decision_table(console: Console, rows: list[tuple[str, str, bool, str]]) -> None:
    table = Table(title="Policy decisions", show_lines=False)
    table.add_column("Subject")
    table.add_column("Action / resource")
    table.add_column("Result")
    table.add_column("Reason")
    for subject, operation, allowed, reason in rows:
        table.add_row(
            subject,
            operation,
            "[green]allow[/green]" if allowed else "[red]deny[/red]",
            reason,
        )
    console.print(table)


def run_demo(output: str | Path | None = None) -> dict[str, object]:
    console = Console()
    output_path = Path(output).expanduser() if output else Path(tempfile.mkdtemp(prefix="inference-security-demo-"))
    output_path.mkdir(parents=True, exist_ok=True)
    keep = output is not None
    database_path = output_path / "demo.db"
    config = SecurityConfig.default()
    config.spec.database.url = f"sqlite:///{database_path}"
    config.spec.database.auto_create = True
    config.spec.auth.argon2_time_cost = 1
    config.spec.auth.argon2_memory_cost_kib = 1024
    config.spec.auth.argon2_parallelism = 1
    config.spec.rate_limit.enabled = False
    config.spec.audit.retention_days = 30

    console.print(
        Panel(
            "[bold]inference-security offline demo[/bold]\n"
            "SQLite, Argon2id, Python policy engine, audit redaction, and static scanning.\n"
            "No PostgreSQL, Vault, OPA, Redis, Trivy, cosign, Docker, or GPU is used.",
            title="EPHEMERAL TEST ENVIRONMENT",
            border_style="cyan",
        )
    )
    service: SecurityService | None = None
    summary: dict[str, object] = {}
    try:
        service = build_service(config, create_schema=True)
        admin = system_principal(config)
        acme = service.create_tenant(
            admin,
            tenant_id="acme",
            name="Acme Research",
            roles=["tenant_admin"],
            model_access=["chat", "embeddings"],
            rate_limits={"rpm": 60},
        )
        globex = service.create_tenant(
            admin,
            tenant_id="globex",
            name="Globex",
            roles=["api_consumer"],
            model_access=["chat"],
            rate_limits={"rpm": 30},
        )

        acme_admin = service.create_key(
            admin,
            tenant_id=acme.tenant_id,
            name="acme-admin",
            scopes=[
                "tenant:read",
                "tenant:write",
                "key:read",
                "key:create",
                "key:rotate",
                "key:revoke",
                "audit:read",
                "model:invoke",
            ],
            model_access=["chat", "embeddings"],
        )
        acme_app = service.create_key(
            admin,
            tenant_id=acme.tenant_id,
            name="acme-app",
            scopes=["tenant:read", "model:invoke", "usage:read"],
            model_access=["chat", "embeddings"],
        )
        globex_app = service.create_key(
            admin,
            tenant_id=globex.tenant_id,
            name="globex-app",
            scopes=["tenant:read", "model:invoke"],
            model_access=["chat"],
        )

        console.print("\n[bold cyan]1. Ephemeral credentials (shown once)[/bold cyan]")
        console.print(
            "[yellow]EPHEMERAL DEMO CREDENTIALS - NOT FOR PRODUCTION. "
            "The database and keys are throwaway. Never reuse these values.[/yellow]"
        )
        credentials = Table(show_header=True, header_style="bold")
        credentials.add_column("Tenant")
        credentials.add_column("Key name")
        credentials.add_column("Key ID")
        credentials.add_row(acme.tenant_id, "acme-admin", acme_admin.key.key_id)
        credentials.add_row(acme.tenant_id, "acme-app", acme_app.key.key_id)
        credentials.add_row(globex.tenant_id, "globex-app", globex_app.key.key_id)
        console.print(credentials)
        console.print("Plaintext keys (shown once, complete):")
        for label, material in (
            ("acme-admin", acme_admin.api_key),
            ("acme-app", acme_app.api_key),
            ("globex-app", globex_app.api_key),
        ):
            console.print(f"  {label}: {material}", soft_wrap=True, highlight=False)
        plaintext_keys = [acme_admin.api_key, acme_app.api_key, globex_app.api_key]

        console.print("\n[bold cyan]2. Authenticate[/bold cyan]")
        acme_app_ctx = service.authenticate(
            acme_app.api_key, source_ip="127.0.0.1", request_id=new_request_id()
        )
        globex_app_ctx = service.authenticate(
            globex_app.api_key, source_ip="127.0.0.1", request_id=new_request_id()
        )
        acme_admin_ctx = service.authenticate(
            acme_admin.api_key, source_ip="127.0.0.1", request_id=new_request_id()
        )
        console.print(
            f"acme-app -> tenant={acme_app_ctx.tenant.tenant_id} key={acme_app_ctx.key.key_id} "
            f"permissions={acme_app_ctx.permissions}"
        )
        console.print(
            f"globex-app -> tenant={globex_app_ctx.tenant.tenant_id} "
            f"models={globex_app_ctx.model_access}"
        )

        console.print("\n[bold cyan]3. Authorization checks[/bold cyan]")
        decisions: list[tuple[str, str, bool, str]] = []
        checks: list[tuple[str, Principal, str, Resource]] = [
            (
                "acme-app",
                acme_app_ctx.principal,
                "model:invoke",
                Resource(type="model", tenant_id=acme.tenant_id, model="chat"),
            ),
            (
                "acme-app",
                acme_app_ctx.principal,
                "model:invoke",
                Resource(type="model", tenant_id=acme.tenant_id, model="chat", attributes={"kind": "health"}),
            ),
            (
                "globex-app",
                globex_app_ctx.principal,
                "model:invoke",
                Resource(type="model", tenant_id=globex.tenant_id, model="embeddings"),
            ),
            (
                "acme-app",
                acme_app_ctx.principal,
                "tenant:read",
                Resource(type="tenant", tenant_id=globex.tenant_id, id=globex.tenant_id),
            ),
            (
                "acme-app",
                acme_app_ctx.principal,
                "key:read",
                Resource(type="key", tenant_id=acme.tenant_id),
            ),
            (
                "acme-admin",
                acme_admin_ctx.principal,
                "key:create",
                Resource(type="key", tenant_id=acme.tenant_id),
            ),
            (
                "acme-admin",
                acme_admin_ctx.principal,
                "key:read",
                Resource(type="key", tenant_id=globex.tenant_id),
            ),
        ]
        for subject, principal, action, resource in checks:
            decision = service.decide(principal, action, resource)
            label = action
            if resource.model:
                label += f" ({resource.model})"
            if action == "tenant:read" or action == "key:read":
                label += f" @ {resource.tenant_id}"
            decisions.append((subject, label, decision.allowed, decision.reason))
        _decision_table(console, decisions)

        console.print("\n[bold cyan]4. Revoke acme-app and verify immediate rejection[/bold cyan]")
        service.revoke_key(acme_admin_ctx.principal, acme_app.key.key_id)
        try:
            service.authenticate(acme_app.api_key)
        except AuthenticationError:
            console.print("[green]Authentication rejected after revocation (expected).[/green]")
            revoked_rejected = True
        else:
            console.print("[red]Unexpected: revoked key authenticated.[/red]")
            revoked_rejected = False

        console.print("\n[bold cyan]5. Tenant-scoped audit query[/bold cyan]")
        events = service.query_audit(
            acme_admin_ctx.principal, tenant_id=acme.tenant_id, limit=100
        )
        audit_table = Table(title=f"Audit events for {acme.tenant_id} ({len(events)} shown)")
        audit_table.add_column("Event")
        audit_table.add_column("Action")
        audit_table.add_column("Result")
        audit_table.add_column("Actor")
        for event in events[:8]:
            audit_table.add_row(
                event.event_id,
                event.action,
                event.result,
                event.actor_key_id or event.actor_type,
            )
        console.print(audit_table)
        all_events = service.query_audit(admin, limit=1000)
        audit_dump = json.dumps([event.model_dump(mode="json") for event in all_events])
        leaked = [key for key in plaintext_keys if key in audit_dump]
        argon_leak = "$argon2" in audit_dump
        console.print(
            f"Audit redaction check: plaintext keys leaked={len(leaked)}, "
            f"argon2 hash present={argon_leak}"
        )

        console.print("\n[bold cyan]6. Static container scan of intentionally insecure fixtures[/bold cyan]")
        fixture = output_path / "fixtures"
        fixture.mkdir(exist_ok=True)
        (fixture / "Dockerfile").write_text(INSECURE_DOCKERFILE, encoding="utf-8")
        (fixture / "docker-compose.yml").write_text(INSECURE_COMPOSE, encoding="utf-8")
        report = scan_target(fixture, config.spec.scan)
        finding_table = Table(title=f"Scan status: {report.status} (fixture is intentionally insecure)")
        finding_table.add_column("Severity")
        finding_table.add_column("Check")
        finding_table.add_column("Location")
        finding_table.add_column("Evidence")
        for finding in report.sorted_findings():
            finding_table.add_row(
                finding.severity.value,
                finding.check_id,
                f"{finding.path}:{finding.line or '-'}",
                finding.evidence or "",
            )
        console.print(finding_table)
        console.print(f"Findings: {report.summary()}")

        summary = {
            "status": "ok",
            "tenants": [acme.tenant_id, globex.tenant_id],
            "keys_created": 3,
            "authentications": 3,
            "revocation_rejected": revoked_rejected,
            "audit_events": len(all_events),
            "audit_plaintext_leaks": len(leaked),
            "audit_argon2_present": argon_leak,
            "scan_status": report.status,
            "scan_summary": report.summary(),
            "output": str(output_path),
        }
        (output_path / "demo-summary.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8"
        )
        if not keep:
            database_path.unlink(missing_ok=True)
            for suffix in ("-wal", "-shm"):
                (output_path / f"demo.db{suffix}").unlink(missing_ok=True)
            # Keep the fixture and summary readable during the demo, then remove
            # the temporary directory only after returning summary to the CLI.
        console.print(
            Panel(
                "Demo complete. All keys are ephemeral. The demo demonstrates logical "
                "control-plane isolation only; it does not demonstrate or provide GPU, "
                "process, or memory isolation between tenants.",
                title="Limitations",
                border_style="yellow",
            )
        )
        if keep:
            console.print(f"Artifacts: {output_path}")
        return summary
    finally:
        if service is not None:
            service.close()
        if not keep:
            import shutil

            shutil.rmtree(output_path, ignore_errors=True)