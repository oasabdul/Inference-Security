"""Typer command-line interface."""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
from typing import Any

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from sqlalchemy.exc import SQLAlchemyError

from . import __version__
from .api.app import create_app
from .bootstrap import bootstrap_system, system_principal
from .config import SecurityConfig, apply_runtime_overrides, load_config
from .database import ensure_schema
from .db_setup import run_migrations
from .demo import run_demo
from .errors import AuthenticationError, InvalidRequest, SecurityError, ValidationFailure
from .export import export_audit
from .log import configure_logging
from .opa import OpaCliEvaluator, evaluate_with_python_fallback
from .policy import PythonPolicyEngine
from .scanner import scan_target
from .service import SecurityService, build_service
from .utils import parse_datetime, utcnow

app = typer.Typer(
    name="inference-security",
    help="Tenant isolation, API-key, policy, audit, and container security tools.",
    no_args_is_help=True,
    add_completion=False,
)
tenant_app = typer.Typer(help="Create and inspect tenants.", no_args_is_help=True)
key_app = typer.Typer(help="Create, revoke, and rotate API keys.", no_args_is_help=True)
audit_app = typer.Typer(help="Query tenant-scoped audit events.", no_args_is_help=True)
policy_app = typer.Typer(help="Policy development helpers.", no_args_is_help=True)
app.add_typer(tenant_app, name="tenant")
app.add_typer(key_app, name="key")
app.add_typer(audit_app, name="audit")
app.add_typer(policy_app, name="policy")

console = Console()


def handle_errors(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except typer.Exit:
            raise
        except SecurityError as exc:
            typer.echo(f"Error: {exc.message}", err=True)
            raise typer.Exit(code=1) from exc
        except SQLAlchemyError as exc:
            typer.echo(
                "Error: database operation failed; check the database URL and migration state",
                err=True,
            )
            raise typer.Exit(code=1) from exc
        except OSError as exc:
            typer.echo(f"Error: filesystem operation failed: {exc.strerror or exc}", err=True)
            raise typer.Exit(code=1) from exc

    return wrapper


def _load(config: str | None) -> SecurityConfig:
    return load_config(Path(config) if config else None)


@contextmanager
def _open_service(config_path: str | None) -> Iterator[tuple[SecurityConfig, SecurityService]]:
    config = _load(config_path)
    service = build_service(config)
    try:
        ensure_schema(service.database)
        yield config, service
    finally:
        service.close()


def _parse_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _json(data: Any) -> None:
    if hasattr(data, "model_dump"):
        data = data.model_dump(mode="json")
    typer.echo(json.dumps(data, indent=2, ensure_ascii=False, default=str))


def _tenant_table(tenants) -> Table:
    table = Table(title=f"Tenants ({len(tenants)})")
    table.add_column("Tenant")
    table.add_column("Name")
    table.add_column("Status")
    table.add_column("Roles")
    table.add_column("Models")
    for tenant in tenants:
        table.add_row(
            tenant.tenant_id,
            tenant.name,
            tenant.status.value,
            ", ".join(tenant.roles),
            ", ".join(tenant.model_access),
        )
    return table


@app.command()
@handle_errors
def version(json_output: bool = typer.Option(False, "--json", help="Emit JSON.")) -> None:
    """Print the package version."""
    if json_output:
        _json({"name": "inference-security", "version": __version__})
    else:
        typer.echo(f"inference-security {__version__}")


@app.command()
@handle_errors
def validate(
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
    json_output: bool = typer.Option(False, "--json", help="Emit redacted JSON."),
) -> None:
    """Validate configuration without connecting to the database."""
    loaded = _load(config)
    if json_output:
        _json(loaded.redacted_dump())
        return
    table = Table(title="Configuration")
    table.add_column("Setting")
    table.add_column("Value")
    values = loaded.redacted_dump()["spec"]
    table.add_row("apiVersion", loaded.apiVersion)
    table.add_row("kind", loaded.kind)
    table.add_row("service", f"{values['service']['name']} {values['service']['host']}:{values['service']['port']}")
    table.add_row("database", values["database"]["url"])
    table.add_row("policy engine", values["policy"]["engine"])
    table.add_row("OPA URL", values["policy"]["opa_url"])
    table.add_row("audit backend", values["audit"]["backend"])
    table.add_row("audit retention days", str(values["audit"]["retention_days"]))
    table.add_row("Vault enabled", str(values["vault"]["enabled"]))
    table.add_row("bootstrap tenant", values["bootstrap"]["admin_tenant_id"])
    table.add_row("require TLS", str(values["service"]["require_tls"]))
    console.print(table)
    console.print("[green]Configuration is valid.[/green]")


@app.command()
@handle_errors
def migrate(
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
    no_bootstrap: bool = typer.Option(
        False, "--no-bootstrap", help="Do not create the system tenant/admin key."
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Apply Alembic migrations and bootstrap the first admin key."""
    loaded = _load(config)
    run_migrations(loaded)
    service = build_service(loaded)
    try:
        ensure_schema(service.database)
        result = None
        if not no_bootstrap:
            result = bootstrap_system(loaded, service)
        payload: dict[str, Any] = {
            "migrated": True,
            "bootstrap": not no_bootstrap,
        }
        if result is not None:
            payload.update(
                {
                    "admin_tenant_id": result.tenant.tenant_id,
                    "tenant_created": result.tenant_created,
                    "key_created": result.key_created,
                    "key_id": result.key.key_id if result.key else None,
                }
            )
            if result.api_key:
                payload["admin_api_key"] = result.api_key
        if json_output:
            _json(payload)
        else:
            console.print("[green]Migrations applied.[/green]")
            if result is not None and result.api_key:
                console.print(
                    Panel(
                        "EPHEMERAL BOOTSTRAP CREDENTIAL - NOT STORED IN PLAINTEXT\n\n"
                        f"Tenant: {result.tenant.tenant_id}\n"
                        f"Key ID: {result.key.key_id if result.key else 'unknown'}\n"
                        f"Admin API key: {result.api_key}\n\n"
                        "Store this in a secrets manager now. It will not be shown again.",
                        title="Initial admin key",
                        border_style="yellow",
                    )
                )
            elif result is not None and result.key is not None:
                console.print(
                    f"Existing active admin key {result.key.key_id} found; no new key created."
                )
    finally:
        service.close()


@app.command()
@handle_errors
def serve(
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
    host: str | None = typer.Option(None, "--host", help="Override listen host."),
    port: int | None = typer.Option(None, "--port", help="Override listen port."),
) -> None:
    """Run the FastAPI admin/auth/audit service."""
    loaded = apply_runtime_overrides(_load(config), host=host, port=port)
    configure_logging(loaded.spec.logging.level, loaded.spec.logging.format)
    service = build_service(loaded)
    try:
        ensure_schema(service.database)
        application = create_app(loaded, service=service)
        uvicorn.run(
            application,
            host=loaded.spec.service.host,
            port=loaded.spec.service.port,
            log_config=None,
            access_log=False,
            server_header=False,
            proxy_headers=loaded.spec.service.trust_forwarded_for,
        )
    finally:
        service.close()


@tenant_app.command("create")
@handle_errors
def tenant_create(
    tenant_id: str = typer.Option(..., "--id", help="Tenant slug or tenant_<slug>."),
    name: str = typer.Option(..., "--name", help="Display name."),
    roles: str = typer.Option("api_consumer", "--roles", help="Comma-separated roles."),
    permissions: str = typer.Option("", "--permissions", help="Comma-separated extra actions."),
    models: str = typer.Option("", "--models", help="Comma-separated model aliases."),
    status: str = typer.Option("active", "--status", help="active or suspended."),
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Create a tenant."""
    with _open_service(config) as (loaded, service):
        tenant = service.create_tenant(
            system_principal(loaded),
            tenant_id=tenant_id,
            name=name,
            status=status,
            roles=_parse_csv(roles),
            permissions=_parse_csv(permissions),
            model_access=_parse_csv(models),
        )
    if json_output:
        _json(tenant)
    else:
        console.print(_tenant_table([tenant]))
        console.print(f"[green]Created {tenant.tenant_id}.[/green]")


@tenant_app.command("list")
@handle_errors
def tenant_list(
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
    limit: int = typer.Option(100, "--limit", min=1, max=1000),
    offset: int = typer.Option(0, "--offset", min=0),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """List tenants visible to the local operator."""
    with _open_service(config) as (loaded, service):
        tenants = service.list_tenants(system_principal(loaded), limit=limit, offset=offset)
    if json_output:
        _json([tenant.model_dump(mode="json") for tenant in tenants])
    else:
        console.print(_tenant_table(tenants))


@key_app.command("create")
@handle_errors
def key_create(
    tenant: str = typer.Option(..., "--tenant", help="Tenant ID."),
    name: str = typer.Option(..., "--name", help="Human-readable key name."),
    models: str = typer.Option(
        ...,
        "--models",
        help="Comma-separated model aliases; at least one is required ('*' is system-admin only).",
    ),
    scopes: str = typer.Option(
        "model:invoke", "--scopes", help="Comma-separated actions granted to the key."
    ),
    expires_at: str | None = typer.Option(
        None, "--expires-at", help="ISO 8601 date/datetime; must be in the future."
    ),
    rate_limit_rpm: int | None = typer.Option(None, "--rate-limit", min=1, help="Requests/minute."),
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON including the one-time key."),
) -> None:
    """Create an API key and print the plaintext key exactly once."""
    model_list = _parse_csv(models)
    if not model_list:
        raise ValidationFailure(
            "At least one model must be specified with --models, for example "
            "--models chat,embeddings ('*' is reserved for the system administrator)",
            code="missing_model_access",
        )
    scope_list = _parse_csv(scopes)
    expiry = parse_datetime(expires_at) if expires_at else None
    with _open_service(config) as (loaded, service):
        result = service.create_key(
            system_principal(loaded),
            tenant_id=tenant,
            name=name,
            scopes=scope_list,
            model_access=model_list,
            expires_at=expiry,
            rate_limit_rpm=rate_limit_rpm,
        )
    if json_output:
        _json(
            {
                "key": result.key.model_dump(mode="json"),
                "api_key": result.api_key,
            }
        )
        return
    table = Table(title="API key created")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("Key ID", result.key.key_id)
    table.add_row("Tenant", result.key.tenant_id)
    table.add_row("Name", result.key.name)
    table.add_row("Prefix", result.key.prefix)
    table.add_row("Expires at", result.key.expires_at.isoformat() if result.key.expires_at else "never")
    table.add_row("Scopes", ", ".join(result.key.scopes))
    table.add_row("Models", ", ".join(result.key.model_access) or "(none)")
    console.print(table)
    console.print(
        Panel(
            "EPHEMERAL / ONE-TIME KEY MATERIAL\n\n"
            f"{result.api_key}\n\n"
            "This plaintext key is not stored and will not be shown again. "
            "Store it in a secrets manager now.",
            title="Plaintext API key (shown once)",
            border_style="yellow",
        )
    )


@key_app.command("revoke")
@handle_errors
def key_revoke(
    key_id: str = typer.Argument(..., help="Key ID."),
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Revoke a key immediately."""
    with _open_service(config) as (loaded, service):
        key = service.revoke_key(system_principal(loaded), key_id)
    if json_output:
        _json(key)
    else:
        console.print(f"[green]Revoked {key.key_id} at {key.revoked_at}.[/green]")


@key_app.command("rotate")
@handle_errors
def key_rotate(
    key_id: str = typer.Argument(..., help="Key ID."),
    grace_seconds: int = typer.Option(
        0, "--grace-seconds", min=0, max=30 * 24 * 3600, help="Old-key grace period."
    ),
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON including the new key."),
) -> None:
    """Rotate a key, optionally keeping the old key during a grace period."""
    with _open_service(config) as (loaded, service):
        result = service.rotate_key(
            system_principal(loaded), key_id, grace_seconds=grace_seconds
        )
    if json_output:
        _json(
            {
                "old_key": result.old_key.model_dump(mode="json"),
                "new_key": result.new_key.model_dump(mode="json"),
                "api_key": result.api_key,
            }
        )
        return
    console.print(
        f"Old key {result.old_key.key_id} expires at "
        f"{result.old_key.expires_at.isoformat() if result.old_key.expires_at else 'unknown'}; "
        f"new key {result.new_key.key_id}."
    )
    console.print(
        Panel(
            "NEW EPHEMERAL / ONE-TIME KEY MATERIAL\n\n"
            f"{result.api_key}\n\n"
            "This plaintext key is not stored and will not be shown again.",
            title="New API key (shown once)",
            border_style="yellow",
        )
    )


@app.command()
@handle_errors
def authenticate(
    token_stdin: bool = typer.Option(
        False, "--token-stdin", help="Read the key from stdin to avoid shell history."
    ),
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Authenticate an API key and show tenant, key, permissions, and limits."""
    if token_stdin:
        token = sys.stdin.read().strip()
        if not token:
            raise AuthenticationError("No token was provided on stdin")
    else:
        token = typer.prompt("API key", hide_input=True)
    with _open_service(config) as (_loaded, service):
        context = service.authenticate(token, source_ip="cli", request_id="cli")
    payload = {
        "tenant": context.tenant.model_dump(mode="json"),
        "key": context.key.model_dump(mode="json"),
        "permissions": context.permissions,
        "model_access": context.model_access,
        "rate_limits": context.rate_limits.model_dump(mode="json"),
        "is_admin": context.principal.is_admin,
    }
    if json_output:
        _json(payload)
        return
    table = Table(title="Authenticated")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("Tenant", context.tenant.tenant_id)
    table.add_row("Key ID", context.key.key_id)
    table.add_row("Key prefix", context.key.prefix)
    table.add_row("Roles", ", ".join(context.tenant.roles))
    table.add_row("Permissions", ", ".join(context.permissions))
    table.add_row("Models", ", ".join(context.model_access))
    table.add_row("Rate limit rpm", str(context.rate_limits.rpm))
    table.add_row("Admin", str(context.principal.is_admin))
    table.add_row(
        "Expires at", context.key.expires_at.isoformat() if context.key.expires_at else "never"
    )
    console.print(table)


@policy_app.command("test")
@handle_errors
def policy_test(
    policy: Path = typer.Option(..., "--policy", help="Rego policy file."),
    data: Path = typer.Option(..., "--data", help="JSON input document."),
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Evaluate a policy with local opa, or fall back to the Python engine."""
    _load(config)
    try:
        payload = json.loads(data.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise InvalidRequest("Policy test data must be readable JSON", code="invalid_policy_data") from exc
    evaluator = OpaCliEvaluator()
    if evaluator.available():
        value = evaluator.evaluate_file(policy, data)
        source = "opa"
    else:
        typer.echo(
            "Warning: opa is not installed; evaluating the input with the built-in Python "
            "policy engine. This does not execute or validate the Rego file.",
            err=True,
        )
        if isinstance(payload, dict) and "input" in payload and "principal" not in payload:
            payload = payload["input"]
        if not isinstance(payload, dict):
            raise InvalidRequest("Policy input must be a JSON object", code="invalid_policy_data")
        try:
            value = evaluate_with_python_fallback(PythonPolicyEngine(), payload)
        except Exception as exc:
            raise InvalidRequest(
                "Policy input must contain principal, action, and resource",
                code="invalid_policy_data",
            ) from exc
        source = "python-fallback"
    if json_output:
        _json({"allowed": bool(value.get("allow")), "reason": value.get("reason"), "source": source})
    else:
        style = "green" if value.get("allow") else "red"
        console.print(
            f"Decision: [{style}]{'allow' if value.get('allow') else 'deny'}[/{style}] "
            f"reason={value.get('reason')} source={source}"
        )


@audit_app.command("query")
@handle_errors
def audit_query(
    tenant: str | None = typer.Option(None, "--tenant", help="Tenant ID scope."),
    since: str | None = typer.Option(None, "--since", help="ISO 8601 lower bound."),
    until: str | None = typer.Option(None, "--until", help="ISO 8601 upper bound."),
    action: str | None = typer.Option(None, "--action", help="Filter by action."),
    result: str | None = typer.Option(None, "--result", help="allow, deny, success, or failure."),
    limit: int = typer.Option(100, "--limit", min=1, max=1000),
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Query audit events. The local operator is an all-tenant admin."""
    if result is not None and result not in {"allow", "deny", "success", "failure"}:
        raise InvalidRequest("result must be allow, deny, success, or failure")
    since_dt = parse_datetime(since) if since else None
    until_dt = parse_datetime(until) if until else None
    with _open_service(config) as (loaded, service):
        events = service.query_audit(
            system_principal(loaded),
            tenant_id=tenant,
            action=action,
            result=result,
            since=since_dt,
            until=until_dt,
            limit=limit,
        )
    if json_output:
        _json([event.model_dump(mode="json") for event in events])
        return
    table = Table(title=f"Audit events ({len(events)})")
    table.add_column("Event")
    table.add_column("Timestamp")
    table.add_column("Action")
    table.add_column("Result")
    table.add_column("Tenant")
    table.add_column("Actor")
    for event in events:
        table.add_row(
            event.event_id,
            event.timestamp.isoformat(),
            event.action,
            event.result,
            event.resource_tenant_id or "-",
            event.actor_key_id or event.actor_type,
        )
    console.print(table)


@audit_app.command("export")
@handle_errors
def audit_export(
    output_format: str = typer.Option("csv", "--format", help="Export format: csv or json."),
    output: str | None = typer.Option(
        None, "--output", "-o", help="Output file; stdout when omitted or '-'."
    ),
    tenant: str | None = typer.Option(None, "--tenant", help="Tenant ID scope."),
    since: str | None = typer.Option(None, "--since", help="ISO 8601 lower bound."),
    token_stdin: bool = typer.Option(
        False,
        "--token-stdin",
        help="Authenticate a tenant-scoped key from stdin instead of the local admin principal.",
    ),
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
) -> None:
    """Export redacted audit events as CSV or a JSON envelope.

    The local operator is an all-tenant administrator. With --token-stdin, a
    tenant-scoped key may export only its own tenant. Every export reuses the
    normal audit query authorization path.
    """
    if output_format not in {"csv", "json"}:
        raise InvalidRequest("--format must be csv or json", code="invalid_export_format")
    since_dt = parse_datetime(since) if since else None
    if since_dt is not None and since_dt > utcnow():
        raise InvalidRequest(
            "--since must not be in the future", code="invalid_export_window"
        )
    with _open_service(config) as (loaded, service):
        if token_stdin:
            token = sys.stdin.read().strip()
            if not token:
                raise AuthenticationError("No token was provided on stdin")
            principal = service.authenticate(
                token, source_ip="cli", request_id="cli"
            ).principal
        else:
            principal = system_principal(loaded)
        count = export_audit(
            service,
            principal,
            output_format=output_format,
            output_path=output,
            tenant_id=tenant,
            since=since_dt,
        )
    if output and output != "-":
        typer.echo(f"Exported {count} audit event(s) to {output}")


@app.command("scan")
@handle_errors
def scan_command(
    path: Path = typer.Option(Path("."), "--path", help="Directory or file to scan."),
    output_format: str = typer.Option("text", "--format", help="text or json."),
    trivy: bool = typer.Option(False, "--trivy", help="Run Trivy if installed."),
    cosign: bool = typer.Option(False, "--cosign", help="Verify discovered images if cosign and a trust policy are configured."),
    live_url: list[str] | None = typer.Option(
        None, "--live-url", help="Explicit live target URL; may be repeated."
    ),
    exit_zero: bool = typer.Option(False, "--exit-zero", help="Do not return 1 for high/critical findings."),
    config: str | None = typer.Option(None, "--config", "-c", help="YAML configuration path."),
) -> None:
    """Scan Dockerfiles, Compose files, TLS configs, and optional external tools."""
    if output_format not in {"text", "json"}:
        raise InvalidRequest("--format must be text or json")
    loaded = _load(config)
    report = scan_target(
        path,
        loaded.spec.scan,
        run_trivy=trivy,
        run_cosign=cosign,
        live_urls=live_url,
    )
    if output_format == "json":
        _json(report.to_dict())
    else:
        table = Table(title=f"Scan {report.status}: {path}")
        table.add_column("Severity")
        table.add_column("Check")
        table.add_column("Location")
        table.add_column("Message")
        table.add_column("Evidence")
        for finding in report.findings:
            table.add_row(
                finding.severity.value,
                finding.check_id,
                f"{finding.path}:{finding.line or '-'}",
                finding.message,
                finding.evidence or "",
            )
        console.print(table)
        console.print(f"Summary: {report.summary()}")
        for tool in report.tools:
            console.print(f"Tool {tool.name}: {tool.status} ({tool.detail})")
    if report.blocking and not exit_zero:
        raise typer.Exit(code=1)


@app.command()
@handle_errors
def demo(
    output: str | None = typer.Option(
        None, "--output", help="Keep demo artifacts in this directory."
    ),
) -> None:
    """Run the complete offline demo."""
    run_demo(output)


if __name__ == "__main__":
    app()