from __future__ import annotations

import json
from pathlib import Path

import yaml
from typer.testing import CliRunner

from inference_security.cli import app
from inference_security.config import SecurityConfig

runner = CliRunner()


def write_cli_config(tmp_path: Path, *, name: str = "cli") -> Path:
    config = SecurityConfig.default()
    config.spec.database.url = f"sqlite:///{tmp_path / (name + '.db')}"
    config.spec.database.auto_create = False
    config.spec.auth.argon2_time_cost = 1
    config.spec.auth.argon2_memory_cost_kib = 1024
    config.spec.auth.argon2_parallelism = 1
    config.spec.auth.last_used_update_seconds = 0
    config.spec.rate_limit.enabled = False
    config.spec.logging.level = "warning"
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config.model_dump(mode="json")), encoding="utf-8")
    return path


def invoke(*args, input_text=None):
    return runner.invoke(app, list(args), input=input_text)


def migrate(config_path: Path):
    result = invoke("migrate", "--config", str(config_path), "--json")
    assert result.exit_code == 0, result.output
    return json.loads(result.output)


def test_cli_version():
    result = invoke("version")
    assert result.exit_code == 0
    assert "inference-security 0.1.0" in result.output
    result = invoke("version", "--json")
    assert json.loads(result.output)["version"] == "0.1.0"


def test_cli_validate_yaml_and_json(tmp_path):
    path = write_cli_config(tmp_path)
    result = invoke("validate", "--config", str(path))
    assert result.exit_code == 0
    assert "Configuration is valid" in result.output
    result = invoke("validate", "--config", str(path), "--json")
    payload = json.loads(result.output)
    assert payload["apiVersion"] == "pai/v1"
    assert payload["spec"]["database"]["url"].startswith("sqlite:///")
    assert "password" not in json.dumps(payload).lower()


def test_cli_validate_unknown_config_key(tmp_path):
    path = write_cli_config(tmp_path)
    text = path.read_text() + "\nspec_unknown: true\n"
    bad = tmp_path / "bad.yaml"
    bad.write_text(text, encoding="utf-8")
    result = invoke("validate", "--config", str(bad))
    assert result.exit_code == 1
    assert "Error:" in result.output


def test_cli_validate_missing_file(tmp_path):
    result = invoke("validate", "--config", str(tmp_path / "missing.yaml"))
    assert result.exit_code == 1
    assert "not found" in result.output


def test_cli_migrate_bootstraps_exactly_once(tmp_path):
    path = write_cli_config(tmp_path)
    first = migrate(path)
    assert first["migrated"] is True
    assert first["key_created"] is True
    assert first["admin_api_key"]
    second = invoke("migrate", "--config", str(path), "--json")
    assert second.exit_code == 0
    payload = json.loads(second.output)
    assert payload["key_created"] is False
    assert "admin_api_key" not in payload
    assert (tmp_path / "cli.db").exists()


def test_cli_migrate_no_bootstrap(tmp_path):
    path = write_cli_config(tmp_path, name="nobootstrap")
    result = invoke("migrate", "--config", str(path), "--no-bootstrap", "--json")
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["bootstrap"] is False
    assert "admin_api_key" not in payload


def test_cli_tenant_create_and_list(tmp_path):
    path = write_cli_config(tmp_path)
    migrate(path)
    created = invoke(
        "tenant",
        "create",
        "--config",
        str(path),
        "--id",
        "acme",
        "--name",
        "Acme",
        "--roles",
        "tenant_admin",
        "--models",
        "chat,embeddings",
        "--json",
    )
    assert created.exit_code == 0, created.output
    tenant = json.loads(created.output)
    assert tenant["tenant_id"] == "tenant_acme"
    listed = invoke("tenant", "list", "--config", str(path), "--json")
    assert listed.exit_code == 0
    ids = {tenant["tenant_id"] for tenant in json.loads(listed.output)}
    assert {"tenant_acme", "tenant_system"} <= ids
    bad = invoke(
        "tenant",
        "create",
        "--config",
        str(path),
        "--id",
        "../evil",
        "--name",
        "Bad",
    )
    assert bad.exit_code == 1
    assert "Error:" in bad.output


def test_cli_key_lifecycle_authenticate_and_audit(tmp_path):
    path = write_cli_config(tmp_path)
    migrate(path)
    invoke(
        "tenant", "create", "--config", str(path), "--id", "acme", "--name", "Acme",
        "--roles", "tenant_admin", "--models", "chat",
    )
    created = invoke(
        "key",
        "create",
        "--config",
        str(path),
        "--tenant",
        "acme",
        "--name",
        "app",
        "--models",
        "chat",
        "--scopes",
        "tenant:read,model:invoke",
        "--json",
    )
    assert created.exit_code == 0, created.output
    body = json.loads(created.output)
    api_key = body["api_key"]
    key_id = body["key"]["key_id"]
    assert body["key"]["prefix"] == api_key[:8]

    authenticated = invoke(
        "authenticate", "--config", str(path), "--token-stdin", "--json", input_text=api_key
    )
    assert authenticated.exit_code == 0, authenticated.output
    auth_body = json.loads(authenticated.output)
    assert auth_body["tenant"]["tenant_id"] == "tenant_acme"
    assert "api_key" not in auth_body
    assert "key_hash" not in json.dumps(auth_body)

    wrong = invoke(
        "authenticate", "--config", str(path), "--token-stdin", input_text="wrong-key"
    )
    assert wrong.exit_code == 1
    assert "Error:" in wrong.output
    assert "wrong-key" not in wrong.output

    rotated = invoke(
        "key", "rotate", "--config", str(path), key_id, "--grace-seconds", "0", "--json"
    )
    assert rotated.exit_code == 0
    rotation_body = json.loads(rotated.output)
    assert rotation_body["old_key"]["rotated_at"] is not None
    assert rotation_body["api_key"] != api_key

    revoked = invoke("key", "revoke", "--config", str(path), key_id, "--json")
    assert revoked.exit_code == 0
    assert json.loads(revoked.output)["revoked_at"] is not None

    audit = invoke(
        "audit", "query", "--config", str(path), "--tenant", "acme", "--json"
    )
    assert audit.exit_code == 0
    events = json.loads(audit.output)
    assert any(event["action"] == "key:rotate" for event in events)
    dumped = json.dumps(events)
    assert api_key not in dumped
    assert rotation_body["api_key"] not in dumped
    assert "$argon2" not in dumped


def test_cli_key_create_requires_models_with_actionable_error(tmp_path):
    path = write_cli_config(tmp_path)
    result = invoke(
        "key",
        "create",
        "--config",
        str(path),
        "--tenant",
        "acme",
        "--name",
        "app",
        "--models",
        "",
    )
    assert result.exit_code == 1
    assert "At least one model must be specified with --models" in result.output
    assert "--models chat,embeddings" in result.output
    assert "reserved for the system administrator" in result.output

    help_result = invoke("key", "create", "--help")
    assert help_result.exit_code == 0
    normalized = " ".join(help_result.output.split())
    assert "at least one is required" in normalized


def test_cli_audit_export_csv_json_scoping_and_errors(tmp_path):
    from inference_security.export import CSV_COLUMNS

    path = write_cli_config(tmp_path)
    migrate(path)
    for tenant_id, name in (("acme", "Acme"), ("globex", "Globex")):
        created = invoke(
            "tenant",
            "create",
            "--config",
            str(path),
            "--id",
            tenant_id,
            "--name",
            name,
            "--roles",
            "tenant_admin",
            "--models",
            "chat",
        )
        assert created.exit_code == 0, created.output

    exported_key = invoke(
        "key",
        "create",
        "--config",
        str(path),
        "--tenant",
        "acme",
        "--name",
        "audit-exporter",
        "--models",
        "chat",
        "--scopes",
        "tenant:read,audit:read",
        "--json",
    )
    assert exported_key.exit_code == 0, exported_key.output
    api_key = json.loads(exported_key.output)["api_key"]
    other_key = invoke(
        "key",
        "create",
        "--config",
        str(path),
        "--tenant",
        "globex",
        "--name",
        "other",
        "--models",
        "chat",
        "--json",
    )
    assert other_key.exit_code == 0, other_key.output

    csv_result = invoke(
        "audit", "export", "--config", str(path), "--format", "csv", "--tenant", "acme"
    )
    assert csv_result.exit_code == 0, csv_result.output
    lines = csv_result.output.strip().splitlines()
    assert lines[0] == ",".join(CSV_COLUMNS)
    assert len(lines) > 1
    assert api_key not in csv_result.output
    assert "$argon2" not in csv_result.output

    json_result = invoke(
        "audit", "export", "--config", str(path), "--format", "json", "--tenant", "acme"
    )
    assert json_result.exit_code == 0, json_result.output
    payload = json.loads(json_result.output)
    assert payload["tenant_scope"] == "tenant_acme"
    assert payload["count"] == len(payload["events"]) > 0
    assert api_key not in json_result.output

    target = tmp_path / "audit-export.csv"
    file_result = invoke(
        "audit",
        "export",
        "--config",
        str(path),
        "--format",
        "csv",
        "--tenant",
        "acme",
        "--output",
        str(target),
    )
    assert file_result.exit_code == 0, file_result.output
    assert "Exported" in file_result.output
    assert target.read_text(encoding="utf-8").startswith(",".join(CSV_COLUMNS))
    assert target.stat().st_mode & 0o777 == 0o600

    empty = invoke(
        "audit",
        "export",
        "--config",
        str(path),
        "--format",
        "json",
        "--tenant",
        "tenant_empty",
    )
    assert empty.exit_code == 0, empty.output
    empty_payload = json.loads(empty.output)
    assert empty_payload["count"] == 0
    assert empty_payload["events"] == []

    invalid_format = invoke(
        "audit", "export", "--config", str(path), "--format", "xml"
    )
    assert invalid_format.exit_code == 1
    assert "format" in invalid_format.output

    invalid_date = invoke(
        "audit", "export", "--config", str(path), "--since", "not-a-date"
    )
    assert invalid_date.exit_code == 1

    future = invoke(
        "audit", "export", "--config", str(path), "--since", "2999-01-01"
    )
    assert future.exit_code == 1
    assert "future" in future.output

    scoped = invoke(
        "audit",
        "export",
        "--config",
        str(path),
        "--format",
        "json",
        "--token-stdin",
        input_text=api_key,
    )
    assert scoped.exit_code == 0, scoped.output
    scoped_payload = json.loads(scoped.output)
    assert scoped_payload["tenant_scope"] == "tenant_acme"
    assert all(
        event["resource_tenant_id"] == "tenant_acme"
        for event in scoped_payload["events"]
    )

    cross_tenant = invoke(
        "audit",
        "export",
        "--config",
        str(path),
        "--format",
        "json",
        "--tenant",
        "tenant_globex",
        "--token-stdin",
        input_text=api_key,
    )
    assert cross_tenant.exit_code == 1
    assert "Error:" in cross_tenant.output


def test_cli_authenticate_requires_token(tmp_path):
    path = write_cli_config(tmp_path)
    migrate(path)
    result = invoke(
        "authenticate", "--config", str(path), "--token-stdin", input_text=""
    )
    assert result.exit_code == 1
    assert "No token" in result.output


def test_cli_policy_test_python_fallback(tmp_path):
    path = write_cli_config(tmp_path)
    policy = tmp_path / "policy.rego"
    policy.write_text("package pai.authz\n\ndecision := {\"allow\": true}\n", encoding="utf-8")
    data = tmp_path / "input.json"
    data.write_text(
        json.dumps(
            {
                "principal": {
                    "tenant_id": "tenant_acme",
                    "key_id": "key_" + "a" * 32,
                    "roles": ["tenant_admin"],
                    "scopes": ["tenant:read", "model:invoke"],
                    "model_access": ["chat"],
                },
                "action": "model:invoke",
                "resource": {
                    "type": "model",
                    "tenant_id": "tenant_acme",
                    "model": "chat",
                },
            }
        ),
        encoding="utf-8",
    )
    result = invoke(
        "policy", "test", "--config", str(path), "--policy", str(policy), "--data", str(data), "--json"
    )
    assert result.exit_code == 0, result.output
    decision = json.loads(result.output[result.output.index("{") :])
    assert decision["allowed"] is True
    assert decision["source"] in {"opa", "python-fallback"}


def test_cli_policy_test_invalid_data(tmp_path):
    path = write_cli_config(tmp_path)
    policy = tmp_path / "policy.rego"
    policy.write_text("package pai.authz\n", encoding="utf-8")
    data = tmp_path / "input.json"
    data.write_text("{}", encoding="utf-8")
    result = invoke(
        "policy", "test", "--config", str(path), "--policy", str(policy), "--data", str(data)
    )
    assert result.exit_code == 1


def test_cli_scan_json_and_exit_codes(tmp_path):
    path = write_cli_config(tmp_path)
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    (fixture / "Dockerfile").write_text(
        "FROM alpine\nENV API_TOKEN=super-secret-cli-value\nUSER root\n"
    )
    result = invoke(
        "scan", "--config", str(path), "--path", str(fixture), "--format", "json", "--exit-zero"
    )
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["status"] == "error"
    assert report["summary"]["high"] >= 1
    text = json.dumps(report)
    assert "super-secret-cli-value" not in text
    failing = invoke(
        "scan", "--config", str(path), "--path", str(fixture), "--format", "json"
    )
    assert failing.exit_code == 1


def test_cli_scan_clean_exit_zero(tmp_path):
    path = write_cli_config(tmp_path)
    fixture = tmp_path / "clean"
    fixture.mkdir()
    (fixture / "Dockerfile").write_text("FROM alpine:3.20\nUSER 10001\n")
    result = invoke(
        "scan", "--config", str(path), "--path", str(fixture), "--format", "text"
    )
    assert result.exit_code == 0
    assert "Scan ok" in result.output


def test_cli_demo_offline_and_output_artifacts(tmp_path):
    output = tmp_path / "demo"
    result = invoke("demo", "--output", str(output))
    assert result.exit_code == 0, result.output
    assert "EPHEMERAL DEMO CREDENTIALS" in result.output
    assert "Plaintext keys (shown once, complete):" in result.output
    assert "allow" in result.output
    assert "deny" in result.output
    assert "Authentication rejected after revocation" in result.output
    assert "Audit redaction check: plaintext keys leaked=0" in result.output
    summary = json.loads((output / "demo-summary.json").read_text())
    assert summary["status"] == "ok"
    assert summary["audit_plaintext_leaks"] == 0
    assert summary["scan_status"] == "error"
    assert (output / "fixtures" / "Dockerfile").exists()
    assert (output / "demo.db").exists()
    summary_text = json.dumps(summary)
    assert "api_key" not in summary_text
    assert "$argon2" not in summary_text


def test_cli_help_lists_required_commands():
    result = invoke("--help")
    assert result.exit_code == 0
    for command in ("serve", "migrate", "validate", "tenant", "key", "authenticate", "policy", "audit", "scan", "demo", "version"):
        assert command in result.output