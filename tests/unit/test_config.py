from __future__ import annotations

from pathlib import Path

import pytest

from inference_security.config import SecurityConfig, interpolate_environment, load_config
from inference_security.errors import ConfigurationError


def write_config(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_are_safe(tmp_path):
    config = SecurityConfig.default()
    assert config.apiVersion == "pai/v1"
    assert config.kind == "SecurityConfig"
    assert config.spec.database.auto_create is False
    assert config.spec.policy.engine == "python"
    assert config.spec.service.require_tls is False
    assert config.spec.audit.backend == "database"
    assert config.spec.auth.argon2_time_cost >= 2
    assert config.spec.bootstrap.admin_tenant_id == "tenant_system"


def test_load_yaml_and_interpolate(tmp_path):
    path = write_config(
        tmp_path,
        """
apiVersion: pai/v1
kind: SecurityConfig
metadata:
  name: test
spec:
  service:
    port: 9000
  audit:
    retention_days: ${RETENTION:-14}
  database:
    url: sqlite:///file.db
""",
    )
    config = load_config(
        path,
        environ={
            "RETENTION": "7",
            "SECURITY_DATABASE_URL": "sqlite:///from-env.db",
        },
    )
    assert config.spec.service.port == 9000
    assert config.spec.audit.retention_days == 7
    assert config.spec.database.url == "sqlite:///from-env.db"


def test_environment_precedence_over_file(tmp_path):
    path = write_config(
        tmp_path,
        """
apiVersion: pai/v1
kind: SecurityConfig
metadata:
  name: test
spec:
  policy:
    engine: python
  vault:
    enabled: false
""",
    )
    config = load_config(
        path,
        environ={
            "SECURITY_POLICY_ENGINE": "opa",
            "SECURITY_OPA_URL": "http://opa:8181",
        },
    )
    assert config.spec.policy.engine == "opa"
    assert config.spec.policy.opa_url == "http://opa:8181"


def test_missing_interpolation_variable_fails_closed(tmp_path):
    path = write_config(
        tmp_path,
        """
apiVersion: pai/v1
kind: SecurityConfig
metadata:
  name: test
spec:
  database:
    url: ${MISSING_DB_URL}
""",
    )
    with pytest.raises(ConfigurationError) as exc:
        load_config(path, environ={})
    assert "MISSING_DB_URL" in exc.value.message


def test_unknown_keys_rejected(tmp_path):
    path = write_config(
        tmp_path,
        """
apiVersion: pai/v1
kind: SecurityConfig
metadata:
  name: test
spec:
  unknown:
    value: true
""",
    )
    with pytest.raises(ConfigurationError) as exc:
        load_config(path, environ={})
    assert "unknown" in exc.value.message
    assert exc.value.code == "invalid_configuration"


def test_invalid_kind_and_api_version(tmp_path):
    path = write_config(
        tmp_path,
        """
apiVersion: pai/v2
kind: Other
metadata:
  name: test
spec: {}
""",
    )
    with pytest.raises(ConfigurationError):
        load_config(path, environ={})


def test_missing_file(tmp_path):
    with pytest.raises(ConfigurationError) as exc:
        load_config(tmp_path / "nope.yaml", environ={})
    assert exc.value.code == "config_not_found"


def test_invalid_yaml(tmp_path):
    path = write_config(tmp_path, "apiVersion: [unclosed")
    with pytest.raises(ConfigurationError) as exc:
        load_config(path, environ={})
    assert exc.value.code == "invalid_yaml"


def test_jsonl_audit_requires_path(tmp_path):
    path = write_config(
        tmp_path,
        """
apiVersion: pai/v1
kind: SecurityConfig
metadata:
  name: test
spec:
  audit:
    backend: jsonl
""",
    )
    with pytest.raises(ConfigurationError):
        load_config(path, environ={})


def test_redacted_dump_hides_database_password():
    config = SecurityConfig.default()
    config.spec.database.url = "postgresql+psycopg://security:topsecret@db:5432/security"
    redacted = config.redacted_dump()
    assert "topsecret" not in str(redacted)
    assert "***" in redacted["spec"]["database"]["url"]


def test_weak_argon2_memory_rejected():
    with pytest.raises(ValueError):
        from inference_security.config import AuthSettings

        AuthSettings(argon2_memory_cost_kib=8, argon2_parallelism=2)


def test_invalid_audit_retention_rejected():
    from pydantic import ValidationError

    from inference_security.config import AuditSettings

    with pytest.raises(ValidationError):
        AuditSettings(retention_days=-1)


def test_vault_token_requires_env_name_not_value():
    from pydantic import ValidationError

    from inference_security.config import VaultSettings

    with pytest.raises(ValidationError):
        VaultSettings(enabled=True, token_env="hvs.real-token")


def test_config_file_from_environment(tmp_path, monkeypatch):
    path = write_config(
        tmp_path,
        """
apiVersion: pai/v1
kind: SecurityConfig
metadata:
  name: env-path
spec: {}
""",
    )
    config = load_config(None, environ={"SECURITY_CONFIG_FILE": str(path)})
    assert config.metadata.name == "env-path"


def test_interpolate_literal_and_defaults():
    assert interpolate_environment("x=${A:-fallback}", environ={}) == "x=fallback"
    assert interpolate_environment("x=${A}", environ={"A": "value"}) == "x=value"


def test_service_bad_tls_engine_rejected(tmp_path):
    path = write_config(
        tmp_path,
        """
apiVersion: pai/v1
kind: SecurityConfig
metadata:
  name: test
spec:
  policy:
    engine: external
""",
    )
    with pytest.raises(ConfigurationError):
        load_config(path, environ={})


def test_apply_runtime_overrides():
    from inference_security.config import apply_runtime_overrides

    config = SecurityConfig.default()
    updated = apply_runtime_overrides(config, host="0.0.0.0", port=9999)
    assert updated.spec.service.host == "0.0.0.0"
    assert updated.spec.service.port == 9999
    assert config.spec.service.port == 8443