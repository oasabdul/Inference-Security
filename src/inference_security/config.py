"""YAML configuration with strict validation and environment interpolation.

Configuration is a human-authored YAML document following the collection
conventions. Secrets are never stored in it: only environment variable *names*
and secret-manager references are permitted.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .errors import ConfigurationError
from .utils import redact_url

ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
DEFAULT_CONFIG_PATH = Path("config.yaml")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Metadata(StrictModel):
    name: str = Field(min_length=1, max_length=128)


class ServiceSettings(StrictModel):
    name: str = Field(default="inference-security", min_length=1, max_length=64)
    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8443, ge=1, le=65535)
    max_body_bytes: int = Field(default=1_048_576, ge=1024, le=64 * 1024 * 1024)
    security_headers: bool = True
    hsts_enabled: bool = False
    require_tls: bool = False
    trust_forwarded_for: bool = False


class DatabaseSettings(StrictModel):
    url: str = Field(default="sqlite:///./inference-security.db", min_length=1)
    echo: bool = False
    auto_create: bool = False
    pool_pre_ping: bool = True

    @field_validator("url")
    @classmethod
    def _supported_driver(cls, value: str) -> str:
        if not value.startswith(("sqlite", "postgresql+psycopg://", "postgresql://")):
            raise ValueError("database.url must use sqlite or psycopg PostgreSQL")
        return value


class AuthSettings(StrictModel):
    key_prefix_length: int = Field(default=8, ge=4, le=16)
    argon2_time_cost: int = Field(default=3, ge=1, le=20)
    argon2_memory_cost_kib: int = Field(default=65_536, ge=8, le=1_048_576)
    argon2_parallelism: int = Field(default=2, ge=1, le=16)
    argon2_hash_len: int = Field(default=32, ge=16, le=128)
    argon2_salt_len: int = Field(default=16, ge=8, le=64)
    last_used_update_seconds: int = Field(default=60, ge=0, le=86_400)
    max_key_lifetime_days: int = Field(default=365, ge=1, le=3650)
    default_key_lifetime_days: int | None = Field(default=90, ge=1, le=3650)

    @model_validator(mode="after")
    def _argon2_memory(self) -> AuthSettings:
        if self.argon2_memory_cost_kib < 8 * self.argon2_parallelism:
            raise ValueError("argon2_memory_cost_kib must be at least 8 * parallelism")
        if (
            self.default_key_lifetime_days is not None
            and self.default_key_lifetime_days > self.max_key_lifetime_days
        ):
            raise ValueError("default_key_lifetime_days exceeds max_key_lifetime_days")
        return self


class PolicySettings(StrictModel):
    engine: Literal["python", "opa"] = "python"
    opa_url: str = Field(default="http://127.0.0.1:8181")
    opa_decision_path: str = Field(default="pai/authz/decision", min_length=1)
    opa_timeout_seconds: float = Field(default=5.0, gt=0, le=60)

    @field_validator("opa_decision_path")
    @classmethod
    def _path_shape(cls, value: str) -> str:
        cleaned = value.strip("/")
        if not cleaned or "//" in cleaned or " " in cleaned:
            raise ValueError("opa_decision_path must be a non-empty slash-separated path")
        return cleaned

    @field_validator("opa_url")
    @classmethod
    def _http_url(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")):
            raise ValueError("opa_url must be an http(s) URL")
        return value.rstrip("/")


class VaultSettings(StrictModel):
    """Optional Vault KV v2 client.

    ``token_env`` names the environment variable holding the token; the token
    itself must never be written into configuration.
    """

    enabled: bool = False
    addr: str | None = None
    token_env: str = Field(default="VAULT_TOKEN", pattern=r"^[A-Z][A-Z0-9_]*$")
    mount: str = Field(default="secret", pattern=r"^[A-Za-z0-9_-]+$")
    timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    verify_tls: bool = True

    @model_validator(mode="after")
    def _enabled_has_addr(self) -> VaultSettings:
        if self.enabled and not self.addr:
            raise ValueError("vault.addr is required when vault.enabled is true")
        if self.addr and not self.addr.startswith(("http://", "https://")):
            raise ValueError("vault.addr must be an http(s) URL")
        return self


class AuditSettings(StrictModel):
    backend: Literal["database", "jsonl"] = "database"
    jsonl_path: str | None = None
    retention_days: int = Field(default=90, ge=0, le=3650)
    max_metadata_bytes: int = Field(default=8192, ge=512, le=1_048_576)

    @model_validator(mode="after")
    def _jsonl_path(self) -> AuditSettings:
        if self.backend == "jsonl" and not self.jsonl_path:
            raise ValueError("audit.jsonl_path is required when audit.backend is jsonl")
        return self


class RateLimitSettings(StrictModel):
    enabled: bool = True
    default_rpm: int = Field(default=120, ge=1, le=1_000_000)
    unauthenticated_rpm: int = Field(default=60, ge=1, le=1_000_000)
    max_tracked_principals: int = Field(default=10_000, ge=100, le=1_000_000)


class SecuritySettings(StrictModel):
    admin_allowed_cidrs: list[str] = Field(default_factory=list)
    protect_system_tenant: bool = True

    @field_validator("admin_allowed_cidrs")
    @classmethod
    def _cidrs(cls, values: list[str]) -> list[str]:
        import ipaddress

        result: list[str] = []
        for item in values:
            try:
                result.append(str(ipaddress.ip_network(item, strict=False)))
            except ValueError as exc:
                raise ValueError(f"invalid CIDR: {item}") from exc
        return result


class BootstrapSettings(StrictModel):
    admin_tenant_id: str = "tenant_system"
    admin_key_name: str = "bootstrap-admin"
    create_admin_key: bool = True


class ScanSettings(StrictModel):
    trivy_binary: str = "trivy"
    cosign_binary: str = "cosign"
    cosign_public_key: str | None = None
    cosign_certificate_identity: str | None = None
    cosign_certificate_oidc_issuer: str | None = None
    timeout_seconds: float = Field(default=120.0, gt=0, le=3600)
    allow_public_targets: bool = False
    max_files: int = Field(default=500, ge=1, le=10_000)
    max_file_bytes: int = Field(default=1_048_576, ge=1024, le=64 * 1024 * 1024)


class LoggingSettings(StrictModel):
    level: Literal["debug", "info", "warning", "error"] = "info"
    format: Literal["json", "text"] = "json"


class Spec(StrictModel):
    service: ServiceSettings = Field(default_factory=ServiceSettings)
    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    audit: AuditSettings = Field(default_factory=AuditSettings)
    policy: PolicySettings = Field(default_factory=PolicySettings)
    vault: VaultSettings = Field(default_factory=VaultSettings)
    rate_limit: RateLimitSettings = Field(default_factory=RateLimitSettings)
    bootstrap: BootstrapSettings = Field(default_factory=BootstrapSettings)
    scan: ScanSettings = Field(default_factory=ScanSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)


class SecurityConfig(StrictModel):
    apiVersion: Literal["pai/v1"]
    kind: Literal["SecurityConfig"]
    metadata: Metadata
    spec: Spec

    @classmethod
    def default(cls) -> SecurityConfig:
        return cls(
            apiVersion="pai/v1",
            kind="SecurityConfig",
            metadata=Metadata(name="default"),
            spec=Spec(),
        )

    def redacted_dump(self) -> dict[str, Any]:
        data = self.model_dump(mode="json")
        data["spec"]["database"]["url"] = redact_url(data["spec"]["database"]["url"])
        data["spec"]["policy"]["opa_url"] = redact_url(data["spec"]["policy"]["opa_url"])
        if data["spec"]["vault"].get("addr"):
            data["spec"]["vault"]["addr"] = redact_url(data["spec"]["vault"]["addr"])
        return data


def interpolate_environment(text: str, environ: Mapping[str, str] | None = None) -> str:
    """Expand ``${VAR}`` and ``${VAR:-default}`` in configuration text.

    A missing variable without a default is an error rather than an empty
    string, so a misconfigured secret reference cannot silently become usable.
    """
    env = os.environ if environ is None else environ

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        default = match.group(2)
        if name in env:
            return env[name]
        if default is not None:
            return default
        raise ConfigurationError(
            f"Required environment variable is not set: {name}",
            code="missing_environment_variable",
        )

    return ENV_PATTERN.sub(replace, text)


def _env_bool(env: Mapping[str, str], name: str) -> bool | None:
    value = env.get(name)
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ConfigurationError(
        f"Environment variable {name} must be a boolean", code="invalid_environment"
    )


def _apply_env(data: dict[str, Any], env: Mapping[str, str]) -> dict[str, Any]:
    spec = data.setdefault("spec", {})
    if not isinstance(spec, dict):
        # Leave structural errors to Pydantic so the message is consistent.
        return data

    def put(section: str, key: str, value: Any) -> None:
        if value is None:
            return
        spec.setdefault(section, {})[key] = value

    put("database", "url", env.get("SECURITY_DATABASE_URL") or env.get("DATABASE_URL"))
    put("service", "host", env.get("SECURITY_HOST"))
    port = env.get("SECURITY_PORT")
    if port:
        try:
            put("service", "port", int(port))
        except ValueError as exc:
            raise ConfigurationError(
                "SECURITY_PORT must be an integer", code="invalid_environment"
            ) from exc
    put("policy", "engine", env.get("SECURITY_POLICY_ENGINE"))
    put("policy", "opa_url", env.get("SECURITY_OPA_URL") or env.get("OPA_URL"))
    put("vault", "addr", env.get("SECURITY_VAULT_ADDR") or env.get("VAULT_ADDR"))
    if env.get("SECURITY_VAULT_ADDR") or env.get("VAULT_ADDR"):
        put("vault", "enabled", True)
    put("audit", "backend", env.get("SECURITY_AUDIT_BACKEND"))
    put("audit", "jsonl_path", env.get("SECURITY_AUDIT_JSONL_PATH"))
    put("service", "require_tls", _env_bool(env, "SECURITY_REQUIRE_TLS"))
    put("service", "trust_forwarded_for", _env_bool(env, "SECURITY_TRUST_FORWARDED_FOR"))
    cidrs = env.get("SECURITY_ADMIN_ALLOWED_CIDRS")
    if cidrs is not None:
        spec.setdefault("security", {})["admin_allowed_cidrs"] = [
            item.strip() for item in cidrs.split(",") if item.strip()
        ]
    put("logging", "level", env.get("SECURITY_LOG_LEVEL") or env.get("PAI_LOG_LEVEL"))
    put("logging", "format", env.get("PAI_LOG_FORMAT"))
    put("scan", "trivy_binary", env.get("TRIVY_BIN"))
    put("scan", "cosign_binary", env.get("COSIGN_BIN"))
    put("scan", "cosign_public_key", env.get("COSIGN_PUBLIC_KEY"))
    put(
        "scan",
        "cosign_certificate_identity",
        env.get("COSIGN_CERTIFICATE_IDENTITY"),
    )
    put(
        "scan",
        "cosign_certificate_oidc_issuer",
        env.get("COSIGN_CERTIFICATE_OIDC_ISSUER"),
    )
    allow_public = _env_bool(env, "SECURITY_SCAN_ALLOW_PUBLIC_TARGETS")
    put("scan", "allow_public_targets", allow_public)
    return data


def resolve_config_path(
    explicit: str | Path | None = None, environ: Mapping[str, str] | None = None
) -> Path | None:
    env = os.environ if environ is None else environ
    if explicit is not None:
        return Path(explicit).expanduser()
    for name in ("SECURITY_CONFIG_FILE", "PAI_CONFIG_FILE"):
        value = env.get(name)
        if value:
            return Path(value).expanduser()
    return None


def load_config(
    path: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    apply_env: bool = True,
) -> SecurityConfig:
    """Load and validate configuration.

    Precedence is environment variable > configuration file > built-in default.
    Unknown keys are rejected by strict Pydantic models.
    """
    env = os.environ if environ is None else environ
    resolved = resolve_config_path(path, env)
    if resolved is None:
        data: dict[str, Any] = SecurityConfig.default().model_dump(mode="json")
    else:
        if not resolved.exists():
            raise ConfigurationError(
                f"Configuration file not found: {resolved}", code="config_not_found"
            )
        try:
            raw = resolved.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigurationError(
                f"Unable to read configuration file: {resolved}", code="config_unreadable"
            ) from exc
        expanded = interpolate_environment(raw, env)
        try:
            loaded = yaml.safe_load(expanded)
        except yaml.YAMLError as exc:
            raise ConfigurationError(
                "Configuration file is not valid YAML", code="invalid_yaml"
            ) from exc
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, dict):
            raise ConfigurationError("Configuration root must be a mapping", code="invalid_yaml")
        data = loaded

    if apply_env:
        data = _apply_env(data, env)
    try:
        return SecurityConfig.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in error['loc'])}: {error['msg']}"
            for error in exc.errors()
        )
        raise ConfigurationError(
            f"Invalid configuration: {problems}", code="invalid_configuration"
        ) from exc


def apply_runtime_overrides(
    config: SecurityConfig,
    *,
    host: str | None = None,
    port: int | None = None,
    log_level: str | None = None,
) -> SecurityConfig:
    """Apply CLI-level overrides after file and environment resolution."""
    updated = config.model_copy(deep=True)
    if host:
        updated.spec.service.host = host
    if port is not None:
        updated.spec.service.port = port
    if log_level:
        updated.spec.logging.level = log_level  # type: ignore[assignment]
    return updated