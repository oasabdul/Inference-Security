"""Deterministic static checks for Dockerfiles, Compose files, and TLS configs.

These are heuristic configuration checks, not proof that a deployment is
secure. Evidence is redacted so a scan report never persists a secret value.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

from .models import Finding, Severity

SECRET_NAME_RE = re.compile(
    r"(?i)(PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|APIKEY|PRIVATE[_-]?KEY|"
    r"CREDENTIAL|ACCESS[_-]?KEY|AUTH[_-]?KEY)"
)
PLACEHOLDER_VALUES = {
    "",
    "changeme",
    "change-me",
    "change_me",
    "example",
    "placeholder",
    "redacted",
    "replace-me",
    "replace_me",
    "dummy",
    "none",
    "null",
    "true",
    "false",
}
AUTH_MARKER_RE = re.compile(r"(?i)(?:^|_)(AUTH|AUTHN|AUTHZ|JWT|OIDC|SECURITY_AUTH)(?:_|$)")
AUTH_DISABLED_KEYS = {
    "AUTH_ENABLED",
    "AUTHENTICATION_ENABLED",
    "SECURITY_AUTH_ENABLED",
    "SECURITY_AUTHENTICATION_ENABLED",
}
ADMIN_PORT_SERVICE_RE = re.compile(
    r"(?i)(?:^|[-_])(admin|security|prometheus|grafana|postgres|postgresql|redis|opa|vault)(?:[-_]|$)"
)
SECURITY_SERVICE_RE = re.compile(r"(?i)(?:^|[-_])(admin|security|gateway)(?:[-_]|$)")
WEAK_TLS_PATTERNS = (
    re.compile(r"(?i)\bTLSv1\.0\b"),
    re.compile(r"(?i)\bTLSv1\.1\b"),
    re.compile(r"(?i)\bSSLv3\b"),
    re.compile(r"(?i)\bTLSv1\b(?!\.\d)"),
)
DANGEROUS_CAPS = {"SYS_ADMIN", "ALL"}
DOCKERFILE_NAME_RE = re.compile(r"(?i)^Dockerfile(?:\..*)?$|.*\.dockerfile$")
COMPOSE_NAME_RE = re.compile(r"(?i)(?:docker-)?compose.*\.ya?ml$")
TLS_SCAN_SUFFIXES = {".conf", ".yaml", ".yml", ".json", ".toml", ".ini", ".cnf"}


def _mutable_image_reference(image: str) -> bool:
    """True for no tag, :latest, or a missing digest; variables are unknown."""
    if "${" in image or "@sha256:" in image:
        return False
    name = image.split("@", 1)[0]
    last_slash = name.rfind("/")
    last_colon = name.rfind(":")
    tag = name[last_colon + 1 :] if last_colon > last_slash else None
    return tag is None or tag == "latest"


def _is_placeholder(value: Any) -> bool:
    if value is None:
        return True
    text = str(value).strip()
    if not text:
        return True
    lowered = text.lower()
    if lowered in PLACEHOLDER_VALUES:
        return True
    if text.startswith("$") or text.startswith("<") or text.startswith("{{"):
        return True
    if "***" in text or "redacted" in lowered:
        return True
    if lowered.startswith(("your_", "your-", "replace-", "replace_")):
        return True
    return bool(re.fullmatch(r"x+", lowered))


def _secret_env_finding(
    *, path: str, line: int | None, name: str, value: Any, severity: Severity
) -> Finding | None:
    upper = name.upper()
    if upper.endswith(("_FILE", "_PATH")):
        return None
    if not SECRET_NAME_RE.search(upper):
        return None
    if _is_placeholder(value):
        return None
    return Finding(
        check_id="secrets.literal_environment_value",
        severity=severity,
        message=f"Literal secret-like environment variable {name} is set in configuration",
        path=path,
        line=line,
        evidence=f"{name}=[REDACTED]",
        remediation="Inject this value at runtime from an environment variable or secrets manager.",
    )


def _line_of(text: str, needle: str) -> int | None:
    for number, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return number
    return None


def _instructions(text: str) -> list[tuple[int, str, str]]:
    """Yield (line, command, arguments), joining Dockerfile continuations."""
    lines = text.splitlines()
    result: list[tuple[int, str, str]] = []
    index = 0
    while index < len(lines):
        start = index + 1
        raw = lines[index].strip()
        index += 1
        if not raw or raw.startswith("#"):
            continue
        while raw.endswith("\\") and index < len(lines):
            raw = raw[:-1].rstrip() + " " + lines[index].strip()
            index += 1
        if not raw:
            continue
        parts = raw.split(None, 1)
        command = parts[0].upper()
        arguments = parts[1] if len(parts) > 1 else ""
        result.append((start, command, arguments))
    return result


def check_dockerfile(text: str, path: str) -> list[Finding]:
    findings: list[Finding] = []
    instructions = _instructions(text)
    stage_names: set[str] = set()
    for line, command, arguments in instructions:
        if command != "FROM" or not arguments:
            continue
        tokens = [token for token in arguments.split() if not token.startswith("--")]
        if not tokens:
            continue
        image = tokens[0]
        alias = tokens[2].lower() if len(tokens) >= 3 and tokens[1].lower() == "as" else None
        if image.lower() != "scratch" and image.lower() not in stage_names and _mutable_image_reference(image):
            findings.append(
                Finding(
                    check_id="dockerfile.mutable_base_image",
                    severity=Severity.MEDIUM,
                    message="Dockerfile base image uses a mutable tag or no tag",
                    path=path,
                    line=line,
                    evidence=image,
                    remediation="Pin a specific version tag or an immutable digest.",
                )
            )
        if alias:
            stage_names.add(alias)
    from_indices = [
        index for index, (_, command, _) in enumerate(instructions) if command == "FROM"
    ]
    final_stage = instructions[from_indices[-1] :] if from_indices else instructions
    users = [
        (line, arguments)
        for line, command, arguments in final_stage
        if command == "USER"
    ]
    if not users:
        findings.append(
            Finding(
                check_id="dockerfile.user_missing",
                severity=Severity.HIGH,
                message="Final Dockerfile stage does not set a non-root USER",
                path=path,
                line=final_stage[0][0] if final_stage else 1,
                remediation="Create a dedicated user and set USER <uid>:<gid> in the final stage.",
            )
        )
    else:
        line, value = users[-1]
        identity = value.strip().split()[0].lower() if value.strip() else ""
        if identity in {"root", "0", "0:0", "root:root"} or identity.startswith(
            ("0:", "root:")
        ):
            findings.append(
                Finding(
                    check_id="dockerfile.user_root",
                    severity=Severity.HIGH,
                    message="Final Dockerfile stage runs as root",
                    path=path,
                    line=line,
                    evidence=f"USER {identity}",
                    remediation="Use an unprivileged USER and drop capabilities at runtime.",
                )
            )

    for line, command, arguments in instructions:
        if command not in {"ENV", "ARG"} or not arguments:
            continue
        pairs: list[tuple[str, str]] = []
        try:
            tokens = shlex.split(arguments, comments=True)
        except ValueError:
            tokens = arguments.split()
        if tokens and "=" not in tokens[0] and len(tokens) >= 2:
            pairs.append((tokens[0], " ".join(tokens[1:])))
        else:
            for token in tokens:
                if "=" in token:
                    key, value = token.split("=", 1)
                    pairs.append((key, value))
        for key, value in pairs:
            if key:
                finding = _secret_env_finding(
                    path=path,
                    line=line,
                    name=key,
                    value=value,
                    severity=Severity.HIGH if command == "ENV" else Severity.MEDIUM,
                )
                if finding:
                    findings.append(finding)
    return findings


def _service_publishes_ports(service: dict[str, Any]) -> bool:
    ports = service.get("ports")
    return isinstance(ports, list) and bool(ports)


def _port_is_public(binding: Any) -> bool:
    host_ip: str | None = None
    if isinstance(binding, dict):
        raw = binding.get("host_ip")
        host_ip = str(raw) if raw is not None else None
    else:
        text = str(binding).split("/", 1)[0].strip()
        if text.startswith("["):
            closing = text.find("]")
            if closing == -1:
                return True
            host_ip = text[1:closing]
        else:
            parts = text.split(":")
            if len(parts) >= 3:
                host_ip = ":".join(parts[:-2])
    if host_ip is None:
        return True
    cleaned = host_ip.strip().strip("[]")
    return cleaned in {"", "0.0.0.0", "::", "*"}


def _compose_line(text: str, needle: str) -> int | None:
    return _line_of(text, needle)


def _iter_compose_services(document: Any) -> Iterable[tuple[str, dict[str, Any]]]:
    if not isinstance(document, dict):
        return
    services = document.get("services")
    if not isinstance(services, dict):
        return
    for name, service in services.items():
        if isinstance(service, dict):
            yield str(name), service


def _env_pairs(service: dict[str, Any]) -> list[tuple[str, Any]]:
    environment = service.get("environment")
    result: list[tuple[str, Any]] = []
    if isinstance(environment, dict):
        result.extend((str(key), value) for key, value in environment.items())
    elif isinstance(environment, list):
        for item in environment:
            text = str(item)
            if "=" in text:
                key, value = text.split("=", 1)
                result.append((key, value))
            else:
                result.append((text, None))
    return result


def _truthy(value: Any) -> bool:
    return value is True or str(value).strip().lower() in {"true", "yes", "1"}


def check_compose(text: str, path: str) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    images: list[str] = []
    try:
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        return (
            [
                Finding(
                    check_id="compose.parse_error",
                    severity=Severity.MEDIUM,
                    message="Compose file could not be parsed as YAML",
                    path=path,
                )
            ],
            [],
        )
    for document in documents:
        for service_name, service in _iter_compose_services(document):
            line_hint = _compose_line(text, f"{service_name}:")
            if _truthy(service.get("privileged")):
                findings.append(
                    Finding(
                        check_id="compose.privileged",
                        severity=Severity.CRITICAL,
                        message=f"Service {service_name} runs privileged",
                        path=path,
                        line=line_hint,
                        evidence="privileged: true",
                        remediation="Remove privileged: true; grant only the specific device or capability needed.",
                    )
                )
            capabilities = service.get("cap_add")
            if capabilities:
                caps = {str(item).strip().upper().removeprefix("CAP_") for item in capabilities}
                dangerous = sorted(caps & DANGEROUS_CAPS)
                if dangerous:
                    findings.append(
                        Finding(
                            check_id="compose.dangerous_capability",
                            severity=Severity.HIGH,
                            message=f"Service {service_name} adds dangerous capability {', '.join(dangerous)}",
                            path=path,
                            line=_compose_line(text, "cap_add"),
                            evidence="cap_add: " + ", ".join(dangerous),
                            remediation="Drop all capabilities and add only a narrowly required non-admin capability.",
                        )
                    )
            if str(service.get("network_mode", "")).lower() == "host":
                findings.append(
                    Finding(
                        check_id="compose.host_network",
                        severity=Severity.HIGH,
                        message=f"Service {service_name} uses host networking",
                        path=path,
                        line=_compose_line(text, "network_mode"),
                        evidence="network_mode: host",
                        remediation="Attach the service to a dedicated bridge network instead.",
                    )
                )
            user = str(service.get("user", "")).strip().lower()
            if user in {"root", "0", "0:0", "root:root"} or user.startswith(("0:", "root:")):
                findings.append(
                    Finding(
                        check_id="compose.root_user",
                        severity=Severity.HIGH,
                        message=f"Service {service_name} explicitly runs as root",
                        path=path,
                        line=_compose_line(text, "user:"),
                        evidence="user: root",
                        remediation="Set an unprivileged numeric user and matching filesystem ownership.",
                    )
                )

            image = service.get("image")
            if isinstance(image, str) and "${" not in image:
                images.append(image)
                if _mutable_image_reference(image):
                    findings.append(
                        Finding(
                            check_id="compose.mutable_image_tag",
                            severity=Severity.MEDIUM,
                            message=f"Service {service_name} uses a mutable image reference",
                            path=path,
                            line=_compose_line(text, "image:"),
                            evidence=image,
                            remediation="Pin an immutable digest or a specific version tag.",
                        )
                    )

            if _service_publishes_ports(service) and ADMIN_PORT_SERVICE_RE.search(service_name):
                for binding in service.get("ports") or []:
                    if _port_is_public(binding):
                        findings.append(
                            Finding(
                                check_id="compose.admin_port_public",
                                severity=Severity.HIGH,
                                message=f"Admin/dependency service {service_name} publishes a port on all interfaces",
                                path=path,
                                line=_compose_line(text, str(binding)),
                                evidence=str(binding),
                                remediation="Bind admin ports to 127.0.0.1 or keep them on an internal network.",
                            )
                        )

            env_pairs = _env_pairs(service)
            for key, value in env_pairs:
                secret = _secret_env_finding(
                    path=path,
                    line=_compose_line(text, key),
                    name=key,
                    value=value,
                    severity=Severity.HIGH,
                )
                if secret:
                    findings.append(secret)
            upper_keys = {key.upper() for key, _ in env_pairs}
            env_file = service.get("env_file")
            auth_marker_present = bool(env_file) or any(
                AUTH_MARKER_RE.search(key) for key in upper_keys
            )
            disabled = [
                (key, value)
                for key, value in env_pairs
                if key.upper() in AUTH_DISABLED_KEYS
                and str(value).strip().lower() in {"false", "0", "no", "off"}
            ]
            for key, _ in disabled:
                findings.append(
                    Finding(
                        check_id="compose.authentication_disabled",
                        severity=Severity.CRITICAL,
                        message=f"Service {service_name} explicitly disables authentication via {key}",
                        path=path,
                        line=_compose_line(text, key),
                        evidence=f"{key}=false",
                        remediation="Enable authentication and require an authenticated principal.",
                    )
                )
            if (
                SECURITY_SERVICE_RE.search(service_name)
                and _service_publishes_ports(service)
                and not auth_marker_present
                and not disabled
            ):
                findings.append(
                    Finding(
                        check_id="compose.auth_marker_missing",
                        severity=Severity.MEDIUM,
                        message=f"Security-facing service {service_name} has no recognizable auth configuration marker",
                        path=path,
                        line=line_hint,
                        remediation="Declare and enforce authentication (for example AUTH_ENABLED=true) and review the service configuration.",
                    )
                )

            volumes = service.get("volumes")
            if isinstance(volumes, list):
                for volume in volumes:
                    source = volume.get("source") if isinstance(volume, dict) else str(volume)
                    if source and "/var/run/docker.sock" in str(source):
                        findings.append(
                            Finding(
                                check_id="compose.docker_socket_mount",
                                severity=Severity.HIGH,
                                message=f"Service {service_name} mounts the Docker socket",
                                path=path,
                                line=_compose_line(text, str(volume)),
                                evidence=str(source),
                                remediation="Do not expose the Docker socket to application containers.",
                            )
                        )
    return findings, list(dict.fromkeys(images))


def check_weak_tls(text: str, path: str) -> list[Finding]:
    findings: list[Finding] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith(("#", "//")):
            continue
        protocols = [pattern.search(line) for pattern in WEAK_TLS_PATTERNS]
        matches = [match.group(0) for match in protocols if match]
        if matches:
            findings.append(
                Finding(
                    check_id="tls.weak_protocol",
                    severity=Severity.HIGH,
                    message="Configuration permits an obsolete TLS/SSL protocol",
                    path=path,
                    line=number,
                    evidence=", ".join(dict.fromkeys(matches)),
                    remediation="Restrict TLS to TLSv1.2 and TLSv1.3.",
                )
            )
    return findings


def classify_file(path: Path) -> str | None:
    name = path.name
    if DOCKERFILE_NAME_RE.fullmatch(name) or name.upper() == "DOCKERFILE":
        return "dockerfile"
    if COMPOSE_NAME_RE.fullmatch(name):
        return "compose"
    if path.suffix.lower() in TLS_SCAN_SUFFIXES:
        return "tls"
    return None