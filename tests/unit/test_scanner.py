from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from inference_security.config import ScanSettings
from inference_security.errors import InvalidRequest
from inference_security.runner import CommandResult
from inference_security.scanner import (
    Severity,
    check_compose,
    check_dockerfile,
    check_live_url,
    check_weak_tls,
    scan_target,
)
from inference_security.scanner.cosign import CosignAdapter
from inference_security.scanner.trivy import TrivyAdapter


class FakeRunner:
    def __init__(self, result: CommandResult | None = None, *, available=True, output=None):
        self._result = result
        self._available = available
        self.argv: list[str] | None = None
        self.timeout: float | None = None
        self.which_name: str | None = None
        self.output = output

    def which(self, program: str) -> str | None:
        self.which_name = program
        return f"/usr/local/bin/{program}" if self._available else None

    def run(self, argv, *, timeout):
        self.argv = list(argv)
        self.timeout = timeout
        if self.output is not None:
            return CommandResult(argv=self.argv, returncode=0, stdout=self.output)
        assert self._result is not None
        return self._result


def write(tmp_path, name, text):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_dockerfile_missing_user_and_final_stage(tmp_path):
    missing = write(tmp_path, "Dockerfile.missing", "FROM alpine:3.20\nCMD [\"sh\"]\n")
    findings = check_dockerfile(missing.read_text(), "Dockerfile.missing")
    assert [finding.check_id for finding in findings] == ["dockerfile.user_missing"]

    multi = write(
        tmp_path,
        "Dockerfile.root",
        "FROM alpine AS builder\nUSER app\nRUN true\nFROM alpine\nUSER root\nCMD [\"sh\"]\n",
    )
    findings = check_dockerfile(multi.read_text(), "Dockerfile.root")
    assert any(finding.check_id == "dockerfile.user_root" for finding in findings)


def test_dockerfile_safe_multi_stage(tmp_path):
    text = """\
FROM python:3.12.7-slim AS builder
RUN pip wheel example
FROM python:3.12.7-slim
USER 10001:10001
COPY --from=builder /wheels /wheels
"""
    findings = check_dockerfile(text, "Dockerfile")
    assert findings == []


def test_dockerfile_literal_secret_redacted(tmp_path):
    text = """\
FROM alpine
ENV API_TOKEN="literal-token-value"
ARG DB_PASSWORD=also-secret
USER 10001
"""
    findings = check_dockerfile(text, "Dockerfile")
    secret_findings = [
        finding for finding in findings if finding.check_id == "secrets.literal_environment_value"
    ]
    assert {finding.severity for finding in secret_findings} == {Severity.HIGH, Severity.MEDIUM}
    dump = json.dumps([finding.model_dump(mode="json") for finding in findings])
    assert "literal-token-value" not in dump
    assert "also-secret" not in dump
    assert "[REDACTED]" in dump


def test_dockerfile_mutable_base_images():
    text = """\
FROM alpine:latest AS build
FROM alpine
USER 10001
"""
    findings = check_dockerfile(text, "Dockerfile")
    mutable = [f for f in findings if f.check_id == "dockerfile.mutable_base_image"]
    assert len(mutable) == 2
    assert {finding.severity for finding in mutable} == {Severity.MEDIUM}
    staged = check_dockerfile(
        "FROM alpine:latest AS base\nFROM base\nUSER 10001\n", "Dockerfile"
    )
    assert len([f for f in staged if f.check_id == "dockerfile.mutable_base_image"]) == 1


def test_dockerfile_placeholder_secrets_ignored():
    text = """\
FROM alpine
ENV API_TOKEN=${API_TOKEN} DB_PASSWORD=changeme
USER 10001
"""
    assert not [
        finding
        for finding in check_dockerfile(text, "Dockerfile")
        if finding.check_id == "secrets.literal_environment_value"
    ]


def test_compose_all_checks_and_secret_redaction():
    text = """\
services:
  security-api:
    image: ghcr.io/example/api:latest
    privileged: true
    cap_add:
      - SYS_ADMIN
      - NET_ADMIN
    network_mode: host
    user: root
    environment:
      DB_PASSWORD: literal-db-password
      API_TOKEN: ${API_TOKEN}
      AUTH_ENABLED: "false"
    ports:
      - "0.0.0.0:9000:9000"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
"""
    findings, images = check_compose(text, "docker-compose.yml")
    checks = {finding.check_id for finding in findings}
    assert {
        "compose.privileged",
        "compose.dangerous_capability",
        "compose.host_network",
        "compose.root_user",
        "compose.mutable_image_tag",
        "secrets.literal_environment_value",
        "compose.authentication_disabled",
        "compose.admin_port_public",
        "compose.docker_socket_mount",
    } <= checks
    assert images == ["ghcr.io/example/api:latest"]
    dump = json.dumps([finding.model_dump(mode="json") for finding in findings])
    assert "literal-db-password" not in dump
    assert "DB_PASSWORD=[REDACTED]" in dump


def test_compose_safe_file():
    text = """\
services:
  security-api:
    image: ghcr.io/example/api@sha256:abcdef
    user: "10001:10001"
    environment:
      AUTH_ENABLED: "true"
      DB_PASSWORD: ${DB_PASSWORD}
      SECURITY_DATABASE_URL: ${DATABASE_URL}
    ports:
      - "127.0.0.1:8443:8443"
"""
    findings, _ = check_compose(text, "compose.yaml")
    assert findings == []


def test_compose_long_port_syntax_and_missing_auth_marker():
    text = """\
services:
  admin-api:
    image: ghcr.io/example/admin:1.2.3
    ports:
      - target: 9000
        published: 9000
        host_ip: 0.0.0.0
"""
    findings, _ = check_compose(text, "compose.yaml")
    ids = {finding.check_id for finding in findings}
    assert "compose.admin_port_public" in ids
    assert "compose.auth_marker_missing" in ids


def test_compose_ports_loopback_are_not_public():
    text = """\
services:
  security-api:
    image: ghcr.io/example/api:1.2.3
    environment:
      AUTH_ENABLED: "true"
    ports:
      - "127.0.0.1:9000:9000"
"""
    findings, _ = check_compose(text, "compose.yaml")
    assert "compose.admin_port_public" not in {finding.check_id for finding in findings}


def test_compose_invalid_yaml():
    findings, images = check_compose("services: [", "compose.yaml")
    assert findings[0].check_id == "compose.parse_error"
    assert images == []


def test_weak_tls_detection():
    weak = check_weak_tls(
        "ssl_protocols TLSv1.1 TLSv1.2;\nssl_protocols TLSv1.3;\n# ssl_protocols SSLv3;\n",
        "nginx.conf",
    )
    assert len(weak) == 1
    assert weak[0].check_id == "tls.weak_protocol"
    assert "TLSv1.1" in weak[0].evidence
    assert check_weak_tls("ssl_protocols TLSv1.2 TLSv1.3;\n", "nginx.conf") == []
    assert check_weak_tls("ssl_protocols SSLv3;\n", "nginx.conf")[0].severity == Severity.HIGH
    assert check_weak_tls("ssl_protocols TLSv1;\n", "nginx.conf")[0].check_id == "tls.weak_protocol"


def test_scan_directory_report_and_status(tmp_path):
    write(
        tmp_path,
        "Dockerfile",
        "FROM alpine\nENV API_TOKEN=super-secret-scan-value\nUSER root\n",
    )
    write(
        tmp_path,
        "docker-compose.yml",
        """\
services:
  security-api:
    image: ghcr.io/example/api:latest
    privileged: true
    ports:
      - "0.0.0.0:9000:9000"
""",
    )
    write(tmp_path, "nginx.conf", "ssl_protocols TLSv1.1;\n")
    report = scan_target(tmp_path, ScanSettings())
    assert report.status == "error"
    assert report.blocking is True
    assert report.scanned_files == 3
    assert report.summary()["critical"] >= 1
    assert report.summary()["high"] >= 3
    assert {finding.severity for finding in report.findings} >= {
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
    }
    dump = json.dumps(report.to_dict())
    assert "super-secret-scan-value" not in dump


def test_scan_clean_fixture(tmp_path):
    write(
        tmp_path,
        "Dockerfile",
        "FROM python:3.12.7-slim\nUSER 10001:10001\nCMD [\"true\"]\n",
    )
    write(
        tmp_path,
        "compose.yaml",
        """\
services:
  security-api:
    image: ghcr.io/example/api@sha256:abcdef
    user: "10001:10001"
    environment:
      AUTH_ENABLED: "true"
      DB_PASSWORD: ${DB_PASSWORD}
    ports:
      - "127.0.0.1:8443:8443"
""",
    )
    write(tmp_path, "nginx.conf", "ssl_protocols TLSv1.2 TLSv1.3;\n")
    report = scan_target(tmp_path, ScanSettings())
    assert report.findings == []
    assert report.status == "ok"
    assert report.blocking is False


def test_scan_file_limit(tmp_path):
    write(tmp_path, "Dockerfile", "FROM alpine\nUSER 10001\n")
    write(tmp_path, "Dockerfile.second", "FROM alpine\nUSER 10001\n")
    settings = ScanSettings(max_files=1)
    report = scan_target(tmp_path, settings)
    assert report.scanned_files == 1
    assert "scan.file_limit_reached" in {finding.check_id for finding in report.findings}


def test_scan_missing_target(tmp_path):
    with pytest.raises(InvalidRequest):
        scan_target(tmp_path / "missing", ScanSettings())


def test_hardened_deployment_example_has_no_findings():
    repository = Path(__file__).resolve().parents[2]
    report = scan_target(repository / "deploy" / "docker", ScanSettings())
    assert report.findings == []
    assert report.status == "ok"


def test_trivy_adapter_success_and_argv(tmp_path):
    payload = {
        "Results": [
            {
                "Target": "Dockerfile",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-0001",
                        "PkgName": "openssl",
                        "InstalledVersion": "1.0",
                        "FixedVersion": "1.1",
                        "Severity": "CRITICAL",
                    }
                ],
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "Title": "Image user should not be root",
                        "Severity": "HIGH",
                        "Resolution": "Set USER",
                    }
                ],
            }
        ]
    }
    runner = FakeRunner(output=json.dumps(payload))
    adapter = TrivyAdapter(ScanSettings(), runner=runner)
    result = adapter.scan(str(tmp_path))
    assert result.status == "ok"
    assert {finding.severity for finding in result.findings} == {Severity.CRITICAL, Severity.HIGH}
    assert runner.argv[:3] == ["trivy", "fs", "--format"]
    assert str(tmp_path) in runner.argv


def test_trivy_adapter_unavailable_and_errors(tmp_path):
    unavailable = TrivyAdapter(ScanSettings(), runner=FakeRunner(available=False))
    assert unavailable.scan(str(tmp_path)).status == "unavailable"
    missing = TrivyAdapter(
        ScanSettings(),
        runner=FakeRunner(CommandResult(argv=[], returncode=127, error="not_found")),
    )
    assert missing.scan(str(tmp_path)).status == "unavailable"
    timeout = TrivyAdapter(
        ScanSettings(),
        runner=FakeRunner(CommandResult(argv=[], returncode=124, timed_out=True)),
    )
    assert timeout.scan(str(tmp_path)).status == "error"
    bad = TrivyAdapter(
        ScanSettings(),
        runner=FakeRunner(CommandResult(argv=[], returncode=0, stdout="not-json")),
    )
    assert bad.scan(str(tmp_path)).status == "error"
    failed = TrivyAdapter(
        ScanSettings(),
        runner=FakeRunner(CommandResult(argv=[], returncode=2, error="failure")),
    )
    assert failed.scan(str(tmp_path)).status == "error"


def test_trivy_messages_redacted(tmp_path):
    payload = {
        "Results": [
            {
                "Target": "Dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "X",
                        "Title": "secret=super-secret-value",
                        "Severity": "HIGH",
                    }
                ],
            }
        ]
    }
    adapter = TrivyAdapter(
        ScanSettings(), runner=FakeRunner(output=json.dumps(payload))
    )
    result = adapter.scan(str(tmp_path))
    assert "super-secret-value" not in json.dumps([item.model_dump() for item in result.findings])


def test_cosign_trust_policy_required_and_success(tmp_path):
    settings = ScanSettings(cosign_public_key=str(tmp_path / "cosign.pub"))
    runner = FakeRunner(CommandResult(argv=[], returncode=0, stdout="verified"))
    adapter = CosignAdapter(settings, runner=runner)
    result = adapter.verify("ghcr.io/example/api@sha256:abc")
    assert result.status == "verified"
    assert runner.argv is not None
    assert "--key" in runner.argv
    no_policy = CosignAdapter(ScanSettings(), runner=FakeRunner(available=True, output="{}"))
    skipped = no_policy.verify("ghcr.io/example/api@sha256:abc")
    assert skipped.status == "skipped"
    assert "trust policy" in skipped.detail


def test_cosign_unverified_and_unavailable(tmp_path):
    settings = ScanSettings(cosign_public_key="cosign.pub")
    unverified = CosignAdapter(
        settings, runner=FakeRunner(CommandResult(argv=[], returncode=1, stderr="no signature"))
    ).verify("image@sha256:abc")
    assert unverified.status == "unverified"
    unavailable = CosignAdapter(
        settings, runner=FakeRunner(CommandResult(argv=[], returncode=127, error="not_found"))
    ).verify("image@sha256:abc")
    assert unavailable.status == "unavailable"
    missing_binary = CosignAdapter(
        settings, runner=FakeRunner(available=False)
    ).verify("image@sha256:abc")
    assert missing_binary.status == "unavailable"


def test_cosign_keyless_identity_policy(tmp_path):
    settings = ScanSettings(
        cosign_certificate_identity="https://issuer/subject",
        cosign_certificate_oidc_issuer="https://issuer",
    )
    runner = FakeRunner(CommandResult(argv=[], returncode=0))
    result = CosignAdapter(settings, runner=runner).verify("ghcr.io/example/api@sha256:abc")
    assert result.status == "verified"
    assert "--certificate-identity" in (runner.argv or [])


def test_scanner_integrates_cosign_and_trivy(tmp_path):
    write(
        tmp_path,
        "compose.yaml",
        """\
services:
  security-api:
    image: ghcr.io/example/api@sha256:abcdef
    environment:
      AUTH_ENABLED: "true"
    ports:
      - "127.0.0.1:8443:8443"
""",
    )
    trivy = TrivyAdapter(ScanSettings(), runner=FakeRunner(output='{"Results": []}'))
    cosign = CosignAdapter(
        ScanSettings(cosign_public_key="cosign.pub"),
        runner=FakeRunner(CommandResult(argv=[], returncode=0)),
    )
    report = scan_target(
        tmp_path,
        ScanSettings(cosign_public_key="cosign.pub"),
        run_trivy=True,
        run_cosign=True,
        trivy=trivy,
        cosign=cosign,
    )
    statuses = {(tool.name, tool.status) for tool in report.tools}
    assert ("trivy", "ok") in statuses
    assert ("cosign", "verified") in statuses


def test_live_check_private_https_headers_ok():
    def handler(request):
        if request.url.path.endswith("/v1/tenants"):
            return httpx.Response(401, json={"detail": "auth"})
        return httpx.Response(
            200,
            headers={
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            },
            text="ok",
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    findings = check_live_url("https://127.0.0.1:8443/health", client=client)
    assert findings == []
    client.close()


def test_live_check_plaintext_and_unauthenticated_admin():
    def handler(request):
        if request.url.path.endswith("/v1/tenants"):
            return httpx.Response(200, json={"tenants": []})
        return httpx.Response(200, text="ok")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    findings = check_live_url("http://127.0.0.1:8080/health", client=client)
    ids = {finding.check_id for finding in findings}
    assert "live.plaintext_http" in ids
    assert "live.unauthenticated_admin" in ids
    assert any(finding.severity == Severity.CRITICAL for finding in findings)
    client.close()


def test_live_check_refuses_public_by_default():
    with pytest.raises(InvalidRequest) as exc:
        check_live_url("https://example.com")
    assert exc.value.code == "public_target_refused"


def test_live_check_unreachable():
    def handler(request):
        raise httpx.ConnectError("down", request=request)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    findings = check_live_url("https://127.0.0.1", client=client)
    assert findings[0].check_id == "live.unreachable"
    client.close()