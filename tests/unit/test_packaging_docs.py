from __future__ import annotations

import re
import tomllib
from pathlib import Path

import inference_security

ROOT = Path(__file__).resolve().parents[2]


def test_version_is_consistent():
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert version == "0.1.0"
    assert pyproject["project"]["version"] == version
    assert inference_security.__version__ == version
    assert pyproject["project"]["scripts"]["inference-security"] == "inference_security.cli:app"


def test_license_is_apache_two():
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert text.startswith("Apache License")
    assert "Version 2.0, January 2004" in text


def test_required_documentation_files_exist():
    required = [
        "README.md",
        "LICENSE",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        "SECURITY.md",
        "VERSION",
        "docs/installation.md",
        "docs/configuration.md",
        "docs/architecture.md",
        "docs/usage.md",
        "docs/troubleshooting.md",
        "docs/development.md",
        "docs/testing.md",
        "docs/security.md",
        "docs/api-reference.md",
        "docs/tenant-isolation.md",
        "docs/api-keys.md",
        "docs/authorization-policies.md",
        "docs/secrets-management.md",
        "docs/network-isolation.md",
        "docs/container-hardening.md",
        "docs/audit-logging.md",
        "docs/threat-model.md",
        "docs/incident-response.md",
        "docs/security-limitations.md",
        "docs/integration.md",
    ]
    for relative in required:
        assert (ROOT / relative).is_file(), relative


def test_readme_required_sections():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    headings = {line.lstrip("#").strip().lower() for line in text.splitlines() if line.startswith("#")}
    for section in [
        "overview",
        "features",
        "architecture",
        "quick start",
        "installation",
        "configuration",
        "usage",
        "integration",
        "testing",
        "troubleshooting",
        "security",
        "contributing",
        "licence",
    ]:
        assert section in headings, section


def test_isolation_limitations_are_explicit():
    combined = "\n".join(
        (ROOT / relative).read_text(encoding="utf-8")
        for relative in (
            "README.md",
            "docs/tenant-isolation.md",
            "docs/security-limitations.md",
            "docs/security.md",
            "docs/threat-model.md",
        )
    )
    assert re.search(r"not\b.{0,80}\bphysical isolation", combined, re.IGNORECASE)
    assert re.search(r"(does not|doesn't|not) .{0,50}(GPU|memory)", combined, re.IGNORECASE)
    assert "Logical isolation" in combined or "logical isolation" in combined


def test_env_example_contains_no_obvious_live_secret():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "REPLACE_ME" in text or "placeholder" in text
    assert "hvs." not in text
    assert "AKIA" not in text
    assert "BEGIN PRIVATE KEY" not in text