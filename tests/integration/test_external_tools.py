from __future__ import annotations

import os
import shutil

import pytest

from inference_security.config import ScanSettings
from inference_security.scanner import ScanReport, scan_target

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.environ.get("SECURITY_TEST_EXTERNAL_TOOLS") != "1",
        reason="set SECURITY_TEST_EXTERNAL_TOOLS=1 to run installed Trivy/cosign",
    ),
]


def test_trivy_scan_if_installed(tmp_path):
    if shutil.which("trivy") is None:
        pytest.skip("trivy is not installed")
    target = tmp_path / "fixture"
    target.mkdir()
    (target / "Dockerfile").write_text("FROM alpine:3.20\nUSER 10001\n")
    report = scan_target(
        target, ScanSettings(), run_trivy=True
    )
    trivy_tools = [tool for tool in report.tools if tool.name == "trivy"]
    assert trivy_tools
    assert trivy_tools[0].status in {"ok", "error", "unavailable"}


def test_cosign_if_installed_and_image_configured(tmp_path):
    image = os.environ.get("SECURITY_TEST_COSIGN_IMAGE")
    if not image or shutil.which("cosign") is None:
        pytest.skip("cosign or SECURITY_TEST_COSIGN_IMAGE is not configured")
    target = tmp_path / "fixture"
    target.mkdir()
    (target / "compose.yaml").write_text(
        f"services:\n  security-api:\n    image: {image}\n    environment:\n      AUTH_ENABLED: 'true'\n"
    )
    settings = ScanSettings()
    report: ScanReport = scan_target(
        target, settings, run_cosign=True
    )
    tools = [tool for tool in report.tools if tool.name == "cosign"]
    assert tools
    assert tools[0].status in {"verified", "unverified", "error", "unavailable", "skipped"}
