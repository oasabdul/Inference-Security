"""Optional Trivy filesystem scanning through an injected command runner."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..audit import redact_string
from ..config import ScanSettings
from ..runner import CommandRunner, SubprocessRunner
from .models import Finding, Severity

_TRIVY_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}


@dataclass
class TrivyResult:
    status: str
    findings: list[Finding] = field(default_factory=list)
    detail: str = ""


class TrivyAdapter:
    """Run ``trivy fs`` if available; never pretend a scan happened otherwise."""

    def __init__(
        self,
        settings: ScanSettings,
        *,
        runner: CommandRunner | None = None,
    ) -> None:
        self.settings = settings
        self.runner = runner or SubprocessRunner()

    def available(self) -> bool:
        return self.runner.which(self.settings.trivy_binary) is not None

    def scan(self, target: str) -> TrivyResult:
        if not self.available():
            return TrivyResult(status="unavailable", detail="trivy binary not found")
        argv = [
            self.settings.trivy_binary,
            "fs",
            "--format",
            "json",
            "--quiet",
            "--scanners",
            "vuln,misconfig",
            target,
        ]
        result = self.runner.run(argv, timeout=self.settings.timeout_seconds)
        if result.error == "not_found":
            return TrivyResult(status="unavailable", detail="trivy binary not found")
        if result.timed_out:
            return TrivyResult(status="error", detail="trivy timed out")
        if result.returncode != 0:
            return TrivyResult(
                status="error", detail=f"trivy exited with status {result.returncode}"
            )
        try:
            payload = json.loads(result.stdout)
        except ValueError:
            return TrivyResult(status="error", detail="trivy returned invalid JSON")
        findings: list[Finding] = []
        results = payload.get("Results", []) if isinstance(payload, dict) else []
        for item in results if isinstance(results, list) else []:
            if not isinstance(item, dict):
                continue
            artifact = str(item.get("Target") or target)
            for vulnerability in item.get("Vulnerabilities") or []:
                if not isinstance(vulnerability, dict):
                    continue
                vuln_id = str(vulnerability.get("VulnerabilityID", "unknown"))
                package = str(vulnerability.get("PkgName", "unknown"))
                installed = str(vulnerability.get("InstalledVersion", ""))
                fixed = str(vulnerability.get("FixedVersion", ""))
                severity = _TRIVY_SEVERITY.get(
                    str(vulnerability.get("Severity", "UNKNOWN")).upper(), Severity.INFO
                )
                message = f"Vulnerability {vuln_id} in {package} ({installed})"
                if fixed:
                    message += f"; fixed in {fixed}"
                findings.append(
                    Finding(
                        check_id="trivy.vulnerability",
                        severity=severity,
                        message=redact_string(message),
                        path=artifact,
                        remediation="Update the package or rebuild the image on a patched base.",
                    )
                )
            for misconfig in item.get("Misconfigurations") or []:
                if not isinstance(misconfig, dict):
                    continue
                severity = _TRIVY_SEVERITY.get(
                    str(misconfig.get("Severity", "UNKNOWN")).upper(), Severity.INFO
                )
                findings.append(
                    Finding(
                        check_id="trivy.misconfiguration",
                        severity=severity,
                        message=redact_string(
                            str(
                                misconfig.get("Title")
                                or misconfig.get("ID")
                                or "Misconfiguration"
                            )
                        ),
                        path=artifact,
                        remediation=redact_string(
                            str(misconfig.get("Resolution") or "Review the configuration.")
                        ),
                    )
                )
        return TrivyResult(
            status="ok",
            findings=findings[:1000],
            detail=f"{len(findings)} finding(s) parsed",
        )