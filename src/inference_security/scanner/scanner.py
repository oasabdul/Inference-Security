"""Scanner orchestration for Dockerfiles, Compose files, TLS configs, and tools."""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

from ..config import ScanSettings
from ..errors import InvalidRequest, NotFound
from .checks import (
    TLS_SCAN_SUFFIXES,
    check_compose,
    check_dockerfile,
    check_weak_tls,
    classify_file,
)
from .cosign import CosignAdapter
from .livecheck import check_live_url
from .models import Finding, ScanReport, Severity, ToolStatus
from .trivy import TrivyAdapter

_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}


class SecurityScanner:
    def __init__(
        self,
        settings: ScanSettings,
        *,
        trivy: TrivyAdapter | None = None,
        cosign: CosignAdapter | None = None,
    ) -> None:
        self.settings = settings
        self.trivy = trivy
        self.cosign = cosign

    def _files(self, target: Path) -> list[Path]:
        if target.is_file():
            return [target]
        if not target.is_dir():
            raise NotFound(f"Scan target not found: {target}", code="scan_target_not_found")
        result: list[Path] = []
        for root, dirs, filenames in os.walk(target, followlinks=False):
            dirs[:] = sorted(
                name for name in dirs if name not in _SKIP_DIRS and not (Path(root) / name).is_symlink()
            )
            for filename in sorted(filenames):
                path = Path(root) / filename
                if path.is_symlink():
                    continue
                result.append(path)
                if len(result) >= self.settings.max_files:
                    return result
        return result

    def _relative(self, path: Path, target: Path) -> str:
        if target.is_file():
            return str(path)
        try:
            return str(path.relative_to(target))
        except ValueError:
            return str(path)

    def scan(
        self,
        target: str | Path,
        *,
        run_trivy: bool = False,
        run_cosign: bool = False,
        live_urls: Iterable[str] | None = None,
    ) -> ScanReport:
        path = Path(target).expanduser()
        files = self._files(path)
        report = ScanReport(target=str(path), scanned_files=0)
        images: list[str] = []
        for file_path in files:
            try:
                size = file_path.stat().st_size
            except OSError:
                continue
            if size > self.settings.max_file_bytes:
                continue
            try:
                raw = file_path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw:
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            relative = self._relative(file_path, path)
            report.scanned_files += 1
            kind = classify_file(file_path)
            if kind == "dockerfile":
                report.findings.extend(check_dockerfile(text, relative))
            elif kind == "compose":
                findings, found_images = check_compose(text, relative)
                report.findings.extend(findings)
                images.extend(found_images)
            if kind in {"dockerfile", "compose"} or file_path.suffix.lower() in TLS_SCAN_SUFFIXES:
                report.findings.extend(check_weak_tls(text, relative))

        if len(files) >= self.settings.max_files:
            report.findings.append(
                Finding(
                    check_id="scan.file_limit_reached",
                    severity=Severity.INFO,
                    message=f"Scan stopped at the configured file limit of {self.settings.max_files}",
                    path=str(path),
                    remediation="Scan a narrower path or raise scan.max_files explicitly.",
                )
            )

        if run_trivy:
            trivy_adapter = self.trivy or TrivyAdapter(self.settings)
            trivy_result = trivy_adapter.scan(str(path))
            report.findings.extend(trivy_result.findings)
            report.tools.append(
                ToolStatus(
                    name="trivy",
                    status=trivy_result.status,
                    detail=trivy_result.detail,
                )
            )
            if trivy_result.status == "unavailable":
                report.findings.append(
                    Finding(
                        check_id="scan.trivy_unavailable",
                        severity=Severity.INFO,
                        message="Trivy was requested but is not installed; no Trivy findings were produced",
                        path=str(path),
                    )
                )

        if run_cosign:
            cosign_adapter = self.cosign or CosignAdapter(self.settings)
            if not images:
                report.tools.append(
                    ToolStatus(
                        name="cosign",
                        status="skipped",
                        detail="no compose image references were discovered",
                    )
                )
            elif not cosign_adapter.available():
                report.tools.append(
                    ToolStatus(
                        name="cosign",
                        status="unavailable",
                        detail="cosign binary not found",
                    )
                )
                report.findings.append(
                    Finding(
                        check_id="scan.cosign_unavailable",
                        severity=Severity.INFO,
                        message="cosign verification was requested but the binary is not installed",
                        path=str(path),
                    )
                )
            else:
                for image in sorted(set(images)):
                    cosign_result = cosign_adapter.verify(image)
                    report.tools.append(
                        ToolStatus(
                            name="cosign",
                            status=cosign_result.status,
                            detail=cosign_result.detail,
                            artifact=image,
                        )
                    )
                    if cosign_result.status == "verified":
                        continue
                    if cosign_result.status == "unverified":
                        report.findings.append(
                            Finding(
                                check_id="cosign.verification_failed",
                                severity=Severity.HIGH,
                                message=f"Image signature verification failed for {image}",
                                path=str(path),
                                evidence=image,
                                remediation="Use a signed, digest-pinned image from a trusted build pipeline.",
                            )
                        )
                    if cosign_result.status in {"error", "unavailable"}:
                        report.findings.append(
                            Finding(
                                check_id="cosign.verification_error",
                                severity=Severity.MEDIUM,
                                message=f"Image signature verification could not complete for {image}",
                                path=str(path),
                                evidence=cosign_result.detail,
                            )
                        )

        for live_url in live_urls or []:
            live_findings = check_live_url(
                live_url, allow_public=self.settings.allow_public_targets
            )
            report.findings.extend(live_findings)
            blocking = any(
                finding.severity in {Severity.CRITICAL, Severity.HIGH}
                for finding in live_findings
            )
            report.tools.append(
                ToolStatus(
                    name="live-check",
                    status="error" if blocking else ("warning" if live_findings else "ok"),
                    detail=f"{len(live_findings)} finding(s)",
                    artifact=live_url,
                )
            )

        report.images = sorted(set(images))
        seen: set[tuple[str, str, int | None, str]] = set()
        unique: list[Finding] = []
        for finding in report.sorted_findings():
            key = (finding.check_id, finding.path, finding.line, finding.message)
            if key in seen:
                continue
            seen.add(key)
            unique.append(finding)
        report.findings = unique
        return report


def scan_target(
    target: str | Path,
    settings: ScanSettings,
    *,
    run_trivy: bool = False,
    run_cosign: bool = False,
    live_urls: Iterable[str] | None = None,
    trivy: TrivyAdapter | None = None,
    cosign: CosignAdapter | None = None,
) -> ScanReport:
    if not Path(target).expanduser().exists():
        raise InvalidRequest(f"Scan target not found: {target}", code="scan_target_not_found")
    scanner = SecurityScanner(settings, trivy=trivy, cosign=cosign)
    return scanner.scan(
        target, run_trivy=run_trivy, run_cosign=run_cosign, live_urls=live_urls
    )