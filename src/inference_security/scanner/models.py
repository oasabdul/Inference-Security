"""Scanner report models and severity ordering."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from ..utils import utcnow


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK: dict[str, int] = {
    Severity.CRITICAL.value: 4,
    Severity.HIGH.value: 3,
    Severity.MEDIUM.value: 2,
    Severity.LOW.value: 1,
    Severity.INFO.value: 0,
}


class Finding(BaseModel):
    check_id: str
    severity: Severity
    message: str
    path: str
    line: int | None = None
    evidence: str | None = None
    remediation: str | None = None

    def sort_key(self) -> tuple[int, str, int]:
        return (-SEVERITY_RANK[self.severity.value], self.path, self.line or 0)


class ToolStatus(BaseModel):
    name: str
    status: str
    detail: str = ""
    artifact: str | None = None


class ScanReport(BaseModel):
    target: str
    generated_at: datetime = Field(default_factory=utcnow)
    findings: list[Finding] = Field(default_factory=list)
    tools: list[ToolStatus] = Field(default_factory=list)
    scanned_files: int = 0
    images: list[str] = Field(default_factory=list)

    @property
    def status(self) -> str:
        ranks = [SEVERITY_RANK[finding.severity.value] for finding in self.findings]
        if not ranks:
            return "ok"
        highest = max(ranks)
        if highest >= SEVERITY_RANK[Severity.HIGH.value]:
            return "error"
        if highest >= SEVERITY_RANK[Severity.MEDIUM.value]:
            return "warning"
        return "ok"

    @property
    def blocking(self) -> bool:
        return any(
            finding.severity in {Severity.CRITICAL, Severity.HIGH}
            for finding in self.findings
        )

    def summary(self) -> dict[str, int]:
        result = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in self.findings:
            result[finding.severity.value] += 1
        result["total"] = len(self.findings)
        return result

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "generated_at": self.generated_at.isoformat(),
            "status": self.status,
            "summary": self.summary(),
            "findings": [finding.model_dump(mode="json") for finding in self.findings],
            "tools": [tool.model_dump(mode="json") for tool in self.tools],
            "scanned_files": self.scanned_files,
            "images": self.images,
        }

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=Finding.sort_key)