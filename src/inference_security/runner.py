"""Bounded, non-shell subprocess runner used by optional integrations.

Tests inject fake runners. No integration test or demo requires these binaries.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    error: str | None = None
    metadata: dict[str, object] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and self.error is None and not self.timed_out


class CommandRunner(Protocol):
    def which(self, program: str) -> str | None: ...

    def run(self, argv: Sequence[str], *, timeout: float) -> CommandResult: ...


class SubprocessRunner:
    def which(self, program: str) -> str | None:
        return shutil.which(program)

    def run(self, argv: Sequence[str], *, timeout: float) -> CommandResult:
        args = list(argv)
        try:
            completed = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError:
            return CommandResult(
                argv=args, returncode=127, error="not_found", stderr="binary not found"
            )
        except subprocess.TimeoutExpired:
            return CommandResult(
                argv=args, returncode=124, timed_out=True, error="timeout"
            )
        except OSError as exc:
            return CommandResult(
                argv=args, returncode=126, error=f"os_error:{type(exc).__name__}"
            )
        return CommandResult(
            argv=args,
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )