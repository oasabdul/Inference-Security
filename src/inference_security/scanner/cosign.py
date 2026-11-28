"""Optional Sigstore/cosign verification adapter.

Verification requires an explicit trust policy: a public key, or a keyless
certificate identity plus issuer. Without one, the adapter reports ``skipped``
rather than claiming the image was verified.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..config import ScanSettings
from ..runner import CommandRunner, SubprocessRunner


@dataclass
class CosignResult:
    image: str
    status: str
    detail: str = ""
    argv: list[str] = field(default_factory=list)


class CosignAdapter:
    def __init__(
        self,
        settings: ScanSettings,
        *,
        runner: CommandRunner | None = None,
    ) -> None:
        self.settings = settings
        self.runner = runner or SubprocessRunner()

    def available(self) -> bool:
        return self.runner.which(self.settings.cosign_binary) is not None

    def _trust_args(self) -> list[str]:
        if self.settings.cosign_public_key:
            return ["--key", self.settings.cosign_public_key]
        if (
            self.settings.cosign_certificate_identity
            and self.settings.cosign_certificate_oidc_issuer
        ):
            return [
                "--certificate-identity",
                self.settings.cosign_certificate_identity,
                "--certificate-oidc-issuer",
                self.settings.cosign_certificate_oidc_issuer,
            ]
        return []

    def verify(self, image: str) -> CosignResult:
        if not self.available():
            return CosignResult(
                image=image, status="unavailable", detail="cosign binary not found"
            )
        trust_args = self._trust_args()
        if not trust_args:
            return CosignResult(
                image=image,
                status="skipped",
                detail="no cosign trust policy configured (public key or certificate identity/issuer)",
            )
        argv = [self.settings.cosign_binary, "verify", *trust_args, image]
        result = self.runner.run(argv, timeout=self.settings.timeout_seconds)
        if result.error == "not_found":
            return CosignResult(
                image=image, status="unavailable", detail="cosign binary not found", argv=argv
            )
        if result.timed_out:
            return CosignResult(
                image=image, status="error", detail="cosign timed out", argv=argv
            )
        if result.returncode != 0:
            return CosignResult(
                image=image,
                status="unverified",
                detail=f"cosign verify exited with status {result.returncode}",
                argv=argv,
            )
        return CosignResult(
            image=image, status="verified", detail="cosign verification succeeded", argv=argv
        )