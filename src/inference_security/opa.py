"""OPA HTTP and local-CLI integration.

An OPA decision service that is configured but unreachable produces a deny. The
Python engine is never silently substituted for OPA: that could grant access
the operator did not intend.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from .config import PolicySettings
from .errors import ExternalToolError, PolicyUnavailable
from .models import Decision, Principal, Resource
from .runner import CommandRunner, SubprocessRunner


class OpaClient:
    def __init__(
        self,
        base_url: str,
        *,
        decision_path: str = "pai/authz/decision",
        timeout_seconds: float = 5.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.decision_path = decision_path.strip("/")
        self.timeout = timeout_seconds
        self._client = http_client
        self._owns_client = http_client is None

    @classmethod
    def from_settings(cls, settings: PolicySettings) -> OpaClient:
        return cls(
            settings.opa_url,
            decision_path=settings.opa_decision_path,
            timeout_seconds=settings.opa_timeout_seconds,
        )

    @property
    def client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(timeout=self.timeout)
            self._owns_client = True
        return self._client

    def close(self) -> None:
        if self._client is not None and self._owns_client:
            self._client.close()
            self._client = None

    def _decision_url(self) -> str:
        safe_path = "/".join(quote(part, safe="") for part in self.decision_path.split("/"))
        return f"{self.base_url}/v1/data/{safe_path}"

    def evaluate(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        try:
            response = self.client.post(self._decision_url(), json={"input": payload})
        except httpx.HTTPError as exc:
            raise PolicyUnavailable(
                "OPA is configured but unreachable; failing closed",
                code="opa_unreachable",
            ) from exc
        if response.status_code != 200:
            raise PolicyUnavailable(
                f"OPA returned HTTP {response.status_code}; failing closed",
                code="opa_error",
            )
        try:
            body = response.json()
        except ValueError as exc:
            raise PolicyUnavailable("OPA returned invalid JSON; failing closed") from exc
        result = body.get("result") if isinstance(body, dict) else None
        if result is None:
            return {"allow": False, "reason": "opa_missing_result"}
        if isinstance(result, bool):
            return {"allow": result, "reason": "opa_boolean_result"}
        if isinstance(result, dict):
            return result
        return {"allow": False, "reason": "opa_invalid_result"}

    def health(self) -> bool:
        try:
            response = self.client.get(f"{self.base_url}/health")
        except httpx.HTTPError:
            return False
        return response.status_code == 200


class OpaPolicyEngine:
    source = "opa"

    def __init__(self, client: OpaClient) -> None:
        self.client = client

    def evaluate(self, principal: Principal, action: str, resource: Resource) -> Decision:
        payload = {
            "principal": principal.model_dump(mode="json"),
            "action": action,
            "resource": resource.model_dump(mode="json"),
        }
        try:
            result = self.client.evaluate(payload)
        except PolicyUnavailable:
            return Decision(
                allowed=False, reason="opa_unavailable_fail_closed", policy_source=self.source
            )
        allowed = result.get("allow") is True
        reason = str(result.get("reason") or ("allowed_by_opa" if allowed else "opa_denied"))
        if len(reason) > 200:
            reason = reason[:200]
        return Decision(allowed=allowed, reason=reason, policy_source=self.source)

    def ready(self) -> tuple[bool, str]:
        if self.client.health():
            return True, "opa healthy"
        return False, "opa unavailable"


_PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z0-9_.]+)\s*$", re.MULTILINE)


class OpaCliEvaluator:
    """Run a local ``opa eval`` for development and policy tests."""

    def __init__(
        self,
        *,
        binary: str = "opa",
        runner: CommandRunner | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.binary = binary
        self.runner = runner or SubprocessRunner()
        self.timeout_seconds = timeout_seconds

    def available(self) -> bool:
        return self.runner.which(self.binary) is not None

    def evaluate_file(self, policy: Path, data: Path) -> dict[str, Any]:
        if not policy.is_file():
            raise ExternalToolError(f"Policy file not found: {policy}", code="policy_not_found")
        if not data.is_file():
            raise ExternalToolError(f"Data file not found: {data}", code="data_not_found")
        try:
            policy_text = policy.read_text(encoding="utf-8")
        except OSError as exc:
            raise ExternalToolError("Unable to read policy file", code="policy_unreadable") from exc
        match = _PACKAGE_RE.search(policy_text)
        package = match.group(1) if match else "pai.authz"
        query = f"data.{package}.decision"
        argv = [
            self.binary,
            "eval",
            "--format=json",
            "--data",
            str(policy),
            "--input",
            str(data),
            query,
        ]
        result = self.runner.run(argv, timeout=self.timeout_seconds)
        if not result.ok:
            if result.error == "not_found":
                raise ExternalToolError("OPA binary not found", code="opa_not_found")
            raise ExternalToolError(
                f"opa eval failed (exit {result.returncode})", code="opa_eval_failed"
            )
        try:
            body = json.loads(result.stdout)
            expressions = body["result"][0]["expressions"]
            value = expressions[0]["value"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ExternalToolError("OPA returned unexpected output", code="opa_invalid_output") from exc
        if not isinstance(value, dict):
            raise ExternalToolError("OPA policy decision must be an object", code="opa_invalid_output")
        return value


def evaluate_with_python_fallback(
    engine: Any, payload: Mapping[str, Any]
) -> dict[str, Any]:
    """Evaluate an input document against the local Python engine for CLI use.

    Only used when ``opa`` is not installed. It is clearly labelled as a
    fallback and never used to satisfy an OPA-configured authorization request.
    """
    principal = Principal.model_validate(payload.get("principal", {}))
    resource = Resource.model_validate(payload.get("resource", {}))
    action = str(payload.get("action", ""))
    decision = engine.evaluate(principal, action, resource)
    return {"allow": decision.allowed, "reason": decision.reason}


def build_policy_engine(settings: PolicySettings) -> Any:
    if settings.engine == "opa":
        return OpaPolicyEngine(OpaClient.from_settings(settings))
    from .policy import PythonPolicyEngine

    return PythonPolicyEngine()