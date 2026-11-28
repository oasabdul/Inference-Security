"""Optional HashiCorp Vault KV v2 read client.

The token is read from an environment variable at call time, sent only in the
``X-Vault-Token`` header, and never logged or included in exceptions. Vault is
not required for the service, tests, or demo. AppRole and Kubernetes auth are
deployment concerns documented in ``docs/secrets-management.md``; this client
supports token-based reads and does not implement login flows.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

import httpx

from .config import VaultSettings
from .errors import ServiceUnavailable


class VaultUnavailable(ServiceUnavailable):
    def __init__(self, message: str, *, code: str = "vault_unavailable") -> None:
        super().__init__(message, code=code)


class VaultClient:
    def __init__(
        self,
        addr: str,
        *,
        token_env: str = "VAULT_TOKEN",
        mount: str = "secret",
        timeout_seconds: float = 5.0,
        verify_tls: bool = True,
        http_client: httpx.Client | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self.addr = addr.rstrip("/")
        self.token_env = token_env
        self.mount = mount.strip("/")
        self.timeout = timeout_seconds
        self.verify_tls = verify_tls
        self._client = http_client
        self._owns_client = http_client is None
        self._environ = environ

    @classmethod
    def from_settings(
        cls, settings: VaultSettings, *, environ: Mapping[str, str] | None = None
    ) -> VaultClient | None:
        if not settings.enabled or not settings.addr:
            return None
        return cls(
            settings.addr,
            token_env=settings.token_env,
            mount=settings.mount,
            timeout_seconds=settings.timeout_seconds,
            verify_tls=settings.verify_tls,
            environ=environ,
        )

    @property
    def client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(timeout=self.timeout, verify=self.verify_tls)
            self._owns_client = True
        return self._client

    def close(self) -> None:
        if self._client is not None and self._owns_client:
            self._client.close()
            self._client = None

    def _token(self) -> str:
        env = os.environ if self._environ is None else self._environ
        token = env.get(self.token_env, "")
        if not token:
            raise VaultUnavailable(
                f"Vault is enabled but {self.token_env} is not set; failing closed",
                code="vault_token_missing",
            )
        return token

    def read_kv_v2(self, path: str, *, version: int | None = None) -> dict[str, Any]:
        """Read and return only the KV v2 ``data.data`` mapping.

        Raises :class:`VaultUnavailable` for missing tokens, transport errors,
        non-200 responses, or malformed payloads. Response bodies are not placed
        into exceptions or logs.
        """
        token = self._token()
        cleaned = path.strip("/")
        if not cleaned or ".." in cleaned.split("/"):
            raise VaultUnavailable("Invalid Vault secret path", code="vault_invalid_path")
        encoded = "/".join(quote(part, safe="") for part in cleaned.split("/"))
        url = f"{self.addr}/v1/{self.mount}/data/{encoded}"
        params = {"version": str(version)} if version is not None else None
        try:
            response = self.client.get(
                url,
                headers={"X-Vault-Token": token},
                params=params,
            )
        except httpx.HTTPError as exc:
            raise VaultUnavailable("Vault request failed", code="vault_transport_error") from exc
        if response.status_code != 200:
            raise VaultUnavailable(
                f"Vault returned HTTP {response.status_code}",
                code="vault_read_failed",
            )
        try:
            body = response.json()
        except ValueError as exc:
            raise VaultUnavailable("Vault returned invalid JSON", code="vault_invalid_json") from exc
        try:
            data = body["data"]["data"]
        except (KeyError, TypeError) as exc:
            raise VaultUnavailable(
                "Vault response did not contain KV v2 data", code="vault_invalid_payload"
            ) from exc
        if not isinstance(data, dict):
            raise VaultUnavailable("Vault KV v2 data is not an object", code="vault_invalid_payload")
        return dict(data)

    def read_secret(self, path: str, *, version: int | None = None) -> dict[str, Any]:
        return self.read_kv_v2(path, version=version)


def resolve_secret_reference(
    client: VaultClient,
    reference: str,
) -> str:
    """Resolve ``vault://<path>#<key>`` without logging the returned value.

    This helper is intentionally narrow and does not cache values. Missing keys
    fail closed. Secrets should normally be injected directly as environment
    variables; this supports explicit references in local tooling.
    """
    if not reference.startswith("vault://"):
        raise VaultUnavailable("Unsupported secret reference", code="invalid_secret_reference")
    body = reference[len("vault://") :]
    if "#" not in body:
        raise VaultUnavailable(
            "Secret reference must include #key", code="invalid_secret_reference"
        )
    path, key = body.rsplit("#", 1)
    if not path or not key:
        raise VaultUnavailable("Invalid secret reference", code="invalid_secret_reference")
    values = client.read_kv_v2(path)
    if key not in values:
        raise VaultUnavailable("Secret key not found", code="vault_key_missing")
    value = values[key]
    if not isinstance(value, str):
        raise VaultUnavailable("Secret value is not a string", code="vault_value_not_string")
    return value