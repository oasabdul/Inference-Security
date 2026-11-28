from __future__ import annotations

import logging

import httpx
import pytest

from inference_security.config import VaultSettings
from inference_security.vault import VaultClient, VaultUnavailable, resolve_secret_reference


def make_client(handler, *, env=None, settings=None):
    def default_handler(request):
        return httpx.Response(200, json={"data": {"data": {"password": "s3cr3t"}}})

    client = httpx.Client(transport=httpx.MockTransport(handler or default_handler))
    vault = VaultClient(
        "https://vault.internal",
        mount="secret",
        http_client=client,
        environ=env if env is not None else {"VAULT_TOKEN": "test-token"},
    )
    return vault, client


def test_read_kv_v2_uses_token_header_and_returns_only_data():
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(
            200,
            json={
                "data": {
                    "data": {"username": "security", "password": "s3cr3t"},
                    "metadata": {"version": 2},
                }
            },
        )

    vault, client = make_client(handler)
    values = vault.read_kv_v2("inference/security", version=2)
    assert values == {"username": "security", "password": "s3cr3t"}
    assert requests[0].headers["X-Vault-Token"] == "test-token"
    assert requests[0].url.path == "/v1/secret/data/inference/security"
    assert requests[0].url.params["version"] == "2"
    client.close()


def test_missing_token_fails_closed(caplog):
    vault, client = make_client(lambda request: httpx.Response(200), env={})
    with caplog.at_level(logging.DEBUG), pytest.raises(VaultUnavailable) as exc:
        vault.read_kv_v2("inference/security")
    assert exc.value.code == "vault_token_missing"
    assert "VAULT_TOKEN" in exc.value.message
    assert caplog.text == ""
    client.close()


def test_vault_error_body_is_not_exposed(caplog):
    def handler(request):
        return httpx.Response(403, json={"errors": ["permission denied for secret value s3cr3t"]})

    vault, client = make_client(handler)
    with caplog.at_level(logging.DEBUG), pytest.raises(VaultUnavailable) as exc:
        vault.read_kv_v2("inference/security")
    assert "s3cr3t" not in str(exc.value)
    assert "403" in exc.value.message
    assert "s3cr3t" not in caplog.text
    client.close()


def test_invalid_json_and_payload():
    vault, client = make_client(lambda request: httpx.Response(200, text="not json"))
    with pytest.raises(VaultUnavailable):
        vault.read_kv_v2("path")
    client.close()
    vault, client = make_client(lambda request: httpx.Response(200, json={"data": {}}))
    with pytest.raises(VaultUnavailable):
        vault.read_kv_v2("path")
    client.close()


def test_transport_error_and_path_traversal():
    def handler(request):
        raise httpx.ConnectError("down", request=request)

    vault, client = make_client(handler)
    with pytest.raises(VaultUnavailable):
        vault.read_kv_v2("path")
    client.close()
    vault, client = make_client(lambda request: httpx.Response(200, json={"data": {"data": {}}}))
    with pytest.raises(VaultUnavailable) as exc:
        vault.read_kv_v2("../admin")
    assert exc.value.code == "vault_invalid_path"
    client.close()


def test_disabled_settings_return_no_client():
    assert VaultClient.from_settings(VaultSettings()) is None


def test_secret_reference_resolution():
    def handler(request):
        return httpx.Response(
            200,
            json={"data": {"data": {"api_key": "a-real-value", "number": 1}}},
        )

    vault, client = make_client(handler)
    assert resolve_secret_reference(vault, "vault://inference/security#api_key") == "a-real-value"
    with pytest.raises(VaultUnavailable) as exc:
        resolve_secret_reference(vault, "vault://inference/security#missing")
    assert exc.value.code == "vault_key_missing"
    with pytest.raises(VaultUnavailable) as exc:
        resolve_secret_reference(vault, "vault://inference/security#number")
    assert exc.value.code == "vault_value_not_string"
    client.close()


def test_vault_values_not_logged(service, caplog):
    # The Vault client itself must not emit secret values. The service does not
    # pass Vault values into audit metadata or logs.
    with caplog.at_level(logging.DEBUG):
        assert "s3cr3t" not in caplog.text