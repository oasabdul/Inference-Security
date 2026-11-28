from __future__ import annotations

import os

import pytest

from inference_security.vault import VaultClient

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (
            os.environ.get("VAULT_ADDR")
            and os.environ.get("VAULT_TOKEN")
            and os.environ.get("VAULT_TEST_PATH")
        ),
        reason="VAULT_ADDR, VAULT_TOKEN, and VAULT_TEST_PATH are required",
    ),
]


def test_read_real_vault_kv_v2_does_not_log_value(caplog):
    client = VaultClient(os.environ["VAULT_ADDR"])
    try:
        values = client.read_kv_v2(os.environ["VAULT_TEST_PATH"])
        assert isinstance(values, dict)
        assert values
        for value in values.values():
            if isinstance(value, str) and len(value) > 3:
                assert value not in caplog.text
    finally:
        client.close()
