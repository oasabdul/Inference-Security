from __future__ import annotations

import shutil
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        shutil.which("opa") is None,
        reason="opa binary is not installed",
    ),
]

POLICIES = Path(__file__).resolve().parents[2] / "policies"


def test_rego_policy_tests_with_local_opa():
    result = subprocess.run(
        ["opa", "test", str(POLICIES), "--format", "json"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr[-2000:]


def test_rego_decision_matches_python_engine(tmp_path):
    import json

    from inference_security.models import Principal, Resource
    from inference_security.policy import PythonPolicyEngine

    policy_input = {
        "principal": {
            "tenant_id": "tenant_acme",
            "key_id": "key_" + "a" * 32,
            "roles": ["tenant_admin"],
            "permissions": [],
            "scopes": ["tenant:read", "model:invoke"],
            "model_access": ["chat"],
            "is_admin": False,
        },
        "action": "tenant:read",
        "resource": {
            "type": "tenant",
            "tenant_id": "tenant_acme",
            "id": "tenant_acme",
            "model": None,
            "attributes": {},
        },
    }
    process = subprocess.run(
        [
            "opa",
            "eval",
            "--format=json",
            "--data",
            str(POLICIES / "authz.rego"),
            "--stdin-input",
            "data.pai.authz.decision",
        ],
        input=json.dumps(policy_input),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert process.returncode == 0, process.stderr[-2000:]
    value = json.loads(process.stdout)["result"][0]["expressions"][0]["value"]
    principal = Principal.model_validate(policy_input["principal"])
    resource = Resource.model_validate(policy_input["resource"])
    python_decision = PythonPolicyEngine().evaluate(principal, "tenant:read", resource)
    assert value["allow"] is python_decision.allowed


def test_full_rego_matrix_matches_python_engine():
    """Start local OPA and compare every role/action/resource combination."""
    from inference_security.models import ALL_ACTION_VALUES, Principal, Resource, Role
    from inference_security.policy import PythonPolicyEngine

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        ["opa", "run", "--server", "--addr", f"127.0.0.1:{port}", str(POLICIES / "authz.rego")],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    client = httpx.Client(timeout=5)
    try:
        for _ in range(100):
            try:
                if client.get(f"{url}/health").status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            pytest.fail("local OPA did not become healthy")
        engine = PythonPolicyEngine()
        for role in [item.value for item in Role]:
            for action in ALL_ACTION_VALUES:
                for tenant in ("tenant_own", "tenant_other"):
                    for health in (False, True):
                        for aggregate in (False, True):
                            for model in ("chat", "embeddings"):
                                resource_type = {
                                    "tenant": "tenant",
                                    "key": "key",
                                    "audit": "audit",
                                    "usage": "usage",
                                    "admin": "admin",
                                    "model": "runtime_health" if health else "model",
                                }[action.split(":", 1)[0]]
                                attributes = {}
                                if health:
                                    attributes["kind"] = "health"
                                if aggregate:
                                    attributes["aggregate"] = True
                                principal = Principal(
                                    tenant_id="tenant_own",
                                    key_id="key_" + "a" * 32,
                                    roles=[role],
                                    permissions=[],
                                    scopes=list(ALL_ACTION_VALUES),
                                    model_access=["*"] if role == "system_admin" else ["chat"],
                                    is_admin=role == "system_admin",
                                )
                                resource = Resource(
                                    type=resource_type,
                                    tenant_id=tenant,
                                    id=tenant,
                                    model=model,
                                    attributes=attributes,
                                )
                                python_decision = engine.evaluate(principal, action, resource)
                                response = client.post(
                                    f"{url}/v1/data/pai/authz/decision",
                                    json={
                                        "input": {
                                            "principal": principal.model_dump(mode="json"),
                                            "action": action,
                                            "resource": resource.model_dump(mode="json"),
                                        }
                                    },
                                )
                                assert response.status_code == 200
                                opa_allowed = response.json().get("result", {}).get("allow")
                                assert opa_allowed is python_decision.allowed, (
                                    role,
                                    action,
                                    tenant,
                                    health,
                                    aggregate,
                                    model,
                                    python_decision.reason,
                                )
    finally:
        client.close()
        process.terminate()
        process.wait(timeout=10)


def test_opa_http_decision_if_configured():
    import os

    from inference_security.opa import OpaClient

    url = os.environ.get("OPA_URL")
    if not url:
        pytest.skip("OPA_URL is not configured")
    client = httpx.Client(timeout=5)
    try:
        opa = OpaClient(url, http_client=client)
        if not opa.health():
            pytest.skip("OPA health endpoint is not ready or policy is not loaded")
        result = opa.evaluate(
            {
                "principal": {
                    "tenant_id": "tenant_acme",
                    "roles": ["api_consumer"],
                    "scopes": ["tenant:read"],
                    "model_access": ["chat"],
                },
                "action": "tenant:read",
                "resource": {"type": "tenant", "tenant_id": "tenant_acme"},
            }
        )
        assert "allow" in result
    finally:
        client.close()
