from __future__ import annotations

import httpx
import pytest

from inference_security.models import (
    ALL_ACTION_VALUES,
    Principal,
    Resource,
    Role,
)
from inference_security.opa import (
    OpaClient,
    OpaCliEvaluator,
    OpaPolicyEngine,
)
from inference_security.policy import (
    PythonPolicyEngine,
    effective_permissions,
    is_system_admin,
)
from inference_security.runner import CommandResult

ROLES = [role.value for role in Role]
ACTIONS = list(ALL_ACTION_VALUES)


def resource_for(action: str, tenant: str, *, health: bool, aggregate: bool, model: str) -> Resource:
    kind = action.split(":", 1)[0]
    resource_type = {
        "tenant": "tenant",
        "key": "key",
        "audit": "audit",
        "usage": "usage",
        "admin": "admin",
        "model": "runtime_health" if health else "model",
    }[kind]
    attributes = {}
    if health:
        attributes["kind"] = "health"
    if aggregate:
        attributes["aggregate"] = True
    return Resource(
        type=resource_type,
        tenant_id=tenant,
        id=tenant,
        model=model,
        attributes=attributes,
    )


def expected_allow(
    role: str,
    action: str,
    tenant: str,
    *,
    health: bool,
    aggregate: bool,
    model: str,
) -> bool:
    """Independent matrix, intentionally not derived from policy.py."""
    if role == "system_admin":
        return True
    if action.startswith("admin:"):
        return False
    own = tenant == "own"
    if role == "tenant_admin":
        if action in {
            "tenant:read",
            "tenant:write",
            "key:read",
            "key:create",
            "key:rotate",
            "key:revoke",
            "audit:read",
            "usage:read",
        }:
            return own
        if action == "model:invoke":
            if not own:
                return False
            return True if health else model == "chat"
        return False
    if role == "infra_operator":
        if action in {"tenant:read", "key:read"}:
            return True
        if action == "audit:read":
            return own
        if action == "model:invoke":
            return health
        if action == "usage:read":
            return aggregate
        return False
    if role == "monitoring_readonly":
        if action == "tenant:read":
            return own
        if action == "model:invoke":
            return health and own
        if action == "usage:read":
            return aggregate and own
        return False
    if role == "api_consumer":
        if action == "tenant:read":
            return own
        if action == "model:invoke":
            if not own:
                return False
            return True if health else model == "chat"
        if action == "usage:read":
            return own
        return False
    return False


def principal(role: str) -> Principal:
    return Principal(
        tenant_id="tenant_own",
        key_id="key_0123456789abcdef0123456789abcdef",
        roles=[role],
        permissions=[],
        scopes=list(ACTIONS),
        model_access=["*"] if role == "system_admin" else ["chat"],
        is_admin=role == "system_admin",
    )


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("action", ACTIONS)
def test_full_role_action_resource_matrix(role, action):
    engine = PythonPolicyEngine()
    for tenant_label, tenant_id in (("own", "tenant_own"), ("other", "tenant_other")):
        for health in (False, True):
            for aggregate in (False, True):
                for model in ("chat", "embeddings"):
                    decision = engine.evaluate(
                        principal(role),
                        action,
                        resource_for(
                            action,
                            tenant_id,
                            health=health,
                            aggregate=aggregate,
                            model=model,
                        ),
                    )
                    expected = expected_allow(
                        role,
                        action,
                        tenant_label,
                        health=health,
                        aggregate=aggregate,
                        model=model,
                    )
                    assert decision.allowed is expected, (
                        role,
                        action,
                        tenant_label,
                        health,
                        aggregate,
                        model,
                        decision,
                    )


def test_deny_by_default_and_input_validation():
    engine = PythonPolicyEngine()
    base = principal("api_consumer")
    tenant_resource = Resource(type="tenant", tenant_id="tenant_own", id="tenant_own")
    assert engine.evaluate(base, "tenant:read", tenant_resource).allowed is True
    assert engine.evaluate(base, "unknown:action", tenant_resource).allowed is False
    assert engine.evaluate(
        base, "tenant:read", Resource(type="model", tenant_id="tenant_own")
    ).reason == "resource_type_mismatch"
    assert engine.evaluate(
        base, "tenant:read", Resource(type="tenant", tenant_id=None)
    ).reason == "resource_tenant_required"
    no_roles = Principal(tenant_id="tenant_own", scopes=list(ACTIONS))
    assert engine.evaluate(no_roles, "tenant:read", tenant_resource).reason == "no_roles"
    unknown = Principal(
        tenant_id="tenant_own", roles=["root"], scopes=list(ACTIONS)
    )
    assert engine.evaluate(unknown, "tenant:read", tenant_resource).reason == "unknown_role"
    assert engine.ready()[0] is True


def test_missing_scope_denies_even_for_system_admin():
    engine = PythonPolicyEngine()
    limited = Principal(
        tenant_id="tenant_system",
        roles=["system_admin"],
        scopes=["tenant:read"],
        model_access=["*"],
    )
    allowed = engine.evaluate(
        limited, "tenant:read", Resource(type="tenant", tenant_id="tenant_acme")
    )
    denied = engine.evaluate(
        limited, "tenant:write", Resource(type="tenant", tenant_id="tenant_acme")
    )
    assert allowed.allowed is True
    assert denied.allowed is False
    assert denied.reason == "action_outside_key_scopes"


def test_explicit_permissions_are_own_only_and_not_admin():
    engine = PythonPolicyEngine()
    granted = Principal(
        tenant_id="tenant_own",
        roles=["api_consumer"],
        permissions=["key:create", "admin:write"],
        scopes=list(ACTIONS),
        model_access=["chat"],
    )
    own = engine.evaluate(
        granted, "key:create", Resource(type="key", tenant_id="tenant_own")
    )
    other = engine.evaluate(
        granted, "key:create", Resource(type="key", tenant_id="tenant_other")
    )
    admin = engine.evaluate(
        granted, "admin:write", Resource(type="admin", tenant_id="tenant_own")
    )
    assert own.allowed is True
    assert own.reason == "allowed_by_explicit_permission"
    assert other.allowed is False
    assert other.reason == "cross_tenant_denied"
    assert admin.allowed is False


def test_is_admin_flag_does_not_grant_admin_actions():
    engine = PythonPolicyEngine()
    spoofed = Principal(
        tenant_id="tenant_own",
        roles=["api_consumer"],
        scopes=list(ACTIONS),
        model_access=["chat"],
        is_admin=True,
    )
    assert engine.evaluate(
        spoofed, "admin:write", Resource(type="admin", tenant_id="tenant_own")
    ).allowed is False
    assert is_system_admin(["api_consumer"]) is False
    assert is_system_admin(["system_admin"]) is True


def test_effective_permissions_intersect_scopes():
    permissions = effective_permissions(
        ["tenant_admin"],
        ["key:create", "admin:write", "unknown"],
        ["tenant:read", "key:create", "model:invoke"],
    )
    assert permissions == ["key:create", "model:invoke", "tenant:read"]
    assert effective_permissions([], [], ["tenant:read"]) == []


class RunnerStub:
    def __init__(self, result, *, available=True):
        self.result = result
        self.available = available
        self.argv = None

    def which(self, program):
        return program if self.available else None

    def run(self, argv, *, timeout):
        self.argv = list(argv)
        return self.result


def test_opa_cli_evaluator_parses_result(tmp_path):
    policy = tmp_path / "policy.rego"
    policy.write_text("package pai.authz\n\ndecision := {\"allow\": true}\n", encoding="utf-8")
    data = tmp_path / "data.json"
    data.write_text('{"principal": {}, "action": "x", "resource": {}}', encoding="utf-8")
    output = '{"result":[{"expressions":[{"value":{"allow":true,"reason":"ok"}}]}]}'
    runner = RunnerStub(CommandResult(argv=[], returncode=0, stdout=output))
    evaluator = OpaCliEvaluator(runner=runner, binary="opa")
    value = evaluator.evaluate_file(policy, data)
    assert value == {"allow": True, "reason": "ok"}
    assert runner.argv is not None
    assert runner.argv[-1] == "data.pai.authz.decision"
    assert "--input" in runner.argv


def test_opa_cli_evaluator_fails_cleanly(tmp_path):
    from inference_security.errors import ExternalToolError

    policy = tmp_path / "policy.rego"
    policy.write_text("package pai.authz\n", encoding="utf-8")
    data = tmp_path / "data.json"
    data.write_text("{}", encoding="utf-8")
    missing = OpaCliEvaluator(runner=RunnerStub(CommandResult(argv=[], returncode=1), available=False))
    assert missing.available() is False
    failed = OpaCliEvaluator(
        runner=RunnerStub(CommandResult(argv=[], returncode=2, error="boom"))
    )
    with pytest.raises(ExternalToolError):
        failed.evaluate_file(policy, data)
    bad_output = OpaCliEvaluator(
        runner=RunnerStub(CommandResult(argv=[], returncode=0, stdout="not-json"))
    )
    with pytest.raises(ExternalToolError):
        bad_output.evaluate_file(policy, data)


def test_opa_http_engine_fails_closed_on_errors():
    def connect_error(request):
        raise httpx.ConnectError("unreachable", request=request)

    client = httpx.Client(transport=httpx.MockTransport(connect_error))
    engine = OpaPolicyEngine(
        OpaClient("http://opa.invalid", http_client=client)
    )
    decision = engine.evaluate(
        principal("system_admin"),
        "tenant:read",
        Resource(type="tenant", tenant_id="tenant_own"),
    )
    assert decision.allowed is False
    assert decision.reason == "opa_unavailable_fail_closed"
    assert engine.ready() == (False, "opa unavailable")
    client.close()


def test_opa_http_engine_uses_decision_and_health():
    def handler(request):
        if request.url.path == "/health":
            return httpx.Response(200, text="{}")
        import json

        body = json.loads(request.content)
        assert "input" in body
        return httpx.Response(
            200,
            json={"result": {"allow": True, "reason": "opa allows"}},
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    engine = OpaPolicyEngine(OpaClient("http://opa.test", http_client=client))
    decision = engine.evaluate(
        principal("api_consumer"),
        "tenant:read",
        Resource(type="tenant", tenant_id="tenant_own"),
    )
    assert decision.allowed is True
    assert decision.policy_source == "opa"
    assert engine.ready()[0] is True
    client.close()


def test_opa_http_invalid_result_denies():
    def handler(request):
        return httpx.Response(200, json={"result": {"allow": "yes"}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    engine = OpaPolicyEngine(OpaClient("http://opa.test", http_client=client))
    decision = engine.evaluate(
        principal("system_admin"),
        "tenant:read",
        Resource(type="tenant", tenant_id="tenant_own"),
    )
    assert decision.allowed is False
    client.close()