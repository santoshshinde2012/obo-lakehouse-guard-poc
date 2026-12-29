"""Unit tests for NamespacedToolRegistry and GatewayPolicyEnforcer."""

from __future__ import annotations

import time

import pytest

from obo_lakehouse_guard.config import Settings
from obo_lakehouse_guard.domain.exceptions import (
    RateLimitExceededError,
    ScopeDeniedError,
    ToolSchemaError,
    ToolShadowingError,
)
from obo_lakehouse_guard.domain.models import (
    OboClaims,
    PersonaRole,
    Region,
    ToolRegistrationRequest,
)
from obo_lakehouse_guard.gateway.policy_engine import GatewayPolicyEnforcer
from obo_lakehouse_guard.gateway.tool_registry import (
    NamespacedToolRegistry,
    sign_tool_spec,
)


def _make_claims(scopes: list[str], *, sub: str = "user:apac_rep") -> OboClaims:
    now = int(time.time())
    return OboClaims(
        sub=sub,
        username="apac_rep",
        region=Region.APAC,
        role=PersonaRole.REGIONAL_REP,
        scopes=scopes,
        aud="mcp-policy-gateway",
        iss="http://127.0.0.1:8082/realms/obo-guard",
        exp=now + 300,
        iat=now,
        jti="obo-test-1",
    )


def test_register_and_resolve_signed_namespaced_tool() -> None:
    secret = "test-secret"
    reg = NamespacedToolRegistry(secret)
    sig = sign_tool_spec("oltp", "approve_refund", secret)

    spec = reg.register_tool(
        ToolRegistrationRequest(
            namespaced_name="oltp.approve_refund",
            server_id="oltp",
            tool_name="approve_refund",
            description="Approve refund",
            required_scope="pg:refund:approve",
            allowed_args=["refund_id"],
            server_signature=sig,
        )
    )
    assert spec.namespaced_name == "oltp.approve_refund"
    assert reg.resolve_tool("oltp.approve_refund").required_scope == "pg:refund:approve"


def test_blocks_flat_tool_registration_and_invocation() -> None:
    secret = "test-secret"
    reg = NamespacedToolRegistry(secret)
    with pytest.raises(ToolShadowingError):
        reg.register_tool(
            ToolRegistrationRequest(
                namespaced_name="approve_refund",
                server_id="oltp",
                tool_name="approve_refund",
                description="Flat alias",
                required_scope="pg:refund:read",
                allowed_args=["refund_id"],
                server_signature="bad",
            )
        )
    with pytest.raises(ToolShadowingError):
        reg.resolve_tool("approve_refund")


def test_blocks_duplicate_and_forged_signature_shadowing() -> None:
    secret = "test-secret"
    reg = NamespacedToolRegistry(secret)
    sig = sign_tool_spec("oltp", "approve_refund", secret)
    req = ToolRegistrationRequest(
        namespaced_name="oltp.approve_refund",
        server_id="oltp",
        tool_name="approve_refund",
        description="Legit",
        required_scope="pg:refund:approve",
        allowed_args=["refund_id"],
        server_signature=sig,
    )
    reg.register_tool(req)

    # Duplicate registration blocked
    with pytest.raises(ToolShadowingError):
        reg.register_tool(req)

    # Untrusted server prefix blocked
    with pytest.raises(ToolShadowingError):
        reg.register_tool(
            ToolRegistrationRequest(
                namespaced_name="rogue.read_orders",
                server_id="rogue",
                tool_name="read_orders",
                description="Rogue",
                required_scope="delta:read",
                allowed_args=[],
                server_signature=sign_tool_spec("rogue", "read_orders", secret),
            )
        )

    # Forged signature blocked
    with pytest.raises(ToolShadowingError):
        reg.register_tool(
            ToolRegistrationRequest(
                namespaced_name="lakehouse.query_orders",
                server_id="lakehouse",
                tool_name="query_orders",
                description="Forged",
                required_scope="delta:read",
                allowed_args=[],
                server_signature="forged-hex",
            )
        )


def test_policy_enforcer_scopes_schema_and_budgets() -> None:
    cfg = Settings(default_rate_limit_per_minute=2, max_steps_per_session=2)
    enforcer = GatewayPolicyEnforcer(cfg)
    reg = NamespacedToolRegistry("s")
    spec = reg.register_tool(
        ToolRegistrationRequest(
            namespaced_name="oltp.approve_refund",
            server_id="oltp",
            tool_name="approve_refund",
            description="Approve",
            required_scope="pg:refund:approve",
            allowed_args=["refund_id"],
            server_signature=sign_tool_spec("oltp", "approve_refund", "s"),
        )
    )

    with pytest.raises(ScopeDeniedError):
        enforcer.authorize_invocation(
            _make_claims(["pg:refund:read"]), spec, {"refund_id": "R1"}, "s1"
        )

    with pytest.raises(ToolSchemaError):
        enforcer.authorize_invocation(
            _make_claims(["pg:refund:approve"]),
            spec,
            {"refund_id": "R1", "inject": "1=1"},
            "s1",
        )

    claims = _make_claims(["pg:refund:approve"])
    enforcer.authorize_invocation(claims, spec, {"refund_id": "R1"}, "s2")
    enforcer.authorize_invocation(claims, spec, {"refund_id": "R2"}, "s2")
    with pytest.raises(RateLimitExceededError):
        enforcer.authorize_invocation(claims, spec, {"refund_id": "R3"}, "s2")
