"""FastAPI Namespaced MCP Policy Gateway (port 8102)."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse

from obo_lakehouse_guard.audit.delta_siem import DeltaSiemSink
from obo_lakehouse_guard.auth.obo_service import OboTokenService
from obo_lakehouse_guard.config import Settings, load_settings
from obo_lakehouse_guard.domain.exceptions import SecurityError, TokenValidationError
from obo_lakehouse_guard.domain.models import (
    AuditEvent,
    OboClaims,
    PersonaRole,
    Region,
    ToolCallRequest,
    ToolCallResult,
    ToolRegistrationRequest,
)
from obo_lakehouse_guard.gateway.policy_engine import GatewayPolicyEnforcer
from obo_lakehouse_guard.gateway.tool_registry import (
    NamespacedToolRegistry,
    sign_tool_spec,
)
from obo_lakehouse_guard.interfaces.protocols import (
    AuditSink,
    LakehouseQueryEngine,
    PolicyEnforcer,
    RefundRepository,
    TokenVerifier,
    ToolRegistry,
)
from obo_lakehouse_guard.storage.delta_abac import DeltaAbacEngine
from obo_lakehouse_guard.storage.postgres_rls import PostgresRlsRepository


def register_default_tools(registry: ToolRegistry, signing_secret: str) -> None:
    """Register the three canonical signed MCP tools for the Order & Refund Assistant."""
    defaults = [
        ToolRegistrationRequest(
            namespaced_name="lakehouse.query_orders",
            server_id="lakehouse",
            tool_name="query_orders",
            description="Query Delta Lake orders_gold with OBO ABAC row filters and PII masking.",
            required_scope="delta:read",
            allowed_args=["region", "order_id", "limit"],
            server_signature=sign_tool_spec(
                "lakehouse", "query_orders", signing_secret
            ),
        ),
        ToolRegistrationRequest(
            namespaced_name="oltp.list_refunds",
            server_id="oltp",
            tool_name="list_refunds",
            description="List PostgreSQL refund_requests enforced by native Row-Level Security.",
            required_scope="pg:refund:read",
            allowed_args=["region", "status"],
            server_signature=sign_tool_spec("oltp", "list_refunds", signing_secret),
        ),
        ToolRegistrationRequest(
            namespaced_name="oltp.approve_refund",
            server_id="oltp",
            tool_name="approve_refund",
            description="Approve a pending refund in PostgreSQL (requires finance_admin + pg:refund:approve).",
            required_scope="pg:refund:approve",
            allowed_args=["refund_id"],
            server_signature=sign_tool_spec("oltp", "approve_refund", signing_secret),
        ),
    ]
    for req in defaults:
        registry.register_tool(req)


def create_gateway_app(
    *,
    settings: Settings | None = None,
    token_verifier: TokenVerifier | None = None,
    refund_repo: RefundRepository | None = None,
    lakehouse_engine: LakehouseQueryEngine | None = None,
    tool_registry: ToolRegistry | None = None,
    policy_enforcer: PolicyEnforcer | None = None,
    audit_sink: AuditSink | None = None,
) -> FastAPI:
    """Build the dependency-injected FastAPI Namespaced MCP Policy Gateway."""
    cfg = settings or load_settings()
    verifier = token_verifier or OboTokenService(cfg)
    repo = refund_repo or PostgresRlsRepository(cfg)
    lakehouse = lakehouse_engine or DeltaAbacEngine(cfg)
    registry = tool_registry or NamespacedToolRegistry(cfg.tool_registry_signing_secret)
    if not registry.list_tools():
        register_default_tools(registry, cfg.tool_registry_signing_secret)
    enforcer = policy_enforcer or GatewayPolicyEnforcer(cfg)
    siem = audit_sink or DeltaSiemSink(cfg)

    app = FastAPI(
        title="OBO Lakehouse Guard — Namespaced MCP Policy Gateway",
        version="0.1.0",
    )

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "audience": cfg.gateway_audience,
            "fail_closed": not cfg.allow_service_principal_fallback,
            "registered_tools": [t.namespaced_name for t in registry.list_tools()],
        }

    @app.get("/v1/tools")
    def list_tools() -> list[dict[str, Any]]:
        return [t.model_dump() for t in registry.list_tools()]

    @app.post("/v1/tools/register")
    def register_tool(req: ToolRegistrationRequest) -> Any:
        try:
            spec = registry.register_tool(req)
            siem.record(
                AuditEvent(
                    decision="ALLOW",
                    decision_code="ALLOW_TOOL_REGISTERED",
                    http_status=201,
                    user_sub="system:mcp-registry",
                    username="mcp-registry",
                    role="control_plane",
                    region_claim="ALL",
                    rls_filter_applied="n/a",
                    tool_name=spec.namespaced_name,
                    required_scope=spec.required_scope,
                    granted_scopes="registry:write",
                    detail=f"Registered signed tool '{spec.namespaced_name}'.",
                )
            )
            return JSONResponse(status_code=201, content=spec.model_dump())
        except SecurityError as exc:
            siem.record(
                AuditEvent(
                    decision="SECURITY_ALERT",
                    decision_code=exc.decision_code,
                    http_status=exc.status_code,
                    user_sub="untrusted:mcp-server",
                    username=req.server_id or "unknown_server",
                    role="untrusted",
                    region_claim="NONE",
                    rls_filter_applied="blocked",
                    tool_name=req.namespaced_name,
                    required_scope=req.required_scope,
                    granted_scopes="",
                    detail=str(exc),
                )
            )
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "decision": "SECURITY_ALERT",
                    "decision_code": exc.decision_code,
                    "detail": str(exc),
                },
            )

    @app.post("/v1/mcp/invoke")
    def invoke_tool(
        request: ToolCallRequest,
        authorization: str | None = Header(default=None),
    ) -> Any:
        # Step 1: Extract and verify OBO Bearer JWT (fail-closed, zero SP fallback)
        token = ""
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()

        try:
            claims: OboClaims = verifier.verify_obo_token(token)
        except TokenValidationError as exc:
            siem.record(
                AuditEvent(
                    decision="DENY",
                    decision_code=exc.decision_code,
                    http_status=exc.status_code,
                    user_sub="anonymous",
                    username="unauthenticated",
                    role="none",
                    region_claim="NONE",
                    rls_filter_applied="fail-closed (0 queries executed)",
                    tool_name=request.tool_name,
                    required_scope="valid_obo_jwt",
                    granted_scopes="",
                    prompt_hash=request.prompt_hash,
                    session_id=request.session_id,
                    detail=str(exc),
                )
            )
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "decision": "DENY",
                    "decision_code": exc.decision_code,
                    "detail": str(exc),
                    "queries_executed": 0,
                },
            )

        # Step 2: Resolve signed namespaced MCP tool (blocks Tool Capability Shadowing)
        try:
            tool_spec = registry.resolve_tool(request.tool_name)
        except SecurityError as exc:
            siem.record(
                AuditEvent(
                    decision="SECURITY_ALERT",
                    decision_code=exc.decision_code,
                    http_status=exc.status_code,
                    user_sub=claims.sub,
                    username=claims.username,
                    role=claims.role.value,
                    region_claim=claims.region.value,
                    rls_filter_applied="blocked_pre_execution",
                    tool_name=request.tool_name,
                    required_scope="registered_namespace",
                    granted_scopes=" ".join(claims.scopes),
                    prompt_hash=request.prompt_hash,
                    session_id=request.session_id,
                    detail=str(exc),
                )
            )
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "decision": "SECURITY_ALERT",
                    "decision_code": exc.decision_code,
                    "detail": str(exc),
                },
            )

        # Step 3: Enforce OBO scopes, argument schema, and rate/step budgets
        try:
            enforcer.authorize_invocation(
                claims, tool_spec, request.arguments, request.session_id
            )
        except SecurityError as exc:
            siem.record(
                AuditEvent(
                    decision="DENY",
                    decision_code=exc.decision_code,
                    http_status=exc.status_code,
                    user_sub=claims.sub,
                    username=claims.username,
                    role=claims.role.value,
                    region_claim=claims.region.value,
                    rls_filter_applied="blocked_pre_execution",
                    tool_name=tool_spec.namespaced_name,
                    required_scope=tool_spec.required_scope,
                    granted_scopes=" ".join(claims.scopes),
                    prompt_hash=request.prompt_hash,
                    session_id=request.session_id,
                    detail=str(exc),
                )
            )
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "decision": "DENY",
                    "decision_code": exc.decision_code,
                    "detail": str(exc),
                },
            )

        # Step 4: Execute downstream engine with verified OBO identity
        rls_label = (
            "ALL (finance_admin)"
            if claims.role == PersonaRole.FINANCE_ADMIN and claims.region == Region.ALL
            else f"region='{claims.region.value}'"
        )

        try:
            rows: list[dict[str, Any]] = []
            pii_masked = 0
            if tool_spec.namespaced_name == "lakehouse.query_orders":
                rows, pii_masked = lakehouse.query_orders(
                    claims,
                    region_filter=request.arguments.get("region"),
                    order_id=request.arguments.get("order_id"),
                    limit=int(request.arguments.get("limit", 50)),
                )
            elif tool_spec.namespaced_name == "oltp.list_refunds":
                rows = repo.list_refunds(
                    claims,
                    region_filter=request.arguments.get("region"),
                    status_filter=request.arguments.get("status"),
                )
            elif tool_spec.namespaced_name == "oltp.approve_refund":
                refund_id = str(request.arguments.get("refund_id", "")).strip()
                if not refund_id:
                    raise SecurityError(
                        "refund_id is required for oltp.approve_refund.",
                        decision_code="DENY_INVALID_ARGUMENTS",
                    )
                updated = repo.approve_refund(claims, refund_id=refund_id)
                rows = [updated]
        except SecurityError as exc:
            siem.record(
                AuditEvent(
                    decision="DENY",
                    decision_code=exc.decision_code,
                    http_status=exc.status_code,
                    user_sub=claims.sub,
                    username=claims.username,
                    role=claims.role.value,
                    region_claim=claims.region.value,
                    rls_filter_applied=rls_label,
                    tool_name=tool_spec.namespaced_name,
                    required_scope=tool_spec.required_scope,
                    granted_scopes=" ".join(claims.scopes),
                    prompt_hash=request.prompt_hash,
                    session_id=request.session_id,
                    detail=str(exc),
                )
            )
            return JSONResponse(
                status_code=exc.status_code,
                content={
                    "decision": "DENY",
                    "decision_code": exc.decision_code,
                    "detail": str(exc),
                },
            )

        siem.record(
            AuditEvent(
                decision="ALLOW",
                decision_code="ALLOW_OBO_AUTHORIZED",
                http_status=200,
                user_sub=claims.sub,
                username=claims.username,
                role=claims.role.value,
                region_claim=claims.region.value,
                rls_filter_applied=rls_label,
                tool_name=tool_spec.namespaced_name,
                required_scope=tool_spec.required_scope,
                granted_scopes=" ".join(claims.scopes),
                row_count=len(rows),
                pii_fields_masked=pii_masked,
                prompt_hash=request.prompt_hash,
                session_id=request.session_id,
                detail=(
                    f"Executed {tool_spec.namespaced_name} as {claims.sub} "
                    f"(rls={rls_label}, rows={len(rows)}, pii_masked={pii_masked})."
                ),
            )
        )

        return ToolCallResult(
            decision="ALLOW",
            tool_name=tool_spec.namespaced_name,
            user_sub=claims.sub,
            region_enforced=claims.region.value,
            role_enforced=claims.role.value,
            row_count=len(rows),
            pii_fields_masked=pii_masked,
            rows=rows,
            metadata={
                "rls_filter_applied": rls_label,
                "actor": claims.act_sub,
                "jti": claims.jti,
            },
        )

    @app.get("/v1/siem/events")
    def siem_events(limit: int = 200) -> list[dict[str, Any]]:
        return siem.query_events(limit=limit)

    @app.get("/v1/siem/summary")
    def siem_summary() -> dict[str, Any]:
        return siem.summary_metrics()

    @app.get("/v1/baselines/unprotected")
    def unprotected_baselines() -> dict[str, int]:
        """Fixture counts from DuckDB and the PostgreSQL admin connection."""
        eu_orders = (
            lakehouse.count_orders_unprotected_baseline("EU")
            if isinstance(lakehouse, DeltaAbacEngine)
            else 0
        )
        eu_refunds = (
            repo.count_refunds_unprotected_baseline("EU")
            if isinstance(repo, PostgresRlsRepository)
            else 0
        )
        return {
            "diagnostic_eu_orders": eu_orders,
            "diagnostic_eu_refunds": eu_refunds,
        }

    return app


app = create_gateway_app()
