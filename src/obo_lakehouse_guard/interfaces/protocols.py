"""Protocol interfaces defining boundaries between Auth, Storage, Policy, and SIEM."""

from __future__ import annotations

from typing import Any, Protocol

from obo_lakehouse_guard.domain.models import (
    AuditEvent,
    OboClaims,
    ToolRegistrationRequest,
    ToolSpec,
)


class TokenVerifier(Protocol):
    """Verifies OBO bearer JWTs fail-closed with zero service-principal fallback."""

    def verify_obo_token(self, token: str) -> OboClaims:
        ...


class RefundRepository(Protocol):
    """Operational OLTP repository protected by PostgreSQL native Row-Level Security."""

    def list_refunds(
        self,
        claims: OboClaims,
        *,
        region_filter: str | None = None,
        status_filter: str | None = None,
    ) -> list[dict[str, Any]]:
        ...

    def approve_refund(
        self,
        claims: OboClaims,
        *,
        refund_id: str,
    ) -> dict[str, Any]:
        ...


class LakehouseQueryEngine(Protocol):
    """Analytical Delta Lake query engine with ABAC row filtering and PII masking."""

    def query_orders(
        self,
        claims: OboClaims,
        *,
        region_filter: str | None = None,
        order_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], int]:
        """Return (rows, total_pii_fields_masked)."""
        ...


class ToolRegistry(Protocol):
    """Registry enforcing signed MCP namespaces and Tool Capability Shadowing defense."""

    def list_tools(self) -> list[ToolSpec]:
        ...

    def register_tool(self, request: ToolRegistrationRequest) -> ToolSpec:
        ...

    def resolve_tool(self, requested_name: str) -> ToolSpec:
        ...


class PolicyEnforcer(Protocol):
    """Enforces per-tool scopes, argument schemas, and per-user rate/step budgets."""

    def authorize_invocation(
        self,
        claims: OboClaims,
        tool: ToolSpec,
        arguments: dict[str, Any],
        session_id: str,
    ) -> None:
        ...


class AuditSink(Protocol):
    """Immutable append-only SIEM sink backed by Delta Lake."""

    def record(self, event: AuditEvent) -> None:
        ...

    def query_events(self, limit: int = 200) -> list[dict[str, Any]]:
        ...

    def summary_metrics(self) -> dict[str, Any]:
        ...
