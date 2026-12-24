"""Domain models for personas, OBO claims, MCP tools, and Delta SIEM events."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class Region(StrEnum):
    APAC = "APAC"
    EU = "EU"
    NA = "NA"
    ALL = "ALL"


class PersonaRole(StrEnum):
    REGIONAL_REP = "regional_rep"
    FINANCE_ADMIN = "finance_admin"


class UserPersona(BaseModel):
    """Directory persona representing a human user of the Order & Refund Assistant."""

    username: str
    sub: str
    display_name: str
    region: Region
    role: PersonaRole
    allowed_scopes: list[str]
    can_view_unmasked_pii: bool = False


class OboClaims(BaseModel):
    """Verified RFC 8693 On-Behalf-Of (OBO) JWT claims extracted at the gateway."""

    sub: str
    username: str
    region: Region
    role: PersonaRole
    scopes: list[str]
    aud: str
    iss: str
    exp: int
    iat: int
    jti: str
    act_sub: str = Field(
        default="agent:order-refund-assistant",
        description="RFC 8693 actor claim identifying the delegated agent.",
    )
    token_use: str = "obo"


class ToolSpec(BaseModel):
    """Metadata and security contract for a registered namespaced MCP tool."""

    namespaced_name: str = Field(
        description="Strict '<server_id>.<tool_name>' identifier.",
    )
    server_id: str
    tool_name: str
    description: str
    required_scope: str
    allowed_args: list[str]
    server_signature: str = Field(
        description="HMAC-SHA256 registration signature proving server authority.",
    )


class ToolRegistrationRequest(BaseModel):
    """Request payload for registering an MCP tool with the Policy Gateway."""

    namespaced_name: str
    server_id: str
    tool_name: str
    description: str
    required_scope: str
    allowed_args: list[str] = Field(default_factory=list)
    server_signature: str


class ToolCallRequest(BaseModel):
    """Agent invocation request sent to the MCP Policy Gateway."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    prompt_hash: str = Field(
        default="sha256:interactive",
        description="Hash of the user prompt for end-to-end SIEM lineage.",
    )
    session_id: str = Field(default_factory=lambda: f"sess-{uuid4().hex[:8]}")


class ToolCallResult(BaseModel):
    """Structured response returned from an authorized MCP tool execution."""

    decision: str = "ALLOW"
    tool_name: str
    user_sub: str
    region_enforced: str
    role_enforced: str
    row_count: int
    pii_fields_masked: int = 0
    rows: list[dict[str, Any]] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AuditEvent(BaseModel):
    """Immutable SIEM audit record persisted to Delta Lake."""

    event_id: str = Field(default_factory=lambda: f"evt-{uuid4().hex[:12]}")
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    decision: str  # ALLOW | DENY | SECURITY_ALERT
    decision_code: str
    http_status: int
    user_sub: str
    username: str
    role: str
    region_claim: str
    rls_filter_applied: str
    tool_name: str
    required_scope: str
    granted_scopes: str
    row_count: int = 0
    pii_fields_masked: int = 0
    prompt_hash: str = ""
    session_id: str = ""
    detail: str = ""
