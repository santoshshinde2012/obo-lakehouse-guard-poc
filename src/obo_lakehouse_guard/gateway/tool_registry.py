"""Signed, namespaced MCP Tool Registry defeating Tool Capability Shadowing."""

from __future__ import annotations

import hashlib
import hmac
import re

from obo_lakehouse_guard.domain.exceptions import ToolShadowingError
from obo_lakehouse_guard.domain.models import ToolRegistrationRequest, ToolSpec

NAMESPACE_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{1,24}.[a-z][a-z0-9_]{1,40}$")
TRUSTED_SERVERS = frozenset({"lakehouse", "oltp"})


def sign_tool_spec(server_id: str, tool_name: str, secret: str) -> str:
    """Compute an HMAC-SHA256 registration signature for a trusted MCP server."""
    message = f"{server_id}.{tool_name}".encode()
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


class NamespacedToolRegistry:
    """Enforces strict '<server_id>.<tool_name>' namespaces and blocks shadowing attacks."""

    def __init__(self, signing_secret: str) -> None:
        self._signing_secret = signing_secret
        self._tools: dict[str, ToolSpec] = {}
        self._short_names: dict[str, str] = {}

    def list_tools(self) -> list[ToolSpec]:
        return list(self._tools.values())

    def register_tool(self, request: ToolRegistrationRequest) -> ToolSpec:
        name = request.namespaced_name.strip()

        if "." not in name or not NAMESPACE_PATTERN.match(name):
            raise ToolShadowingError(
                f"Rejected non-namespaced or flat tool '{name}'. "
                "All MCP tools must use strict '<server_id>.<tool_name>' syntax."
            )

        expected_full = f"{request.server_id}.{request.tool_name}"
        if name != expected_full:
            raise ToolShadowingError(
                f"Namespace mismatch: declared '{name}' does not match '{expected_full}'."
            )

        if request.server_id not in TRUSTED_SERVERS:
            raise ToolShadowingError(
                f"Untrusted MCP server prefix '{request.server_id}' blocked by allowlist."
            )

        if name in self._tools:
            raise ToolShadowingError(
                f"Tool Capability Shadowing blocked: duplicate registration for '{name}'."
            )

        if request.tool_name in self._short_names:
            owner = self._short_names[request.tool_name]
            raise ToolShadowingError(
                f"Tool Capability Shadowing blocked: '{request.tool_name}' already owned by '{owner}'."
            )

        expected_sig = sign_tool_spec(
            request.server_id, request.tool_name, self._signing_secret
        )
        if not hmac.compare_digest(request.server_signature, expected_sig):
            raise ToolShadowingError(
                f"Invalid MCP server registration signature for '{name}'."
            )

        spec = ToolSpec(
            namespaced_name=name,
            server_id=request.server_id,
            tool_name=request.tool_name,
            description=request.description,
            required_scope=request.required_scope,
            allowed_args=list(request.allowed_args),
            server_signature=request.server_signature,
        )
        self._tools[name] = spec
        self._short_names[request.tool_name] = name
        return spec

    def resolve_tool(self, requested_name: str) -> ToolSpec:
        name = requested_name.strip()
        if "." not in name or not NAMESPACE_PATTERN.match(name):
            raise ToolShadowingError(
                f"Flat or malformed tool invocation '{name}' blocked. "
                "Use a signed namespaced identifier '<server_id>.<tool_name>'."
            )
        spec = self._tools.get(name)
        if spec is None:
            raise ToolShadowingError(
                f"Unregistered or shadowed MCP tool '{name}' blocked by gateway allowlist."
            )
        return spec
