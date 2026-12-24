"""Typed security exception hierarchy for fail-closed policy enforcement."""

from __future__ import annotations


class SecurityError(Exception):
    """Base exception for all security policy violations."""

    status_code: int = 403
    decision_code: str = "DENY_SECURITY_VIOLATION"

    def __init__(self, message: str, *, decision_code: str | None = None) -> None:
        super().__init__(message)
        if decision_code:
            self.decision_code = decision_code


class TokenValidationError(SecurityError):
    """Raised when an OBO JWT is missing, malformed, or fails signature/claim checks."""

    status_code: int = 401
    decision_code: str = "DENY_INVALID_TOKEN"


class TokenExpiredError(TokenValidationError):
    """Raised when an OBO JWT has expired (strict fail-closed, zero SP fallback)."""

    status_code: int = 401
    decision_code: str = "DENY_TOKEN_EXPIRED"


class ScopeDeniedError(SecurityError):
    """Raised when a valid OBO token lacks the required tool scope."""

    status_code: int = 403
    decision_code: str = "DENY_INSUFFICIENT_SCOPE"


class ToolShadowingError(SecurityError):
    """Raised when a flat, colliding, duplicate, or untrusted MCP tool is detected."""

    status_code: int = 403
    decision_code: str = "SECURITY_ALERT_TOOL_SHADOWING"


class RateLimitExceededError(SecurityError):
    """Raised when a user exceeds their per-minute gateway or step budget."""

    status_code: int = 429
    decision_code: str = "DENY_RATE_LIMIT"


class ToolSchemaError(SecurityError):
    """Raised when tool invocation arguments fail strict schema validation."""

    status_code: int = 422
    decision_code: str = "DENY_INVALID_ARGUMENTS"
