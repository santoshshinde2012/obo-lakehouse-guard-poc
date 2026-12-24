"""Gateway policy enforcer: RBAC scopes, schema validation, and rate/step budgets."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Any

from obo_lakehouse_guard.config import Settings
from obo_lakehouse_guard.domain.exceptions import (
    RateLimitExceededError,
    ScopeDeniedError,
    ToolSchemaError,
)
from obo_lakehouse_guard.domain.models import OboClaims, ToolSpec


class GatewayPolicyEnforcer:
    """Enforces per-tool scope requirements, argument allowlists, and step/rate quotas."""

    def __init__(self, settings: Settings) -> None:
        self._rate_limit = settings.default_rate_limit_per_minute
        self._max_steps = settings.max_steps_per_session
        self._user_timestamps: dict[str, deque[float]] = defaultdict(deque)
        self._session_steps: dict[str, int] = defaultdict(int)

    def authorize_invocation(
        self,
        claims: OboClaims,
        tool: ToolSpec,
        arguments: dict[str, Any],
        session_id: str,
    ) -> None:
        # 1. Per-tool OBO scope check
        if tool.required_scope not in claims.scopes:
            raise ScopeDeniedError(
                f"User '{claims.username}' lacks required scope '{tool.required_scope}' "
                f"for tool '{tool.namespaced_name}' (granted: {claims.scopes})."
            )

        # 2. Strict argument schema allowlist
        unknown_args = set(arguments.keys()) - set(tool.allowed_args)
        if unknown_args:
            raise ToolSchemaError(
                f"Unexpected argument(s) {sorted(unknown_args)} for tool '{tool.namespaced_name}'."
            )

        # 3. Per-user sliding 60-second rate budget
        now = time.monotonic()
        bucket = self._user_timestamps[claims.sub]
        while bucket and now - bucket[0] > 60.0:
            bucket.popleft()
        if len(bucket) >= self._rate_limit:
            raise RateLimitExceededError(
                f"User '{claims.username}' exceeded gateway rate budget ({self._rate_limit}/min)."
            )
        bucket.append(now)

        # 4. Per-session step budget
        self._session_steps[session_id] += 1
        if self._session_steps[session_id] > self._max_steps:
            raise RateLimitExceededError(
                f"Session '{session_id}' exceeded max agent step budget ({self._max_steps})."
            )
