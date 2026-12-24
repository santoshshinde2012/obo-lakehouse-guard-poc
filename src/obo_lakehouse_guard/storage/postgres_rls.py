"""PostgreSQL 17 operational repository protected by native Row-Level Security (RLS)."""

from __future__ import annotations

from typing import Any

import psycopg
from psycopg.rows import dict_row

from obo_lakehouse_guard.config import Settings
from obo_lakehouse_guard.domain.exceptions import ScopeDeniedError
from obo_lakehouse_guard.domain.models import OboClaims


class PostgresRlsRepository:
    """Queries and mutates refund_requests using a NOBYPASSRLS Postgres app_user.

    Every query executes inside a transaction that binds transaction-local session
    settings (set_config(..., is_local=true)) strictly from verified OBO JWT claims:
      - app.user_id
      - app.current_region
      - app.current_role

    PostgreSQL native RLS policies enforce row visibility and mutation rights
    inside the database engine itself.
    """

    def __init__(self, settings: Settings) -> None:
        self._app_dsn = settings.postgres_app_dsn
        self._admin_dsn = settings.postgres_admin_dsn

    def _bind_obo_session(self, cur: psycopg.Cursor[Any], claims: OboClaims) -> None:
        cur.execute("SELECT set_config('app.user_id', %s, true)", (claims.sub,))
        cur.execute("SELECT set_config('app.current_region', %s, true)", (claims.region.value,))
        cur.execute("SELECT set_config('app.current_role', %s, true)", (claims.role.value,))

    def list_refunds(
        self,
        claims: OboClaims,
        *,
        region_filter: str | None = None,
        status_filter: str | None = None,
    ) -> list[dict[str, Any]]:
        with psycopg.connect(self._app_dsn, row_factory=dict_row) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    self._bind_obo_session(cur, claims)
                    clauses: list[str] = []
                    params: list[Any] = []
                    if region_filter and region_filter.upper() != "ALL":
                        clauses.append("region = %s")
                        params.append(region_filter.upper())
                    if status_filter:
                        clauses.append("status = %s")
                        params.append(status_filter.upper())

                    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
                    cur.execute(
                        f"""
                        SELECT refund_id, order_id, region, customer_name,
                               amount_usd::float AS amount_usd, reason, status, approved_by
                        FROM refund_requests
                        {where_sql}
                        ORDER BY refund_id
                        """,
                        params,
                    )
                    return [dict(row) for row in cur.fetchall()]

    def approve_refund(
        self,
        claims: OboClaims,
        *,
        refund_id: str,
    ) -> dict[str, Any]:
        with psycopg.connect(self._app_dsn, row_factory=dict_row) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    self._bind_obo_session(cur, claims)
                    cur.execute(
                        """
                        UPDATE refund_requests
                        SET status = 'APPROVED', approved_by = %s
                        WHERE refund_id = %s
                        RETURNING refund_id, order_id, region, customer_name,
                                  amount_usd::float AS amount_usd, reason, status, approved_by
                        """,
                        (claims.sub, refund_id),
                    )
                    row = cur.fetchone()
                    if row is None:
                        raise ScopeDeniedError(
                            f"Refund {refund_id!r} not found or blocked by PostgreSQL RLS policy."
                        )
                    return dict(row)

    def get_refund_status_admin(self, refund_id: str) -> dict[str, Any] | None:
        """Read-only verification helper for tests/experiments (never exposed as an MCP tool)."""
        with psycopg.connect(self._admin_dsn, row_factory=dict_row) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT refund_id, region, status, approved_by, amount_usd::float AS amount_usd
                    FROM refund_requests
                    WHERE refund_id = %s
                    """,
                    (refund_id,),
                )
                row = cur.fetchone()
                return dict(row) if row else None

    def count_refunds_unprotected_baseline(self, region: str) -> int:
        """Diagnostic count showing what a shared service principal would expose without RLS."""
        with psycopg.connect(self._admin_dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*) FROM refund_requests WHERE region = %s",
                    (region.upper(),),
                )
                result = cur.fetchone()
                return int(result[0]) if result else 0
