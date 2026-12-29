"""Delta Lake ABAC and PII masking engine powered by deltalake + DuckDB."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import duckdb
import pyarrow as pa
from deltalake import DeltaTable, write_deltalake

from obo_lakehouse_guard.config import Settings
from obo_lakehouse_guard.domain.models import OboClaims, PersonaRole, Region
from obo_lakehouse_guard.storage.seed_data import build_orders_gold_rows

PII_COLUMNS = ("customer_email", "card_last4", "billing_phone")


def _tokenize_email(email: str) -> str:
    digest = hashlib.sha256(email.encode("utf-8")).hexdigest()[:10]
    domain = email.split("@")[-1] if "@" in email else "example"
    return f"tok_{digest}@{domain}"


def _mask_card(last4: str) -> str:
    return f"****-****-****-{last4[-2:]}" if len(last4) >= 2 else "****"


def _mask_phone(phone: str) -> str:
    return f"***-***-{phone[-2:]}" if len(phone) >= 2 else "***"


class DeltaAbacEngine:
    """Queries Delta Lake orders_gold via DuckDB with OBO row filters & column PII masking."""

    def __init__(self, settings: Settings) -> None:
        self._table_path = Path(settings.orders_delta_path)
        self.ensure_seeded()

    @property
    def table_path(self) -> Path:
        return self._table_path

    def ensure_seeded(self) -> None:
        """Create the local Delta Lake table if it does not yet exist."""
        delta_log = self._table_path / "_delta_log"
        if delta_log.exists():
            return
        self._table_path.parent.mkdir(parents=True, exist_ok=True)
        rows = build_orders_gold_rows()
        arrow_table = pa.Table.from_pylist(rows)
        write_deltalake(str(self._table_path), arrow_table, mode="overwrite")

    def query_orders(
        self,
        claims: OboClaims,
        *,
        region_filter: str | None = None,
        order_id: str | None = None,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], int]:
        """Execute an ABAC-governed DuckDB query over Delta Lake orders_gold."""
        self.ensure_seeded()
        dt = DeltaTable(str(self._table_path))
        arrow_tbl = dt.to_pyarrow_table(engine="datafusion")

        con = duckdb.connect(database=":memory:")
        try:
            con.register("orders_gold", arrow_tbl)
            where_clauses: list[str] = []
            params: list[Any] = []

            # Mandatory ABAC row-level isolation derived strictly from OBO JWT claims
            if claims.role != PersonaRole.FINANCE_ADMIN or claims.region != Region.ALL:
                where_clauses.append("region = ?")
                params.append(claims.region.value)

            # Optional user-supplied filter (AND-ed with mandatory ABAC predicate, never overrides it)
            if region_filter and region_filter.upper() != "ALL":
                where_clauses.append("region = ?")
                params.append(region_filter.upper())

            if order_id:
                where_clauses.append("order_id = ?")
                params.append(order_id)

            where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
            safe_limit = max(1, min(int(limit), 200))
            params.append(safe_limit)

            cursor = con.execute(
                f"""
                SELECT order_id, region, customer_name, customer_email,
                       card_last4, billing_phone, amount_usd, status, tier, fiscal_quarter
                FROM orders_gold
                {where_sql}
                ORDER BY order_id
                LIMIT ?
                """,
                params,
            )
            columns = [desc[0] for desc in cursor.description]
            raw_rows = [dict(zip(columns, rec)) for rec in cursor.fetchall()]
        finally:
            con.close()

        can_unmask = (
            claims.role == PersonaRole.FINANCE_ADMIN
            and "delta:pii:unmasked" in claims.scopes
        )

        if can_unmask:
            return raw_rows, 0

        masked_rows: list[dict[str, Any]] = []
        masked_count = 0
        for row in raw_rows:
            copy = dict(row)
            copy["customer_email"] = _tokenize_email(str(copy["customer_email"]))
            copy["card_last4"] = _mask_card(str(copy["card_last4"]))
            copy["billing_phone"] = _mask_phone(str(copy["billing_phone"]))
            masked_count += len(PII_COLUMNS)
            masked_rows.append(copy)

        return masked_rows, masked_count

    def count_orders_unprotected_baseline(self, region: str) -> int:
        """DuckDB count without a caller predicate."""
        self.ensure_seeded()
        dt = DeltaTable(str(self._table_path))
        arrow_tbl = dt.to_pyarrow_table(engine="datafusion")
        con = duckdb.connect(database=":memory:")
        try:
            con.register("orders_gold", arrow_tbl)
            res = con.execute(
                "SELECT COUNT(*) FROM orders_gold WHERE region = ?",
                [region.upper()],
            ).fetchone()
            return int(res[0]) if res else 0
        finally:
            con.close()
