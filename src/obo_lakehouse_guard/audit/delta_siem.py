"""Append-only Delta Lake SIEM audit sink queried through DuckDB."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import duckdb
import pyarrow as pa
from deltalake import DeltaTable, write_deltalake

from obo_lakehouse_guard.config import Settings
from obo_lakehouse_guard.domain.models import AuditEvent

SIEM_SCHEMA = pa.schema(
    [
        ("event_id", pa.string()),
        ("timestamp_utc", pa.string()),
        ("decision", pa.string()),
        ("decision_code", pa.string()),
        ("http_status", pa.int64()),
        ("user_sub", pa.string()),
        ("username", pa.string()),
        ("role", pa.string()),
        ("region_claim", pa.string()),
        ("rls_filter_applied", pa.string()),
        ("tool_name", pa.string()),
        ("required_scope", pa.string()),
        ("granted_scopes", pa.string()),
        ("row_count", pa.int64()),
        ("pii_fields_masked", pa.int64()),
        ("prompt_hash", pa.string()),
        ("session_id", pa.string()),
        ("detail", pa.string()),
    ]
)


class DeltaSiemSink:
    """Thread-safe append-only SIEM audit log persisted as a local Delta Lake table."""

    def __init__(self, settings: Settings) -> None:
        self._table_path = Path(settings.siem_delta_path)
        self._lock = threading.Lock()
        self._table_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def table_path(self) -> Path:
        return self._table_path

    def record(self, event: AuditEvent) -> None:
        row = event.model_dump()
        arrow_table = pa.Table.from_pylist([row], schema=SIEM_SCHEMA)
        with self._lock:
            mode = (
                "append" if (self._table_path / "_delta_log").exists() else "overwrite"
            )
            write_deltalake(str(self._table_path), arrow_table, mode=mode)

    def query_events(self, limit: int = 200) -> list[dict[str, Any]]:
        if not (self._table_path / "_delta_log").exists():
            return []
        with self._lock:
            dt = DeltaTable(str(self._table_path))
            arrow_tbl = dt.to_pyarrow_table(engine="datafusion")

        con = duckdb.connect(database=":memory:")
        try:
            con.register("siem_audit_log", arrow_tbl)
            cur = con.execute(
                """
                SELECT *
                FROM siem_audit_log
                ORDER BY timestamp_utc DESC
                LIMIT ?
                """,
                [max(1, min(int(limit), 1000))],
            )
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, rec)) for rec in cur.fetchall()]
        finally:
            con.close()

    def summary_metrics(self) -> dict[str, Any]:
        if not (self._table_path / "_delta_log").exists():
            return {
                "total_events": 0,
                "allowed": 0,
                "denied": 0,
                "security_alerts": 0,
                "total_pii_fields_masked": 0,
                "by_decision_code": {},
                "by_persona": {},
            }

        with self._lock:
            dt = DeltaTable(str(self._table_path))
            arrow_tbl = dt.to_pyarrow_table(engine="datafusion")

        con = duckdb.connect(database=":memory:")
        try:
            con.register("siem_audit_log", arrow_tbl)
            totals = con.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END) AS allowed,
                    SUM(CASE WHEN decision = 'DENY' THEN 1 ELSE 0 END) AS denied,
                    SUM(CASE WHEN decision = 'SECURITY_ALERT' THEN 1 ELSE 0 END) AS security_alerts,
                    COALESCE(SUM(pii_fields_masked), 0) AS total_pii_fields_masked
                FROM siem_audit_log
                """
            ).fetchone()

            by_code = dict(
                con.execute(
                    """
                    SELECT decision_code, COUNT(*)
                    FROM siem_audit_log
                    GROUP BY decision_code
                    ORDER BY COUNT(*) DESC
                    """
                ).fetchall()
            )
            by_persona = dict(
                con.execute(
                    """
                    SELECT username, COUNT(*)
                    FROM siem_audit_log
                    GROUP BY username
                    ORDER BY COUNT(*) DESC
                    """
                ).fetchall()
            )
        finally:
            con.close()

        return {
            "total_events": int(totals[0] or 0),
            "allowed": int(totals[1] or 0),
            "denied": int(totals[2] or 0),
            "security_alerts": int(totals[3] or 0),
            "total_pii_fields_masked": int(totals[4] or 0),
            "by_decision_code": {str(k): int(v) for k, v in by_code.items()},
            "by_persona": {str(k): int(v) for k, v in by_persona.items()},
        }
