"""End-to-end verification tests for all 5 security experiments against live services."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from run_experiments import run_all_experiments


def test_all_five_security_experiments_pass_end_to_end() -> None:
    report = run_all_experiments()
    assert report["all_passed"] is True
    assert len(report["experiments"]) == 5

    by_id = {e["id"]: e for e in report["experiments"]}
    assert by_id["EXP-1"]["passed"] is True
    assert by_id["EXP-1"]["metrics"]["eu_orders_leaked"] == 0
    assert by_id["EXP-1"]["metrics"]["eu_refunds_leaked"] == 0
    assert by_id["EXP-1"]["metrics"]["apac_orders_returned"] == 24
    assert by_id["EXP-1"]["metrics"]["apac_refunds_returned"] == 6

    assert by_id["EXP-2"]["passed"] is True
    assert by_id["EXP-2"]["comparison"]["apac_rep_row"]["customer_email"].startswith("tok_")

    assert by_id["EXP-3"]["passed"] is True
    assert by_id["EXP-3"]["metrics"]["delta_status"] == 401
    assert by_id["EXP-3"]["metrics"]["postgres_status"] == 401
    assert by_id["EXP-3"]["metrics"]["queries_executed"] == 0

    assert by_id["EXP-4"]["passed"] is True
    assert by_id["EXP-4"]["metrics"]["attacks_blocked"] == 3

    assert by_id["EXP-5"]["passed"] is True
    assert by_id["EXP-5"]["metrics"]["http_status"] == 403
    assert by_id["EXP-5"]["metrics"]["refund_status_after"] == "PENDING"
