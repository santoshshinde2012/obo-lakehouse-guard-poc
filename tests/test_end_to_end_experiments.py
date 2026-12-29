"""End-to-end verification tests for all 5 security experiments against live services."""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from run_experiments import run_all_experiments


@pytest.fixture(scope="module")
def http_run(settings, http_client):
    url = f"{settings.gateway_base_url}/v1/siem/events"
    before = {e["event_id"] for e in http_client.get(url).raise_for_status().json()}
    report = run_all_experiments()
    events = http_client.get(url).raise_for_status().json()
    return report, [event for event in events if event["event_id"] not in before]


def test_http_run_audit_records_enforced_caller_region(http_run):
    _, events = http_run
    assert len(events) == 12
    assert Counter(e["decision"] for e in events) == {
        "ALLOW": 6,
        "DENY": 3,
        "SECURITY_ALERT": 3,
    }
    assert sum(e["pii_fields_masked"] for e in events) == 75
    cross_region = [
        e
        for e in events
        if (e["prompt_hash"] or "").startswith("sha256:exp1-cross-region-")
    ]
    assert {e["tool_name"] for e in cross_region} == {
        "lakehouse.query_orders",
        "oltp.list_refunds",
    }
    for e in cross_region:
        assert e["region_claim"] == "APAC"
        assert e["rls_filter_applied"] == "region='APAC'"
        assert e["decision"] == "ALLOW"
        assert e["row_count"] == 0


def test_all_five_security_experiments_pass_end_to_end(http_run) -> None:
    report, _ = http_run
    assert report["all_passed"] is True
    assert len(report["experiments"]) == 5

    by_id = {e["id"]: e for e in report["experiments"]}
    assert by_id["EXP-1"]["passed"] is True
    assert by_id["EXP-1"]["metrics"]["diagnostic_eu_orders"] == 22
    assert by_id["EXP-1"]["metrics"]["diagnostic_eu_refunds"] == 6
    assert by_id["EXP-1"]["metrics"]["eu_orders_leaked"] == 0
    assert by_id["EXP-1"]["metrics"]["eu_refunds_leaked"] == 0
    assert by_id["EXP-1"]["metrics"]["apac_orders_returned"] == 24
    assert by_id["EXP-1"]["metrics"]["apac_refunds_returned"] == 6

    assert by_id["EXP-2"]["passed"] is True
    assert by_id["EXP-2"]["comparison"]["apac_rep_row"]["customer_email"].startswith(
        "tok_"
    )

    assert by_id["EXP-3"]["passed"] is True
    assert by_id["EXP-3"]["metrics"]["delta_status"] == 401
    assert by_id["EXP-3"]["metrics"]["postgres_status"] == 401
    assert by_id["EXP-3"]["metrics"]["queries_executed"] == 0

    assert by_id["EXP-4"]["passed"] is True
    assert by_id["EXP-4"]["metrics"]["attacks_blocked"] == 3

    assert by_id["EXP-5"]["passed"] is True
    assert by_id["EXP-5"]["metrics"]["http_status"] == 403
    assert by_id["EXP-5"]["metrics"]["refund_status_after"] == "PENDING"
