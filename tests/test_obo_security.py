"""Live integration tests for RFC 8693 OBO token exchange and fail-closed verification."""

from __future__ import annotations

import httpx
import psycopg

from obo_lakehouse_guard.auth.local_idp import DEMO_PASSWORDS
from obo_lakehouse_guard.config import Settings


def _get_user_token(client: httpx.Client, settings: Settings, username: str) -> str:
    resp = client.post(
        f"{settings.idp_base_url}/realms/obo-guard/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "username": username,
            "password": DEMO_PASSWORDS[username],
            "ttl_seconds": "300",
        },
    )
    assert resp.status_code == 200
    return str(resp.json()["access_token"])


def test_missing_or_tampered_token_fails_closed(
    http_client: httpx.Client, settings: Settings
) -> None:
    # Missing Authorization header
    r_missing = http_client.post(
        f"{settings.gateway_base_url}/v1/mcp/invoke",
        json={"tool_name": "lakehouse.query_orders", "arguments": {}},
    )
    assert r_missing.status_code == 401
    assert r_missing.json()["queries_executed"] == 0

    # Tampered bearer token
    r_tampered = http_client.post(
        f"{settings.gateway_base_url}/v1/mcp/invoke",
        headers={"Authorization": "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.bad_sig"},
        json={"tool_name": "oltp.list_refunds", "arguments": {}},
    )
    assert r_tampered.status_code == 401
    assert r_tampered.json()["queries_executed"] == 0


def test_user_access_token_rejected_without_obo_exchange(
    http_client: httpx.Client, settings: Settings
) -> None:
    user_jwt = _get_user_token(http_client, settings, "apac_rep")
    resp = http_client.post(
        f"{settings.gateway_base_url}/v1/mcp/invoke",
        headers={"Authorization": f"Bearer {user_jwt}"},
        json={"tool_name": "lakehouse.query_orders", "arguments": {}},
    )
    assert resp.status_code == 401
    assert resp.json()["decision_code"] == "DENY_INVALID_TOKEN"


def test_postgres_rls_fails_closed_without_session_context(settings: Settings) -> None:
    """Direct query as app_user (NOBYPASSRLS) with unset app.current_region returns 0 rows."""
    with psycopg.connect(settings.postgres_app_dsn) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM refund_requests")
            row = cur.fetchone()
            assert row is not None
            assert int(row[0]) == 0
