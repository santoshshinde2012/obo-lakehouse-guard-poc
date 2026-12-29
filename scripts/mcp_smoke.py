"""Read-only MCP exercise. Use the companion’s isolated synthetic lab only."""

import asyncio
import json
import os
import sys
from collections import Counter
from importlib.metadata import version
from typing import Any, Literal

import httpx
from mcp import ClientSession, StdioServerParameters, stdio_client
from mcp.server import MCPServer

ORDERS = "lakehouse.query_orders"
REFUNDS = "oltp.list_refunds"
Region = Literal["APAC", "EU"]


def loopback(service: str) -> str:
    default = {"IDP": 8082, "GATEWAY": 8102}[service]
    port = int(os.getenv(f"OBO_GUARD_{service}_PORT", str(default)))
    return f"http://127.0.0.1:{port}"


def serve(persona: str) -> None:
    """Each stdio process binds one demo identity before tools become available."""
    from scripts.run_experiments import exchange_obo

    if persona not in {"apac_rep", "eu_rep"}:
        raise ValueError("Only synthetic regional readers are supported")
    gateway = loopback("GATEWAY")
    server = MCPServer("regional-reads", log_level="WARNING")
    with httpx.Client(timeout=15, trust_env=False) as http:
        token = exchange_obo(http, loopback("IDP"), persona, "mcp-policy-gateway")

        def query(tool: str, region: Region | None) -> dict[str, Any]:
            response = http.post(
                gateway + "/v1/mcp/invoke",
                headers={"Authorization": "Bearer " + token},
                json={
                    "tool_name": tool,
                    "arguments": {"region": region} if region else {},
                },
            )
            response.raise_for_status()
            return response.json()

        @server.tool(name=ORDERS)
        def orders(region: Region | None = None) -> dict[str, Any]:
            """Read synthetic orders, optionally narrowing the caller's region."""
            return query(ORDERS, region)

        @server.tool(name=REFUNDS)
        def refunds(region: Region | None = None) -> dict[str, Any]:
            """Read synthetic refunds, optionally narrowing the caller's region."""
            return query(REFUNDS, region)

        server.run(transport="stdio")


async def check_session(persona: str, home: str, orders: int) -> dict[str, Any]:
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "scripts.mcp_smoke", persona],
        env={
            k: os.environ[k]
            for k in ("OBO_GUARD_IDP_PORT", "OBO_GUARD_GATEWAY_PORT")
            if k in os.environ
        },
    )
    calls = []
    async with (
        stdio_client(params) as (read, write),
        ClientSession(read, write) as client,
    ):
        hello = await client.initialize()
        tools = (await client.list_tools()).tools
        if sorted(t.name for t in tools) != [ORDERS, REFUNDS]:
            raise RuntimeError("Unexpected tools")
        for tool in tools:
            if set(tool.input_schema["properties"]) != {"region"}:
                raise RuntimeError("The tool must expose only a region filter")
        for name, count in ((ORDERS, orders), (REFUNDS, 6)):
            for args in ({}, {"region": "EU"}):
                expected = count if not args or home == "EU" else 0
                result = await client.call_tool(name, args)
                if result.is_error or not isinstance(result.structured_content, dict):
                    raise RuntimeError(f"MCP call failed for {name}")
                data = result.structured_content
                rows = data["rows"]
                if not (
                    data["decision"] == "ALLOW"
                    and data["user_sub"] == "user:" + persona
                    and data["tool_name"] == name
                    and data["row_count"] == len(rows) == expected
                    and all(row["region"] == home for row in rows)
                ):
                    raise RuntimeError(
                        f"Unexpected identity or visibility for {persona} / {name}"
                    )
                calls.append(
                    {"tool": name, "filter": args.get("region"), "rows": len(rows)}
                )
    return {"persona": persona, "protocol": hello.protocol_version, "calls": calls}


async def verify() -> None:
    def events() -> list[dict[str, Any]]:
        with httpx.Client(trust_env=False, timeout=15) as http:
            return (
                http.get(loopback("GATEWAY") + "/v1/siem/events")
                .raise_for_status()
                .json()
            )

    if events():
        raise RuntimeError("Use a fresh, separate, empty Delta audit log")
    runs = [
        await check_session("apac_rep", "APAC", 24),
        await check_session("eu_rep", "EU", 22),
    ]
    expected = Counter(
        ("user:" + run["persona"], c["tool"], c["rows"], "ALLOW")
        for run in runs
        for c in run["calls"]
    )
    audit = events()
    observed = Counter(
        (e["user_sub"], e["tool_name"], e["row_count"], e["decision"]) for e in audit
    )
    if expected != observed:
        raise RuntimeError("Delta audit records do not match MCP calls")
    print(
        json.dumps(
            {"sdk": version("mcp"), "sessions": runs, "audit_matches": len(audit)},
            indent=2,
        )
    )


if __name__ == "__main__":
    if len(sys.argv) == 1:
        asyncio.run(verify())
    else:
        serve(sys.argv[1])
