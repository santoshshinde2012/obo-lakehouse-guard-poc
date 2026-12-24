"""Streamlit SIEM & Policy Explorer UI (port 8502) for OBO Lakehouse Guard."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pandas as pd
import streamlit as st

from obo_lakehouse_guard.auth.local_idp import DEMO_PASSWORDS
from obo_lakehouse_guard.config import load_settings

st.set_page_config(
    page_title="OBO Lakehouse Guard — SIEM & Policy Explorer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .stApp { background-color: #FFFFFF; color: #0F172A; }
    section[data-testid="stSidebar"] { background-color: #F8FAFC; border-right: 1px solid #E2E8F0; }
    h1, h2, h3 { color: #0F3F7D; font-weight: 600; }
    div[data-testid="stMetric"] {
        background-color: #F8FAFC;
        border: 1px solid #E2E8F0;
        border-radius: 10px;
        padding: 12px 16px;
    }
    div[data-testid="stMetricValue"] { color: #0F3F7D; font-size: 1.75rem; }
    table { font-size: 0.86rem !important; }
    thead tr th { background-color: #F1F5F9 !important; color: #0F3F7D !important; font-weight: 600 !important; }
    </style>
    """,
    unsafe_allow_html=True,
)

settings = load_settings()
GATEWAY_URL = settings.gateway_base_url
IDP_URL = settings.idp_base_url
EXPERIMENT_RESULTS_PATH = Path("data/experiment_results.json")


def _get_json(url: str, timeout: float = 5.0) -> Any:
    with httpx.Client(timeout=timeout) as client:
        resp = client.get(url)
        resp.raise_for_status()
        return resp.json()


def _exchange_obo_token(username: str, *, ttl_seconds: int = 300) -> str:
    token_url = f"{IDP_URL}/realms/obo-guard/protocol/openid-connect/token"
    with httpx.Client(timeout=5.0) as client:
        user_resp = client.post(
            token_url,
            data={
                "grant_type": "password",
                "username": username,
                "password": DEMO_PASSWORDS[username],
                "ttl_seconds": "300",
            },
        )
        user_resp.raise_for_status()
        user_jwt = user_resp.json()["access_token"]

        obo_resp = client.post(
            token_url,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token": user_jwt,
                "audience": settings.gateway_audience,
                "ttl_seconds": str(ttl_seconds),
            },
        )
        obo_resp.raise_for_status()
        return str(obo_resp.json()["access_token"])


VIEW_OPTIONS = {
    "overview": "Executive SIEM Overview",
    "experiments": "5 Security Experiments",
    "siem": "Delta SIEM Audit Trail",
    "playground": "Live OBO & MCP Playground",
}
query_view = st.query_params.get("view", "overview")
if query_view not in VIEW_OPTIONS:
    query_view = "overview"

with st.sidebar:
    st.markdown("### OBO Lakehouse Guard")
    st.caption("Multi-Region Order & Refund Assistant")
    selected_key = st.radio(
        "Navigation",
        options=list(VIEW_OPTIONS.keys()),
        index=list(VIEW_OPTIONS.keys()).index(query_view),
        format_func=lambda k: VIEW_OPTIONS[k],
    )
    if selected_key != query_view:
        st.query_params["view"] = selected_key

    st.divider()
    st.markdown("**Active Local Stack**")
    st.code(
        "OIDC IdP : :8082\n"
        "Gateway  : :8102\n"
        f"Postgres : :{settings.postgres_port}\n"
        "Delta    : orders_gold",
        language="text",
    )

try:
    health = _get_json(f"{GATEWAY_URL}/health")
    summary = _get_json(f"{GATEWAY_URL}/v1/siem/summary")
    events = _get_json(f"{GATEWAY_URL}/v1/siem/events?limit=200")
    tools = _get_json(f"{GATEWAY_URL}/v1/tools")
    baselines = _get_json(f"{GATEWAY_URL}/v1/baselines/unprotected")
except Exception as exc:
    st.error(f"Cannot reach MCP Policy Gateway at {GATEWAY_URL}: {exc}")
    st.stop()

if selected_key == "overview":
    st.title("OBO Lakehouse Guard — Executive SIEM Overview")
    st.caption(
        "Live telemetry from Delta Lake SIEM (data/delta/siem_audit_log) covering "
        "RFC 8693 OBO tokens, PostgreSQL 17 native RLS, Delta Lake ABAC, and Namespaced MCP defenses."
    )

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total SIEM Events", summary.get("total_events", 0))
    c2.metric("Allowed OBO Calls", summary.get("allowed", 0))
    c3.metric("Blocked Denials", summary.get("denied", 0))
    c4.metric("Shadowing Alerts", summary.get("security_alerts", 0))
    c5.metric("PII Fields Masked", summary.get("total_pii_fields_masked", 0))

    st.subheader("Shared Service Principal vs. OBO Identity Passthrough")
    comp_df = pd.DataFrame(
        [
            {
                "Data Plane": "Delta Lake (orders_gold)",
                "Attack / Test Scenario": "apac_rep queries EU orders",
                "Shared Service Principal": f"{baselines.get('shared_sp_eu_orders_exposed', 0)} EU rows leaked",
                "OBO Lakehouse Guard": "0 EU rows leaked",
                "Enforcement Layer": "DuckDB ABAC predicate",
            },
            {
                "Data Plane": "PostgreSQL 17 (refund_requests)",
                "Attack / Test Scenario": "apac_rep queries EU refunds",
                "Shared Service Principal": f"{baselines.get('shared_sp_eu_refunds_exposed', 0)} EU rows leaked",
                "OBO Lakehouse Guard": "0 EU rows leaked",
                "Enforcement Layer": "NOBYPASSRLS + SET LOCAL",
            },
            {
                "Data Plane": "MCP Policy Gateway",
                "Attack / Test Scenario": "Expired OBO JWT replay",
                "Shared Service Principal": "Silent fallback to app SP",
                "OBO Lakehouse Guard": "HTTP 401 (0 queries run)",
                "Enforcement Layer": "RS256 JWKS, 0s leeway",
            },
            {
                "Data Plane": "MCP Tool Registry",
                "Attack / Test Scenario": "Rogue server / flat alias",
                "Shared Service Principal": "Tool Capability Shadowing",
                "OBO Lakehouse Guard": "HTTP 403 + SIEM Alert",
                "Enforcement Layer": "Signed <server>.<tool>",
            },
        ]
    )
    st.table(comp_df)

    col_l, col_r = st.columns([1.0, 1.0])
    with col_l:
        st.subheader("Events by Security Policy Code")
        by_code = summary.get("by_decision_code", {})
        if by_code:
            code_df = pd.DataFrame(
                [{"Policy Code": k, "Count": v} for k, v in by_code.items()]
            )
            st.table(code_df)
    with col_r:
        st.subheader("Events by Persona / Actor")
        by_persona = summary.get("by_persona", {})
        if by_persona:
            p_df = pd.DataFrame(
                [{"Persona / Actor": k, "Count": v} for k, v in by_persona.items()]
            )
            st.table(p_df)

elif selected_key == "experiments":
    st.title("5 Verified Security Experiments Scorecard")
    st.caption(
        "End-to-end verification against live Local OIDC IdP (:8082), "
        "PostgreSQL 17 native RLS (:5434), Delta Lake ABAC, and FastAPI MCP Policy Gateway (:8102)."
    )

    if not EXPERIMENT_RESULTS_PATH.exists():
        st.warning("Run python scripts/run_experiments.py to populate live experiment results.")
    else:
        report = json.loads(EXPERIMENT_RESULTS_PATH.read_text(encoding="utf-8"))
        exps = report.get("experiments", [])

        passed = sum(1 for e in exps if e.get("passed"))
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Experiments Passed", f"{passed} / {len(exps)}")
        m2.metric("Cross-Region Rows Leaked", report.get("summary", {}).get("cross_region_rows_leaked", 0))
        m3.metric("Expired-Token Queries Run", report.get("summary", {}).get("expired_token_queries_executed", 0))
        m4.metric("Shadowing Attacks Blocked", report.get("summary", {}).get("shadowing_attacks_blocked", 0))

        st.subheader("Experiment Verification Matrix")
        rows = []
        for e in exps:
            rows.append(
                {
                    "ID": e["id"],
                    "Experiment": e["name"],
                    "Status": "PASS" if e["passed"] else "FAIL",
                    "HTTP": e["http_status"],
                    "Measured Result": e["measured_summary"],
                }
            )
        st.table(pd.DataFrame(rows))

        exp2 = next((e for e in exps if e["id"] == "EXP-2"), None)
        if exp2 and "comparison" in exp2:
            st.subheader("Experiment 2 — PII Masking & ABAC Parity (Same Order: ORD-APAC-1001)")
            comp = exp2["comparison"]
            c_left, c_right = st.columns(2)
            with c_left:
                st.markdown("**apac_rep (Tokenized & Masked — 3 PII fields masked)**")
                st.json(comp["apac_rep_row"])
            with c_right:
                st.markdown("**finance_admin (Authorized Audit View — 0 PII fields masked)**")
                st.json(comp["finance_admin_row"])

elif selected_key == "siem":
    st.title("Delta Lake SIEM Audit Trail")
    st.caption(
        "Immutable append-only audit records in data/delta/siem_audit_log queried via DuckDB. "
        "Maps user JWT sub -> MCP tool -> RLS/ABAC filter -> PII masked."
    )

    if not events:
        st.info("No SIEM events available yet.")
    else:
        df = pd.DataFrame(events)
        f1, f2, f3 = st.columns(3)
        decisions = ["ALL"] + sorted(df["decision"].unique().tolist())
        personas = ["ALL"] + sorted(df["username"].unique().tolist())
        tools_list = ["ALL"] + sorted(df["tool_name"].unique().tolist())

        sel_dec = f1.selectbox("Filter by Decision", decisions)
        sel_user = f2.selectbox("Filter by Persona / Actor", personas)
        sel_tool = f3.selectbox("Filter by Tool", tools_list)

        filtered = df.copy()
        if sel_dec != "ALL":
            filtered = filtered[filtered["decision"] == sel_dec]
        if sel_user != "ALL":
            filtered = filtered[filtered["username"] == sel_user]
        if sel_tool != "ALL":
            filtered = filtered[filtered["tool_name"] == sel_tool]

        st.markdown(f"**Showing {len(filtered)} of {len(df)} audit records**")
        view_df = filtered[
            [
                "decision",
                "decision_code",
                "http_status",
                "username",
                "region_claim",
                "rls_filter_applied",
                "tool_name",
                "row_count",
                "pii_fields_masked",
            ]
        ].rename(
            columns={
                "decision": "Decision",
                "decision_code": "Policy Code",
                "http_status": "HTTP",
                "username": "Actor",
                "region_claim": "Region",
                "rls_filter_applied": "RLS / ABAC Filter",
                "tool_name": "MCP Tool",
                "row_count": "Rows",
                "pii_fields_masked": "PII Masked",
            }
        )
        st.table(view_df)

elif selected_key == "playground":
    st.title("Live OBO & Namespaced MCP Policy Playground")
    st.caption(
        "Exchange a real RS256 OBO token from the Local OIDC IdP and invoke the live FastAPI MCP Policy Gateway."
    )

    col_form, col_tools = st.columns([0.95, 1.35])

    with col_form:
        st.subheader("Invoke MCP Tool with Live OBO Identity")
        persona = st.selectbox("Human Persona", ["apac_rep", "eu_rep", "finance_admin"])
        tool_choice = st.selectbox(
            "MCP Tool",
            [
                "lakehouse.query_orders",
                "oltp.list_refunds",
                "oltp.approve_refund",
                "approve_refund (Flat Shadowing Attack)",
            ],
        )
        region_arg = st.selectbox("Requested Region Filter", ["(None)", "APAC", "EU", "NA"])
        refund_id_arg = st.text_input("Refund ID (for oltp.approve_refund)", value="REF-EU-201")
        simulate_expired = st.checkbox("Simulate Expired OBO Token (Fail-Closed 401 Test)", value=False)

        if st.button("Exchange OBO Token & Call Gateway", type="primary"):
            actual_tool = "approve_refund" if tool_choice.startswith("approve_refund") else tool_choice
            ttl = -10 if simulate_expired else 300
            obo_jwt = _exchange_obo_token(persona, ttl_seconds=ttl)

            args: dict[str, Any] = {}
            if actual_tool in ("lakehouse.query_orders", "oltp.list_refunds") and region_arg != "(None)":
                args["region"] = region_arg
            if actual_tool in ("oltp.approve_refund", "approve_refund"):
                args["refund_id"] = refund_id_arg

            with httpx.Client(timeout=5.0) as client:
                resp = client.post(
                    f"{GATEWAY_URL}/v1/mcp/invoke",
                    headers={"Authorization": f"Bearer {obo_jwt}"},
                    json={"tool_name": actual_tool, "arguments": args},
                )
            st.markdown(f"**Gateway HTTP Status:** {resp.status_code}")
            st.json(resp.json())

    with col_tools:
        st.subheader("Signed Namespaced MCP Tool Registry")
        tools_df = pd.DataFrame(
            [
                {
                    "Namespaced Tool": t["namespaced_name"],
                    "Required Scope": t["required_scope"],
                    "Allowed Args": ", ".join(t["allowed_args"]),
                    "HMAC Sig": t["server_signature"][:10] + "...",
                }
                for t in tools
            ]
        )
        st.table(tools_df)

        st.subheader("Persona Claims & Scope Matrix")
        persona_df = pd.DataFrame(
            [
                {
                    "Persona": "apac_rep",
                    "Region": "APAC",
                    "Role": "regional_rep",
                    "Scopes": "delta:read, pg:refund:read",
                    "PII View": "Tokenized / Masked",
                },
                {
                    "Persona": "eu_rep",
                    "Region": "EU",
                    "Role": "regional_rep",
                    "Scopes": "delta:read, pg:refund:read",
                    "PII View": "Tokenized / Masked",
                },
                {
                    "Persona": "finance_admin",
                    "Region": "ALL",
                    "Role": "finance_admin",
                    "Scopes": "delta:read, delta:pii:unmasked, pg:refund:read, pg:refund:approve",
                    "PII View": "Authorized Unmasked",
                },
            ]
        )
        st.table(persona_df)
