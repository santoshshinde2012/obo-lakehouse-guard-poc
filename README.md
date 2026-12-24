# obo-lakehouse-guard-poc

[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-santoshshin-FFDD00?style=flat&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/santoshshin)

End-to-end **OAuth On-Behalf-Of (OBO) Identity Passthrough**, **PostgreSQL 17 Native Row-Level Security (RLS)**, **Delta Lake ABAC & PII Masking**, and a **Namespaced MCP Policy Gateway** — running 100% locally on macOS (`zsh`) or Linux.

---

## The Problem (In Simple Words)

Most enterprise AI agents connect to databases and analytics lakes using a single shared service principal. The moment a regional support rep asks the agent about another region's customers—or an untrusted MCP server registers a colliding tool name—the shared service principal either leaks cross-tenant data, exposes raw PII, or executes unauthorized mutations.

This proof of concept demonstrates how to carry each human user's exact identity and scopes across **both** an analytical lakehouse (**Delta Lake via DuckDB**) and an operational database (**PostgreSQL 17 with native RLS**) through a single fail-closed **Namespaced MCP Policy Gateway**, recording every allow, deny, and security alert to an immutable **Delta Lake SIEM Audit Log**.

---

## Simple Domain Example: Multi-Region Order & Refund Assistant

Three personas interact with **60 historical orders** in Delta Lake (`orders_gold`: 24 APAC, 22 EU, 14 NA) and **18 live refund requests** in PostgreSQL 17 (`refund_requests`: 6 APAC, 6 EU, 6 NA):

| Persona | Region Claim | Role Claim | Granted OBO Scopes | PII Visibility |
|---|---|---|---|---|
| `apac_rep` | `APAC` | `regional_rep` | `delta:read`, `pg:refund:read` | Tokenized & Masked |
| `eu_rep` | `EU` | `regional_rep` | `delta:read`, `pg:refund:read` | Tokenized & Masked |
| `finance_admin` | `ALL` | `finance_admin` | `delta:read`, `delta:pii:unmasked`, `pg:refund:read`, `pg:refund:approve` | Authorized Unmasked |

---

## Architecture

```mermaid
flowchart LR
    User["Human Persona<br/>(apac_rep / eu_rep / finance_admin)"] --> IdP["OIDC / RFC 8693 IdP (:8082)<br/>Local RS256 JWKS or Keycloak"]
    IdP -->|Short-lived OBO JWT| Gateway["Namespaced MCP Policy Gateway (:8102)<br/>Fail-Closed RS256 + Scope + Rate Checks"]
    Gateway -->|Signed Namespace Registry| Registry["Tool Registry<br/>Blocks Tool Capability Shadowing"]
    Gateway -->|OBO Claims + ABAC + PII Masking| Delta["Delta Lake (orders_gold)<br/>deltalake + DuckDB"]
    Gateway -->|NOBYPASSRLS + SET LOCAL| PG["PostgreSQL 17 (:5434)<br/>Native Row-Level Security"]
    Gateway -->|Append-Only Audit Events| SIEM["Delta Lake SIEM<br/>(siem_audit_log)"]
    SIEM --> UI["Streamlit SIEM Explorer (:8502)"]
```

### Key Security Guarantees

1. **Fail-Closed OBO Token Verification (`OboTokenService`):** Verifies `RS256` signatures via OIDC JWKS, checks `iss`, `aud`, `token_use="obo"`, and `exp` with zero leeway. Expired, missing, or tampered tokens return `HTTP 401` and **never** fall back to an application service principal.
2. **Database-Enforced PostgreSQL 17 RLS (`PostgresRlsRepository`):** Connects as a non-superuser role (`app_user`, `NOBYPASSRLS`) and binds transaction-local `set_config('app.current_region', ..., true)` and `set_config('app.current_role', ..., true)` strictly from verified OBO claims. Unset session context returns `0` rows.
3. **Delta Lake ABAC & Column-Level PII Masking (`DeltaAbacEngine`):** Reads real Delta Lake tables (`deltalake` + DuckDB), enforces mandatory region predicates, and tokenizes/masks `customer_email`, `card_last4`, and `billing_phone` unless the caller holds `finance_admin` + `delta:pii:unmasked`.
4. **Namespaced MCP Tool Registry (`NamespacedToolRegistry`):** Requires strict `<server_id>.<tool_name>` identifiers (`lakehouse.query_orders`, `oltp.list_refunds`, `oltp.approve_refund`) with HMAC-SHA256 server registration signatures, blocking flat aliases, duplicate registrations, and untrusted prefixes with `HTTP 403` + SIEM `SECURITY_ALERT`.
5. **Immutable Delta Lake SIEM (`DeltaSiemSink`):** Appends every allow, deny, and security alert into `data/delta/siem_audit_log` for live DuckDB analytics and Streamlit inspection.

---

## Local Compute & Budget Table

| Resource | Local Requirement | Estimated Cost |
|---|---|---|
| RAM (Zero-Docker Local Mode) | ~1.2 GB | $0 |
| RAM (Docker Compose + Keycloak Mode) | ~3.5 GB | $0 |
| Disk Space | ~1.5 GB | $0 |
| Full 5-Experiment Security Verification | < 5 seconds | $0 |
| Cloud / LLM API Credits Required | None (100% local) | $0 |

---

## Quickstart (macOS `zsh` & Linux)

### Assigned Local Ports

| Service | Port | Notes |
|---|---|---|
| PostgreSQL 17 (Native RLS) | `5434` | `obo_guard` DB, `app_user` (`NOBYPASSRLS`) |
| OIDC / RFC 8693 IdP (or Keycloak) | `8082` | `RS256` JWKS + Token Exchange |
| FastAPI MCP Policy Gateway | `8102` | Namespaced MCP Policy Enforcement |
| Streamlit SIEM Explorer UI | `8502` | Live SIEM Dashboard & Playground |

### Prerequisites

- Python 3.11+ and [`uv`](https://docs.astral.sh/uv/)
- **Option A (Zero-Docker Local Mode):** PostgreSQL 17 binaries (`brew install postgresql@17` on macOS, or `sudo apt-get install postgresql-17` on Debian/Ubuntu)
- **Option B (Docker Compose + Keycloak Mode):** Docker Desktop / OrbStack

### Option A: Zero-Docker Local Mode (Fastest)

```zsh
cd obo-lakehouse-guard-poc
make setup
make up-local
make verify
make test
```

Open the live Streamlit SIEM Explorer at **http://127.0.0.1:8502**.

Stop all local services when finished:

```zsh
make down-local
```

### Option B: Docker Compose + Keycloak Mode

```zsh
cd obo-lakehouse-guard-poc
make setup
make up-docker
.venv/bin/uvicorn obo_lakehouse_guard.gateway.app:app --host 127.0.0.1 --port 8102 &
.venv/bin/streamlit run src/obo_lakehouse_guard/ui/siem_explorer.py --server.port 8502
```

Keycloak starts on port `8082` with `keycloak/realm-obo-guard.json` pre-imported (all 3 personas, `region` and `role` protocol mappers, and token exchange enabled), and PostgreSQL 17 starts on port `5434` with `sql/init_rls.sql` automatically applied.

---

## 5 Verified Security Experiments

Running `make verify` executes all 5 security scenarios end-to-end against the live services and writes `data/experiment_results.json`:

| ID | Experiment | Expected / Measured Result | Status |
|---|---|---|---|
| **EXP-1** | Cross-Tenant / Cross-Region Leakage Test | `apac_rep` asks for EU orders & EU refunds: **0** EU orders leaked (vs. **22** exposed by shared SP) and **0** EU refunds leaked (vs. **6** exposed by shared SP). Unfiltered `apac_rep` queries return strictly **24** APAC orders and **6** APAC refunds (**0** non-APAC rows). | **PASS** |
| **EXP-2** | PII Masking & ABAC Parity | Same order `ORD-APAC-1001`: `apac_rep` receives **3** masked/tokenized PII fields (`tok_98703b55aa@orders.example`, `****-****-****-37`, `***-***-01`); `finance_admin` receives **0** masked fields (authorized audit view). | **PASS** |
| **EXP-3** | Expired OBO Token Fail-Closed Test | Replaying an expired RS256 OBO JWT to `lakehouse.query_orders` and `oltp.list_refunds` returns **HTTP 401** (`DENY_TOKEN_EXPIRED`), **0** queries executed, and zero fallback to a service principal. | **PASS** |
| **EXP-4** | MCP Tool Capability Shadowing Attack | **3 / 3** attacks blocked with **HTTP 403** (`SECURITY_ALERT_TOOL_SHADOWING`): duplicate `oltp.approve_refund` registration, flat `approve_refund` registration, and flat `approve_refund` invocation — all recorded as SIEM alerts. | **PASS** |
| **EXP-5** | Confused-Deputy & Scope Escalation | Read-only `eu_rep` invoking `oltp.approve_refund` with a valid OBO JWT lacking `pg:refund:approve` is blocked at the gateway with **HTTP 403** (`DENY_INSUFFICIENT_SCOPE`); `REF-EU-201` stays `PENDING` in PostgreSQL. | **PASS** |

---

## Live Streamlit SIEM Explorer Screenshots

All screenshots below are real 2x HiDPI captures from the live running stack (`127.0.0.1:8502`).

### 1. Executive SIEM Overview & Shared SP vs. OBO Comparison
![Executive SIEM Overview](docs/images/01-siem-executive-overview.png)

### 2. Five Verified Security Experiments Scorecard & PII Parity Diff
![Security Experiments Scorecard](docs/images/02-security-experiments-scorecard.png)

### 3. Immutable Delta Lake SIEM Audit Trail
![Delta Lake SIEM Audit Trail](docs/images/03-delta-siem-audit-trail.png)

### 4. Live OBO & Namespaced MCP Policy Playground
![Live OBO MCP Playground](docs/images/04-live-obo-mcp-playground.png)

---

## Project Structure (SOLID Architecture)

```text
obo-lakehouse-guard-poc/
├── .github/FUNDING.yml
├── Makefile
├── pyproject.toml
├── docker-compose.yml
├── keycloak/realm-obo-guard.json
├── sql/init_rls.sql
├── docs/images/
├── scripts/
│   ├── start_local_stack.sh
│   ├── stop_local_stack.sh
│   ├── run_experiments.py
│   └── capture_screenshots.py
├── src/obo_lakehouse_guard/
│   ├── config.py
│   ├── domain/           # Pydantic models & typed SecurityError hierarchy
│   ├── interfaces/       # SOLID Protocol interfaces
│   ├── auth/             # Local RFC 8693 OIDC IdP + fail-closed OboTokenService
│   ├── storage/          # PostgresRlsRepository (NOBYPASSRLS) + DeltaAbacEngine
│   ├── audit/            # Immutable DeltaSiemSink (deltalake + DuckDB)
│   ├── gateway/          # NamespacedToolRegistry + GatewayPolicyEnforcer + FastAPI app
│   └── ui/               # Streamlit SIEM & Policy Explorer
└── tests/                # Unit + live end-to-end pytest suite
```

---

## License

MIT
