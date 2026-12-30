# OBO Lakehouse Guard POC

An APAC reader asks for EU data. The caller's delegated token determines which region the reader can see. The request can narrow that region. It cannot widen it. This local lab uses 60 synthetic orders in Delta Lake and 18 refund requests in PostgreSQL.

## Architecture

```mermaid
flowchart TD
    U[Demo user] --> I[Local issuer and token exchange]
    I -->|Delegated token| C[HTTP client or MCP stdio adapter]
    C --> G[FastAPI gateway]
    G --> T{Validate token, tool and scopes}
    T -->|Reject| Deny[Denial or tool alert]
    T -->|Order read| D[DuckDB caller predicate on Delta]
    D --> M[Mask order fields by role and scope]
    T -->|Refund read| P[app_user with transaction-local claims]
    P --> R[PostgreSQL row-level security]
    Deny --> L[Local Delta event log]
    R --> L
    M --> L
    L --> S[DuckDB and Streamlit SIEM explorer]
```

During token exchange, the local issuer uses the supplied `actor` or defaults to `agent:order-refund-assistant`. It skips the audience check on the incoming subject token. The gateway checks the delegated token's signature, issuer, expiration and audience. In this demo, the gateway defaults a missing `token_use` to `obo` and a missing `act.sub` to `agent:order-refund-assistant`.

These are demo credentials and identities. The gateway trusts transaction-local claims set by the application. The order predicate and masking run in the application. Readers with direct file access would bypass them.

The two regional reps use the same PostgreSQL `app_user` for refund reads. The diagnostic and refund status checks use a separate admin connection. The order diagnostic counts EU rows directly in DuckDB without the caller predicate. No shared service principal signs in during this comparison.

## Run the local fixture

Use a fresh checkout on a single-user workstation with uv, Python 3.12, PostgreSQL 17 tools and curl. The local stack initializes a disposable `.pgdata` cluster with trust authentication on loopback. **Startup resets the refund table and configures the demo role.** The issuer, gateway and UI bind to ports 8082, 8102 and 8502. PostgreSQL uses 5434.

```sh
make setup
make up-local
make verify
```

Read [the local SIEM explorer](http://127.0.0.1:8502) after `make verify` and before running further tests. The five experiments append 12 events to a fresh log, with 6 allows, 3 denials, 3 tool alerts and 75 masked field occurrences. Further requests add events. Pytest compares the new records from its own run. Use the fixture without competing clients.

```sh
make test
make down-local
```

The separate MCP exercise requires an **empty** audit log. After stopping the first stack, start another with a fresh destination. The HTTP log stays intact.

```sh
OBO_GUARD_SIEM_DELTA_PATH="$(mktemp -d)/audit" make up-local
make mcp-smoke
make down-local
```

The [MCP adapter](scripts/mcp_smoke.py) runs two stdio sessions using SDK 2.4.1. It binds each process to one reader and exposes only order and refund reads. It checks tool discovery, returned identities, all eight calls and the corresponding audit entries. The HTTP experiments use FastAPI directly. No managed platform or Keycloak deployment is exercised.

## Expected counts

| Caller | Orders without a request filter | Orders requesting EU | Refunds without a request filter | Refunds requesting EU |
|---|---:|---:|---:|---:|
| APAC rep | 24 | 0 | 6 | 0 |
| EU rep | 22 | 22 | 6 | 6 |

The diagnostic keys `diagnostic_eu_orders` and `diagnostic_eu_refunds` report fixture counts of 22 and 6. They replace the earlier `shared_sp_*` names in the endpoint and experiment report. Rerun the experiments to refresh a previously saved report.

## What the HTTP experiments verify

1. Both APAC requests for EU rows return HTTP 200 with empty results. The event's `rls_filter_applied` records the enforced APAC region. The requested region is available in the test input.
2. For order `ORD-APAC-1001`, the APAC rep sees three masked fields and finance sees none.
3. Both expired-token requests return HTTP 401. The gateway reports zero queries. This value comes from its response, not a database query counter.
4. Three HTTP 403 responses cover one duplicate registration against an existing tool, one unqualified registration and one unqualified invocation.
5. The EU rep lacks the approval scope. The gateway returns HTTP 403 and `REF-EU-201` remains pending.

## Recorded HTTP audit

This capture shows one fresh HTTP run. Delta stores application events locally. The file layout alone gives no tamper protection.

![Twelve HTTP events, including six allows, three denials and three tool alerts](docs/images/03-delta-siem-audit-trail.png)

## License

MIT
