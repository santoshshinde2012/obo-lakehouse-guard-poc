#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

mkdir -p .runtime data

PG_BIN=""
for candidate in \
    /usr/lib/postgresql/17/bin \
    /opt/homebrew/opt/postgresql@17/bin \
    /usr/local/opt/postgresql@17/bin \
    "$(dirname "$(command -v postgres 2>/dev/null || true)")"; do
    if [[ -n "$candidate" && -x "$candidate/initdb" && -x "$candidate/pg_ctl" ]]; then
        PG_BIN="$candidate"
        break
    fi
done

if [[ -z "$PG_BIN" ]]; then
    echo "ERROR: PostgreSQL 17 binaries (initdb/pg_ctl) not found."
    echo "Install via: brew install postgresql@17 (macOS) or apt-get install postgresql-17 (Linux)"
    exit 1
fi

PGDATA="$ROOT_DIR/.pgdata"
if [[ ! -d "$PGDATA" ]]; then
    "$PG_BIN/initdb" -D "$PGDATA" -U postgres --auth=trust --encoding=UTF8 --locale=C >/dev/null
    {
        echo "listen_addresses = '127.0.0.1'"
        echo "port = 5434"
        echo "unix_socket_directories = '$ROOT_DIR/.runtime'"
    } >> "$PGDATA/postgresql.conf"
fi

if ! "$PG_BIN/pg_ctl" -D "$PGDATA" status >/dev/null 2>&1; then
    "$PG_BIN/pg_ctl" -D "$PGDATA" -l "$ROOT_DIR/.runtime/postgres.log" start >/dev/null
fi

for _ in $(seq 1 30); do
    if "$PG_BIN/pg_isready" -h 127.0.0.1 -p 5434 -U postgres >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done

# init_rls.sql resets the fixture. Never run it against an unrelated server on 5434.
actual_data="$("$PG_BIN/psql" -XAt -h 127.0.0.1 -p 5434 -U postgres -d postgres -c 'SHOW data_directory')"
if [[ ! "$actual_data" -ef "$PGDATA" ]]; then
    echo "Refusing to reset an unexpected PostgreSQL cluster." >&2
    exit 1
fi

"$PG_BIN/psql" -X -h 127.0.0.1 -p 5434 -U postgres -d postgres -tc "SELECT 1 FROM pg_database WHERE datname = 'obo_guard'" | grep -q 1 || \
    "$PG_BIN/createdb" -h 127.0.0.1 -p 5434 -U postgres obo_guard

"$PG_BIN/psql" -X -h 127.0.0.1 -p 5434 -U postgres -d obo_guard -v ON_ERROR_STOP=1 -f "$ROOT_DIR/sql/init_rls.sql" >/dev/null

PYTHON="$ROOT_DIR/.venv/bin/python"

if [[ ! -f .runtime/idp.pid ]] || ! kill -0 "$(cat .runtime/idp.pid)" 2>/dev/null; then
    nohup "$PYTHON" -m uvicorn obo_lakehouse_guard.auth.local_idp:app --host 127.0.0.1 --port 8082 \
        > .runtime/idp.log 2>&1 &
    echo $! > .runtime/idp.pid
fi

if [[ ! -f .runtime/gateway.pid ]] || ! kill -0 "$(cat .runtime/gateway.pid)" 2>/dev/null; then
    nohup "$PYTHON" -m uvicorn obo_lakehouse_guard.gateway.app:app --host 127.0.0.1 --port 8102 \
        > .runtime/gateway.log 2>&1 &
    echo $! > .runtime/gateway.pid
fi

if [[ ! -f .runtime/streamlit.pid ]] || ! kill -0 "$(cat .runtime/streamlit.pid)" 2>/dev/null; then
    nohup "$PYTHON" -m streamlit run "$ROOT_DIR/src/obo_lakehouse_guard/ui/siem_explorer.py" \
        --server.address 127.0.0.1 --server.port 8502 --server.headless true \
        --browser.gatherUsageStats false \
        > .runtime/streamlit.log 2>&1 &
    echo $! > .runtime/streamlit.pid
fi

for url in "http://127.0.0.1:8082/health" "http://127.0.0.1:8102/health" "http://127.0.0.1:8502/_stcore/health"; do
    for _ in $(seq 1 40); do
        if curl -sf "$url" >/dev/null 2>&1; then
            break
        fi
        sleep 0.5
    done
    if ! curl --max-time 5 -fsS "$url" >/dev/null; then
        echo "Health check failed at $url. See .runtime logs." >&2
        exit 1
    fi
done

echo "OBO Lakehouse Guard local stack is UP:"
echo "  PostgreSQL 17 RLS : 127.0.0.1:5434 (db=obo_guard, role=app_user NOBYPASSRLS)"
echo "  Local OIDC IdP    : http://127.0.0.1:8082"
echo "  MCP Policy Gateway: http://127.0.0.1:8102"
echo "  Streamlit SIEM UI : http://127.0.0.1:8502"
