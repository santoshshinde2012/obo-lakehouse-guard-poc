#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

for svc in streamlit gateway idp; do
    pid_file=".runtime/${svc}.pid"
    if [[ -f "$pid_file" ]]; then
        pid="$(cat "$pid_file")"
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            sleep 0.3
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$pid_file"
    fi
done

PG_BIN=""
for candidate in \
    /usr/lib/postgresql/17/bin \
    /opt/homebrew/opt/postgresql@17/bin \
    /usr/local/opt/postgresql@17/bin \
    "$(dirname "$(command -v postgres 2>/dev/null || true)")"; do
    if [[ -n "$candidate" && -x "$candidate/pg_ctl" ]]; then
        PG_BIN="$candidate"
        break
    fi
done

if [[ -n "$PG_BIN" && -d "$ROOT_DIR/.pgdata" ]]; then
    "$PG_BIN/pg_ctl" -D "$ROOT_DIR/.pgdata" stop -m fast >/dev/null 2>&1 || true
fi

echo "OBO Lakehouse Guard local stack stopped."
