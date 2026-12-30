#!/usr/bin/env bash
# check-uninstall.sh [--local|--docker <container>]: DROP EXTENSION must leave no reader, command,
# table or view behind. The extension files must already be installed (make install).
set -uo pipefail
cd "$(dirname "$0")/.."

mode=local
container=""
case "${1:-}" in
    --local) shift ;;
    --docker) mode=docker; container=${2:?usage: check-uninstall.sh [--local|--docker <container>]}; shift 2 ;;
    *) echo "usage: check-uninstall.sh [--local|--docker <container>]" >&2; exit 2 ;;
esac

run() {
    if [ "$mode" = docker ]; then
        docker exec -i -u postgres "$container" psql -X -q -v ON_ERROR_STOP=1 "$@"
    else
        psql -X -q -v ON_ERROR_STOP=1 "$@"
    fi
}

db="pgd_uninstall_$$"
cleanup() { run -d postgres -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" >/dev/null 2>&1 || true; }
trap cleanup EXIT

run -d postgres -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" >/dev/null 2>&1 || true
run -d postgres -c "CREATE DATABASE $db" >/dev/null || exit 1
run -d "$db" -c "CREATE EXTENSION pg_privilege_drift" >/dev/null || exit 1

version=$(run -d "$db" -tAc "SELECT extversion FROM pg_extension WHERE extname = 'pg_privilege_drift'")
echo "  installed $version"

run -d "$db" -c "DROP EXTENSION pg_privilege_drift" >/dev/null || exit 1

left_funcs=$(run -d "$db" -tAc "SELECT count(*) FROM pg_proc WHERE proname LIKE 'privilege_drift%'")
left_rels=$(run -d "$db" -tAc "SELECT count(*) FROM pg_class WHERE relname LIKE 'privilege_drift%'")
if [ "${left_funcs:-1}" != "0" ] || [ "${left_rels:-1}" != "0" ]; then
    echo "uninstall left ${left_funcs:-?} function(s) and ${left_rels:-?} relation(s)" >&2
    exit 1
fi

echo "  uninstall leaves no privilege_drift function or relation"
