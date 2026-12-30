#!/usr/bin/env bash
# check-upgrade.sh [--local|--docker <container>]: the release path check. A first release has no
# previous version, so the check is install, drop, and reinstall at the same version. Once a second
# version exists, it installs the previous version and runs ALTER EXTENSION ... UPDATE. The
# extension files must already be installed (make install).
set -uo pipefail
cd "$(dirname "$0")/.."

mode=local
container=""
case "${1:-}" in
    --local) shift ;;
    --docker) mode=docker; container=${2:?usage: check-upgrade.sh [--local|--docker <container>]}; shift 2 ;;
    *) echo "usage: check-upgrade.sh [--local|--docker <container>]" >&2; exit 2 ;;
esac

run() {
    if [ "$mode" = docker ]; then
        docker exec -i -u postgres "$container" psql -X -q -v ON_ERROR_STOP=1 "$@"
    else
        psql -X -q -v ON_ERROR_STOP=1 "$@"
    fi
}

default_version=$(sed -n "s/^default_version[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" pg_privilege_drift.control | head -1)
[ -n "$default_version" ] || { echo "check-upgrade.sh: no default_version in the control file" >&2; exit 1; }

previous=""
for f in pg_privilege_drift--*.sql; do
    [ -e "$f" ] || continue
    v=${f#pg_privilege_drift--}; v=${v%.sql}
    [ "$v" = "$default_version" ] && continue
    case "$v" in *--*) continue ;; esac
    previous=$v
done

db="pgd_upgrade_$$"
cleanup() { run -d postgres -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" >/dev/null 2>&1 || true; }
trap cleanup EXIT

run -d postgres -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" >/dev/null 2>&1 || true
run -d postgres -c "CREATE DATABASE $db" >/dev/null || exit 1

if [ -n "$previous" ]; then
    run -d "$db" -c "CREATE EXTENSION pg_privilege_drift VERSION '$previous'" >/dev/null || exit 1
    run -d "$db" -c "ALTER EXTENSION pg_privilege_drift UPDATE TO '$default_version'" >/dev/null || exit 1
    got=$(run -d "$db" -tAc "SELECT extversion FROM pg_extension WHERE extname = 'pg_privilege_drift'")
    [ "$got" = "$default_version" ] || { echo "upgrade left $got, expected $default_version" >&2; exit 1; }
    echo "  upgraded $previous to $default_version"
else
    run -d "$db" -c "CREATE EXTENSION pg_privilege_drift" >/dev/null || exit 1
    run -d "$db" -c "DROP EXTENSION pg_privilege_drift" >/dev/null || exit 1
    run -d "$db" -c "CREATE EXTENSION pg_privilege_drift" >/dev/null || exit 1
    got=$(run -d "$db" -tAc "SELECT extversion FROM pg_extension WHERE extname = 'pg_privilege_drift'")
    [ "$got" = "$default_version" ] || { echo "reinstall left $got, expected $default_version" >&2; exit 1; }
    echo "  first release: install, drop and reinstall at $default_version"
fi
