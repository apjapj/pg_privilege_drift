#!/usr/bin/env bash
# bench-overhead.sh: what one call to the read side costs, with the fixture stated.
#
# The fixture. N login roles with no session, N tables with a PUBLIC SELECT, and N open SECURITY
# DEFINER functions (default PUBLIC EXECUTE, no pinned search_path). Each table is one finding, each
# role is one review finding, and each function is two findings. The fixture creates and drops its
# own exact names; the roles own no object.
#
# The self-check. The fixture must produce at least 4N findings before anything is timed. A
# benchmark that does not check its own fixture is how a quiet cluster gets timed and called a
# result.
#
# Usage:
#   ./scripts/bench-overhead.sh --force
#   ./scripts/bench-overhead.sh --rows=20 --repeat=15 --force
#   ./scripts/bench-overhead.sh --keep --force
#
# Needs superuser: it creates roles in the cluster.
set -uo pipefail
cd "$(dirname "$0")/.."

: "${PGUSER:=postgres}"
: "${PGDATABASE:=postgres}"
export PGUSER PGDATABASE

rows=10
repeat=20
keep=0
force=0
prefix=pd_bench

while [ "$#" -gt 0 ]; do
    case "$1" in
        --rows=*)   rows="${1#*=}" ;;
        --repeat=*) repeat="${1#*=}" ;;
        --keep)     keep=1 ;;
        --force)    force=1 ;;
        -h|--help)  sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift
done

if [ "$force" -ne 1 ]; then
    echo "  This script creates and drops roles, tables and functions in $PGDATABASE." >&2
    echo "  Run it against a scratch database, or pass --force to confirm." >&2
    exit 2
fi

q() { psql -X -tA -c "$1" 2>/dev/null; }

if [ "$(q "SELECT count(*) FROM pg_extension WHERE extname = 'pg_privilege_drift'")" != 1 ]; then
    echo "  pg_privilege_drift is not installed in $PGDATABASE" >&2
    exit 1
fi

drop_fixture() {
    psql -X -q >/dev/null 2>&1 <<SQL
DO \$do\$
DECLARE i int;
BEGIN
  FOR i IN 1..$rows LOOP
    EXECUTE format('DROP TABLE IF EXISTS ${prefix}_t_%s CASCADE', i);
    EXECUTE format('DROP FUNCTION IF EXISTS ${prefix}_f_%s()', i);
    EXECUTE format('DROP ROLE IF EXISTS ${prefix}_role_%s', i);
  END LOOP;
END
\$do\$;
SQL
}

drop_fixture
psql -X -q -v ON_ERROR_STOP=1 >/dev/null <<SQL
DO \$do\$
DECLARE i int;
BEGIN
  FOR i IN 1..$rows LOOP
    EXECUTE format('CREATE TABLE ${prefix}_t_%s (id integer)', i);
    EXECUTE format('GRANT SELECT ON TABLE ${prefix}_t_%s TO PUBLIC', i);
    EXECUTE format('CREATE FUNCTION ${prefix}_f_%s() RETURNS integer LANGUAGE sql SECURITY DEFINER AS %L', i, 'SELECT 1');
    EXECUTE format('CREATE ROLE ${prefix}_role_%s LOGIN', i);
  END LOOP;
END
\$do\$;
SQL

seen=$(q "SELECT count(*) FROM privilege_drift()
           WHERE object LIKE 'public.${prefix}_t_%'
              OR object LIKE 'public.${prefix}_f_%'
              OR object LIKE '${prefix}_role_%'")
if [ "${seen:-0}" -lt $((rows * 4)) ]; then
    echo "  fixture wrong: privilege_drift() returned ${seen:-?} of at least $((rows * 4)) fixture findings; refusing to time" >&2
    drop_fixture
    exit 1
fi

median_ms() {
    sort -n | awk '
        { a[NR] = $1 }
        END {
            if (NR == 0) { print "?"; exit }
            if (NR % 2) { printf "%.2f", a[(NR+1)/2] }
            else        { printf "%.2f", (a[NR/2] + a[NR/2+1]) / 2 }
        }'
}

time_sql() {
    sql=${1%;}
    tmp=$(mktemp)
    { echo '\timing on'; for _ in $(seq 1 "$repeat"); do printf '%s;\n' "$sql"; done; } \
        | psql -X -A -t 2>/dev/null \
        | grep '^Time:' | sed 's/^Time: //; s/ ms$//' > "$tmp"
    n=$(wc -l < "$tmp")
    if [ "$n" -ne "$repeat" ]; then
        echo "  expected $repeat timings, got $n; refusing to report a median" >&2
        rm -f "$tmp"
        return 1
    fi
    median_ms < "$tmp"
    rm -f "$tmp"
}

version=$(q "SELECT current_setting('server_version')")
printf '\n  \033[1mpg_privilege_drift read-overhead benchmark\033[0m\n'
printf '  server %s, database %s, median of %s calls\n' "$version" "$PGDATABASE" "$repeat"
printf '  fixture: %s roles, %s tables with PUBLIC SELECT, %s open SECURITY DEFINER functions\n\n' "$rows" "$rows" "$rows"

findings=$(time_sql "SELECT count(*) FROM privilege_drift()") || { drop_fixture; exit 1; }
text=$(time_sql "SELECT count(*) FROM privilege_drift_text()") || { drop_fixture; exit 1; }
commands=$(time_sql "SELECT count(*) FROM privilege_drift_command()") || { drop_fixture; exit 1; }

printf '  privilege_drift()           %8s ms\n' "$findings"
printf '  privilege_drift_text()      %8s ms\n' "$text"
printf '  privilege_drift_command()   %8s ms\n' "$commands"

if [ "$keep" -ne 1 ]; then
    drop_fixture
    echo "  fixture removed"
else
    echo "  fixture kept: ${prefix}_*"
fi
