#!/usr/bin/env bash
# check-upgrade.sh [--local|--docker <container>]: prove every upgrade path to the default version.
#
# For each released version with an update path to the default (0.1.0 to 0.2.0 today), it installs
# that version, runs ALTER EXTENSION UPDATE, and requires the result to match a fresh install of the
# default version: the same members, function definitions, ACLs and comments, the same table columns,
# constraints, ACLs and comments, the extension's comment, and the same pg_dump configuration tables. It also proves the no-op
# CREATE EXTENSION VERSION '<default>' + ALTER EXTENSION UPDATE. The 0.1.0 full script lives in
# previous/; make install (or ci/repo-hooks.sh setup in host mode) puts it in the extension
# directory with the others.
#
# It uses uniquely named scratch databases and removes exactly those, by name, on exit. It never drops
# a database by pattern. Needs a role that can CREATE DATABASE.
set -uo pipefail
cd "$(dirname "$0")/.."

mode=local
container=""
case "${1:-}" in
    --local) shift ;;
    --docker) mode=docker; container=${2:?usage: check-upgrade.sh [--local|--docker <container>]}; shift 2 ;;
    *) echo "usage: check-upgrade.sh [--local|--docker <container>]" >&2; exit 2 ;;
esac

EXT=pg_privilege_drift
run() {
    if [ "$mode" = docker ]; then
        docker exec -i -u postgres "$container" psql -X -q -v ON_ERROR_STOP=1 -At "$@"
    else
        psql -X -q -v ON_ERROR_STOP=1 -At "$@"
    fi
}

prefix="pgd_upgrade_$$"
made=()
work=$(mktemp -d)
cleanup() {
    for db in "${made[@]}"; do
        run -d postgres -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" >/dev/null 2>&1 || true
    done
    rm -rf "$work"
}
trap cleanup EXIT
newdb() { run -d postgres -c "CREATE DATABASE $1" >/dev/null || exit 1; made+=("$1"); }

default=$(run -d postgres -c "SELECT default_version FROM pg_available_extensions WHERE name = '$EXT'")
[ -n "$default" ] || { echo "check-upgrade: $EXT is not installed on this server" >&2; exit 2; }
want=$(sed -n "s/^default_version[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" $EXT.control | head -1)
[ "$default" = "$want" ] || { echo "check-upgrade: the server offers $default, the control file says $want" >&2; exit 1; }

sources=$(run -d postgres -c \
    "SELECT source FROM pg_extension_update_paths('$EXT')
      WHERE target = '$default' AND source <> target AND path IS NOT NULL ORDER BY source")
echo "available $EXT $default; upgrade sources: ${sources:-none}"
# Every version script shipped in the repository must be offered by the server.
for f in $EXT--*.sql previous/$EXT--*.sql; do
    [ -f "$f" ] || continue
    v=${f##*/}; v=${v#$EXT--}; v=${v%.sql}
    case "$v" in *--*|"$default") continue ;; esac
    printf '%s\n' "$sources" | grep -qx "$v" || {
        echo "check-upgrade: $f is shipped but the server offers no path from $v to $default" >&2
        exit 1
    }
done

fingerprint_sql='
WITH ext AS (SELECT oid, extconfig FROM pg_extension WHERE extname = $$pg_privilege_drift$$),
mem AS (
  SELECT classid, objid FROM pg_depend, ext
   WHERE refclassid = $$pg_extension$$::regclass
     AND refobjid = ext.oid AND deptype = $$e$$
), lines AS (
  SELECT $$member $$ || pg_describe_object(classid, objid, 0) AS line FROM mem
  UNION ALL
  SELECT $$routine $$ || p.oid::regprocedure || chr(10) || $$$$ || pg_get_functiondef(p.oid)
         || chr(10) || $$acl=$$ || coalesce(p.proacl::text, $$default$$)
         || chr(10) || $$comment=$$ || coalesce(obj_description(p.oid, $$pg_proc$$), $$$$)
    FROM mem m
    JOIN pg_proc p ON m.classid = $$pg_proc$$::regclass AND m.objid = p.oid
  UNION ALL
  SELECT $$relation $$ || c.relname || $$ $$ || c.relkind::text
         || chr(10) || $$acl=$$ || coalesce(c.relacl::text, $$default$$)
         || chr(10) || $$comment=$$ || coalesce(obj_description(c.oid, $$pg_class$$), $$$$)
         || chr(10) || $$columns=$$ || coalesce((SELECT string_agg(a.attname || $$:$$ || format_type(a.atttypid, a.atttypmod)
                                             || $$:$$ || a.attnotnull || $$:$$ || coalesce(pg_get_expr(d.adbin, d.adrelid), $$$$),
                                             $$,$$ ORDER BY a.attnum)
                                        FROM pg_attribute a
                                        LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
                                       WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped), $$$$)
         || chr(10) || $$constraints=$$ || coalesce((SELECT string_agg(pg_get_constraintdef(k.oid), $$;$$ ORDER BY k.conname)
                                            FROM pg_constraint k WHERE k.conrelid = c.oid), $$$$)
    FROM mem m
    JOIN pg_class c ON m.classid = $$pg_class$$::regclass AND m.objid = c.oid
  UNION ALL
  SELECT $$extension comment $$ || coalesce(obj_description(ext.oid, $$pg_extension$$), $$$$) FROM ext
  UNION ALL
  SELECT $$config $$ || coalesce((SELECT string_agg(x::regclass::text, $$,$$ ORDER BY x::regclass::text)
                                  FROM ext, unnest(ext.extconfig) x), $$none$$)
)
SELECT string_agg(line, chr(10) || $$$$ ORDER BY line) FROM lines;'

fingerprint() { run -d "$1" -c "$fingerprint_sql"; }
version_of() { run -d "$1" -c "SELECT extversion FROM pg_extension WHERE extname = '$EXT'"; }

fresh="${prefix}_fresh"
newdb "$fresh"
run -d "$fresh" -c "CREATE EXTENSION $EXT" >/dev/null || exit 1
[ "$(version_of "$fresh")" = "$default" ] || { echo "check-upgrade: fresh install is not $default" >&2; exit 1; }
fingerprint "$fresh" > "$work/fresh.fingerprint"
[ -s "$work/fresh.fingerprint" ] || { echo "check-upgrade: the fresh install has no members" >&2; exit 1; }

fail=0
compare() { # db label
    fingerprint "$1" > "$work/$1.fingerprint"
    if diff -u --label "fresh $default" --label "$2" "$work/fresh.fingerprint" "$work/$1.fingerprint"; then
        echo "  ok    $2 matches a fresh $default: members, definitions, ACLs, comments, columns and config tables"
    else
        echo "  FAIL  $2 differs from a fresh $default" >&2
        fail=1
    fi
}

same="${prefix}_same"
newdb "$same"
run -d "$same" -c "SET client_min_messages = warning" -c "CREATE EXTENSION $EXT VERSION '$default'" -c "ALTER EXTENSION $EXT UPDATE" >/dev/null || exit 1
compare "$same" "explicit $default + ALTER EXTENSION UPDATE"

i=0
for src in $sources; do
    i=$((i + 1))
    db="${prefix}_from_$i"
    newdb "$db"
    run -d "$db" -c "CREATE EXTENSION $EXT VERSION '$src'" >/dev/null || exit 1
    [ "$(version_of "$db")" = "$src" ] || { echo "check-upgrade: could not install $src" >&2; exit 1; }
    run -d "$db" -c "ALTER EXTENSION $EXT UPDATE TO '$default'" >/dev/null || exit 1
    got=$(version_of "$db")
    [ "$got" = "$default" ] || { echo "check-upgrade: $src updated to $got, not $default" >&2; exit 1; }
    compare "$db" "$src + ALTER EXTENSION UPDATE TO '$default'"
done
[ "$i" -gt 0 ] || { echo "check-upgrade: no released version has a path to $default" >&2; exit 1; }
exit "$fail"
