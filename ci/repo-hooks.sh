#!/usr/bin/env bash
# ci/repo-hooks.sh: pg_privilege_drift's repository-owned CI steps.
#
# setup runs before CREATE EXTENSION; checks runs after the tests and the script pair. The
# uninstall, upgrade, defect and benchmark checks use the same server; they never restart it.
set -uo pipefail
phase=${1:?usage: repo-hooks.sh setup|checks}
mode=${PGREG_MODE:-runner}
cc=${PGREG_CONTAINER:-}

case "$phase" in
    setup)
        # Host mode: ci/job.sh copies only the default version script. The upgrade check needs the
        # 0.1.0 script (in previous/) and the update script too.
        if [ "$mode" = host ]; then
            extdir="$(docker exec "$cc" pg_config --sharedir)/extension"
            for f in pg_privilege_drift--*.sql previous/pg_privilege_drift--*.sql; do
                [ -f "$f" ] || continue
                docker cp "$f" "$cc:$extdir/${f##*/}" >/dev/null || exit 1
            done
        fi
        ;;
    checks)
        fail=0
        case "$mode" in
            host) args=(--docker "$cc") ;;
            *)    args=(--local) ;;
        esac
        ./scripts/check-uninstall.sh "${args[@]}" || fail=1
        ./scripts/check-upgrade.sh "${args[@]}" || fail=1
        case "$mode" in
            # The host runner installs the extension as root and drops to postgres for the tests;
            # the defect suite must swap the release SQL in the sharedir, which only the container
            # matrix can do safely as root. The local Docker job skips both because its server is
            # inside the container.
            host) : ;;
            container)
                ./scripts/check-defects.sh --local || fail=1
                ./scripts/bench-overhead.sh --force --repeat=3 || fail=1
                ;;
            *)
                ./scripts/bench-overhead.sh --force --repeat=3 || fail=1
                ;;
        esac
        exit "$fail"
        ;;
    *) echo "repo-hooks: unknown phase $phase" >&2; exit 2 ;;
esac
