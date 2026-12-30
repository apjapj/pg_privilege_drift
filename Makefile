EXTENSION = pg_privilege_drift
DATA      = pg_privilege_drift--0.2.0.sql pg_privilege_drift--0.1.0--0.2.0.sql previous/pg_privilege_drift--0.1.0.sql
PGFILEDESC = "pg_privilege_drift - who can do more than they should"

PG_CONFIG = pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)

TESTDB ?= postgres
PG ?= 18

prove:
	@if [ "$(ALLOW_DESTRUCTIVE_TESTS)" != "1" ]; then \
		echo "make prove is destructive: it drops roles and alert rows." >&2; \
		echo "Use a scratch database and run ALLOW_DESTRUCTIVE_TESTS=1 make prove." >&2; \
		exit 2; \
	fi
	pg_prove --dbname $(TESTDB) test/*.sql

lint:
	./scripts/lint.sh

check-contract:
	./scripts/check-contract.sh

defects:
	./scripts/check-defects.sh $(PG)

bench-overhead:
	./scripts/bench-overhead.sh --force $(if $(N),--rows=$(N),)

check-uninstall:
	./scripts/check-uninstall.sh --local

check-upgrade:
	./scripts/check-upgrade.sh --local

.PHONY: prove lint check-contract defects bench-overhead check-uninstall check-upgrade
