# pg_privilege_drift

**Who can do more than they should?**

![Terminal output of pg_privilege_drift on PostgreSQL 18: a role that can read server files, a table readable by PUBLIC, a security definer function executable by PUBLIC and its unpinned search_path, each with the REVOKE or ALTER that fixes it.](https://github.com/apjapj/pg_incident_watch/raw/main/images/pg_privilege_drift.png)

`pg_privilege_drift` finds privilege exposure in a PostgreSQL database with no configuration: PUBLIC
grants, `SECURITY DEFINER` functions that anyone can call or that leave `search_path` open,
functions in an untrusted language that ordinary roles can run, row-level security that does
nothing, shared foreign-server logins, md5 password hashes, superusers and the roles that can become
one, and powerful role attributes. Each
finding says how certain it is, what the catalog cannot prove, and the least destructive `REVOKE` or
`ALTER` that would reduce it. The tool prints that statement; it never runs it. It never touches
credentials, never resets a password and never prints a password hash.

Pure SQL, PostgreSQL 14 to 19, no `shared_preload_libraries`, no restart. Part of the
pg_incident_watch family, and complete on its own.

## Example

```sql
CREATE ROLE app LOGIN;
CREATE ROLE ops;
GRANT pg_read_server_files TO ops;
GRANT ops TO app;
CREATE TABLE orders (id int);
GRANT SELECT ON orders TO PUBLIC;
CREATE FUNCTION reset_cache() RETURNS void LANGUAGE sql SECURITY DEFINER AS 'SELECT';

SELECT rank, kind, object, grantee, privilege, certainty
  FROM privilege_drift()
 WHERE kind NOT LIKE '%no current session';
```

```
 rank |           kind           |        object        | grantee |      privilege       | certainty
------+--------------------------+----------------------+---------+----------------------+-----------
    3 | powerful predefined role | app                  |         | pg_read_server_files | certain
    3 | powerful predefined role | ops                  |         | pg_read_server_files | certain
    4 | public relation          | public.orders        | PUBLIC  | SELECT               | certain
    7 | public security definer  | public.reset_cache() | PUBLIC  | EXECUTE              | certain
   11 | unpinned search_path     | public.reset_cache() |         | search_path          | certain
```

```sql
SELECT kind, object, command FROM privilege_drift_command();
```

```
           kind           |        object        |                                  command
--------------------------+----------------------+----------------------------------------------------------------------------
 powerful predefined role | app                  | REVOKE ops FROM app;
 powerful predefined role | ops                  | REVOKE pg_read_server_files FROM ops;
 public relation          | public.orders        | REVOKE SELECT ON TABLE public.orders FROM PUBLIC;
 public security definer  | public.reset_cache() | REVOKE EXECUTE ON FUNCTION public.reset_cache() FROM PUBLIC;
 unpinned search_path     | public.reset_cache() | ALTER FUNCTION public.reset_cache() SET search_path = pg_catalog, pg_temp;
```

The output is from PostgreSQL 17; the evidence, cost, risk and unknowns columns are left out here.

## Install

```bash
pgxn install pg_privilege_drift
```

Or from a clone of this repository:

```bash
git clone <this repository>
cd pg_privilege_drift
sudo make install
```

```sql
CREATE EXTENSION pg_privilege_drift;
```

It needs PostgreSQL 14 or later and a superuser for `CREATE EXTENSION`; nothing goes in
`shared_preload_libraries` and no restart is needed. The md5 role check needs a superuser at run
time; the rest works for any role granted the functions. The grants are in [INSTALL.md](INSTALL.md).

## How it differs from pg_permission

The `pg_permission` extension compares the grants on tables, views, columns, sequences, functions,
schemas and the database with a desired state that you write into its target table, and reports
what is missing or extra. It does not show superusers, and it does not look at function security
settings, credentials or role attributes.

`pg_privilege_drift` needs no desired state. It checks a fixed list of known risks, ranks them, and
prints the fix. These findings are its own:

- PUBLIC `EXECUTE` on a `SECURITY DEFINER` function, `SECURITY DEFINER` without a pinned
  `search_path`, and a pinned `search_path` that is still unsafe: `pg_temp` not last, or a schema
  that another role can create objects in
- md5 password hashes (read only by a superuser, and only as the `md5` prefix) and
  `password_encryption = md5`
- superusers, roles that reach a superuser through membership, superusers that cannot log in, and
  superusers or login roles with no current session (a review item: "unused" is never claimed)
- `CREATEROLE`, `CREATEDB`, `BYPASSRLS` and `REPLICATION` on non-superuser roles
- members, direct or through a chain, of the predefined roles that reach past grants:
  `pg_execute_server_program`, `pg_read_server_files`, `pg_write_server_files`, `pg_read_all_data`,
  `pg_write_all_data`, `pg_signal_backend` and (PostgreSQL 16 and later) `pg_create_subscription`
- `SECURITY DEFINER` functions owned by a superuser that another role can execute
- installed untrusted languages, including the ones an extension installs (`plperlu`,
  `plpython3u`), and the functions in them that PUBLIC or another role can execute, `SECURITY
  DEFINER` ones first
- row-level security that does nothing: policies on a table whose row security is off, a policy
  that lets every role see every row, and a table owned by a login role without `FORCE ROW LEVEL
  SECURITY`
- a user mapping for PUBLIC on a foreign server (it says whether a password is stored, never what it
  is), and PUBLIC grants on foreign-data wrappers, foreign servers and tablespaces
- login roles that own objects (a review item: an owner holds every privilege and bypasses row
  security unless it is forced)
- PUBLIC grants on large objects
- a finding history, what changed between two samples, accepted findings with a reason and an
  expiry, and onset and clear events on the `privilege_drift` channel

Both report PUBLIC grants on relations, columns, schemas, the database and default privileges; here
they are found without writing a target first. The two work side by side: pg_permission holds grants
to a written policy, and this tool finds the risks a grant list does not show.

## Use

```sql
SELECT * FROM privilege_drift();          -- ranked findings, worst first
SELECT * FROM privilege_drift_text();     -- one sentence per finding
SELECT * FROM privilege_drift_command();  -- the REVOKE or ALTER for each actionable finding
```

Each row of `privilege_drift()` carries the kind, the object, the grantee, the privilege or
condition, the evidence, the certainty (`certain` or `not established`), the statement, its cost and
risk, and what the catalog cannot show. Review items, such as a login role with no current session,
print no statement.

For history and alerts:

```sql
SELECT * FROM privilege_drift_sample();      -- record a snapshot and one row per finding
SELECT privilege_drift_notify();             -- onset events on channel privilege_drift
SELECT privilege_drift_notify_resolved();    -- clear events for findings that went away
SELECT * FROM privilege_drift_prune();       -- remove history older than 30 days

-- what appeared, went away or changed certainty since a time (end defaults to the latest sample)
SELECT * FROM privilege_drift_changes(now() - interval '7 days');
```

`privilege_drift_changes()` compares the last sample at or before the start with the last sample at
or before the end, and names the sample each change was first or last seen in. It refuses when
either sample is missing, so "no change" is never confused with "not sampled".

A finding you have decided to keep can be marked as accepted, with a reason and an optional expiry:

```sql
SELECT * FROM privilege_drift_accept('superuser cannot log in', 'breakglass', NULL, 'superuser',
                                     'break-glass account, sealed procedure', now() + interval '90 days');
SELECT privilege_drift_unaccept('superuser cannot log in', 'breakglass', NULL, 'superuser');
```

An accepted finding stays in `privilege_drift()` and is marked in `privilege_drift_text()` and
`privilege_drift_command()`. It does not alert, a standing alert on it is cleared, and it alerts
again when the acceptance expires or is removed. Only a current, certain finding can be accepted.

Alert payloads name no role or object, because any role can subscribe to the channel: each carries
the kind, the certainty and an `alert_id`, and the names are in the `privilege_drift_alert` table.

The history keeps the finding identity only: never a credential, hash or query text. Only certain
findings alert; review items stay in the history. A non-superuser cannot clear an md5 alert that it
cannot see. The roles each function needs are in [INSTALL.md](INSTALL.md).

## What it cannot see

The catalog has no login history, so "no current session" never means "unused". Without superuser
the md5 role check is reported as not established, never as clean. The tool sees that a `SECURITY
DEFINER` function has no pinned `search_path`, or an unsafe one; it does not parse the body, so it
cannot say whether an unqualified name in it can actually be hijacked, or whether an untrusted-
language function's arguments can steer a file or program call. Whether a PUBLIC user mapping stores
a password is visible only to a superuser or a member of the server's owner; other roles are told it
is not readable. Login-owner counts cover the current database and the shared catalogs. It does not read
`pg_hba.conf`, TLS settings, audit logs, table rows or query text.

## PostgreSQL 13 and older

PostgreSQL 13 and older are not supported. `CREATE EXTENSION` raises a clear error below 14.

## Testing

```bash
ALLOW_DESTRUCTIVE_TESTS=1 make prove   # pgTAP; destructive, use a scratch database
make defects PG=15                     # re-inject recorded bugs; each named test must fail
```

The design is in [docs/design.md](docs/design.md) and the per-major variant coverage in
[docs/variant-coverage.md](docs/variant-coverage.md).

<!-- BEGIN family section: generated from scripts/family.toml by scripts/family-section.py; edit the list, not this text -->
## The family

pg_privilege_drift is one of a family of small, pure-SQL PostgreSQL extensions. Each one answers one question and installs on its own. Any combination can share a database. The family at the time of this release:

| Extension | Question it answers |
|---|---|
| [pg_lock_tree](https://github.com/apjapj/pg_lock_tree) | What is stuck right now? |
| [pg_bloat_cause](https://github.com/apjapj/pg_bloat_cause) | What is keeping dead rows from being cleaned up? |
| [pg_limit_runway](https://github.com/apjapj/pg_limit_runway) | Which hard limit will we hit next, and when? |
| [pg_migration_guard](https://github.com/apjapj/pg_migration_guard) | Will this change lock production? |
| [pg_config_risk](https://github.com/apjapj/pg_config_risk) | Which setting is putting my data at risk? |
| [pg_query_regress](https://github.com/apjapj/pg_query_regress) | What got slower since yesterday? |
| [pg_index_waste](https://github.com/apjapj/pg_index_waste) | Which indexes cost more than they give? |
| [pg_slow_cause](https://github.com/apjapj/pg_slow_cause) | What in this plan is making the query slow? |
| [pg_wal_pressure](https://github.com/apjapj/pg_wal_pressure) | Why is WAL piling up? |
| [pg_lag_cause](https://github.com/apjapj/pg_lag_cause) | Why is the standby behind? |
| [pg_upgrade_ready](https://github.com/apjapj/pg_upgrade_ready) | What will break when I upgrade? |
| **pg_privilege_drift** (this extension) | Who can do more than they should? |
| [pg_connection_cause](https://github.com/apjapj/pg_connection_cause) | Who is using all the connections? |
| [pg_corruption_scope](https://github.com/apjapj/pg_corruption_scope) | What is damaged, and how far does it go? |

The current list, the shared alert format and the reference listener are in [pg_incident_watch](https://github.com/apjapj/pg_incident_watch). That repository also has the script that installs the extensions together in one database and runs their tests.
<!-- END family section -->
