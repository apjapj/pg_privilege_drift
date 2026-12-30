# Installing pg_privilege_drift

**For: whoever installs it and whoever grants a monitoring or security role access to it.**

## Requirements

| | |
|---|---|
| PostgreSQL | **14 or later.** |
| Preloaded libraries | None. Pure SQL, no restart. |
| Privileges to install | A superuser, for `CREATE EXTENSION`. |
| Reads | Role and membership catalogs, ACLs, `pg_attribute`, `pg_language`, `pg_policy`, `pg_shdepend`, the foreign-data catalogs, `pg_user_mappings`, `pg_largeobject_metadata` and `pg_stat_activity`. The md5 check reads only the prefix of `pg_authid.rolpassword`, and only as a superuser. The user-mapping check reads only whether a `password` option exists, never its value. |

## Install

```bash
git clone <this repository>
cd pg_privilege_drift
sudo make install
```

```sql
CREATE EXTENSION pg_privilege_drift;
```

The extension files must be on the server. Managed services that do not allow this are not promised.

## Alternative script pair

After `make install`, the same extension can be created or removed with:

```bash
psql -f scripts/sql/install.sql
psql -f scripts/sql/uninstall.sql
```

## Grants matrix

The matrix covers the readers, the command, the snapshot, history, alert and acceptance tables, the
sampler, the pruner and the alerter.

| Object | Grant | Why | Without it |
|---|---|---|---|
| `CREATE EXTENSION` | superuser | installs the extension files | refused |
| `pg_roles`, `pg_class`, `pg_namespace`, `pg_proc`, `pg_database`, `pg_default_acl` | readable by any role | the PUBLIC grant, `SECURITY DEFINER` and default-ACL findings | not applicable; these catalogs are readable |
| `pg_authid` | superuser only, for the md5 prefix | the md5 credential finding | the md5 row is **not established**, never "no md5" |
| `pg_read_all_stats` | optional | names and query text of other sessions | session existence is visible from `usesysid`; only names and query text are hidden |
| `pg_user_mappings` options | superuser, or a member of the foreign server's owner | whether a PUBLIC user mapping stores a password | the mapping is still reported; the evidence says its options are not readable |
| `privilege_drift()` | `EXECUTE` to the monitoring role | the ranked findings | refused |
| `privilege_drift_text()` | `EXECUTE` to the monitoring role | the rendered findings | refused |
| `privilege_drift_command()` | `EXECUTE` to the security role | the printed `REVOKE` or `ALTER`, its cost and risk | refused |
| `privilege_drift_snapshot`, `privilege_drift_history` | no grant to `PUBLIC`; explicit `REVOKE ALL ... FROM PUBLIC` | only the sampler, pruner and monitoring role read or write them | a role could read or alter the history |
| `privilege_drift_sample(timestamptz)` | `EXECUTE` to the sampler | records a snapshot and its history | sampling refused |
| `privilege_drift()` | `EXECUTE` to the sampler and the alerter | the sampler and both senders call the reader | sampling or alerts refused |
| `privilege_drift_snapshot` | `SELECT, INSERT, UPDATE` to the sampler | checks a duplicate time and writes `clean`, `unestablished` and `complete` | sample refused |
| `privilege_drift_history` | `SELECT, INSERT` to the sampler | writes the finding identity | sample refused |
| `privilege_drift_history_id_seq` | `USAGE` to the sampler | the history surrogate key | sample refused |
| `privilege_drift_snapshot`, `privilege_drift_history` | `SELECT (sampled_at)` and `DELETE` to the pruner | retention; only the timestamp column is readable | prune refused |
| `privilege_drift_snapshot`, `privilege_drift_history` | `SELECT` to the monitoring role | review the history and the clean/complete marker | history unreadable |
| `privilege_drift_changes(timestamptz,timestamptz)` | `EXECUTE` to the monitoring role, with `SELECT` on the snapshot and history | what appeared, went away or changed certainty between two samples | refused |
| `privilege_drift_accepted` | `SELECT` to the monitoring role, the security role, the sampler and the alerter | marks accepted findings in the text and command readers, the history and the senders | the acceptances are ignored: findings show, sample and alert as unaccepted |
| `privilege_drift_accept(...)`, `privilege_drift_unaccept(...)` | `EXECUTE` to the security role, with `SELECT, INSERT, UPDATE, DELETE` on `privilege_drift_accepted` and `EXECUTE` on `privilege_drift()` | marks or unmarks a finding as deliberate | refused |
| `privilege_drift_alert` | `SELECT, INSERT, DELETE` to the alerter | the standing alert state | alerts refused |
| `privilege_drift_subject(text,text,text,text)` | `EXECUTE` to the alerter; internal | the stable dedup key, including the grantee | alerts refused |
| `privilege_drift_notify()` | `EXECUTE` to the alerter | sends the onset on `privilege_drift` | onset refused |
| `privilege_drift_notify_resolved()` | `EXECUTE` to the alerter | sends the clear | clear refused |

No extension-owned object may be readable or writable by `PUBLIC`. Everything runs with the caller's
rights and nothing is `SECURITY DEFINER`.

The sampler and alerter need the reader and subject dependencies, not only their own functions:

```sql
GRANT EXECUTE ON FUNCTION privilege_drift() TO pd_sampler;
GRANT EXECUTE ON FUNCTION privilege_drift_sample(timestamptz) TO pd_sampler;
GRANT SELECT, INSERT, UPDATE ON TABLE privilege_drift_snapshot TO pd_sampler;
GRANT SELECT, INSERT ON TABLE privilege_drift_history TO pd_sampler;
GRANT USAGE ON SEQUENCE privilege_drift_history_id_seq TO pd_sampler;

GRANT EXECUTE ON FUNCTION privilege_drift() TO pd_alerter;
GRANT EXECUTE ON FUNCTION privilege_drift_subject(text,text,text,text) TO pd_alerter;
GRANT EXECUTE ON FUNCTION privilege_drift_notify() TO pd_alerter;
GRANT EXECUTE ON FUNCTION privilege_drift_notify_resolved() TO pd_alerter;
GRANT SELECT, INSERT, DELETE ON TABLE privilege_drift_alert TO pd_alerter;
GRANT SELECT ON TABLE privilege_drift_accepted TO pd_alerter, pd_sampler;
```

## Checks

```bash
make defects PG=14     # each recorded defect must make its named test fail
make check-uninstall   # no function or relation survives DROP EXTENSION
make check-upgrade     # 0.1.0 + ALTER EXTENSION UPDATE must match a fresh 0.2.0
make bench-overhead    # stated fixture, self-check and median read time
```

`ci/repo-hooks.sh checks` runs the uninstall, upgrade and benchmark checks in CI on every major and
the defect suite in the container matrix. The benchmark fixture creates and drops its own roles.

## What it never does

It never changes a role, grant, default ACL or credential; never resets a password; never prints a
password hash; never reads table rows, query text or a credential beyond the md5 prefix; and never
claims that a grant is unintended. It prints a statement and leaves the decision to a human.

## Uninstall

```sql
DROP EXTENSION pg_privilege_drift;
```

The extension keeps snapshot, history, acceptance and alert state. `DROP EXTENSION` removes
them; export the history first if it is needed.
