# pg_privilege_drift: design note

**Status: the design behind 0.2.0. The Diagnose and Act readers, the Review data plane and the alert plane are implemented; the findings of the complete code audit are fixed. 0.2.0 adds the findings in "Findings added in 0.2.0".**
**Every finding is proved on PostgreSQL 14 to 19 by the fixtures in `test/` and the defect suite.**

## The question

**Who can do more than they should?**

The tool reports exposure, not intent. A PUBLIC grant may be deliberate; a superuser may be a
break-glass account. It names the privilege it found, who holds it, what the catalog cannot prove, and
the least destructive statement that would reduce it. It never touches credentials, never resets a
password and never prints a password hash.

It is read-only, pure SQL, PostgreSQL 14 and later, no restart and no `shared_preload_libraries`. It
installs on a single node and reports that node's catalog. Objects are prefixed `privilege_drift_*`.
There is no custom setting; if one is added it is `privilege_drift.<setting>`.

## Diagnose

`privilege_drift()` returns one row per finding, worst first: kind, object, grantee or role, the
privilege or condition, evidence, certainty, the Act, its cost and risk, and the unknowns.
`privilege_drift_text()` renders the rows. A basic report is complete without any sibling.

The fixed v0 list, with the default baseline that keeps normal PostgreSQL from becoming noise:

| Finding | What the catalog shows | Certainty | Act, with cost and risk |
|---|---|---|---|
| **PUBLIC on a user relation or sequence** | A non-null `pg_class.relacl` entry for grantee `PUBLIC` on a user table, view, materialized view, foreign table or sequence. Default tables have no PUBLIC privilege, so any entry is non-default. | certain | `REVOKE <privilege> ON <object> FROM PUBLIC`; an application that relied on the grant loses access, so test before revoking |
| **PUBLIC on a schema** | `pg_namespace.nspacl`: PUBLIC `CREATE` on any user schema, or a non-default PUBLIC `USAGE` outside the `public` schema's baseline. | certain | `REVOKE CREATE OR USAGE ON SCHEMA <schema> FROM PUBLIC`; applications that create or resolve objects there break |
| **PUBLIC on a database** | `pg_database.datacl` beyond the default PUBLIC `CONNECT` and `TEMP`, for example PUBLIC `CREATE`. | certain | `REVOKE <privilege> ON DATABASE <database> FROM PUBLIC`; connections or object creation by ordinary roles break |
| **PUBLIC execute on a SECURITY DEFINER function** | `pg_proc.prosecdef` true and `proacl` absent or containing PUBLIC `EXECUTE`. | certain | `REVOKE EXECUTE ON FUNCTION <signature> FROM PUBLIC`; callers outside the intended role lose the function |
| **SECURITY DEFINER without a pinned `search_path`** | `prosecdef` true and `proconfig` has no `search_path` entry. | certain that it is absent; whether an unqualified name is actually hijackable needs the body, which this tool does not parse | `ALTER FUNCTION <signature> SET search_path = pg_catalog, pg_temp`; unqualified references may break, so test the function |
| **PUBLIC in a default ACL** | `pg_default_acl` grants a privilege to PUBLIC for future objects of an owner and schema. | certain for future objects; no current object is affected | `ALTER DEFAULT PRIVILEGES ... REVOKE ... FROM PUBLIC`; objects created later by that owner lose the grant |
| **md5 credential hash and md5 setting** | `pg_authid.rolpassword` starts with `md5`, or `pg_settings.reset_val` for `password_encryption` is `md5`. | the setting is certain for any role; a role hash is certain only with superuser, otherwise **not established** | set `password_encryption` to `scram-sha-256`; each affected role then resets its own credential. A non-superuser sees the `md5 setting` row but no runnable command. The tool never handles the secret |
| **Superuser that cannot log in** | `pg_roles.rolsuper` true and `rolcanlogin` false. It is still a superuser, and members can `SET ROLE` to it. | certain | `ALTER ROLE <role> NOSUPERUSER`; check whether a member or automation depends on it first |
| **Superuser with no current session** | `rolsuper` true, `rolcanlogin` true and no visible `pg_stat_activity` row. | current session absent is certain; **last login and "unused" are not established** | review; no automatic `NOSUPERUSER`. A break-glass account may be idle by design |
| **Login role with no current session** | `rolcanlogin` true and no visible `pg_stat_activity` row. | current session absent is certain; **"never logged in" is not established** | review; no automatic `NOLOGIN` |

The role-hash part of the md5 row is the only finding that asks for superuser; a DBA without it can run this one check from a superuser session, or set `password_encryption` to `scram-sha-256` and require credential resets without reading any hash. The setting row itself is visible to any role.

The `public` schema is treated as a baseline for `USAGE` only; `CREATE` is a finding on every major
because it lets any role create objects in the default schema. Default `PUBLIC` `CONNECT`/`TEMP` on a
database is not a finding; other PUBLIC database privileges are. System catalogs (`pg_catalog`,
`information_schema`, `pg_toast`) and extension-owned objects are not findings; their defaults are
PostgreSQL's or the extension's, not this database's drift. Two exceptions, from 0.2.0: an untrusted
language and a function written in one are reported even when an extension owns them, because
`plperlu` and `plpython3u` always come as extensions and the exposure is the same.

Rank certain exposures first: PUBLIC on user relations and schemas, SECURITY DEFINER functions with
PUBLIC execute or no pinned `search_path`, md5 credential hashes, then default ACLs. The "unused" rows are
review items last; they are not proved unused.


### Findings added before 0.1.0

| Finding | What the catalog shows | Certainty | Act, with cost and risk |
|---|---|---|---|
| **Superuser through membership** | `pg_auth_members` reaches a role with `rolsuper` true, directly or through a chain. | certain from the path; a cycle is not followed | `REVOKE <first role on the path> FROM <member>`; automation that `SET ROLE` through the path loses it |
| **Privileged role attribute** | A non-superuser role has `rolcreaterole`, `rolcreatedb`, `rolbypassrls` or `rolreplication`. | certain | `ALTER ROLE <role> NO<attribute>`; automation that needs the attribute fails |
| **PUBLIC on a column** | `pg_attribute.attacl` has a PUBLIC grant on a column of a user relation. | certain | `REVOKE <privilege> (<column>) ON TABLE <table> FROM PUBLIC`; callers that relied on the column grant lose it |
| **Untrusted language installed** | `pg_language.lanpltrusted` is false, other than the built-in `c` and `internal`. Since 0.2.0 a language an extension owns is reported too, and the evidence names the extension. | certain that it is installed; the PUBLIC form is impossible | Review only: only superusers can create functions in it, but anyone with `EXECUTE` runs them (see the untrusted-language function finding); drop it only if no object depends on it. No command is printed |
| **PUBLIC on a large object** | `pg_largeobject_metadata.lomacl` has a PUBLIC grant. | certain | `REVOKE <privilege> ON LARGE OBJECT <oid> FROM PUBLIC`; callers that relied on the grant lose it |
| **Powerful predefined role** | `pg_auth_members` reaches `pg_execute_server_program`, `pg_read_server_files`, `pg_write_server_files`, `pg_read_all_data`, `pg_write_all_data`, `pg_signal_backend` or (16 and later, from 0.2.0) `pg_create_subscription`, directly or through a chain, for a non-superuser role. On 16 and later a grant with neither INHERIT nor SET gives nothing and is not followed. | certain from the path | `REVOKE <first role on the path> FROM <member>`; automation that needs the power fails |
| **Superuser SECURITY DEFINER callable by a role** | `prosecdef` true, the owner is a superuser, and `proacl` grants `EXECUTE` to a non-superuser role other than the owner. The PUBLIC form is the PUBLIC execute finding. | certain that the role can call it; whether the body can be abused is not established | `REVOKE EXECUTE ON FUNCTION <signature> FROM <role>`; the role loses the function |

The untrusted-language finding is deliberately **not** called "open to PUBLIC": PostgreSQL refuses
`GRANT` and `REVOKE` on an untrusted language and lets only superusers create functions in it. The row
reports the installed language and says that the PUBLIC variant cannot exist. Who can run the
functions written in it is the separate finding below.

### Findings added in 0.2.0

| Finding | What the catalog shows | Certainty | Act, with cost and risk |
|---|---|---|---|
| **Untrusted-language function others can execute** | A function whose `prolang` is untrusted (not `c` or `internal`) and whose `proacl`, or the default PUBLIC `EXECUTE` when it is null, lets PUBLIC or a non-superuser role other than the owner execute it. Kind `untrusted security definer` when `prosecdef` is true (ranked first), otherwise `untrusted language function`. Extension-owned functions are included. | certain that the role can run it; whether the arguments can steer a file, program or network call in the body is not established | `REVOKE EXECUTE ON FUNCTION <signature> FROM PUBLIC` or `FROM <role>`; callers outside the intended role lose the function |
| **Unsafe pinned `search_path`** | A `SECURITY DEFINER` function with a `search_path` entry in `proconfig` where `pg_temp` is not the last element (unlisted, it is searched first for relations and types), or where a listed schema grants `CREATE` to PUBLIC or to a non-superuser role other than the owner. `"$user"` is the owner. `pg_database_owner` is the database's owner. | certain from the stored setting and the schema ACL; whether the body uses an unqualified name is not established | `pg_temp` form: `ALTER FUNCTION <signature> SET search_path = <same list>, pg_temp`. Writable-schema form: review only, naming both remedies (remove the schema from the path, or `REVOKE CREATE ON SCHEMA`) |
| **User mapping for PUBLIC** | `pg_user_mappings` has `umuser` = 0 for a server. Whether its options hold a `password` key is said only when the caller may read them (a superuser or a member of the server's owner); no option value is ever returned. The evidence lists who has `USAGE` on the server. | certain that the mapping exists | `DROP USER MAPPING FOR PUBLIC SERVER <server>`; roles that used it lose remote access until each has its own mapping |
| **PUBLIC on a foreign-data wrapper, foreign server or tablespace** | `fdwacl`, `srvacl` or `spcacl` has a PUBLIC entry. None has one by default. | certain | `REVOKE <privilege> ON FOREIGN DATA WRAPPER`, `FOREIGN SERVER` or `TABLESPACE <name> FROM PUBLIC` |
| **Row-level security that does nothing** | `row security off`: a table with rows in `pg_policy` and `relrowsecurity` false. `policy allows every row`: a permissive `ALL` or `SELECT` policy for PUBLIC whose `USING` is `true`, with no restrictive `ALL` or `SELECT` policy on the table. `row security not forced`: `relrowsecurity` true, `relforcerowsecurity` false, and the owner can log in and is neither superuser nor `BYPASSRLS`. | certain | `ENABLE ROW LEVEL SECURITY`; review the every-row policy (no command); `FORCE ROW LEVEL SECURITY`. Each names who loses rows |
| **Login role owns objects** | A non-superuser login role is the owner (`pg_shdepend` deptype `o`) of objects in the current database or the shared catalogs. | certain for this database; other databases are not counted | Review only: move ownership to a role that cannot log in (`REASSIGN OWNED BY ... TO <owner role>`) and grant the login what it needs. It never alerts |

0.2.0 renumbers the ranks so that the list stays worst first. A finding is identified by its kind,
object, grantee and privilege, never by its rank, so acceptances, history and standing alerts carry
over the update.

## Review and alerts

The **data plane**: `privilege_drift_sample()`, `privilege_drift_snapshot`,
`privilege_drift_history` and `privilege_drift_prune()` with a 30-day default. The history stores
the finding identity only, never a credential, hash or query text. `clean` means no certain,
alertable exposure; `complete` is false when any not-established row exists. The review kinds do
not make a sample unclean or incomplete.

`privilege_drift_changes(since, until)` reads the history only: it compares the last sample at or
before `since` with the last at or before `until` (default the latest), and returns what appeared,
what went away and what changed certainty, with the sample each was first or last seen in. It
refuses when either sample is missing. A gone not-established row means the check was not seen,
not that it is clean.

The **alert plane** is on main: `privilege_drift_alert`, `privilege_drift_notify()` and
`privilege_drift_notify_resolved()` on channel `privilege_drift`. The alert table keys each alert
by `privilege <kind> | <object> | <grantee> | <privilege>`; the grantee and the default-ACL object
subtype are part of that identity so two findings cannot collide. Any role can subscribe to a
channel, so the payload never carries a role or object name (the md5 finding names roles that only a
superuser may read): its subject is `privilege <kind> #<alert_id>`, and it carries the kind, the
certainty, the `alert_id` and `read` = `privilege_drift_alert`, the table, closed to `PUBLIC`, that
holds the names. Only certain findings alert; the
no-session, expired-role, untrusted-language and login-owner review findings and every not-established row stay history-only. A
non-superuser does not clear an md5 role alert that is only not established for that caller. There
is no escalation: level is 1 and previous_level is null at onset.

## Accepted findings

`privilege_drift_accepted` holds findings a human has marked as deliberate, keyed by the finding
identity (kind, object, grantee, privilege), with a required reason, who accepted it, when, and an
optional expiry. `privilege_drift_accept()` refuses a finding that is not current and certain, so a
typo cannot accept nothing and a not-established row cannot be accepted. An accepted finding stays in
`privilege_drift()` and is marked in the text and command readers and in the history; it does not
make a sample unclean and does not alert. `privilege_drift_notify_resolved()` clears a standing alert
on a newly accepted finding with `cleared_by` = `accepted` (otherwise `gone`), so the finding sends a
new onset when the acceptance expires or is removed. A caller without `SELECT` on the table sees no
acceptance at all: findings show, sample and alert as unaccepted, which errs towards more alerts.

## What it reads, and what it cannot see

It reads `pg_roles` and `pg_auth_members` for the role flags and paths, `pg_stat_activity.usesysid` for client-session existence, `pg_authid` only for the `md5` prefix and only when the caller
is a superuser, `pg_class`, `pg_namespace`, `pg_proc`, `pg_database`, `pg_default_acl`, `pg_settings`
for `password_encryption`, and `pg_stat_activity` for current sessions. It never reads table rows,
query text or a password hash beyond the three-character prefix.

**Not established, and said so in the output:**

- **Whether a superuser or login role is unused.** There is no login-history catalog. `pg_stat_activity`
  shows current client sessions only; `usesysid` is visible to ordinary roles, so absence is certain
  without `pg_read_all_stats`. "No current session" is still not "never logged in".
- **A credential algorithm without superuser.** `pg_authid` is superuser-only; without it the md5 row is
  not established, never "no md5".
- **Whether a SECURITY DEFINER function is actually exploitable.** The tool sees that `search_path` is
  not pinned; it does not parse the body or prove an unqualified name is attacker-controlled.
- **Whether a PUBLIC grant is intended.** The catalog shows the grant, not the application that relies
  on it or the policy that permits it.
- **A pinned `search_path` that is still unsafe.** The tool reports the setting; it does not rank a
  schema that PUBLIC can write to as inherently safe.
- **The full effect of role membership.** The tool follows `pg_auth_members` and honours
  `set_option` where the major records it; `inherit_option`, the grantor and the application use of
  the path are not established.
- **pg_hba, TLS, certificates, password policy, audit logs and credential management.** Those are the
  authentication and `pg_pwreset` territory, not this catalog.
- **Row-level security policy correctness, object data and application intent.** The tool reads ACLs,
  not rows or code.
- **System-catalog defaults.** PostgreSQL's own PUBLIC privileges are not drift.

## Grants

Installing needs a superuser for `CREATE EXTENSION`. `pg_roles`, the ACL-bearing catalogs and
`pg_default_acl` are readable by any role. `pg_read_all_stats` is optional and only fills in other
sessions' names and query text; session existence comes from the visible `usesysid` without it. The role-hash md5 check needs a superuser because `pg_authid` is superuser-only; without it that row
is not established. The `password_encryption` setting is readable by any role. Every function pins `search_path = pg_catalog, pg_temp` and names its own objects with the extension schema, so a look-alike planted in that schema (for example `public` on PostgreSQL 14) is never called. The readers and `privilege_drift_command()` are closed to `PUBLIC` and granted
`EXECUTE`; the command runs with the caller's rights and never runs a statement.

The readers and `privilege_drift_command()` are read-only. The sampler, the pruner, the two senders
and the accept functions write only the extension's own tables, with the caller's rights. Nothing is
`SECURITY DEFINER`, and the tool never changes a role, grant or credential.

## The fixture

One scratch PostgreSQL instance per major, 14 to 19, created with a unique name
and a label and removed by exact name; no shared cluster, no prune. The fixture creates roles with a
throwaway generated credential that is never stored; it does not copy a credential into a file.

Cases: a table, view and sequence with PUBLIC grants; a schema with PUBLIC CREATE; a SECURITY DEFINER
function with and without a pinned `search_path`; a normal function with default PUBLIC EXECUTE (must
not be a finding); a default ACL granting PUBLIC; an md5 role, checked both as superuser and as a
non-superuser (not established); a superuser that cannot log in; a superuser and a login role with no
current session; a role with a current session; a clean cluster; and a system-catalog PUBLIC default
that must not be reported. Each case asserts the finding, the certainty and the Act cost, and asserts
that no output row contains a credential or hash. The fixture runs with and without
`pg_read_all_stats`, and with and without superuser for the md5 check. The sampler, history, alert,
acceptance and 0.2.0 findings have their own fixtures (`test/05` to `test/16`).

## The one risk

**A false "unused" superuser leads to disabling a break-glass account.** The catalog has no last-login
history; a superuser with no current session may be the account the next incident needs. The
mitigation is to report "no current session; last login not established" as a review item, never an
automatic command, and to require the same for login roles. The Act for a real superuser reduction
carries its cost and is never run.

## Family contract

All objects are prefixed `privilege_drift_*`. There is no custom setting; if one is added it is
`privilege_drift.<setting>`. The basic report is complete without a sibling. `pg_permissions` and
`pgaudit` are different jobs: this tool owns the family's ranked, read-only privilege findings. If an
expanded field uses a sibling later, it must find it through `pg_extension` and pass with and without
it; no such dependency is planned in v0.1.

## Out of scope

Credentials, credential resets and credential management (`pg_pwreset`); displaying or storing a credential
or hash beyond the md5 prefix; login history and audit logs (`pgaudit` or the server log); `pg_hba`,
TLS, certificates, authentication methods and network policy; row-level security policy correctness;
object data; system-catalog grants; automatic `REVOKE`, `ALTER` or
role changes; cross-node fan-out; application dependency analysis; code analysis of function bodies;
`pg_stat_statements` and workload history; and any host, path, credential or query text in a payload or
history.

## Releases

- 0.1.0: the Diagnose and Act readers, the finding history, what changed between samples, accepted
  findings, and the alerts on the `privilege_drift` channel.
- 0.2.0: the findings in "Findings added in 0.2.0", untrusted languages an extension owns, and
  `pg_create_subscription`; ranks renumbered worst first. The update from 0.1.0 is proved by
  `scripts/check-upgrade.sh`: an updated install matches a fresh one.

## What was checked while writing this

The findings are proved by the per-major fixtures in `test/`, the defect suite and CI on PostgreSQL
14 to 19. The remaining not-established cases are
named in the output; the `password_encryption` setting is readable without superuser, and session
absence is certain from `pg_stat_activity.usesysid` without `pg_read_all_stats`.
