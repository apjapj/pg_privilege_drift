# pg_privilege_drift changes

## 0.2.0 (2026-12-30)

- Untrusted languages that an extension installed, such as `plperlu` and `plpython3u`, are now reported. 0.1.0 skipped them, so on most servers the finding never appeared. The kind, object and privilege are unchanged, and the evidence names the extension.
- New finding: functions written in an untrusted language that PUBLIC or another role can execute, including the default PUBLIC `EXECUTE`. `SECURITY DEFINER` ones are their own kind, `untrusted security definer`, and rank first. Each row prints the `REVOKE`.
- New finding: `SECURITY DEFINER` functions whose pinned `search_path` is still unsafe, because `pg_temp` is not listed last or because a listed schema lets PUBLIC or another role create objects. The first prints the corrected `ALTER FUNCTION ... SET search_path`; the second is review-only.
- New finding: a user mapping for PUBLIC on a foreign server. It says whether a password is stored, and only to a role that may read the options; no option value is ever returned.
- New finding: PUBLIC grants on foreign-data wrappers, foreign servers and tablespaces.
- New finding: row-level security that does nothing. That covers policies on a table whose row security is off, a permissive `USING (true)` policy for PUBLIC with no restrictive policy, and row security on a table owned by a login role without `FORCE ROW LEVEL SECURITY`.
- New review item: login roles that own objects in the current database or the shared catalogs. It never alerts and never makes a sample unclean.
- `pg_create_subscription` (PostgreSQL 16 and later) joins the powerful predefined roles.
- Ranks are renumbered so the list stays worst first. Findings are identified by kind, object, grantee and privilege, so acceptances, history and standing alerts carry over.
- The extension comment, and so the PGXN abstract, is now "Who can do more than they should?".
- Upgrade: the 0.1.0 script moved to `previous/`. `scripts/check-upgrade.sh` proves that the 0.1.0 to 0.2.0 update matches a fresh install (members, definitions, ACLs, comments, columns and configuration tables), and CI runs it.
- Eight new recorded defects for the new checks; `test/16_v020_findings.sql` covers them.

## 0.1.0 (2026-12-29)

The first public release.

- Security: alert payloads no longer name a role, object, grantee or privilege. Any role can subscribe to the channel, and the md5 onset named the roles with an md5 credential, which only a superuser may read. The payload carries the kind, the certainty and the `alert_id` of the `privilege_drift_alert` row; the subject is `privilege <kind> #<alert_id>`. `test/15_alert_listener.sql` listens as an ordinary role.
- Security: every function pins `search_path = pg_catalog, pg_temp` (it searched the extension schema first). A role that could create objects in that schema, such as `public` on PostgreSQL 14, could plant a look-alike of a catalog function and become superuser when a superuser called a reader. `test/14_search_path_hijack.sql` plants the look-alikes.
- Accepted findings: `privilege_drift_accepted`, `privilege_drift_accept()` and `privilege_drift_unaccept()`. An accepted finding stays in the reports, marked, does not alert or make a sample unclean, and alerts again when the acceptance expires or is removed; the clear payload says `cleared_by`.
- `privilege_drift_changes(since, until)`: what appeared, went away or changed certainty between two samples, with the sample each change was first or last seen in; refuses when a sample is missing.
- Two power-path findings: membership, direct or chained, in a predefined role that reaches past grants (`pg_execute_server_program`, `pg_read_server_files`, `pg_write_server_files`, `pg_read_all_data`, `pg_write_all_data`, `pg_signal_backend`), and a superuser-owned `SECURITY DEFINER` function that another role can execute.
- The command for a chained superuser membership now revokes the first membership on the path; the old statement named a grant the member never had and changed nothing.
- Audit fixes: grantee-aware alert subjects, non-superuser md5 visibility, session absence from `usesysid`, expired-role review, review-only untrusted language, `complete` and `unestablished` sample fields, prune NULL refusal, and a destructive-test guard.
- History: `privilege_drift_sample()`, `privilege_drift_snapshot`, `privilege_drift_history` and `privilege_drift_prune()`; the clean marker ignores review-only rows.
- Alerts: `privilege_drift_alert`, `privilege_drift_notify()` and `privilege_drift_notify_resolved()` on channel `privilege_drift`; only certain findings alert, with no escalation yet.
- Five further findings: superuser through membership, privileged role attributes, column-level PUBLIC grants, an installed untrusted language, and PUBLIC on a large object.
- Variant coverage: relation kinds, procedures, search_path forms, default-ACL types and scopes, schema/database grants, credentials, identifiers, membership settings, and system/role exclusions; matrix in `docs/variant-coverage.md`.
