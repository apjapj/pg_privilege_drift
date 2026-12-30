# pg_privilege_drift changes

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
