# Variant coverage: PostgreSQL 14 to 19

This is the variant matrix, with the proof that exists
in the tree after the five-findings and variant PRs. `test/09_variants.sql` runs on every major;
`test/02_diagnose.sql`, `test/03_command.sql` and `test/08_new_findings.sql` cover the parts that
were already proved. "Partial" means the tested example is proved on every major but a named variant
is not; it is recorded as an audit finding rather than counted as a pass.

| Variant family | 14 | 15 | 16 | 17 | 18 | 19.0 | Proof / gap |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| Relation kinds: table, partitioned table, view, materialized view, sequence | pass | pass | pass | pass | pass | pass | `test/09_variants.sql`; the parent of a partitioned table is separate from its child |
| Relation kind: foreign table | not established | not established | not established | not established | not established | not established | no FDW is installed in the test image; the query includes `relkind = 'f'` but no fixture proves it |
| Column ACLs: SELECT and UPDATE on one column; a table grant plus a column grant | pass | pass | pass | pass | pass | pass | `test/08_new_findings.sql`; a dropped column is not separately tested |
| Schema baseline: public USAGE; public CREATE on 14 versus 15+; non-public USAGE/CREATE | partial | partial | partial | partial | partial | partial | `test/02_diagnose.sql` proves the baseline on every major; `test/09_variants.sql` proves an explicit public CREATE and non-public USAGE. The default 14/15 difference is not asserted separately |
| Database: default CONNECT/TEMPORARY versus CREATE; explicit CONNECT | pass | pass | pass | pass | pass | pass | `test/09_variants.sql` |
| Function kinds: function, procedure, overload, variadic, default argument | pass | pass | pass | pass | pass | pass | `test/09_variants.sql`; the procedure Act uses `PROCEDURE` |
| Function kind: OUTPUT arguments | not established | not established | not established | not established | not established | not established | no fixture; `pg_get_function_identity_arguments` is expected to handle it, but it is not proved |
| `search_path` forms: absent, pinned `pg_catalog`, empty string, `FROM CURRENT` | n/a | n/a | pass | pass | pass | pass | `test/09_variants.sql`; `FROM CURRENT` is created only on 16+ and is not applicable on 14/15 |
| `search_path` from a role or database default | not established | not established | not established | not established | not established | not established | the tool reads `proconfig` on the function; a role/database default is a different path and is not tested |
| Default ACL: schema tables, sequences, functions and types; global tables | pass | pass | pass | pass | pass | pass | `test/09_variants.sql` |
| Default ACL: `SCHEMAS`, global sequences/functions/types | not established | not established | not established | not established | not established | not established | not tested; the Act mapping supports the object types but the fixture does not create them |
| Credentials: md5 hash, SCRAM hash, NULL password, `password_encryption` md5/scram | pass | pass | pass | pass | pass | pass | `test/02_diagnose.sql` proves md5 and the setting; `test/09_variants.sql` proves a SCRAM role and a NULL password are not md5 |
| Superusers: direct `NOLOGIN`, no session, membership | pass | pass | pass | pass | pass | pass | `test/02_diagnose.sql` and `test/08_new_findings.sql`; membership honours `set_option` on 16+ |
| Superuser with an active session | not established | not established | not established | not established | not established | not established | `test/02_diagnose.sql` proves the active-session exclusion for a login role, not a superuser |
| Login roles: no session, active session | pass | pass | pass | pass | pass | pass | `test/02_diagnose.sql` |
| Login role: expired `rolvaliduntil` | pass | pass | pass | pass | pass | pass | `test/02_diagnose.sql`; the expired role is a separate review finding and is not reported as idle |
| Login roles: pool, background worker | not established | not established | not established | not established | not established | not established | no fixture; background workers are filtered out in code but not proved by a fixture |
| System exclusions: `pg_catalog`, `information_schema`, `pg_toast`, `pg_temp`, extension-owned | pass | pass | pass | pass | pass | pass | `test/02_diagnose.sql` and `test/09_variants.sql` |
| Identifiers: mixed case, reserved word | pass | pass | pass | pass | pass | pass | `test/03_command.sql` and `test/09_variants.sql` |
| Identifiers: long name, embedded quote | not established | not established | not established | not established | not established | not established | not tested; `quote_ident` is used on every path |
| Role names: `pg_` prefix, `PUBLIC` pseudo-role, `postgres` | pass | pass | pass | pass | pass | pass | `test/09_variants.sql` asserts a system role is not reported; `PUBLIC` is a grantee, never a role |
| 0.2.0 untrusted languages: hand-made and extension-owned; functions with default, revoked and named-role EXECUTE; SECURITY DEFINER; extension-owned function | pass | pass | pass | pass | pass | pass | `test/16_v020_findings.sql`; the language reuses PL/pgSQL's handler, since the images have no plperlu |
| 0.2.0 pinned search_path forms: pg_temp last, missing, in the middle; empty; quoted name; writable by a role, by PUBLIC, through `"$user"`; owner's own schema | pass | pass | pass | pass | pass | pass | `test/16_v020_findings.sql` |
| 0.2.0 foreign data: PUBLIC user mapping with and without a password, read by a role that cannot see the options; PUBLIC on a wrapper, a server and `pg_default` | pass | pass | pass | pass | pass | pass | `test/16_v020_findings.sql`; no output carries the password |
| 0.2.0 row security: policies with row security off; permissive USING (true) for PUBLIC, with a restrictive policy, for a named role; login owner, forced, superuser owner | pass | pass | pass | pass | pass | pass | `test/16_v020_findings.sql` |
| 0.2.0 login role owns objects; `pg_create_subscription` (16 and later; absent on 14 and 15) | pass | pass | pass | pass | pass | pass | `test/16_v020_findings.sql` |

A `not established` cell is not a pass. The audit's coverage table records every one of these gaps,
and a later test that closes one records the major and the test that proves it.
