-- 08_new_findings.sql: the five findings added after v0.1. Membership paths, privileged role
-- attributes, a column ACL, an installed untrusted language and a large-object grant. The fixture
-- rolls back.
CREATE EXTENSION IF NOT EXISTS pgtap;

DROP TABLE IF EXISTS pd_col_t CASCADE;
DROP LANGUAGE IF EXISTS pd_untrusted CASCADE;
DROP ROLE IF EXISTS pd_member2;
DROP ROLE IF EXISTS pd_mid;
DROP ROLE IF EXISTS pd_member;
DROP ROLE IF EXISTS pd_creator;
DROP ROLE IF EXISTS pd_super;

BEGIN;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE ROLE pd_super SUPERUSER;
CREATE ROLE pd_member;
CREATE ROLE pd_mid;
CREATE ROLE pd_member2;
GRANT pd_super TO pd_member;
GRANT pd_super TO pd_mid;
GRANT pd_mid TO pd_member2;

CREATE ROLE pd_creator CREATEROLE CREATEDB BYPASSRLS REPLICATION;

CREATE LANGUAGE pd_untrusted HANDLER plpgsql_call_handler;

CREATE TABLE pd_col_t (id integer, secret text);
GRANT SELECT (secret) ON TABLE pd_col_t TO PUBLIC;
GRANT UPDATE (secret) ON TABLE pd_col_t TO PUBLIC;

CREATE TEMP TABLE lo AS SELECT lo_create(0) AS oid;
CREATE TEMP TABLE lo2 AS SELECT lo_create(0) AS oid;
DO $do$
DECLARE
  x oid;
BEGIN
  SELECT oid INTO x FROM lo;
  EXECUTE format('GRANT SELECT ON LARGE OBJECT %s TO PUBLIC', x);
END
$do$;

SELECT plan(21);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'superuser through membership'
             AND object = 'pd_member'
             AND grantee = 'pd_super'),
  'a direct superuser membership is a finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'superuser through membership'
             AND object = 'pd_member2'
             AND grantee = 'pd_super'
             AND evidence LIKE '%pd_member2 -> pd_mid -> pd_super%'),
  'a chained superuser membership is a finding with its path'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'superuser through membership'
      AND object = 'pd_member'),
  'REVOKE pd_super FROM pd_member;',
  'the membership command is exact'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'superuser through membership'
      AND object = 'pd_member2'),
  'REVOKE pd_mid FROM pd_member2;',
  'the chained membership command revokes the first membership on the path'
);

-- Running the printed command must remove the path. Revoking the superuser from the chained member
-- does nothing, because the member was never granted it directly.
SAVEPOINT run_command;
DO $do$
BEGIN
  EXECUTE (SELECT command FROM privilege_drift_command()
            WHERE kind = 'superuser through membership' AND object = 'pd_member2');
END
$do$;
SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'superuser through membership' AND object = 'pd_member2'),
  0::bigint,
  'running the printed chained command removes the finding'
);
ROLLBACK TO SAVEPOINT run_command;

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'superuser through membership'
      AND object = 'pd_super'),
  0::bigint,
  'a superuser is not reported as a member of itself'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'privileged role attribute'
      AND object = 'pd_creator'),
  4::bigint,
  'all four privileged attributes are findings'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'privileged role attribute'
      AND object = 'pd_creator'
      AND privilege = 'CREATEROLE'),
  'ALTER ROLE pd_creator NOCREATEROLE;',
  'the CREATEROLE command is exact'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'privileged role attribute'
      AND object = 'pd_creator'
      AND privilege = 'BYPASSRLS'),
  'ALTER ROLE pd_creator NOBYPASSRLS;',
  'the BYPASSRLS command is exact'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'privileged role attribute'
      AND object = 'pd_super'),
  0::bigint,
  'a superuser is not reported for a redundant attribute'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public column'
             AND object = 'public.pd_col_t.secret'
             AND privilege = 'SELECT'),
  'a PUBLIC SELECT on a column is a finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public column'
             AND object = 'public.pd_col_t.secret'
             AND privilege = 'UPDATE'),
  'a PUBLIC UPDATE on a column is a finding'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public column'
      AND object = 'public.pd_col_t.secret'
      AND privilege = 'SELECT'),
  'REVOKE SELECT (secret) ON TABLE public.pd_col_t FROM PUBLIC;',
  'the column command names the column'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public column'
      AND object = 'public.pd_col_t.secret'
      AND privilege = 'UPDATE'),
  'REVOKE UPDATE (secret) ON TABLE public.pd_col_t FROM PUBLIC;',
  'the column UPDATE command is exact'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'untrusted language'
             AND object = 'pd_untrusted'),
  'an installed untrusted language is a finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_command()
    WHERE kind = 'untrusted language'
      AND object = 'pd_untrusted'),
  0::bigint,
  'the untrusted language is review-only, not an actionable command'
);

SELECT ok(
  (SELECT unknowns LIKE '%refuses GRANT and REVOKE%'
     FROM privilege_drift()
    WHERE kind = 'untrusted language'
      AND object = 'pd_untrusted'),
  'the untrusted language says the PUBLIC form is impossible'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public large object'
             AND object = (SELECT oid::text FROM lo)
             AND privilege = 'SELECT'),
  'a PUBLIC grant on a large object is a finding'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public large object'
      AND object = (SELECT oid::text FROM lo)),
  format('REVOKE SELECT ON LARGE OBJECT %s FROM PUBLIC;', (SELECT oid FROM lo)),
  'the large-object command is exact'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'public large object'
      AND object = (SELECT oid::text FROM lo2)),
  0::bigint,
  'a large object without a PUBLIC grant is not a finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_text()),
  (SELECT count(*) FROM privilege_drift()),
  'the text reader renders every new finding'
);

SELECT * FROM finish();
ROLLBACK;
