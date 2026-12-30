-- 11_power_paths.sql: membership in a powerful predefined role, direct or through a chain, and a
-- SECURITY DEFINER function owned by a superuser that a named role can execute. The fixture rolls
-- back.
CREATE EXTENSION IF NOT EXISTS pgtap;

DROP FUNCTION IF EXISTS pd2_su_secdef();
DROP FUNCTION IF EXISTS pd2_owned_secdef();
DROP FUNCTION IF EXISTS pd2_su_plain();
DROP ROLE IF EXISTS pd2_exec;
DROP ROLE IF EXISTS pd2_chain;
DROP ROLE IF EXISTS pd2_ops;
DROP ROLE IF EXISTS pd2_su;
DROP ROLE IF EXISTS pd2_noinh;
DROP ROLE IF EXISTS pd2_app;
DROP ROLE IF EXISTS pd2_owner;

BEGIN;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE ROLE pd2_exec;
CREATE ROLE pd2_ops;
CREATE ROLE pd2_chain;
CREATE ROLE pd2_su SUPERUSER;
CREATE ROLE pd2_noinh;
CREATE ROLE pd2_app;
CREATE ROLE pd2_owner;

GRANT pg_execute_server_program TO pd2_exec;
GRANT pg_read_all_data TO pd2_ops;
GRANT pd2_ops TO pd2_chain;
GRANT pg_write_server_files TO pd2_su;
-- PostgreSQL 16 and later record INHERIT and SET per grant; with both off the membership gives no
-- power. Older majors have no such grant, so the role stays a plain role there.
DO $do$
BEGIN
  IF current_setting('server_version_num')::int >= 160000 THEN
    EXECUTE 'GRANT pg_read_server_files TO pd2_noinh WITH INHERIT FALSE, SET FALSE';
  END IF;
END
$do$;

CREATE FUNCTION pd2_su_secdef() RETURNS int LANGUAGE sql SECURITY DEFINER
  SET search_path = pg_catalog AS 'SELECT 1';
REVOKE EXECUTE ON FUNCTION pd2_su_secdef() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pd2_su_secdef() TO pd2_app;
GRANT EXECUTE ON FUNCTION pd2_su_secdef() TO pd2_su;

CREATE FUNCTION pd2_owned_secdef() RETURNS int LANGUAGE sql SECURITY DEFINER
  SET search_path = pg_catalog AS 'SELECT 1';
ALTER FUNCTION pd2_owned_secdef() OWNER TO pd2_owner;
REVOKE EXECUTE ON FUNCTION pd2_owned_secdef() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pd2_owned_secdef() TO pd2_app;

CREATE FUNCTION pd2_su_plain() RETURNS int LANGUAGE sql AS 'SELECT 1';
REVOKE EXECUTE ON FUNCTION pd2_su_plain() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pd2_su_plain() TO pd2_app;

SELECT plan(17);

-- Powerful predefined roles.
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'powerful predefined role'
             AND object = 'pd2_exec'
             AND privilege = 'pg_execute_server_program'
             AND certainty = 'certain'),
  'a direct member of pg_execute_server_program is a finding'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'powerful predefined role' AND object = 'pd2_exec'),
  'REVOKE pg_execute_server_program FROM pd2_exec;',
  'the direct membership command is exact'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'powerful predefined role'
             AND object = 'pd2_chain'
             AND privilege = 'pg_read_all_data'
             AND evidence LIKE '%pd2_chain -> pd2_ops -> pg_read_all_data%'),
  'a chained member of pg_read_all_data is a finding with its path'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'powerful predefined role' AND object = 'pd2_chain'),
  'REVOKE pd2_ops FROM pd2_chain;',
  'the chained membership command revokes the first membership on the path'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'powerful predefined role'
             AND object = 'pd2_ops'
             AND privilege = 'pg_read_all_data'),
  'the intermediate role is its own finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'powerful predefined role' AND object = 'pd2_su'),
  0::bigint,
  'a superuser member of a predefined role is not a finding (finding 1 owns superusers)'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'powerful predefined role' AND object = 'pd2_noinh'),
  0::bigint,
  'a grant with neither INHERIT nor SET is not a finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'powerful predefined role' AND object LIKE 'pg\_%'),
  0::bigint,
  'predefined roles that are members of each other are not findings'
);

-- The printed chained command removes the path when it is run.
SAVEPOINT run_command;
DO $do$
BEGIN
  EXECUTE (SELECT command FROM privilege_drift_command()
            WHERE kind = 'powerful predefined role' AND object = 'pd2_chain');
END
$do$;
SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'powerful predefined role' AND object = 'pd2_chain'),
  0::bigint,
  'running the printed chained command removes the finding'
);
ROLLBACK TO SAVEPOINT run_command;

-- Superuser-owned SECURITY DEFINER functions.
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'superuser security definer'
             AND object = 'public.pd2_su_secdef()'
             AND grantee = 'pd2_app'
             AND certainty = 'certain'),
  'a superuser-owned SECURITY DEFINER function granted to a role is a finding'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'superuser security definer' AND object = 'public.pd2_su_secdef()'),
  'REVOKE EXECUTE ON FUNCTION public.pd2_su_secdef() FROM pd2_app;',
  'the superuser SECURITY DEFINER command is exact'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'superuser security definer' AND object = 'public.pd2_su_secdef()'),
  1::bigint,
  'the owner and a superuser grantee are not findings'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'superuser security definer' AND object = 'public.pd2_owned_secdef()'),
  0::bigint,
  'a SECURITY DEFINER function owned by a non-superuser is not this finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'superuser security definer' AND object = 'public.pd2_su_plain()'),
  0::bigint,
  'a superuser-owned function without SECURITY DEFINER is not a finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'superuser security definer' AND grantee = 'PUBLIC'),
  0::bigint,
  'the PUBLIC form stays with the public security definer finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'superuser security definer' AND object LIKE 'privilege_drift%'),
  0::bigint,
  'extension-owned functions are not findings'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_text()),
  (SELECT count(*) FROM privilege_drift()),
  'the text reader renders the new findings'
);

SELECT * FROM finish();
ROLLBACK;
