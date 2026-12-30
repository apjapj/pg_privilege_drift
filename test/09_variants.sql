-- 09_variants.sql: the variant matrix from the plan. Relation kinds, a procedure, search_path forms,
-- default-ACL object types and scopes, schema/database grants, credentials, identifiers, membership
-- settings, role and schema exclusions. The fixture rolls back.
CREATE EXTENSION IF NOT EXISTS pgtap;

DROP MATERIALIZED VIEW IF EXISTS pdv_mv;
DROP VIEW IF EXISTS pdv_v;
DROP TABLE IF EXISTS pdv_part CASCADE;
DROP TABLE IF EXISTS pdv_t CASCADE;
DROP TABLE IF EXISTS "select" CASCADE;
DROP SEQUENCE IF EXISTS pdv_s;
DROP PROCEDURE IF EXISTS pdv_proc();
DROP FUNCTION IF EXISTS pdv_f();
DROP FUNCTION IF EXISTS pdv_f(integer);
DROP FUNCTION IF EXISTS pdv_variadic(integer[]);
DROP FUNCTION IF EXISTS pdv_default(integer);
DROP FUNCTION IF EXISTS pdv_pinned();
DROP FUNCTION IF EXISTS pdv_empty();
DROP FUNCTION IF EXISTS pdv_from_current();
DROP SCHEMA IF EXISTS pdv_schema CASCADE;
DROP ROLE IF EXISTS pdv_member_noset;
DROP ROLE IF EXISTS pdv_member;
DROP ROLE IF EXISTS pdv_super;
DROP ROLE IF EXISTS pdv_scram;
DROP ROLE IF EXISTS pdv_nopw;

BEGIN;

CREATE TABLE pdv_t (id integer);
GRANT SELECT ON TABLE pdv_t TO PUBLIC;

CREATE TABLE pdv_part (id integer) PARTITION BY RANGE (id);
CREATE TABLE pdv_part_1 PARTITION OF pdv_part FOR VALUES FROM (0) TO (10);
GRANT SELECT ON TABLE pdv_part TO PUBLIC;

CREATE VIEW pdv_v AS SELECT id FROM pdv_t;
GRANT SELECT ON TABLE pdv_v TO PUBLIC;

CREATE MATERIALIZED VIEW pdv_mv AS SELECT id FROM pdv_t;
GRANT SELECT ON TABLE pdv_mv TO PUBLIC;

CREATE SEQUENCE pdv_s;
GRANT USAGE ON SEQUENCE pdv_s TO PUBLIC;

CREATE SCHEMA pdv_schema;
GRANT USAGE ON SCHEMA pdv_schema TO PUBLIC;

CREATE PROCEDURE pdv_proc()
  LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
CREATE FUNCTION pdv_f() RETURNS integer
  LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
CREATE FUNCTION pdv_f(integer) RETURNS integer
  LANGUAGE sql SECURITY DEFINER AS 'SELECT $1';
CREATE FUNCTION pdv_variadic(VARIADIC integer[]) RETURNS integer
  LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
CREATE FUNCTION pdv_default(integer DEFAULT 1) RETURNS integer
  LANGUAGE sql SECURITY DEFINER AS 'SELECT $1';
CREATE FUNCTION pdv_pinned() RETURNS integer
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT 1';
CREATE FUNCTION pdv_empty() RETURNS integer
  LANGUAGE sql SECURITY DEFINER SET search_path = '' AS 'SELECT 1';

DO $do$
BEGIN
  IF current_setting('server_version_num')::int >= 160000 THEN
    EXECUTE 'CREATE FUNCTION pdv_from_current() RETURNS integer '
            'LANGUAGE sql SECURITY DEFINER SET search_path FROM CURRENT AS ''SELECT 1''';
  END IF;
END
$do$;

ALTER DEFAULT PRIVILEGES IN SCHEMA pdv_schema GRANT SELECT ON TABLES TO PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA pdv_schema GRANT USAGE ON SEQUENCES TO PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA pdv_schema GRANT EXECUTE ON FUNCTIONS TO PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA pdv_schema GRANT USAGE ON TYPES TO PUBLIC;
ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC;

DO $do$
BEGIN
  EXECUTE format('GRANT CREATE ON DATABASE %I TO PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO PUBLIC', current_database());
END
$do$;
GRANT CREATE ON SCHEMA public TO PUBLIC;

SET LOCAL password_encryption = 'scram-sha-256'; -- pragma: allowlist secret
DO $do$
BEGIN
  EXECUTE format('CREATE ROLE pdv_scram LOGIN PASSWORD %L', -- pragma: allowlist secret
                 md5(random()::text || clock_timestamp()::text));
END
$do$;
CREATE ROLE pdv_nopw LOGIN;

CREATE TABLE "select" (id integer);
GRANT SELECT ON TABLE "select" TO PUBLIC;

CREATE ROLE pdv_super SUPERUSER;
CREATE ROLE pdv_member;
CREATE ROLE pdv_member_noset;
GRANT pdv_super TO pdv_member;
DO $do$
BEGIN
  IF current_setting('server_version_num')::int >= 160000 THEN
    EXECUTE 'GRANT pdv_super TO pdv_member_noset WITH SET FALSE';
  END IF;
END
$do$;

SELECT plan(33);

-- PD-AUD-20: a session SET must not create a server setting finding.
SET LOCAL password_encryption = 'md5'; -- pragma: allowlist secret
SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind IN ('md5 credential', 'md5 setting')
      AND object = 'password_encryption'),
  0::bigint,
  'a session SET of password_encryption does not create a server setting finding'
);
RESET password_encryption;

-- PD-AUD-22: an identifier containing the subject separator cannot forge another subject.
SELECT isnt(
  privilege_drift_subject('superuser through membership', 'x', 'y | superuser', 'superuser'),
  privilege_drift_subject('superuser through membership', 'x | y', 'superuser', 'superuser'),
  'identifiers containing the separator have distinct subjects'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public relation' AND object = 'public.pdv_t'),
  'a table is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public relation' AND object = 'public.pdv_part'),
  'a partitioned table parent is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public relation' AND object = 'public.pdv_v'),
  'a view is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public relation' AND object = 'public.pdv_mv'),
  'a materialized view is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public relation' AND object = 'public.pdv_s'
             AND privilege = 'USAGE'),
  'a sequence is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public schema' AND object = 'pdv_schema'
             AND privilege = 'USAGE'),
  'a non-public schema USAGE is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public security definer' AND object = 'public.pdv_proc()'),
  'a procedure is a PUBLIC EXECUTE finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'unpinned search_path' AND object = 'public.pdv_proc()'),
  'a procedure is an unpinned search_path finding'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public security definer' AND object = 'public.pdv_proc()'),
  'REVOKE EXECUTE ON PROCEDURE public.pdv_proc() FROM PUBLIC;',
  'the procedure command uses PROCEDURE'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'unpinned search_path' AND object = 'public.pdv_proc()'),
  'ALTER PROCEDURE public.pdv_proc() SET search_path = pg_catalog, pg_temp;',
  'the procedure search_path command uses PROCEDURE'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'public security definer'
      AND object IN ('public.pdv_f()', 'public.pdv_f(integer)')),
  2::bigint,
  'overloaded functions keep distinct identities'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public security definer'
             AND object LIKE 'public.pdv_variadic%'),
  'a variadic function is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public security definer'
             AND object = 'public.pdv_default(integer)'),
  'a function with a default argument is covered'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'unpinned search_path' AND object = 'public.pdv_pinned()'),
  0::bigint,
  'a pinned search_path is not unpinned'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'unpinned search_path' AND object = 'public.pdv_empty()'),
  0::bigint,
  'an empty search_path is pinned'
);

SELECT ok(
  (current_setting('server_version_num')::int < 160000
   AND NOT EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'pdv_from_current'))
  OR
  (current_setting('server_version_num')::int >= 160000
   AND EXISTS (SELECT 1 FROM privilege_drift()
                WHERE kind = 'public security definer'
                  AND object = 'public.pdv_from_current()')
   AND NOT EXISTS (SELECT 1 FROM privilege_drift()
                    WHERE kind = 'unpinned search_path'
                      AND object = 'public.pdv_from_current()')),
  'FROM CURRENT is pinned where the major records it'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public default acl'
             AND object LIKE '%in schema pdv_schema%'
             AND privilege = 'SELECT'
             AND (SELECT command FROM privilege_drift_command()
                   WHERE kind = 'public default acl'
                     AND object LIKE '%in schema pdv_schema%'
                     AND privilege = 'SELECT') LIKE '%ON TABLES%'),
  'a schema default ACL on tables is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift_command()
           WHERE kind = 'public default acl'
             AND object LIKE '%in schema pdv_schema%'
             AND privilege = 'USAGE'
             AND command LIKE '%ON SEQUENCES%'),
  'a schema default ACL on sequences is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public default acl'
             AND object LIKE '%in schema pdv_schema%'
             AND privilege = 'EXECUTE'
             AND (SELECT command FROM privilege_drift_command()
                   WHERE kind = 'public default acl'
                     AND object LIKE '%in schema pdv_schema%'
                     AND privilege = 'EXECUTE') LIKE '%ON FUNCTIONS%'),
  'a schema default ACL on functions is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift_command()
           WHERE kind = 'public default acl'
             AND object LIKE '%in schema pdv_schema%'
             AND privilege = 'USAGE'
             AND command LIKE '%ON TYPES%'),
  'a schema default ACL on types is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public default acl'
             AND object = format('default privileges for %I on TABLES', current_user)
             AND privilege = 'SELECT'),
  'a global default ACL is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public schema' AND object = 'public'
             AND privilege = 'CREATE'),
  'an explicit PUBLIC CREATE on the public schema is covered'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public database' AND object = current_database()
             AND privilege = 'CREATE'),
  'an explicit PUBLIC CREATE on the database is covered'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'public database'
      AND object = current_database()
      AND privilege = 'CONNECT'),
  0::bigint,
  'PUBLIC CONNECT is the baseline, not a finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'md5 credential'
      AND object IN ('pdv_scram', 'pdv_nopw')),
  0::bigint,
  'a SCRAM role and a role with no password are not md5 findings'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public relation' AND object = 'public."select"'),
  'a reserved-word identifier is reported with its quoted name'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public relation' AND object = 'public."select"'),
  'REVOKE SELECT ON TABLE public."select" FROM PUBLIC;',
  'the reserved-word command is quoted'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'superuser through membership'
             AND object = 'pdv_member'
             AND grantee = 'pdv_super'),
  'a direct membership is covered'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'superuser through membership'
      AND object = 'pdv_member_noset'),
  0::bigint,
  'a membership with SET FALSE is not a SET ROLE path'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE object = 'pg_monitor'),
  0::bigint,
  'a system role is not reported'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE object LIKE 'pg\_toast.%'
       OR object LIKE 'pg\_temp%'
       OR object LIKE 'information_schema.%'
       OR object LIKE 'pg\_catalog.%'),
  0::bigint,
  'system schemas are not reported'
);

SELECT * FROM finish();
ROLLBACK;
