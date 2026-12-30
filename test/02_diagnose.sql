-- 02_diagnose.sql: the Stage 2 Diagnose reader. Every finding kind is created in the fixture, the
-- not-established paths are exercised as a non-superuser, and the fixture rolls back.
CREATE EXTENSION IF NOT EXISTS pgtap;
CREATE EXTENSION IF NOT EXISTS dblink;

-- Idempotent cleanup for a rerun in the same scratch server. Roles are created outside the test
-- transaction so the dblink session can connect to one of them; the objects and grants are inside
-- the transaction and roll back.
DROP VIEW IF EXISTS pd_public_v CASCADE;
DROP TABLE IF EXISTS pd_public_t CASCADE;
DROP SEQUENCE IF EXISTS pd_public_s CASCADE;
DROP SCHEMA IF EXISTS pd_public_schema CASCADE;
DROP FUNCTION IF EXISTS pd_secdef_open();
DROP FUNCTION IF EXISTS pd_secdef_pinned();
DROP FUNCTION IF EXISTS pd_normal();
DROP ROLE IF EXISTS pd_expired;
DROP ROLE IF EXISTS pd_reader;
DROP ROLE IF EXISTS pd_login_active;
DROP ROLE IF EXISTS pd_login_idle;
DROP ROLE IF EXISTS pd_su_idle;
DROP ROLE IF EXISTS pd_su_nologin;
DROP ROLE IF EXISTS pd_md5;
DROP ROLE IF EXISTS "password_encryption";

-- The setting finding is about the server default, not a session SET. This scratch server is
-- disposable and restored at the end of this file.
ALTER SYSTEM SET password_encryption = 'md5'; -- pragma: allowlist secret
SELECT pg_reload_conf();

-- Roles. The md5 password is generated and never written down; only its hash reaches the catalog.
SET password_encryption = 'md5'; -- pragma: allowlist secret
DO $do$
BEGIN
  EXECUTE format('CREATE ROLE pd_md5 LOGIN PASSWORD %L', -- pragma: allowlist secret
                 md5(random()::text || clock_timestamp()::text));
END
$do$;
RESET password_encryption;
CREATE ROLE pd_su_nologin SUPERUSER NOLOGIN;
CREATE ROLE pd_su_idle SUPERUSER LOGIN;
CREATE ROLE pd_login_idle LOGIN;
CREATE ROLE pd_expired LOGIN VALID UNTIL '2000-01-01';
CREATE ROLE pd_login_active LOGIN;
CREATE ROLE pd_reader LOGIN;

-- A real session for one login role, so it must not appear as "no current session". The role is
-- committed, which a dblink connection requires.
SELECT dblink_connect('pd_active',
                      format('dbname=%s user=pd_login_active', current_database()));

BEGIN;

SET LOCAL password_encryption = 'md5'; -- pragma: allowlist secret

-- A role can be named after the setting; its hash row and the setting row must stay distinct.
DO $do$
BEGIN
  EXECUTE format('CREATE ROLE "password_encryption" LOGIN PASSWORD %L', -- pragma: allowlist secret
                 md5(random()::text || clock_timestamp()::text));
END
$do$;

-- PUBLIC grants on a table, view, sequence, schema and database.
CREATE TABLE pd_public_t (id integer);
GRANT SELECT, INSERT ON TABLE pd_public_t TO PUBLIC;
CREATE VIEW pd_public_v AS SELECT id FROM pd_public_t;
GRANT SELECT ON TABLE pd_public_v TO PUBLIC;
CREATE SEQUENCE pd_public_s;
GRANT USAGE, SELECT ON SEQUENCE pd_public_s TO PUBLIC;
CREATE SCHEMA pd_public_schema;
GRANT USAGE, CREATE ON SCHEMA pd_public_schema TO PUBLIC;
DO $do$
BEGIN
  EXECUTE format('GRANT CREATE ON DATABASE %I TO PUBLIC', current_database());
END
$do$;

-- SECURITY DEFINER functions: one open, one pinned and private, and one ordinary function with the
-- default PUBLIC EXECUTE that must not be a finding.
CREATE FUNCTION pd_secdef_open() RETURNS integer
  LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
CREATE FUNCTION pd_secdef_pinned() RETURNS integer
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS 'SELECT 1';
REVOKE EXECUTE ON FUNCTION pd_secdef_pinned() FROM PUBLIC;
CREATE FUNCTION pd_normal() RETURNS integer
  LANGUAGE sql AS 'SELECT 1';

-- A default ACL for future tables in the fixture schema.
ALTER DEFAULT PRIVILEGES IN SCHEMA pd_public_schema GRANT SELECT ON TABLES TO PUBLIC;

-- The reader is closed to PUBLIC; an explicit grant makes it usable by the test role.
GRANT EXECUTE ON FUNCTION privilege_drift() TO pd_reader;
GRANT EXECUTE ON FUNCTION privilege_drift_text() TO pd_reader;

SELECT plan(33);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public relation'
             AND object = 'public.pd_public_t'
             AND privilege = 'SELECT'),
  'a PUBLIC SELECT on a table is a finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public relation'
             AND object = 'public.pd_public_t'
             AND privilege = 'INSERT'),
  'a PUBLIC INSERT on a table is a finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public relation'
             AND object = 'public.pd_public_v'
             AND privilege = 'SELECT'),
  'a PUBLIC SELECT on a view is a finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public relation'
             AND object = 'public.pd_public_s'
             AND privilege = 'USAGE'),
  'a PUBLIC USAGE on a sequence is a finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public schema'
             AND object = 'pd_public_schema'
             AND privilege = 'CREATE'),
  'a PUBLIC CREATE on a user schema is a finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public database'
             AND object = current_database()
             AND privilege = 'CREATE'),
  'a PUBLIC CREATE on a database is a finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public security definer'
             AND object = 'public.pd_secdef_open()'
             AND privilege = 'EXECUTE'),
  'PUBLIC EXECUTE on an open SECURITY DEFINER function is a finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'unpinned search_path'
             AND object = 'public.pd_secdef_open()'),
  'a SECURITY DEFINER function without a pinned search_path is a finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'unpinned search_path'
      AND object = 'public.pd_secdef_pinned()'),
  0::bigint,
  'a pinned search_path is not an unpinned finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE object = 'public.pd_secdef_pinned()'),
  0::bigint,
  'a pinned SECURITY DEFINER function without PUBLIC EXECUTE is clean'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'public security definer'
      AND object = 'public.pd_normal()'),
  0::bigint,
  'an ordinary function with default PUBLIC EXECUTE is not a SECURITY DEFINER finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public default acl'
             AND object LIKE '%pd_public_schema%'
             AND privilege = 'SELECT'),
  'a PUBLIC grant in a default ACL is a finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'md5 credential'
             AND object = 'pd_md5'
             AND certainty = 'certain'),
  'an md5 credential is a certain finding for a superuser'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'md5 setting'
             AND object = 'password_encryption'
             AND certainty = 'certain'),
  'password_encryption = md5 is a certain finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'md5 credential'
      AND object = 'password_encryption'),
  1::bigint,
  'a role named password_encryption is one md5 credential finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'md5 setting'
      AND object = 'password_encryption'),
  1::bigint,
  'the md5 setting is a separate finding'
);

SELECT is(
  (SELECT count(DISTINCT privilege_drift_subject(kind, object, coalesce(grantee, ''), privilege))
     FROM privilege_drift()
    WHERE kind IN ('md5 credential', 'md5 setting')
      AND object = 'password_encryption'),
  2::bigint,
  'a role named password_encryption does not collide with the md5 setting'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'superuser cannot log in'
             AND object = 'pd_su_nologin'),
  'a superuser that cannot log in is a finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'superuser with no current session'
             AND object = 'pd_su_idle'
             AND certainty = 'certain'),
  'a superuser with no current session is certain when sessions are visible'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'login role with no current session'
             AND object = 'pd_login_idle'
             AND certainty = 'certain'),
  'a login role with no current session is certain when sessions are visible'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'login role with no current session'
      AND object = 'pd_login_active'),
  0::bigint,
  'a login role with a current session is not reported'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'expired login role'
             AND object = 'pd_expired'
             AND certainty = 'certain'),
  'an expired login role is its own finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'login role with no current session'
      AND object = 'pd_expired'),
  0::bigint,
  'an expired role is not also reported as an idle login role'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE object LIKE 'pg\_catalog.%'
       OR object LIKE 'pg\_toast.%'
       OR object LIKE 'information_schema.%'),
  0::bigint,
  'system-catalog defaults are not findings'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE object LIKE 'public.dblink\_%'
       OR object = 'public.pg_all_foreign_keys'),
  0::bigint,
  'extension-owned objects are not findings'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_text()),
  (SELECT count(*) FROM privilege_drift()),
  'the text reader renders every finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_text()
    WHERE privilege_drift_text ~ 'md5[0-9a-f]{32}'),
  0::bigint,
  'no output row contains a credential hash'
);

SET LOCAL ROLE pd_reader;

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'md5 credential'
             AND certainty = 'not established'),
  'without superuser the md5 row is not established'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'md5 setting'
             AND object = 'password_encryption'
             AND certainty = 'certain'),
  'without superuser the password_encryption setting row remains certain'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'login role with no current session'
             AND object = 'pd_login_idle'
             AND certainty = 'certain'),
  'a missing session is certain from the visible usesysid without pg_read_all_stats'
);

RESET ROLE;

SELECT is(
  (SELECT rank FROM privilege_drift() LIMIT 1),
  (SELECT min(rank) FROM privilege_drift()),
  'the first row carries the lowest rank'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE certainty NOT IN ('certain', 'not established')),
  0::bigint,
  'every finding states one of the two certainties'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift()
    WHERE kind = 'public schema'
      AND object = 'public'
      AND privilege = 'USAGE'),
  0::bigint,
  'PUBLIC USAGE on the public schema is the baseline, not a finding'
);

SELECT dblink_disconnect('pd_active');
SELECT * FROM finish();
ROLLBACK;

DROP ROLE IF EXISTS pd_expired;
DROP ROLE IF EXISTS pd_reader;
DROP ROLE IF EXISTS pd_login_active;
DROP ROLE IF EXISTS pd_login_idle;
DROP ROLE IF EXISTS pd_su_idle;
DROP ROLE IF EXISTS pd_su_nologin;
DROP ROLE IF EXISTS pd_md5;
DROP ROLE IF EXISTS "password_encryption";

ALTER SYSTEM RESET password_encryption;
SELECT pg_reload_conf();
