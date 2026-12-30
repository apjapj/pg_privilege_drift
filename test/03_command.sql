-- 03_command.sql: the Stage 3 Act reader prints one reviewed statement per actionable finding,
-- quotes identifiers, never includes a review-only row and never runs anything. The fixture rolls
-- back; the roles are created outside the transaction and dropped at the end.
CREATE EXTENSION IF NOT EXISTS pgtap;

DROP SCHEMA IF EXISTS "PD Schema" CASCADE;
DROP SCHEMA IF EXISTS pd_public_schema CASCADE;
DROP TABLE IF EXISTS pd_public_t CASCADE;
DROP SEQUENCE IF EXISTS pd_public_s CASCADE;
DROP FUNCTION IF EXISTS pd_secdef_open();
DROP ROLE IF EXISTS pd_login_idle;
DROP ROLE IF EXISTS pd_su_nologin;

CREATE ROLE pd_su_nologin SUPERUSER NOLOGIN;
CREATE ROLE pd_login_idle LOGIN;

-- The setting finding is about the server default, not a session SET; restore it at the end.
ALTER SYSTEM SET password_encryption = 'md5'; -- pragma: allowlist secret
SELECT pg_reload_conf();

BEGIN;

SET LOCAL password_encryption = 'md5'; -- pragma: allowlist secret

CREATE TABLE pd_public_t (id integer);
GRANT SELECT, INSERT ON TABLE pd_public_t TO PUBLIC;
CREATE SEQUENCE pd_public_s;
GRANT USAGE ON SEQUENCE pd_public_s TO PUBLIC;
CREATE SCHEMA pd_public_schema;
GRANT CREATE ON SCHEMA pd_public_schema TO PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA pd_public_schema GRANT SELECT ON TABLES TO PUBLIC;
CREATE SCHEMA "PD Schema";
CREATE TABLE "PD Schema"."PD Table" (id integer);
GRANT SELECT ON TABLE "PD Schema"."PD Table" TO PUBLIC;
CREATE FUNCTION pd_secdef_open() RETURNS integer
  LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';

SELECT plan(16);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public relation'
      AND object = 'public.pd_public_t'
      AND privilege = 'SELECT'),
  'REVOKE SELECT ON TABLE public.pd_public_t FROM PUBLIC;',
  'the table SELECT command is exact'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public relation'
      AND object = 'public.pd_public_t'
      AND privilege = 'INSERT'),
  'REVOKE INSERT ON TABLE public.pd_public_t FROM PUBLIC;',
  'the table INSERT command is exact'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public relation'
      AND object = 'public.pd_public_s'
      AND privilege = 'USAGE'),
  'REVOKE USAGE ON SEQUENCE public.pd_public_s FROM PUBLIC;',
  'the sequence command uses SEQUENCE'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public schema'
      AND object = 'pd_public_schema'
      AND privilege = 'CREATE'),
  'REVOKE CREATE ON SCHEMA pd_public_schema FROM PUBLIC;',
  'the schema command is exact'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public relation'
      AND object = '"PD Schema"."PD Table"'
      AND privilege = 'SELECT'),
  'REVOKE SELECT ON TABLE "PD Schema"."PD Table" FROM PUBLIC;',
  'mixed-case identifiers are quoted'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public security definer'
      AND object = 'public.pd_secdef_open()'),
  'REVOKE EXECUTE ON FUNCTION public.pd_secdef_open() FROM PUBLIC;',
  'the SECURITY DEFINER command is exact'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'unpinned search_path'
      AND object = 'public.pd_secdef_open()'),
  'ALTER FUNCTION public.pd_secdef_open() SET search_path = pg_catalog, pg_temp;',
  'the search_path command is exact'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public default acl'
      AND object LIKE '%pd_public_schema%'
      AND privilege = 'SELECT'),
  format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA pd_public_schema REVOKE SELECT ON TABLES FROM PUBLIC;',
         current_user),
  'the default ACL command names the owner and the schema'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'superuser cannot log in'
      AND object = 'pd_su_nologin'),
  'ALTER ROLE pd_su_nologin NOSUPERUSER;',
  'the superuser command is exact'
);

SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'md5 setting'
      AND object = 'password_encryption'),
  'ALTER SYSTEM SET password_encryption = ''scram-sha-256'';',
  'the password_encryption command is exact'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_command()
    WHERE kind = 'login role with no current session'
      AND object = 'pd_login_idle'),
  0::bigint,
  'a review-only no-session row has no command'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_command()),
  (SELECT count(*) FROM privilege_drift() WHERE actionable),
  'the command reader returns exactly the actionable findings'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_command() WHERE NOT runnable),
  0::bigint,
  'every printed command is runnable'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_command() WHERE btrim(command) = ''),
  0::bigint,
  'no command row is empty'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public relation'
             AND object = 'public.pd_public_t'
             AND privilege = 'SELECT'),
  'calling the command reader did not run the REVOKE'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_command()
    WHERE kind = 'superuser with no current session'),
  0::bigint,
  'a review-only superuser row has no command'
);

SELECT * FROM finish();
ROLLBACK;

DROP ROLE IF EXISTS pd_login_idle;
DROP ROLE IF EXISTS pd_su_nologin;

ALTER SYSTEM RESET password_encryption;
SELECT pg_reload_conf();
