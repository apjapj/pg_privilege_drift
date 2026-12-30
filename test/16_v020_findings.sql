-- 16_v020_findings.sql: the 0.2.0 findings. Untrusted languages, including one an extension owns;
-- functions in an untrusted language that others can execute; SECURITY DEFINER functions whose
-- pinned search_path is still unsafe; a user mapping for PUBLIC (whose password is never returned);
-- PUBLIC on a foreign-data wrapper, a foreign server and a tablespace; row-level security that does
-- nothing; login roles that own objects; and pg_create_subscription. The fixture rolls back.
CREATE EXTENSION IF NOT EXISTS pgtap;

DROP ROLE IF EXISTS pd3_app;
DROP ROLE IF EXISTS pd3_writer;
DROP ROLE IF EXISTS pd3_caller;
DROP ROLE IF EXISTS pd3_su;
DROP ROLE IF EXISTS pd3_sub;
DROP ROLE IF EXISTS pd3_reader;

BEGIN;

-- Keep the rest of the database out of the counts below: PostgreSQL 14 gives PUBLIC CREATE on
-- the public schema.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE ROLE pd3_app LOGIN;
CREATE ROLE pd3_writer;
CREATE ROLE pd3_caller;
CREATE ROLE pd3_su SUPERUSER;
CREATE ROLE pd3_sub;
CREATE ROLE pd3_reader;
GRANT EXECUTE ON FUNCTION privilege_drift() TO pd3_reader;

-- An untrusted language, as plperlu would be, reusing PL/pgSQL's handler. One stays a plain
-- language; the other is made a member of an extension, as plperlu and plpython3u always are.
CREATE LANGUAGE pd3_shellu HANDLER plpgsql_call_handler;
CREATE LANGUAGE pd3_extu HANDLER plpgsql_call_handler;
ALTER EXTENSION pgtap ADD LANGUAGE pd3_extu;

CREATE SCHEMA pd3;
CREATE FUNCTION pd3.run_default(t text) RETURNS text LANGUAGE pd3_shellu
  AS 'BEGIN RETURN t; END';
CREATE FUNCTION pd3.run_definer(t text) RETURNS text LANGUAGE pd3_shellu SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp AS 'BEGIN RETURN t; END';
CREATE FUNCTION pd3.run_granted() RETURNS int LANGUAGE pd3_shellu
  AS 'BEGIN RETURN 1; END';
REVOKE EXECUTE ON FUNCTION pd3.run_granted() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pd3.run_granted() TO pd3_caller;
GRANT EXECUTE ON FUNCTION pd3.run_granted() TO pd3_su;
CREATE FUNCTION pd3.run_closed() RETURNS int LANGUAGE pd3_shellu
  AS 'BEGIN RETURN 1; END';
REVOKE EXECUTE ON FUNCTION pd3.run_closed() FROM PUBLIC;
CREATE FUNCTION pd3.run_in_ext() RETURNS int LANGUAGE pd3_extu
  AS 'BEGIN RETURN 1; END';
ALTER EXTENSION pgtap ADD FUNCTION pd3.run_in_ext();
CREATE FUNCTION pd3.trusted_plain() RETURNS int LANGUAGE plpgsql
  AS 'BEGIN RETURN 1; END';

-- SECURITY DEFINER functions with pinned search paths, safe and unsafe.
CREATE SCHEMA pd3_w;
GRANT CREATE ON SCHEMA pd3_w TO pd3_writer;
CREATE SCHEMA pd3_open;
GRANT CREATE ON SCHEMA pd3_open TO PUBLIC;
CREATE SCHEMA pd3_su;
GRANT CREATE ON SCHEMA pd3_su TO pd3_writer;
CREATE SCHEMA "pd3 Odd";
CREATE FUNCTION pd3.sp_safe() RETURNS int LANGUAGE sql SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp AS 'SELECT 1';
CREATE FUNCTION pd3.sp_quoted_safe() RETURNS int LANGUAGE sql SECURITY DEFINER
  SET search_path = "pd3 Odd", pg_catalog, pg_temp AS 'SELECT 1';
CREATE FUNCTION pd3.sp_no_temp() RETURNS int LANGUAGE sql SECURITY DEFINER
  SET search_path = pg_catalog AS 'SELECT 1';
CREATE FUNCTION pd3.sp_temp_middle() RETURNS int LANGUAGE sql SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp, "pd3 Odd" AS 'SELECT 1';
CREATE FUNCTION pd3.sp_empty() RETURNS int LANGUAGE sql SECURITY DEFINER
  SET search_path = '' AS 'SELECT 1';
CREATE FUNCTION pd3.sp_writable() RETURNS int LANGUAGE sql SECURITY DEFINER
  SET search_path = pd3_w, pd3_open, pg_catalog, pg_temp AS 'SELECT 1';
CREATE FUNCTION pd3.sp_user() RETURNS int LANGUAGE sql SECURITY DEFINER
  SET search_path = "$user", pg_catalog, pg_temp AS 'SELECT 1';
ALTER FUNCTION pd3.sp_user() OWNER TO pd3_su;
CREATE FUNCTION pd3.sp_own_schema() RETURNS int LANGUAGE sql SECURITY DEFINER
  SET search_path = pd3_w, pg_catalog, pg_temp AS 'SELECT 1';
ALTER FUNCTION pd3.sp_own_schema() OWNER TO pd3_writer;
CREATE FUNCTION pd3.sp_invoker() RETURNS int LANGUAGE sql
  SET search_path = pg_catalog AS 'SELECT 1';

-- Foreign data: a wrapper and two servers, one with a PUBLIC user mapping that stores a password.
CREATE FOREIGN DATA WRAPPER pd3_fdw;
CREATE SERVER pd3_srv FOREIGN DATA WRAPPER pd3_fdw;
CREATE SERVER pd3_srv_nopw FOREIGN DATA WRAPPER pd3_fdw;
CREATE SERVER pd3_srv_private FOREIGN DATA WRAPPER pd3_fdw;
CREATE USER MAPPING FOR PUBLIC SERVER pd3_srv OPTIONS (user 'remote_ro', password 'pd3secretvalue');
CREATE USER MAPPING FOR PUBLIC SERVER pd3_srv_nopw OPTIONS (user 'remote_ro');
CREATE USER MAPPING FOR pd3_caller SERVER pd3_srv_private OPTIONS (user 'remote_ro', password 'pd3secretvalue');
GRANT USAGE ON FOREIGN SERVER pd3_srv TO pd3_caller;
GRANT USAGE ON FOREIGN SERVER pd3_srv_nopw TO PUBLIC;
GRANT USAGE ON FOREIGN DATA WRAPPER pd3_fdw TO PUBLIC;
GRANT CREATE ON TABLESPACE pg_default TO PUBLIC;

-- Row-level security.
CREATE TABLE pd3.rls_off (a int);
CREATE POLICY pd3_p ON pd3.rls_off USING (a > 0);
CREATE TABLE pd3.rls_all (a int);
ALTER TABLE pd3.rls_all ENABLE ROW LEVEL SECURITY;
CREATE POLICY pd3_all ON pd3.rls_all USING (true);
CREATE TABLE pd3.rls_all_restricted (a int);
ALTER TABLE pd3.rls_all_restricted ENABLE ROW LEVEL SECURITY;
CREATE POLICY pd3_all ON pd3.rls_all_restricted USING (true);
CREATE POLICY pd3_narrow ON pd3.rls_all_restricted AS RESTRICTIVE USING (a > 0);
CREATE TABLE pd3.rls_all_named (a int);
ALTER TABLE pd3.rls_all_named ENABLE ROW LEVEL SECURITY;
CREATE POLICY pd3_admin ON pd3.rls_all_named TO pd3_caller USING (true);
CREATE TABLE pd3.rls_real (a int);
ALTER TABLE pd3.rls_real ENABLE ROW LEVEL SECURITY;
CREATE POLICY pd3_real ON pd3.rls_real USING (a > 0);
CREATE TABLE pd3.rls_app (a int);
ALTER TABLE pd3.rls_app ENABLE ROW LEVEL SECURITY;
ALTER TABLE pd3.rls_app OWNER TO pd3_app;
CREATE TABLE pd3.rls_app_forced (a int);
ALTER TABLE pd3.rls_app_forced ENABLE ROW LEVEL SECURITY;
ALTER TABLE pd3.rls_app_forced FORCE ROW LEVEL SECURITY;
ALTER TABLE pd3.rls_app_forced OWNER TO pd3_app;

-- pg_create_subscription exists from PostgreSQL 16.
DO $do$
BEGIN
  IF current_setting('server_version_num')::int >= 160000 THEN
    EXECUTE 'GRANT pg_create_subscription TO pd3_sub';
  END IF;
END
$do$;

SELECT plan(50);

-- Untrusted languages.
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'untrusted language' AND object = 'pd3_shellu' AND privilege = 'installed'),
  'a hand-made untrusted language is a finding'
);
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'untrusted language' AND object = 'pd3_extu' AND privilege = 'installed'
             AND grantee IS NULL AND certainty = 'certain'),
  'an untrusted language an extension owns is a finding too, with the same identity'
);
SELECT ok(
  (SELECT evidence FROM privilege_drift()
    WHERE kind = 'untrusted language' AND object = 'pd3_extu') LIKE '%installed by extension pgtap%',
  'the evidence names the extension that installed the language'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift()
               WHERE kind = 'untrusted language' AND object IN ('plpgsql', 'sql', 'c', 'internal')),
  'trusted languages and the built-in C and internal languages are not findings'
);

-- Functions in an untrusted language.
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'untrusted language function' AND object = 'pd3.run_default(t text)'
             AND grantee = 'PUBLIC' AND privilege = 'EXECUTE' AND certainty = 'certain'),
  'the default PUBLIC EXECUTE on an untrusted-language function is a finding'
);
SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'untrusted language function' AND object = 'pd3.run_default(t text)'),
  'REVOKE EXECUTE ON FUNCTION pd3.run_default(t text) FROM PUBLIC;',
  'the untrusted-language function command is exact'
);
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'untrusted security definer' AND object = 'pd3.run_definer(t text)'
             AND grantee = 'PUBLIC' AND evidence LIKE '%as postgres%'),
  'a SECURITY DEFINER untrusted-language function is its own kind and names its owner'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift()
               WHERE kind = 'untrusted language function' AND object = 'pd3.run_definer(t text)'),
  'a SECURITY DEFINER untrusted-language function is not reported twice in the two kinds'
);
SELECT cmp_ok(
  (SELECT min(rank) FROM privilege_drift() WHERE kind = 'untrusted security definer'),
  '<',
  (SELECT min(rank) FROM privilege_drift() WHERE kind = 'untrusted language function'),
  'SECURITY DEFINER untrusted-language functions rank first'
);
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'untrusted language function' AND object = 'pd3.run_granted()'
             AND grantee = 'pd3_caller'),
  'a named role with EXECUTE on an untrusted-language function is a finding'
);
SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'untrusted language function' AND object = 'pd3.run_granted()'),
  'REVOKE EXECUTE ON FUNCTION pd3.run_granted() FROM pd3_caller;',
  'the named-role command revokes from that role'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift()
               WHERE kind LIKE 'untrusted%function' AND object = 'pd3.run_granted()'
                 AND grantee IN ('PUBLIC', 'pd3_su', 'postgres')),
  'PUBLIC (revoked), a superuser grantee and the owner are not findings'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift() WHERE object = 'pd3.run_closed()'),
  'an untrusted-language function only its owner can execute is not a finding'
);
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'untrusted language function' AND object = 'pd3.run_in_ext()'
             AND grantee = 'PUBLIC'),
  'an untrusted-language function an extension owns is still a finding'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift() WHERE object = 'pd3.trusted_plain()'),
  'a trusted-language function with PUBLIC EXECUTE is not a finding'
);

-- Unsafe pinned search_path.
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift()
               WHERE kind = 'unsafe search_path'
                 AND object IN ('pd3.sp_safe()', 'pd3.sp_quoted_safe()', 'pd3.run_definer(t text)')),
  'a path ending in pg_temp with no writable schema is safe, quoted names included'
);
SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'unsafe search_path' AND object = 'pd3.sp_no_temp()' AND privilege = 'pg_temp'),
  'ALTER FUNCTION pd3.sp_no_temp() SET search_path = pg_catalog, pg_temp;',
  'a path without pg_temp gets pg_temp appended'
);
SELECT ok(
  (SELECT evidence FROM privilege_drift()
    WHERE kind = 'unsafe search_path' AND object = 'pd3.sp_no_temp()') LIKE '%not listed, which puts it first%',
  'the evidence says an unlisted pg_temp is searched first'
);
SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'unsafe search_path' AND object = 'pd3.sp_temp_middle()' AND privilege = 'pg_temp'),
  'ALTER FUNCTION pd3.sp_temp_middle() SET search_path = pg_catalog, "pd3 Odd", pg_temp;',
  'pg_temp in the middle moves to the end and a quoted name stays quoted'
);
SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'unsafe search_path' AND object = 'pd3.sp_empty()' AND privilege = 'pg_temp'),
  'ALTER FUNCTION pd3.sp_empty() SET search_path = pg_catalog, pg_temp;',
  'an empty path gets pg_catalog, pg_temp'
);
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'unsafe search_path' AND object = 'pd3.sp_writable()'
             AND grantee = 'pd3_writer' AND privilege = 'CREATE' AND evidence LIKE '%schema pd3_w%'),
  'a listed schema a role can create in is a finding for that role'
);
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'unsafe search_path' AND object = 'pd3.sp_writable()'
             AND grantee = 'PUBLIC' AND privilege = 'CREATE' AND evidence LIKE '%schema pd3_open%'),
  'a listed schema PUBLIC can create in is a finding for PUBLIC'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift_command()
               WHERE kind = 'unsafe search_path' AND privilege = 'CREATE'),
  'the writable-schema form is review-only, with no printed command'
);
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'unsafe search_path' AND object = 'pd3.sp_user()'
             AND grantee = 'pd3_writer' AND evidence LIKE '%schema pd3_su%'),
  '"$user" is the owner''s schema in a SECURITY DEFINER function'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift()
               WHERE kind = 'unsafe search_path' AND object = 'pd3.sp_own_schema()'
                 AND grantee = 'pd3_writer'),
  'the owner creating objects in its own path is not a finding'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift() WHERE object = 'pd3.sp_invoker()'),
  'a SECURITY INVOKER function is never an unsafe search_path'
);

-- User mappings for PUBLIC.
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public user mapping' AND object = 'pd3_srv' AND grantee = 'PUBLIC'
             AND evidence LIKE '%stores a password%' AND evidence LIKE '%pd3_caller%'),
  'a PUBLIC user mapping that stores a password is a finding naming who can use the server'
);
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public user mapping' AND object = 'pd3_srv_nopw'
             AND evidence LIKE '%stores no password option%'),
  'a PUBLIC user mapping without a password says so'
);
SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public user mapping' AND object = 'pd3_srv'),
  'DROP USER MAPPING FOR PUBLIC SERVER pd3_srv;',
  'the user-mapping command is exact'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift() WHERE object = 'pd3_srv_private'),
  'a user mapping for one named role is not a finding'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift() d
               WHERE concat_ws(' ', d.object, d.grantee, d.privilege, d.evidence, d.act,
                               d.cost, d.risk, d.unknowns) LIKE '%pd3secretvalue%')
  AND NOT EXISTS (SELECT 1 FROM privilege_drift_text() t WHERE t LIKE '%pd3secretvalue%')
  AND NOT EXISTS (SELECT 1 FROM privilege_drift_command() c WHERE c.command LIKE '%pd3secretvalue%'),
  'no output carries the stored password'
);
SET LOCAL ROLE pd3_reader;
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'public user mapping' AND object = 'pd3_srv'
             AND evidence LIKE '%not readable by this role%'),
  'a role that cannot read the mapping options is told so, not told there is no password'
);
RESET ROLE;

-- PUBLIC on foreign-data wrappers, foreign servers and tablespaces.
SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public foreign-data wrapper' AND object = 'pd3_fdw'),
  'REVOKE USAGE ON FOREIGN DATA WRAPPER pd3_fdw FROM PUBLIC;',
  'PUBLIC USAGE on a foreign-data wrapper is a finding with an exact command'
);
SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public foreign server' AND object = 'pd3_srv_nopw'),
  'REVOKE USAGE ON FOREIGN SERVER pd3_srv_nopw FROM PUBLIC;',
  'PUBLIC USAGE on a foreign server is a finding with an exact command'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift()
               WHERE kind = 'public foreign server' AND object IN ('pd3_srv', 'pd3_srv_private')),
  'a server granted only to a named role is not a PUBLIC finding'
);
SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'public tablespace' AND object = 'pg_default'),
  'REVOKE CREATE ON TABLESPACE pg_default FROM PUBLIC;',
  'PUBLIC CREATE on a tablespace is a finding with an exact command'
);

-- Row-level security that does nothing.
SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'row security off' AND object = 'pd3.rls_off'),
  'ALTER TABLE pd3.rls_off ENABLE ROW LEVEL SECURITY;',
  'policies on a table with row security off are a finding'
);
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'policy allows every row' AND object = 'policy pd3_all on pd3.rls_all'
             AND grantee = 'PUBLIC' AND privilege = 'ALL'),
  'a permissive USING (true) policy for PUBLIC is a finding'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift()
               WHERE kind = 'policy allows every row'
                 AND object IN ('policy pd3_all on pd3.rls_all_restricted',
                                'policy pd3_admin on pd3.rls_all_named',
                                'policy pd3_real on pd3.rls_real')),
  'a restrictive policy beside it, a named role, or a real predicate is not a finding'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift_command() WHERE kind = 'policy allows every row'),
  'the every-row policy is review-only'
);
SELECT is(
  (SELECT command FROM privilege_drift_command()
    WHERE kind = 'row security not forced' AND object = 'pd3.rls_app' AND grantee = 'pd3_app'),
  'ALTER TABLE pd3.rls_app FORCE ROW LEVEL SECURITY;',
  'row security on a table a login role owns, not forced, is a finding'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift()
               WHERE kind = 'row security not forced'
                 AND object IN ('pd3.rls_app_forced', 'pd3.rls_real', 'pd3.rls_all')),
  'a forced table, or one a superuser owns, is not a finding'
);

-- Login roles that own objects.
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift()
           WHERE kind = 'login role owns objects' AND object = 'pd3_app' AND privilege = 'owner'
             AND evidence LIKE '%2 relations%'),
  'a login role that owns tables is a finding with the count'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift()
               WHERE kind = 'login role owns objects' AND object IN ('pd3_writer', 'pd3_su', 'postgres')),
  'a role that cannot log in, and a superuser, are not login-owner findings'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift_command() WHERE kind = 'login role owns objects'),
  'the login-owner finding is review-only'
);

-- pg_create_subscription.
SELECT ok(
  CASE WHEN current_setting('server_version_num')::int >= 160000
       THEN EXISTS (SELECT 1 FROM privilege_drift()
                     WHERE kind = 'powerful predefined role' AND object = 'pd3_sub'
                       AND privilege = 'pg_create_subscription')
       ELSE NOT EXISTS (SELECT 1 FROM privilege_drift() WHERE object = 'pd3_sub') END,
  'membership in pg_create_subscription is a finding where the role exists'
);

-- Review kinds never alert; the rest do.
SELECT ok(
  privilege_drift_notify() > 0,
  'the fixture alerts'
);
SELECT ok(
  NOT EXISTS (SELECT 1 FROM privilege_drift_alert
               WHERE kind IN ('login role owns objects', 'untrusted language')),
  'login role owns objects and untrusted language never alert'
);
SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift_alert WHERE kind = 'untrusted language function')
  AND EXISTS (SELECT 1 FROM privilege_drift_alert WHERE kind = 'unsafe search_path')
  AND EXISTS (SELECT 1 FROM privilege_drift_alert WHERE kind = 'public user mapping')
  AND EXISTS (SELECT 1 FROM privilege_drift_alert WHERE kind = 'row security off'),
  'the new certain exposures alert'
);
SELECT ok(
  (SELECT clean FROM privilege_drift_sample()) = false,
  'a sample with the new exposures is not clean'
);

SELECT * FROM finish();
ROLLBACK;
