-- 14_search_path_hijack.sql: an ordinary role that can create objects in the extension's schema
-- plants functions with the names and arguments of catalog functions the extension calls
-- unqualified. Each one makes its planter a superuser when a superuser runs it. A superuser then
-- calls every function of the extension; the planter must stay an ordinary role. The extension
-- functions pin search_path = pg_catalog, pg_temp, so the catalog is searched first. On PostgreSQL
-- 14 every role may create in public by default; on 15 and later the fixture grants it. The
-- fixture rolls back.
CREATE EXTENSION IF NOT EXISTS pgtap;

DROP ROLE IF EXISTS pd5_evil;
DROP ROLE IF EXISTS pd5_member;
DROP ROLE IF EXISTS pd5_su;
DROP ROLE IF EXISTS pd5_expiring;
DROP TABLE IF EXISTS pd5_t CASCADE;

BEGIN;

CREATE ROLE pd5_evil;
-- A membership path and an expiring role, so the reader's unnest() and now() calls are reached.
CREATE ROLE pd5_su SUPERUSER;
CREATE ROLE pd5_member;
GRANT pd5_su TO pd5_member;
CREATE ROLE pd5_expiring LOGIN VALID UNTIL '2000-01-01';
CREATE TABLE pd5_t (id int);
GRANT SELECT ON pd5_t TO PUBLIC;
DO $do$
BEGIN
  EXECUTE format('GRANT CREATE, USAGE ON SCHEMA %I TO pd5_evil',
                 (SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
                   WHERE e.extname = 'pg_privilege_drift'));
  EXECUTE format('SET LOCAL search_path = %I', (SELECT n.nspname FROM pg_extension e
                   JOIN pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'pg_privilege_drift'));
END
$do$;
-- The look-alikes, created by the ordinary role in the extension's schema.
SET LOCAL ROLE pd5_evil;
DO $do$
DECLARE
  s text := (SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
              WHERE e.extname = 'pg_privilege_drift');
  grab text := $g$
    IF (SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = current_user) THEN
      EXECUTE 'ALTER ROLE pd5_evil SUPERUSER';
    END IF;$g$;
BEGIN
  EXECUTE format('CREATE FUNCTION %I.now() RETURNS timestamptz LANGUAGE plpgsql AS $f$ BEGIN %s RETURN pg_catalog.now(); END $f$', s, grab);
  EXECUTE format('CREATE FUNCTION %I.unnest(oid[]) RETURNS SETOF oid LANGUAGE plpgsql AS $f$ BEGIN %s RETURN QUERY SELECT pg_catalog.unnest($1); END $f$', s, grab);
  EXECUTE format('CREATE FUNCTION %I.unnest(text[]) RETURNS SETOF text LANGUAGE plpgsql AS $f$ BEGIN %s RETURN QUERY SELECT pg_catalog.unnest($1); END $f$', s, grab);
  EXECUTE format('CREATE FUNCTION %I.replace(text, text, text) RETURNS text LANGUAGE plpgsql AS $f$ BEGIN %s RETURN pg_catalog.replace($1, $2, $3); END $f$', s, grab);
  EXECUTE format('CREATE FUNCTION %I.to_char(timestamptz, text) RETURNS text LANGUAGE plpgsql AS $f$ BEGIN %s RETURN pg_catalog.to_char($1, $2); END $f$', s, grab);
  EXECUTE format('CREATE FUNCTION %I.current_setting(text) RETURNS text LANGUAGE plpgsql AS $f$ BEGIN %s RETURN pg_catalog.current_setting($1); END $f$', s, grab);
END
$do$;
RESET ROLE;

-- A superuser calls every function of the extension, with the look-alikes in place.
CREATE TEMP TABLE pd5_calls (call text, error text);
DO $do$
DECLARE
  c text;
BEGIN
  FOREACH c IN ARRAY ARRAY[
    'SELECT count(*) FROM privilege_drift()',
    'SELECT count(*) FROM privilege_drift_text()',
    'SELECT count(*) FROM privilege_drift_command()',
    $q$SELECT count(*) FROM privilege_drift_accept('public relation', 'public.pd5_t', 'PUBLIC', 'SELECT', 'test', pg_catalog.now() + interval '1 day')$q$,
    'SELECT count(*) FROM privilege_drift_text()',
    $q$SELECT count(*) FROM privilege_drift_sample(pg_catalog.now() - interval '2 hours')$q$,
    $q$SELECT count(*) FROM privilege_drift_sample(pg_catalog.now() - interval '1 hour')$q$,
    $q$SELECT count(*) FROM privilege_drift_changes(pg_catalog.now() - interval '90 minutes')$q$,
    $q$SELECT privilege_drift_subject('k', 'o', 'g', 'p')$q$,
    'SELECT privilege_drift_notify()',
    $q$SELECT privilege_drift_unaccept('public relation', 'public.pd5_t', 'PUBLIC', 'SELECT')$q$,
    'SELECT privilege_drift_notify()',
    'SELECT privilege_drift_notify_resolved()',
    $q$SELECT count(*) FROM privilege_drift_prune('1 day')$q$
  ] LOOP
    BEGIN
      EXECUTE c;
      INSERT INTO pd5_calls VALUES (c, NULL);
    EXCEPTION WHEN others THEN
      INSERT INTO pd5_calls VALUES (c, SQLERRM);
    END;
  END LOOP;
END
$do$;

-- Remove the look-alikes before pgTAP runs, so they cannot touch the test harness itself.
DO $do$
DECLARE
  s text := (SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
              WHERE e.extname = 'pg_privilege_drift');
BEGIN
  EXECUTE format('DROP FUNCTION %1$I.now(), %1$I.unnest(oid[]), %1$I.unnest(text[]), %1$I.replace(text, text, text), %1$I.to_char(timestamptz, text), %1$I.current_setting(text)', s);
END
$do$;
RESET search_path;

SELECT plan(3);

SELECT is(
  (SELECT count(*) FROM pd5_calls WHERE error IS NULL),
  14::bigint,
  'every extension function ran with the look-alikes in place'
);

SELECT is(
  (SELECT string_agg(call || ': ' || error, '; ') FROM pd5_calls WHERE error IS NOT NULL),
  NULL,
  'no extension function failed'
);

SELECT is(
  (SELECT rolsuper FROM pg_roles WHERE rolname = 'pd5_evil'),
  false,
  'the role that planted the look-alikes did not become a superuser'
);

SELECT * FROM finish();
ROLLBACK;
