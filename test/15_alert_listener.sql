-- 15_alert_listener.sql: any role can LISTEN on the privilege_drift channel, so an alert payload must
-- not tell an ordinary role anything the catalog would not: no role, object, grantee or privilege
-- name, and above all not the roles with an md5 credential, which only a superuser can read. An
-- ordinary role listens while a superuser sends onsets and clears for every alertable kind the
-- fixture can make. NOTIFY is delivered at commit, so the fixture is committed and removed at the end.
CREATE EXTENSION IF NOT EXISTS pgtap;
CREATE EXTENSION IF NOT EXISTS dblink;

DROP TABLE IF EXISTS pd6_t CASCADE;
DROP FUNCTION IF EXISTS pd6_secdef();
DROP ROLE IF EXISTS pd6_md5;
DROP ROLE IF EXISTS pd6_member;
DROP ROLE IF EXISTS pd6_super;
DROP ROLE IF EXISTS pd6_attr;
DROP ROLE IF EXISTS pd6_listener;

-- One finding of each kind that names a role or an object.
-- The md5 password is generated and never written down; only its hash reaches the catalog.
SET password_encryption = 'md5'; -- pragma: allowlist secret
DO $do$
BEGIN
  EXECUTE format('CREATE ROLE pd6_md5 LOGIN PASSWORD %L', -- pragma: allowlist secret
                 md5(random()::text || clock_timestamp()::text));
END
$do$;
RESET password_encryption;
CREATE ROLE pd6_super SUPERUSER;
CREATE ROLE pd6_member;
GRANT pd6_super TO pd6_member;
CREATE ROLE pd6_attr CREATEROLE;
CREATE TABLE pd6_t (id int, secret text);
GRANT SELECT ON pd6_t TO PUBLIC;
GRANT UPDATE (secret) ON pd6_t TO PUBLIC;
CREATE FUNCTION pd6_secdef() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
CREATE ROLE pd6_listener LOGIN;
DELETE FROM privilege_drift_alert;

-- The listener is an ordinary role on its own connection.
SELECT dblink_connect('pd6_listen', format('dbname=%s user=pd6_listener', current_database()));
SELECT dblink_exec('pd6_listen', 'LISTEN privilege_drift');

SELECT plan(7);

SELECT is(
  (SELECT rolsuper FROM pg_roles WHERE rolname = 'pd6_listener'),
  false,
  'the listener is an ordinary role'
);

BEGIN;
CREATE TEMP TABLE onset AS SELECT privilege_drift_notify() AS n;
COMMIT;

CREATE TEMP TABLE heard (notify_name text, be_pid integer, extra text);
CREATE FUNCTION pg_temp.pd6_collect(p_event text, p_want bigint) RETURNS void LANGUAGE plpgsql AS $f$
DECLARE
  attempt integer;
BEGIN
  FOR attempt IN 1..100 LOOP
    INSERT INTO heard SELECT * FROM dblink_get_notify('pd6_listen');
    EXIT WHEN (SELECT count(*) FROM heard WHERE extra::jsonb ->> 'event' = p_event) >= p_want;
    PERFORM pg_sleep(0.05);
  END LOOP;
END
$f$;
SELECT pg_temp.pd6_collect('alerting', (SELECT n FROM onset));

SELECT ok(
  (SELECT count(*) FROM heard WHERE extra::jsonb ->> 'kind' = 'md5 credential') >= 1
  AND (SELECT count(DISTINCT extra::jsonb ->> 'kind') FROM heard) >= 5,
  'the ordinary role hears the onsets, md5 included, across several kinds'
);

-- Turn every finding off, then clear.
DROP TABLE pd6_t;
DROP FUNCTION pd6_secdef();
DROP ROLE pd6_md5;
REVOKE pd6_super FROM pd6_member;
DROP ROLE pd6_super;
DROP ROLE pd6_member;
DROP ROLE pd6_attr;
BEGIN;
CREATE TEMP TABLE cleared AS SELECT privilege_drift_notify_resolved() AS n;
COMMIT;
SELECT pg_temp.pd6_collect('cleared', (SELECT n FROM cleared));

SELECT ok(
  (SELECT count(*) FROM heard WHERE extra::jsonb ->> 'event' = 'cleared') >= 5,
  'the ordinary role hears the clears'
);

SELECT is(
  (SELECT count(*) FROM heard WHERE extra ~ 'pd6_'),
  0::bigint,
  'no payload names a fixture role, table, column or function'
);

SELECT is(
  (SELECT count(*) FROM heard
    WHERE extra::jsonb ?| ARRAY['object', 'grantee', 'privilege', 'evidence', 'act']),
  0::bigint,
  'no payload carries an object, grantee, privilege, evidence or statement key'
);

SELECT is(
  (SELECT string_agg(DISTINCT k, ',' ORDER BY k)
     FROM heard, jsonb_object_keys(extra::jsonb) k
    WHERE k NOT IN ('tool', 'channel', 'event', 'subject', 'sampled_at', 'level', 'previous_level',
                    'kind', 'certainty', 'alert_id', 'read', 'cleared_by')),
  NULL,
  'every payload key is on the allowed list'
);

SELECT ok(
  (SELECT bool_and(extra::jsonb ->> 'subject' ~ '^privilege [a-z0-9_ ]+ #[0-9]+$') FROM heard),
  'the subject is the kind and the alert number only'
);

SELECT dblink_disconnect('pd6_listen');
SELECT * FROM finish();

DROP ROLE IF EXISTS pd6_listener;
DELETE FROM privilege_drift_alert;
