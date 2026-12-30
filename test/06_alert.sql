-- 06_alert.sql: the v0.2 alert plane. A certain finding sends one onset and one clear; a second
-- call deduplicates; a review-only no-session row never alerts; the payload carries the family keys
-- and no credential or name. NOTIFY is delivered at commit, so each sender call is its own transaction; the
-- fixture is cleaned up explicitly.
CREATE EXTENSION IF NOT EXISTS pgtap;
CREATE EXTENSION IF NOT EXISTS dblink;

DROP TABLE IF EXISTS pd_alert_t CASCADE;
DROP ROLE IF EXISTS pd_alert_idle;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE TABLE pd_alert_t (id integer);
GRANT SELECT ON TABLE pd_alert_t TO PUBLIC;
CREATE ROLE pd_alert_idle LOGIN;

DELETE FROM privilege_drift_alert
 WHERE object IN ('public.pd_alert_t', 'pd_alert_idle');

SELECT dblink_connect('pd_alert_listen',
                      format('dbname=%s', current_database()));
SELECT dblink_exec('pd_alert_listen', 'LISTEN privilege_drift');

SELECT plan(17);

BEGIN;
CREATE TEMP TABLE onset AS
SELECT privilege_drift_notify() AS n;
COMMIT;

-- The payload names no role or object; the alert row's alert_id ties the two together.
CREATE TEMP TABLE pd_ids AS
SELECT alert_id FROM privilege_drift_alert
 WHERE object = 'public.pd_alert_t' AND privilege = 'SELECT';

SELECT ok(
  (SELECT n >= 1 FROM onset),
  'the first call sends at least one onset'
);

CREATE TEMP TABLE payloads (notify_name text, be_pid integer, extra text);

DO $$
DECLARE
  attempt integer;
BEGIN
  FOR attempt IN 1..100 LOOP
    INSERT INTO payloads SELECT * FROM dblink_get_notify('pd_alert_listen');
    EXIT WHEN EXISTS (
      SELECT 1 FROM payloads
       WHERE extra::jsonb ->> 'event' = 'alerting'
         AND (extra::jsonb ->> 'alert_id')::bigint = (SELECT alert_id FROM pd_ids)
    );
    PERFORM pg_sleep(0.05);
  END LOOP;
END
$$;

SELECT ok(
  EXISTS (SELECT 1 FROM payloads
           WHERE extra::jsonb ->> 'event' = 'alerting'
             AND (extra::jsonb ->> 'alert_id')::bigint = (SELECT alert_id FROM pd_ids)),
  'the listening session receives the onset'
);

SELECT is(
  (SELECT extra::jsonb ->> 'tool' FROM payloads
    WHERE (extra::jsonb ->> 'alert_id')::bigint = (SELECT alert_id FROM pd_ids) LIMIT 1),
  'pg_privilege_drift',
  'the payload names the tool'
);

SELECT is(
  (SELECT extra::jsonb ->> 'channel' FROM payloads
    WHERE (extra::jsonb ->> 'alert_id')::bigint = (SELECT alert_id FROM pd_ids) LIMIT 1),
  'privilege_drift',
  'the payload names the channel'
);

SELECT is(
  (SELECT extra::jsonb ->> 'subject' FROM payloads
    WHERE (extra::jsonb ->> 'alert_id')::bigint = (SELECT alert_id FROM pd_ids) LIMIT 1),
  format('privilege public relation #%s', (SELECT alert_id FROM pd_ids)),
  'the subject is stable and names the kind and the alert, not the object'
);

SELECT is(
  (SELECT (extra::jsonb ->> 'level')::int FROM payloads
    WHERE (extra::jsonb ->> 'alert_id')::bigint = (SELECT alert_id FROM pd_ids) LIMIT 1),
  1,
  'the onset level is 1'
);

SELECT ok(
  (SELECT (extra::jsonb ? 'previous_level')
          AND (extra::jsonb ->> 'previous_level') IS NULL
     FROM payloads
    WHERE (extra::jsonb ->> 'alert_id')::bigint = (SELECT alert_id FROM pd_ids) LIMIT 1),
  'the onset carries previous_level as null'
);

SELECT is(
  (SELECT level FROM privilege_drift_alert
    WHERE object = 'public.pd_alert_t' AND privilege = 'SELECT'),
  1,
  'the alert table stores the standing level'
);

BEGIN;
CREATE TEMP TABLE second AS
SELECT privilege_drift_notify() AS n;
COMMIT;

SELECT is(
  (SELECT n FROM second),
  0::bigint,
  'a second call does not send the same subject again'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_alert
    WHERE object = 'pd_alert_idle'),
  0::bigint,
  'a review-only no-session row never alerts'
);

REVOKE SELECT ON TABLE pd_alert_t FROM PUBLIC;

BEGIN;
CREATE TEMP TABLE cleared AS
SELECT privilege_drift_notify_resolved() AS n;
COMMIT;

SELECT is(
  (SELECT n FROM cleared),
  1::bigint,
  'the clear sends once'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_alert
    WHERE object = 'public.pd_alert_t'),
  0::bigint,
  'the cleared subject leaves the alert table'
);

TRUNCATE payloads;

DO $$
DECLARE
  attempt integer;
BEGIN
  FOR attempt IN 1..100 LOOP
    INSERT INTO payloads SELECT * FROM dblink_get_notify('pd_alert_listen');
    EXIT WHEN EXISTS (
      SELECT 1 FROM payloads
       WHERE extra::jsonb ->> 'event' = 'cleared'
         AND (extra::jsonb ->> 'alert_id')::bigint = (SELECT alert_id FROM pd_ids)
    );
    PERFORM pg_sleep(0.05);
  END LOOP;
END
$$;

SELECT ok(
  EXISTS (SELECT 1 FROM payloads
           WHERE extra::jsonb ->> 'event' = 'cleared'
             AND (extra::jsonb ->> 'alert_id')::bigint = (SELECT alert_id FROM pd_ids)),
  'the listening session receives the clear'
);

SELECT is(
  (SELECT extra::jsonb ->> 'event' FROM payloads
    WHERE (extra::jsonb ->> 'alert_id')::bigint = (SELECT alert_id FROM pd_ids) LIMIT 1),
  'cleared',
  'the clear event is cleared'
);

SELECT is(
  (SELECT (extra::jsonb ->> 'level')::int FROM payloads
    WHERE (extra::jsonb ->> 'alert_id')::bigint = (SELECT alert_id FROM pd_ids) LIMIT 1),
  1,
  'the clear carries the last level'
);

SELECT ok(
  (SELECT NOT (extra::jsonb ? 'previous_level')
     FROM payloads
    WHERE (extra::jsonb ->> 'alert_id')::bigint = (SELECT alert_id FROM pd_ids) LIMIT 1),
  'the clear does not carry previous_level'
);

SELECT is(
  (SELECT count(*) FROM payloads
    WHERE extra ~ 'md5[0-9a-f]{32}'),
  0::bigint,
  'no payload contains a credential hash'
);

SELECT dblink_disconnect('pd_alert_listen');
SELECT * FROM finish();

DROP TABLE IF EXISTS pd_alert_t CASCADE;
DROP ROLE IF EXISTS pd_alert_idle;
DELETE FROM privilege_drift_alert
 WHERE object IN ('public.pd_alert_t', 'pd_alert_idle');
