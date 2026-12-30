-- 10_alert_md5_guard.sql: a non-superuser must not clear an md5 role alert that is only not
-- established for that caller. A non-md5 alert still clears on a positive read. The fixture rolls
-- back.
CREATE EXTENSION IF NOT EXISTS pgtap;

BEGIN;

CREATE ROLE pd_md5_guard LOGIN;
CREATE ROLE pd_guard LOGIN;

INSERT INTO privilege_drift_alert
  (subject, kind, object, grantee, privilege, level, first_seen, last_notified, certainty)
VALUES
  ('privilege md5 credential | pd_md5_guard | - | md5',
   'md5 credential', 'pd_md5_guard', '', 'md5', 1, now(), now(), 'certain'),
  ('privilege public relation | public.pd_gone | PUBLIC | SELECT',
   'public relation', 'public.pd_gone', 'PUBLIC', 'SELECT', 1, now(), now(), 'certain');

GRANT EXECUTE ON FUNCTION privilege_drift() TO pd_guard;
GRANT EXECUTE ON FUNCTION privilege_drift_subject(text,text,text,text) TO pd_guard;
GRANT EXECUTE ON FUNCTION privilege_drift_notify_resolved() TO pd_guard;
GRANT SELECT, DELETE ON TABLE privilege_drift_alert TO pd_guard;

SELECT plan(4);

SET LOCAL ROLE pd_guard;

SELECT is(
  (SELECT privilege_drift_notify_resolved()),
  1::bigint,
  'the non-superuser clears only the non-md5 alert'
);

SELECT ok(
  (SELECT certainty = 'not established'
     FROM privilege_drift()
    WHERE kind = 'md5 credential' AND object = 'pg_authid'),
  'the caller sees the md5 check as not established'
);

RESET ROLE;

SELECT is(
  (SELECT count(*) FROM privilege_drift_alert WHERE object = 'pd_md5_guard'),
  1::bigint,
  'the md5 role alert remains after the non-superuser clear'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_alert WHERE object = 'public.pd_gone'),
  0::bigint,
  'the non-md5 alert is cleared on a positive read'
);

SELECT * FROM finish();
ROLLBACK;
