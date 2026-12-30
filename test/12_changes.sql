-- 12_changes.sql: privilege_drift_changes() compares two samples from the history: what appeared,
-- what went away and what changed certainty, with the sample it was first or last seen in. It
-- refuses when a sample is missing. The fixture rolls back.
CREATE EXTENSION IF NOT EXISTS pgtap;

DROP TABLE IF EXISTS pd3_kept CASCADE;
DROP TABLE IF EXISTS pd3_fixed CASCADE;
DROP TABLE IF EXISTS pd3_new CASCADE;
DROP TABLE IF EXISTS pd3_late CASCADE;
DROP ROLE IF EXISTS pd3_monitor;

BEGIN;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE ROLE pd3_monitor;

SELECT plan(17);

SELECT throws_ok(
  $$SELECT * FROM privilege_drift_changes(now() - interval '10 days')$$,
  'P0002', NULL,
  'with no sample at or before the start it refuses instead of reporting no change'
);

CREATE TABLE pd3_kept (id int);
CREATE TABLE pd3_fixed (id int);
GRANT SELECT ON pd3_kept TO PUBLIC;
GRANT SELECT ON pd3_fixed TO PUBLIC;
SELECT * FROM privilege_drift_sample(now() - interval '4 days');

SELECT throws_ok(
  $$SELECT * FROM privilege_drift_changes(now() - interval '3 days')$$,
  'P0002', NULL,
  'with no sample after the baseline it refuses'
);

REVOKE SELECT ON pd3_fixed FROM PUBLIC;
CREATE TABLE pd3_new (id int);
GRANT INSERT ON pd3_new TO PUBLIC;
SELECT * FROM privilege_drift_sample(now() - interval '2 days');
SELECT * FROM privilege_drift_sample(now() - interval '1 day');

CREATE TABLE pd3_late (id int);
GRANT SELECT ON pd3_late TO PUBLIC;
SELECT * FROM privilege_drift_sample(now() - interval '1 hour');

CREATE TEMP TABLE c AS
SELECT * FROM privilege_drift_changes(now() - interval '3 days', now() - interval '12 hours');

SELECT is(
  (SELECT count(*) FROM c WHERE change = 'appeared' AND object = 'public.pd3_new'
      AND privilege = 'INSERT' AND grantee = 'PUBLIC'),
  1::bigint,
  'a new PUBLIC grant appears'
);

SELECT is(
  (SELECT seen_at FROM c WHERE change = 'appeared' AND object = 'public.pd3_new'),
  now() - interval '2 days',
  'an appeared finding names the first sample it was seen in'
);

SELECT is(
  (SELECT count(*) FROM c WHERE change = 'gone' AND object = 'public.pd3_fixed'),
  1::bigint,
  'a revoked PUBLIC grant is gone'
);

SELECT is(
  (SELECT seen_at FROM c WHERE change = 'gone' AND object = 'public.pd3_fixed'),
  now() - interval '4 days',
  'a gone finding names the last sample it was seen in'
);

SELECT is(
  (SELECT count(*) FROM c WHERE object = 'public.pd3_kept'),
  0::bigint,
  'an unchanged finding is not a change'
);

SELECT is(
  (SELECT count(*) FROM c WHERE object = 'public.pd3_late'),
  0::bigint,
  'a finding after the end time is not in the window'
);

SELECT is(
  (SELECT DISTINCT from_sample FROM c),
  now() - interval '4 days',
  'the baseline is the last sample at or before the start'
);

SELECT is(
  (SELECT DISTINCT to_sample FROM c),
  now() - interval '1 day',
  'the end is the last sample at or before the end time'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_changes(now() - interval '3 days')
    WHERE change = 'appeared' AND object = 'public.pd3_late'),
  1::bigint,
  'without an end time the latest sample is the end'
);

SELECT throws_ok(
  $$SELECT * FROM privilege_drift_changes(now(), now() - interval '1 day')$$,
  '22023', NULL,
  'an end time before the start is refused'
);

SELECT throws_ok(
  $$SELECT * FROM privilege_drift_changes(NULL)$$,
  '22023', NULL,
  'a NULL start is refused'
);

-- A certainty change keeps the identity. The md5 role check is the real case (a superuser sample
-- sees what a non-superuser sample cannot); two hand-written samples stand in for it here.
INSERT INTO privilege_drift_snapshot (sampled_at, findings, clean, unestablished, complete)
VALUES (now() - interval '30 days', 1, true, 1, false),
       (now() - interval '29 days', 1, false, 0, true);
INSERT INTO privilege_drift_history (sampled_at, rank, kind, object, grantee, privilege, certainty)
VALUES (now() - interval '30 days', 4, 'public relation', 'public.pd3_x', 'PUBLIC', 'SELECT', 'not established'),
       (now() - interval '29 days', 4, 'public relation', 'public.pd3_x', 'PUBLIC', 'SELECT', 'certain');

SELECT is(
  (SELECT certainty_before || ' -> ' || certainty_after
     FROM privilege_drift_changes(now() - interval '30 days', now() - interval '29 days')
    WHERE change = 'certainty changed' AND object = 'public.pd3_x'),
  'not established -> certain',
  'a change of certainty is reported with both values'
);

SELECT is(
  has_function_privilege('pd3_monitor', 'privilege_drift_changes(timestamptz,timestamptz)', 'EXECUTE'),
  false,
  'the changes reader is not granted to a new role by default'
);

GRANT EXECUTE ON FUNCTION privilege_drift_changes(timestamptz, timestamptz) TO pd3_monitor;
GRANT SELECT ON privilege_drift_snapshot, privilege_drift_history TO pd3_monitor;
SET LOCAL ROLE pd3_monitor;
SELECT lives_ok(
  $$SELECT * FROM privilege_drift_changes(now() - interval '3 days')$$,
  'the monitoring role reads changes with EXECUTE and SELECT on the history'
);
RESET ROLE;

SELECT is(
  (SELECT count(*) FROM pg_proc WHERE proname = 'privilege_drift_changes' AND prosecdef),
  0::bigint,
  'the changes reader is not SECURITY DEFINER'
);

SELECT * FROM finish();
ROLLBACK;
