-- 13_accepted.sql: accepted findings. An accepted finding stays in every report, marked as
-- accepted, does not alert, clears a standing alert, and alerts again when the acceptance expires
-- or is removed. A caller that cannot read the acceptances sees none. The fixture rolls back.
CREATE EXTENSION IF NOT EXISTS pgtap;

DROP TABLE IF EXISTS pd4_t CASCADE;
DROP TABLE IF EXISTS pd4_u CASCADE;
DROP ROLE IF EXISTS pd4_reader;

BEGIN;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
DELETE FROM privilege_drift_alert;

CREATE TABLE pd4_t (id int);
CREATE TABLE pd4_u (id int);
GRANT SELECT ON pd4_t TO PUBLIC;
GRANT SELECT ON pd4_u TO PUBLIC;
CREATE ROLE pd4_reader;

SELECT plan(27);

SELECT throws_ok(
  $$SELECT * FROM privilege_drift_accept('public relation', 'public.pd4_t', 'PUBLIC', 'SELECT', '  ')$$,
  '22023', NULL,
  'an acceptance needs a reason'
);

SELECT throws_ok(
  $$SELECT * FROM privilege_drift_accept('public relation', 'public.pd4_nope', 'PUBLIC', 'SELECT', 'typo')$$,
  'P0002', NULL,
  'a finding that does not exist cannot be accepted'
);

SELECT throws_ok(
  $$SELECT * FROM privilege_drift_accept('public relation', 'public.pd4_t', 'PUBLIC', 'SELECT', 'r', now() - interval '1 day')$$,
  '22023', NULL,
  'an expiry in the past is refused'
);

SELECT is(
  (SELECT accepted_by::text FROM privilege_drift_accept('public relation', 'public.pd4_t', 'PUBLIC', 'SELECT',
                                                        'read-only reference table, approved by the data owner')),
  current_user::text,
  'an acceptance records who accepted it'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift() WHERE object = 'public.pd4_t'),
  1::bigint,
  'an accepted finding stays in the report'
);

SELECT ok(
  (SELECT t FROM privilege_drift_text() t WHERE t LIKE 'public relation: public.pd4_t%')
    LIKE '%Accepted by % read-only reference table, approved by the data owner',
  'the text report marks the accepted finding with its reason'
);

SELECT is(
  (SELECT accepted FROM privilege_drift_command() WHERE object = 'public.pd4_t'),
  true,
  'the command reader marks the accepted finding'
);

SELECT is(
  (SELECT accepted FROM privilege_drift_command() WHERE object = 'public.pd4_u'),
  false,
  'an unaccepted finding is not marked'
);

SELECT ok(
  privilege_drift_notify() >= 1,
  'the sender alerts on the unaccepted finding'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_alert WHERE object = 'public.pd4_t'),
  0::bigint,
  'an accepted finding does not alert'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_alert WHERE object = 'public.pd4_u'),
  1::bigint,
  'an unaccepted finding alerts'
);

-- Accept the second one too; a sample then records both as accepted and does not count them.
SELECT * FROM privilege_drift_accept('public relation', 'public.pd4_u', 'PUBLIC', 'SELECT',
                                     'temporary export', now() + interval '7 days');
CREATE TEMP TABLE s AS SELECT * FROM privilege_drift_sample(now() - interval '1 minute');

SELECT is(
  (SELECT count(*) FROM privilege_drift_history
    WHERE sampled_at = (SELECT sampled_at FROM s)
      AND object IN ('public.pd4_t', 'public.pd4_u') AND accepted),
  2::bigint,
  'the sample records both findings as accepted'
);

SELECT is(
  (SELECT clean FROM s),
  NOT EXISTS (
    SELECT 1 FROM privilege_drift_history h
     WHERE h.sampled_at = (SELECT sampled_at FROM s)
       AND h.certainty = 'certain'
       AND h.object NOT IN ('public.pd4_t', 'public.pd4_u')
       AND h.kind NOT IN ('superuser with no current session', 'login role with no current session',
                          'expired login role', 'untrusted language')),
  'accepted findings do not make a sample unclean'
);

-- The standing alert on the newly accepted finding is cleared, so it can alert again on expiry.
SELECT ok(
  privilege_drift_notify_resolved() >= 1,
  'accepting an alerting finding sends a clear'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_alert WHERE object = 'public.pd4_u'),
  0::bigint,
  'the standing alert of an accepted finding is gone'
);

-- Expiry: move the acceptance into the past. The finding alerts again and the report says so.
UPDATE privilege_drift_accepted
   SET accepted_at = now() - interval '2 days', expires_at = now() - interval '1 day'
 WHERE object = 'public.pd4_u';

SELECT ok(
  (SELECT t FROM privilege_drift_text() t WHERE t LIKE 'public relation: public.pd4_u%')
    LIKE '%Acceptance expired % temporary export',
  'the text report shows an expired acceptance'
);

SELECT is(
  (SELECT accepted FROM privilege_drift_command() WHERE object = 'public.pd4_u'),
  false,
  'an expired acceptance does not mark the command'
);

SELECT ok(
  privilege_drift_notify() >= 1,
  'the sender runs after the expiry'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_alert WHERE object = 'public.pd4_u'),
  1::bigint,
  'an expired acceptance alerts again'
);

-- Removing an acceptance does the same.
SELECT is(
  privilege_drift_unaccept('public relation', 'public.pd4_t', 'PUBLIC', 'SELECT'),
  true,
  'an acceptance can be removed'
);

SELECT ok(
  privilege_drift_notify() >= 1,
  'the sender runs after the removal'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_alert WHERE object = 'public.pd4_t'),
  1::bigint,
  'a removed acceptance alerts again'
);

SELECT is(
  privilege_drift_unaccept('public relation', 'public.pd4_t', 'PUBLIC', 'SELECT'),
  false,
  'removing a missing acceptance returns false'
);

-- A caller that cannot read the acceptances sees none: the finding shows as unaccepted.
SELECT * FROM privilege_drift_accept('public relation', 'public.pd4_t', 'PUBLIC', 'SELECT', 'again');
GRANT EXECUTE ON FUNCTION privilege_drift(), privilege_drift_text(), privilege_drift_command() TO pd4_reader;
SET LOCAL ROLE pd4_reader;
SELECT ok(
  (SELECT t FROM privilege_drift_text() t WHERE t LIKE 'public relation: public.pd4_t%') NOT LIKE '%Accepted%'
  AND (SELECT NOT accepted FROM privilege_drift_command() WHERE object = 'public.pd4_t'),
  'without SELECT on the acceptances a finding shows as unaccepted'
);
RESET ROLE;

-- Grants.
SELECT is(
  has_table_privilege('pd4_reader', 'privilege_drift_accepted', 'SELECT')
  OR has_function_privilege('pd4_reader', 'privilege_drift_accept(text,text,text,text,text,timestamptz)', 'EXECUTE')
  OR has_function_privilege('pd4_reader', 'privilege_drift_unaccept(text,text,text,text)', 'EXECUTE'),
  false,
  'the acceptances and their functions are closed to a new role'
);

SELECT is(
  (SELECT count(*) FROM pg_proc WHERE proname IN ('privilege_drift_accept', 'privilege_drift_unaccept') AND prosecdef),
  0::bigint,
  'the acceptance functions are not SECURITY DEFINER'
);

SELECT throws_ok(
  $$INSERT INTO privilege_drift_accepted (kind, object, privilege, reason) VALUES ('k', 'o', 'p', '')$$,
  '23514', NULL,
  'the table refuses an empty reason'
);

SELECT * FROM finish();
ROLLBACK;
