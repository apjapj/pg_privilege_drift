-- 05_review.sql: the v0.2 data plane. The sampler writes the snapshot header and one history row
-- per finding, the clean marker ignores review-only rows, prune removes old samples and a negative
-- interval is refused. The fixture rolls back.
CREATE EXTENSION IF NOT EXISTS pgtap;

DROP TABLE IF EXISTS pd_hist_t CASCADE;
DROP ROLE IF EXISTS pd_sampler;

BEGIN;

-- Make the public schema baseline quiet on PostgreSQL 14 as well as 15+.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE TABLE pd_hist_t (id integer);
GRANT SELECT ON TABLE pd_hist_t TO PUBLIC;

CREATE TEMP TABLE pre_count AS SELECT count(*) AS n FROM privilege_drift();

SELECT plan(21);

CREATE TEMP TABLE s_old AS
SELECT * FROM privilege_drift_sample(now() - interval '2 days');

SELECT is(
  (SELECT findings::bigint FROM s_old),
  (SELECT n FROM pre_count),
  'the old sample records every finding'
);

SELECT is(
  (SELECT clean FROM s_old),
  false,
  'a PUBLIC grant makes the sample unclean'
);

SELECT is(
  (SELECT findings::bigint FROM privilege_drift_snapshot
    WHERE sampled_at = (SELECT sampled_at FROM s_old)),
  (SELECT findings::bigint FROM s_old),
  'the snapshot header matches the returned count'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_history
    WHERE sampled_at = (SELECT sampled_at FROM s_old)),
  (SELECT findings::bigint FROM s_old),
  'the history has one row per finding'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift_history
           WHERE sampled_at = (SELECT sampled_at FROM s_old)
             AND kind = 'public relation'
             AND object = 'public.pd_hist_t'
             AND privilege = 'SELECT'),
  'the history names the PUBLIC table grant'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_history
    WHERE concat_ws(' ', kind, object, grantee, privilege, certainty) ~ 'md5[0-9a-f]{32}'),
  0::bigint,
  'the history stores no credential hash'
);

SELECT throws_ok(
  format('SELECT * FROM privilege_drift_sample(%L)',
         (SELECT sampled_at FROM s_old)),
  '23505',
  NULL,
  'a duplicate sample time is refused'
);

REVOKE SELECT ON TABLE pd_hist_t FROM PUBLIC;

CREATE TEMP TABLE s_clean AS
SELECT * FROM privilege_drift_sample(now() - interval '1 day');

SELECT is(
  (SELECT clean FROM s_clean),
  true,
  'the clean sample has no certain alertable exposure'
);

CREATE TEMP TABLE pruned AS
SELECT * FROM privilege_drift_prune('1 day');

SELECT is(
  (SELECT snapshots FROM pruned),
  1::bigint,
  'prune removes one old snapshot'
);

SELECT is(
  (SELECT history_rows FROM pruned),
  (SELECT findings::bigint FROM s_old),
  'prune removes the old history rows'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_snapshot
    WHERE sampled_at = (SELECT sampled_at FROM s_old)),
  0::bigint,
  'the old snapshot is gone'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_snapshot
    WHERE sampled_at = (SELECT sampled_at FROM s_clean)),
  1::bigint,
  'the current snapshot remains'
);

SELECT throws_ok(
  $$SELECT * FROM privilege_drift_prune('-1 day')$$,
  '22023',
  NULL,
  'a negative retention interval is refused'
);

SELECT throws_ok(
  $$SELECT * FROM privilege_drift_prune(NULL)$$,
  '22023',
  NULL,
  'a NULL retention interval is refused'
);

CREATE ROLE pd_sampler LOGIN;
GRANT EXECUTE ON FUNCTION privilege_drift() TO pd_sampler;
GRANT EXECUTE ON FUNCTION privilege_drift_sample(timestamptz) TO pd_sampler;
GRANT SELECT, INSERT, UPDATE ON TABLE privilege_drift_snapshot TO pd_sampler;
GRANT SELECT, INSERT ON TABLE privilege_drift_history TO pd_sampler;
GRANT USAGE ON SEQUENCE privilege_drift_history_id_seq TO pd_sampler;

SET LOCAL ROLE pd_sampler;

CREATE TEMP TABLE s_non AS
SELECT * FROM privilege_drift_sample(now());

RESET ROLE;

SELECT is(
  (SELECT clean FROM s_non),
  true,
  'the non-superuser clean marker ignores the not-established md5 row'
);

SELECT ok(
  (SELECT findings FROM s_non) > 0,
  'the non-superuser sample still records the not-established rows'
);

SELECT is(
  (SELECT complete FROM s_non),
  false,
  'a sample with an unseen md5 row is not complete'
);

SELECT ok(
  (SELECT unestablished >= 1 FROM s_non),
  'the not-established count is recorded'
);

SELECT is(
  (SELECT complete FROM s_clean),
  true,
  'a fully visible clean sample is complete'
);

SELECT ok(
  EXISTS (SELECT 1 FROM privilege_drift_history
           WHERE sampled_at = (SELECT sampled_at FROM s_non)
             AND kind = 'md5 credential'
             AND certainty = 'not established'),
  'the non-superuser history names the md5 check as not established'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_history
    WHERE concat_ws(' ', kind, object, grantee, privilege, certainty) ~ 'md5[0-9a-f]{32}'),
  0::bigint,
  'the non-superuser history stores no credential hash'
);

SELECT * FROM finish();
ROLLBACK;
