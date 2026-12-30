-- 07_alert_grants.sql: the alert-plane grants. The senders and the helper are closed to PUBLIC; an
-- explicit grant lets an alerter call them and touch the state table. The fixture rolls back.
CREATE EXTENSION IF NOT EXISTS pgtap;

BEGIN;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE ROLE pd_alerter LOGIN;

SELECT plan(14);

SELECT is(
  has_function_privilege('pd_alerter', 'privilege_drift_notify()', 'EXECUTE'),
  false,
  'the onset sender is not granted by default'
);

SELECT is(
  has_function_privilege('pd_alerter', 'privilege_drift_notify_resolved()', 'EXECUTE'),
  false,
  'the clear sender is not granted by default'
);

SELECT is(
  has_function_privilege('pd_alerter', 'privilege_drift_subject(text,text,text,text)', 'EXECUTE'),
  false,
  'the subject helper is not granted by default'
);

SELECT is(
  has_table_privilege('pd_alerter', 'privilege_drift_alert', 'SELECT'),
  false,
  'the alert table is not readable by default'
);

GRANT EXECUTE ON FUNCTION privilege_drift() TO pd_alerter;
GRANT EXECUTE ON FUNCTION privilege_drift_subject(text,text,text,text) TO pd_alerter;
GRANT EXECUTE ON FUNCTION privilege_drift_notify() TO pd_alerter;
GRANT EXECUTE ON FUNCTION privilege_drift_notify_resolved() TO pd_alerter;
GRANT SELECT, INSERT, DELETE ON TABLE privilege_drift_alert TO pd_alerter;

SELECT is(
  has_function_privilege('pd_alerter', 'privilege_drift_notify()', 'EXECUTE'),
  true,
  'an explicit grant gives the onset sender'
);

SELECT is(
  has_function_privilege('pd_alerter', 'privilege_drift_notify_resolved()', 'EXECUTE'),
  true,
  'an explicit grant gives the clear sender'
);

SELECT is(
  has_function_privilege('pd_alerter', 'privilege_drift_subject(text,text,text,text)', 'EXECUTE'),
  true,
  'an explicit grant gives the subject helper'
);

SELECT is(
  has_table_privilege('pd_alerter', 'privilege_drift_alert', 'SELECT'),
  true,
  'the alerter can read the alert state'
);

SELECT is(
  has_table_privilege('pd_alerter', 'privilege_drift_alert', 'INSERT'),
  true,
  'the alerter can insert the alert state'
);

SELECT is(
  has_table_privilege('pd_alerter', 'privilege_drift_alert', 'DELETE'),
  true,
  'the alerter can remove a cleared alert'
);

SELECT is(
  (SELECT count(*)
     FROM pg_proc p
     JOIN pg_depend d ON d.objid = p.oid
                     AND d.classid = 'pg_proc'::regclass
                     AND d.refclassid = 'pg_extension'::regclass
     JOIN pg_extension e ON e.oid = d.refobjid
     CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS acl
    WHERE e.extname = 'pg_privilege_drift'
      AND p.proname IN ('privilege_drift_notify',
                        'privilege_drift_notify_resolved',
                        'privilege_drift_subject')
      AND acl.grantee = 0
      AND acl.privilege_type = 'EXECUTE'),
  0::bigint,
  'no alert-plane function is executable by PUBLIC'
);

SELECT is(
  (SELECT count(*)
     FROM pg_class c
     JOIN pg_depend d ON d.objid = c.oid
                     AND d.classid = 'pg_class'::regclass
                     AND d.refclassid = 'pg_extension'::regclass
     JOIN pg_extension e ON e.oid = d.refobjid
     CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) AS acl
    WHERE e.extname = 'pg_privilege_drift'
      AND c.relname = 'privilege_drift_alert'
      AND acl.grantee = 0),
  0::bigint,
  'the alert table grants nothing to PUBLIC'
);

SET LOCAL ROLE pd_alerter;

SELECT is(
  (SELECT privilege_drift_notify()),
  0::bigint,
  'the granted alerter can call the onset sender'
);

SELECT is(
  (SELECT privilege_drift_notify_resolved()),
  0::bigint,
  'the granted alerter can call the clear sender'
);

RESET ROLE;

SELECT * FROM finish();
ROLLBACK;
