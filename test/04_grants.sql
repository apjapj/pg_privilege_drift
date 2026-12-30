-- 04_grants.sql: the grants matrix. The readers, the Act command and the v0.2 sampler and pruner
-- are closed to PUBLIC; explicit grants make them usable by a role. The fixture rolls back.
CREATE EXTENSION IF NOT EXISTS pgtap;

BEGIN;

CREATE ROLE pd_monitor LOGIN;

SELECT plan(16);

SELECT is(
  has_function_privilege('pd_monitor', 'privilege_drift()', 'EXECUTE'),
  false,
  'the Diagnose reader is not granted to a new role by default'
);

SELECT is(
  has_function_privilege('pd_monitor', 'privilege_drift_text()', 'EXECUTE'),
  false,
  'the text reader is not granted to a new role by default'
);

SELECT is(
  has_function_privilege('pd_monitor', 'privilege_drift_command()', 'EXECUTE'),
  false,
  'the Act command is not granted to a new role by default'
);

SELECT is(
  has_function_privilege('pd_monitor', 'privilege_drift_sample(timestamptz)', 'EXECUTE'),
  false,
  'the sampler is not granted to a new role by default'
);

SELECT is(
  has_function_privilege('pd_monitor', 'privilege_drift_prune(interval)', 'EXECUTE'),
  false,
  'the pruner is not granted to a new role by default'
);

GRANT EXECUTE ON FUNCTION privilege_drift() TO pd_monitor;
GRANT EXECUTE ON FUNCTION privilege_drift_text() TO pd_monitor;
GRANT EXECUTE ON FUNCTION privilege_drift_command() TO pd_monitor;
GRANT EXECUTE ON FUNCTION privilege_drift_sample(timestamptz) TO pd_monitor;
GRANT EXECUTE ON FUNCTION privilege_drift_prune(interval) TO pd_monitor;

SELECT is(
  has_function_privilege('pd_monitor', 'privilege_drift()', 'EXECUTE'),
  true,
  'an explicit grant gives the Diagnose reader'
);

SELECT is(
  has_function_privilege('pd_monitor', 'privilege_drift_text()', 'EXECUTE'),
  true,
  'an explicit grant gives the text reader'
);

SELECT is(
  has_function_privilege('pd_monitor', 'privilege_drift_command()', 'EXECUTE'),
  true,
  'an explicit grant gives the Act command'
);

SELECT is(
  has_function_privilege('pd_monitor', 'privilege_drift_sample(timestamptz)', 'EXECUTE'),
  true,
  'an explicit grant gives the sampler'
);

SELECT is(
  has_function_privilege('pd_monitor', 'privilege_drift_prune(interval)', 'EXECUTE'),
  true,
  'an explicit grant gives the pruner'
);

SELECT is(
  has_schema_privilege('pd_monitor', 'public', 'USAGE'),
  true,
  'the monitoring role can resolve the extension functions'
);

SET LOCAL ROLE pd_monitor;

SELECT is(
  (SELECT count(*) FROM privilege_drift_text()),
  (SELECT count(*) FROM privilege_drift()),
  'the granted role can read the text findings'
);

SELECT is(
  (SELECT count(*) FROM privilege_drift_command()),
  (SELECT count(*) FROM privilege_drift() WHERE actionable),
  'the granted role can read the commands'
);

RESET ROLE;

SELECT is(
  (SELECT count(*)
     FROM pg_class c
     JOIN pg_depend d ON d.objid = c.oid
                     AND d.classid = 'pg_class'::regclass
                     AND d.refclassid = 'pg_extension'::regclass
     JOIN pg_extension e ON e.oid = d.refobjid
    WHERE e.extname = 'pg_privilege_drift'
      AND c.relname IN ('privilege_drift_snapshot', 'privilege_drift_history')),
  2::bigint,
  'the snapshot and history tables exist'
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
      AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
      AND acl.grantee = 0
      AND acl.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE')),
  0::bigint,
  'no extension table is readable or writable by PUBLIC'
);

SELECT is(
  (SELECT count(*) FROM pg_proc p
    JOIN pg_depend d ON d.objid = p.oid
                    AND d.classid = 'pg_proc'::regclass
                    AND d.refclassid = 'pg_extension'::regclass
    JOIN pg_extension e ON e.oid = d.refobjid
   WHERE e.extname = 'pg_privilege_drift'
     AND p.prosecdef),
  0::bigint,
  'no extension function is SECURITY DEFINER'
);

SELECT * FROM finish();
ROLLBACK;
