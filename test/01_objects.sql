-- 01_objects.sql: the stage contract for the installed extension. The Diagnose readers, the Act
-- command and the v0.2 data and alert planes are present. The test runs in a transaction and rolls
-- back.
CREATE EXTENSION IF NOT EXISTS pgtap;

BEGIN;

SELECT plan(7);

SELECT is(
    (SELECT extversion FROM pg_extension WHERE extname = 'pg_privilege_drift'),
    '0.1.0',
    'the extension reports version 0.1.0'
);

SELECT ok(
    EXISTS (
        SELECT 1
          FROM pg_proc p
          JOIN pg_depend d ON d.objid = p.oid
                          AND d.classid = 'pg_proc'::regclass
                          AND d.refclassid = 'pg_extension'::regclass
          JOIN pg_extension e ON e.oid = d.refobjid
         WHERE e.extname = 'pg_privilege_drift'
           AND p.proname = 'privilege_drift'
    ),
    'the Diagnose reader is installed'
);

SELECT ok(
    EXISTS (
        SELECT 1
          FROM pg_proc p
          JOIN pg_depend d ON d.objid = p.oid
                          AND d.classid = 'pg_proc'::regclass
                          AND d.refclassid = 'pg_extension'::regclass
          JOIN pg_extension e ON e.oid = d.refobjid
         WHERE e.extname = 'pg_privilege_drift'
           AND p.proname = 'privilege_drift_text'
    ),
    'the text reader is installed'
);

SELECT ok(
    EXISTS (
        SELECT 1
          FROM pg_proc p
          JOIN pg_depend d ON d.objid = p.oid
                          AND d.classid = 'pg_proc'::regclass
                          AND d.refclassid = 'pg_extension'::regclass
          JOIN pg_extension e ON e.oid = d.refobjid
         WHERE e.extname = 'pg_privilege_drift'
           AND p.proname = 'privilege_drift_command'
    ),
    'the Act command is installed'
);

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

SELECT ok(
    EXISTS (
        SELECT 1
          FROM pg_class c
          JOIN pg_depend d ON d.objid = c.oid
                          AND d.classid = 'pg_class'::regclass
                          AND d.refclassid = 'pg_extension'::regclass
          JOIN pg_extension e ON e.oid = d.refobjid
         WHERE e.extname = 'pg_privilege_drift'
           AND c.relname = 'privilege_drift_alert'
    ),
    'the alert table is installed'
);

SELECT ok(
    EXISTS (
        SELECT 1
          FROM pg_proc p
          JOIN pg_depend d ON d.objid = p.oid
                          AND d.classid = 'pg_proc'::regclass
                          AND d.refclassid = 'pg_extension'::regclass
          JOIN pg_extension e ON e.oid = d.refobjid
         WHERE e.extname = 'pg_privilege_drift'
           AND p.proname = 'privilege_drift_notify'
    ),
    'the alert sender is installed'
);

SELECT * FROM finish();
ROLLBACK;
