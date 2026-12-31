-- pg_privilege_drift 0.2.0: who can do more than they should?
--
-- Diagnose: privilege_drift() and privilege_drift_text() list the exposures, worst first.
-- Act: privilege_drift_command() prints one reviewed statement per actionable finding; nothing runs it.
-- Review: privilege_drift_sample(), privilege_drift_changes() and privilege_drift_prune() keep and
-- compare the finding identity over time. Alert: privilege_drift_notify() and
-- privilege_drift_notify_resolved() send on the privilege_drift channel.
-- Every function is SECURITY INVOKER and pins search_path = pg_catalog, pg_temp.

DO $floor$
BEGIN
  IF current_setting('server_version_num')::int < 140000 THEN
    RAISE EXCEPTION 'pg_privilege_drift needs PostgreSQL 14 or later; this is %',
      current_setting('server_version');
  END IF;
END
$floor$;

-- One row per exposure, worst first. The function is read-only: it reads catalogs and session state
-- and returns text; it never changes a role, grant, default ACL or credential.
CREATE FUNCTION @extschema@.privilege_drift()
RETURNS TABLE (
  rank       integer,
  kind       text,
  object     text,
  grantee    text,
  privilege  text,
  evidence   text,
  certainty  text,
  act        text,
  actionable boolean,
  cost       text,
  risk       text,
  unknowns   text
)
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  v_is_super    boolean;
BEGIN
  SELECT r.rolsuper INTO v_is_super
    FROM pg_catalog.pg_roles r
   WHERE r.rolname = current_user;
  v_is_super := coalesce(v_is_super, false);

  -- 1. Superuser through membership, direct or through a chain.
  RETURN QUERY
  WITH RECURSIVE membership AS (
    SELECT m.member AS member_oid,
           m.roleid AS super_oid,
           ARRAY[m.member, m.roleid] AS path,
           1 AS depth
      FROM pg_catalog.pg_auth_members m
      JOIN pg_catalog.pg_roles s ON s.oid = m.roleid AND s.rolsuper
     WHERE coalesce((pg_catalog.to_jsonb(m)->>'set_option')::boolean, true)
    UNION ALL
    SELECT m.member,
           ms.super_oid,
           ARRAY[m.member] || ms.path,
           ms.depth + 1
      FROM pg_catalog.pg_auth_members m
      JOIN membership ms ON m.roleid = ms.member_oid
     WHERE NOT (m.member = ANY (ms.path))
       AND ms.depth < 16
       AND coalesce((pg_catalog.to_jsonb(m)->>'set_option')::boolean, true)
  )
  SELECT 1,
         'superuser through membership'::text,
         member.rolname::text,
         super.rolname::text,
         'superuser'::text,
         format('%I can SET ROLE to superuser %I via %s',
                member.rolname, super.rolname,
                (SELECT string_agg(r.rolname, ' -> ' ORDER BY u.ord)
                   FROM unnest(ms.path) WITH ORDINALITY AS u(oid, ord)
                   JOIN pg_catalog.pg_roles r ON r.oid = u.oid)),
         'certain'::text,
         format('REVOKE %I FROM %I;', first_hop.rolname, member.rolname),
         true,
         'removes the first membership on the path; automation that SET ROLE through it loses the path'::text,
         'the membership may be intended for a controlled break-glass process'::text,
         'the application dependency is not established'::text
    FROM (SELECT DISTINCT ON (member_oid, super_oid) *
            FROM membership
           ORDER BY member_oid, super_oid, depth) ms
    JOIN pg_catalog.pg_roles member ON member.oid = ms.member_oid
    JOIN pg_catalog.pg_roles super ON super.oid = ms.super_oid
    JOIN pg_catalog.pg_roles first_hop ON first_hop.oid = ms.path[2]
   WHERE NOT member.rolsuper
     AND member.rolname NOT LIKE 'pg\_%'
     AND super.rolname NOT LIKE 'pg\_%'
   ORDER BY 3, 4;

  -- 2. Privileged role attributes beyond an ordinary login.
  RETURN QUERY
  SELECT 2,
         'privileged role attribute'::text,
         r.rolname::text,
         NULL::text,
         x.flag::text,
         format('role %I has %s', r.rolname, x.flag),
         'certain'::text,
         format('ALTER ROLE %I NO%s;', r.rolname, x.flag),
         true,
         format('removes %s from the role; automation that needs it fails', x.flag)::text,
         'the attribute may be intended for a controlled operator'::text,
         'the application dependency is not established'::text
    FROM pg_catalog.pg_roles r
    CROSS JOIN LATERAL (VALUES
      ('CREATEROLE', r.rolcreaterole),
      ('CREATEDB',   r.rolcreatedb),
      ('BYPASSRLS',  r.rolbypassrls),
      ('REPLICATION', r.rolreplication)
    ) AS x(flag, present)
   WHERE x.present
     AND NOT r.rolsuper
     AND r.rolname NOT LIKE 'pg\_%'
   ORDER BY 3, 5;

  -- 3. Membership in a predefined role that reaches outside the catalog's grants: run server
  -- programs, read or write server files, read or write every table, signal other sessions, or
  -- (PostgreSQL 16 and later) create subscriptions that connect out.
  -- Direct or through a chain; a PostgreSQL 16+ grant with neither INHERIT nor SET gives no power.
  RETURN QUERY
  WITH RECURSIVE predefined(name, power) AS (
    VALUES ('pg_execute_server_program', 'runs programs on the database server as its operating-system user'),
           ('pg_write_server_files',     'writes files on the database server'),
           ('pg_read_server_files',      'reads any file the database server can read'),
           ('pg_write_all_data',         'writes every table, view and sequence, bypassing grants'),
           ('pg_read_all_data',          'reads every table, view and sequence, bypassing grants'),
           ('pg_signal_backend',         'cancels or terminates other non-superuser sessions'),
           ('pg_create_subscription',    'creates subscriptions that connect to other servers and write the rows they send, given CREATE on the database')
  ),
  membership AS (
    SELECT m.member AS member_oid,
           m.roleid AS predefined_oid,
           ARRAY[m.member, m.roleid] AS path,
           1 AS depth
      FROM pg_catalog.pg_auth_members m
      JOIN pg_catalog.pg_roles p ON p.oid = m.roleid
      JOIN predefined d ON d.name = p.rolname
     WHERE coalesce((pg_catalog.to_jsonb(m)->>'inherit_option')::boolean, true)
        OR coalesce((pg_catalog.to_jsonb(m)->>'set_option')::boolean, true)
    UNION ALL
    SELECT m.member,
           ms.predefined_oid,
           ARRAY[m.member] || ms.path,
           ms.depth + 1
      FROM pg_catalog.pg_auth_members m
      JOIN membership ms ON m.roleid = ms.member_oid
     WHERE NOT (m.member = ANY (ms.path))
       AND ms.depth < 16
       AND (coalesce((pg_catalog.to_jsonb(m)->>'inherit_option')::boolean, true)
            OR coalesce((pg_catalog.to_jsonb(m)->>'set_option')::boolean, true))
  )
  SELECT 3,
         'powerful predefined role'::text,
         member.rolname::text,
         NULL::text,
         p.rolname::text,
         format('%I is a member of %I, which %s; path %s',
                member.rolname, p.rolname, d.power,
                (SELECT string_agg(r.rolname, ' -> ' ORDER BY u.ord)
                   FROM unnest(ms.path) WITH ORDINALITY AS u(oid, ord)
                   JOIN pg_catalog.pg_roles r ON r.oid = u.oid)),
         'certain'::text,
         format('REVOKE %I FROM %I;', first_hop.rolname, member.rolname),
         true,
         format('removes the first membership on the path; the role loses what %I gives through it',
                p.rolname)::text,
         'the membership may be intended for a controlled operator or a backup job'::text,
         'the application dependency is not established'::text
    FROM (SELECT DISTINCT ON (member_oid, predefined_oid) *
            FROM membership
           ORDER BY member_oid, predefined_oid, depth) ms
    JOIN pg_catalog.pg_roles member ON member.oid = ms.member_oid
    JOIN pg_catalog.pg_roles p ON p.oid = ms.predefined_oid
    JOIN predefined d ON d.name = p.rolname
    JOIN pg_catalog.pg_roles first_hop ON first_hop.oid = ms.path[2]
   WHERE NOT member.rolsuper
     AND member.rolname NOT LIKE 'pg\_%'
   ORDER BY 3, 5;

  -- 4. PUBLIC on a user relation or sequence.
  RETURN QUERY
  SELECT 4,
         'public relation'::text,
         format('%I.%I', n.nspname, c.relname),
         'PUBLIC'::text,
         acl.privilege_type::text,
         format('PUBLIC has %s on %I.%I', acl.privilege_type, n.nspname, c.relname),
         'certain'::text,
         format('REVOKE %s ON %s %I.%I FROM PUBLIC;',
                acl.privilege_type,
                CASE WHEN c.relkind = 'S' THEN 'SEQUENCE' ELSE 'TABLE' END,
                n.nspname, c.relname),
         true,
         'roles that relied on the PUBLIC grant lose access; test the application first'::text,
         'the grant may be deliberate; the catalog does not show the policy'::text,
         'the application dependency is not established'::text
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      coalesce(c.relacl,
               pg_catalog.acldefault(
                 CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END,
                 c.relowner))) acl
   WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
     AND n.nspname NOT LIKE 'pg\_%'
     AND n.nspname <> 'information_schema'
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_depend dep
        WHERE dep.classid = 'pg_class'::regclass
          AND dep.objid = c.oid
          AND dep.deptype = 'e'
     )
     AND acl.grantee = 0
   ORDER BY 3, 5;

  -- 5. PUBLIC on a user schema. USAGE on the public schema is the baseline; CREATE is not.
  RETURN QUERY
  SELECT 5,
         'public schema'::text,
         n.nspname::text,
         'PUBLIC'::text,
         acl.privilege_type::text,
         format('PUBLIC has %s on schema %I', acl.privilege_type, n.nspname),
         'certain'::text,
         format('REVOKE %s ON SCHEMA %I FROM PUBLIC;', acl.privilege_type, n.nspname),
         true,
         'object creation or name resolution by ordinary roles can break'::text,
         'the grant may be deliberate for a shared schema'::text,
         'the application dependency is not established'::text
    FROM pg_catalog.pg_namespace n
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      coalesce(n.nspacl, pg_catalog.acldefault('n'::"char", n.nspowner))) acl
   WHERE n.nspname NOT LIKE 'pg\_%'
     AND n.nspname <> 'information_schema'
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_depend dep
        WHERE dep.classid = 'pg_namespace'::regclass
          AND dep.objid = n.oid
          AND dep.deptype = 'e'
     )
     AND acl.grantee = 0
     AND (acl.privilege_type = 'CREATE'
          OR (acl.privilege_type = 'USAGE' AND n.nspname <> 'public'))
   ORDER BY 3, 5;

  -- 6. PUBLIC on a database beyond the default CONNECT and TEMPORARY.
  RETURN QUERY
  SELECT 6,
         'public database'::text,
         d.datname::text,
         'PUBLIC'::text,
         acl.privilege_type::text,
         format('PUBLIC has %s on database %I', acl.privilege_type, d.datname),
         'certain'::text,
         format('REVOKE %s ON DATABASE %I FROM PUBLIC;', acl.privilege_type, d.datname),
         true,
         'connections or object creation by ordinary roles can break'::text,
         'the grant may be deliberate for a shared database'::text,
         'the application dependency is not established'::text
    FROM pg_catalog.pg_database d
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      coalesce(d.datacl, pg_catalog.acldefault('d'::"char", d.datdba))) acl
   WHERE acl.grantee = 0
     AND acl.privilege_type NOT IN ('CONNECT', 'TEMPORARY')
   ORDER BY 3, 5;

  -- 7. PUBLIC EXECUTE on a SECURITY DEFINER function. A missing proacl means the default PUBLIC
  -- EXECUTE, not the absence of a grant.
  RETURN QUERY
  SELECT 7,
         'public security definer'::text,
         format('%I.%I(%s)', n.nspname, p.proname,
                pg_catalog.pg_get_function_identity_arguments(p.oid)),
         'PUBLIC'::text,
         'EXECUTE'::text,
         format('PUBLIC has EXECUTE on SECURITY DEFINER function %I.%I(%s)',
                n.nspname, p.proname,
                pg_catalog.pg_get_function_identity_arguments(p.oid)),
         'certain'::text,
         format('REVOKE EXECUTE ON %s %I.%I(%s) FROM PUBLIC;',
                CASE WHEN p.prokind = 'p' THEN 'PROCEDURE' ELSE 'FUNCTION' END,
                n.nspname, p.proname,
                pg_catalog.pg_get_function_identity_arguments(p.oid)),
         true,
         'callers outside the intended role lose the function'::text,
         'the function may be intended for PUBLIC; the catalog does not show the policy'::text,
         'the set of intended callers is not established'::text
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      coalesce(p.proacl, pg_catalog.acldefault('f'::"char", p.proowner))) acl
   WHERE p.prosecdef
     AND n.nspname NOT LIKE 'pg\_%'
     AND n.nspname <> 'information_schema'
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_depend dep
        WHERE dep.classid = 'pg_proc'::regclass
          AND dep.objid = p.oid
          AND dep.deptype = 'e'
     )
     AND acl.grantee = 0
     AND acl.privilege_type = 'EXECUTE'
   ORDER BY 3;

  -- 8. A SECURITY DEFINER function owned by a superuser that a named role other than its owner
  -- can execute. The PUBLIC form is finding 7; this is the same escalation path granted to a role.
  RETURN QUERY
  SELECT 8,
         'superuser security definer'::text,
         format('%I.%I(%s)', n.nspname, p.proname,
                pg_catalog.pg_get_function_identity_arguments(p.oid)),
         g.rolname::text,
         'EXECUTE'::text,
         format('%I can execute SECURITY DEFINER function %I.%I(%s), which runs as superuser %I',
                g.rolname, n.nspname, p.proname,
                pg_catalog.pg_get_function_identity_arguments(p.oid), o.rolname),
         'certain'::text,
         format('REVOKE EXECUTE ON %s %I.%I(%s) FROM %I;',
                CASE WHEN p.prokind = 'p' THEN 'PROCEDURE' ELSE 'FUNCTION' END,
                n.nspname, p.proname,
                pg_catalog.pg_get_function_identity_arguments(p.oid), g.rolname),
         true,
         'the role loses the function; a narrower function owned by a non-superuser may replace it'::text,
         'the grant may be the intended way to give the role one superuser action'::text,
         'whether the body can be abused (dynamic SQL, unqualified names) is not established'::text
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    JOIN pg_catalog.pg_roles o ON o.oid = p.proowner AND o.rolsuper
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      coalesce(p.proacl, pg_catalog.acldefault('f'::"char", p.proowner))) acl
    JOIN pg_catalog.pg_roles g ON g.oid = acl.grantee
   WHERE p.prosecdef
     AND n.nspname NOT LIKE 'pg\_%'
     AND n.nspname <> 'information_schema'
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_depend dep
        WHERE dep.classid = 'pg_proc'::regclass
          AND dep.objid = p.oid
          AND dep.deptype = 'e'
     )
     AND acl.privilege_type = 'EXECUTE'
     AND acl.grantee <> p.proowner
     AND NOT g.rolsuper
     AND g.rolname NOT LIKE 'pg\_%'
   ORDER BY 3, 4;

  -- 9 and 10. A function written in an untrusted language (plperlu, plpython3u, ...) that PUBLIC or
  -- a role other than its owner can execute. Only a superuser can create one, but whoever may run it
  -- runs its body as the operating-system user of the server: files, programs and network. A
  -- SECURITY DEFINER one also runs as its owner inside the database, so it is its own kind, ranked
  -- first. A missing proacl is the default PUBLIC EXECUTE. Functions that belong to an extension
  -- are included: an extension owning the function does not narrow who can run it.
  RETURN QUERY
  SELECT CASE WHEN p.prosecdef THEN 9 ELSE 10 END,
         CASE WHEN p.prosecdef THEN 'untrusted security definer'
              ELSE 'untrusted language function' END::text,
         format('%I.%I(%s)', n.nspname, p.proname,
                pg_catalog.pg_get_function_identity_arguments(p.oid)),
         CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE g.rolname::text END,
         'EXECUTE'::text,
         format('%s can execute %s%s %I.%I(%s), written in untrusted language %I; its body runs as the operating-system user of the server%s',
                CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(g.rolname) END,
                CASE WHEN p.prosecdef THEN 'SECURITY DEFINER ' ELSE '' END,
                CASE WHEN p.prokind = 'p' THEN 'procedure' ELSE 'function' END,
                n.nspname, p.proname,
                pg_catalog.pg_get_function_identity_arguments(p.oid),
                l.lanname,
                CASE WHEN p.prosecdef THEN format(' and, in the database, as %I', o.rolname)
                     ELSE '' END),
         'certain'::text,
         format('REVOKE EXECUTE ON %s %I.%I(%s) FROM %s;',
                CASE WHEN p.prokind = 'p' THEN 'PROCEDURE' ELSE 'FUNCTION' END,
                n.nspname, p.proname,
                pg_catalog.pg_get_function_identity_arguments(p.oid),
                CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(g.rolname) END),
         true,
         'callers outside the intended role lose the function; grant it to the one role that needs it'::text,
         'the function may be intended for these callers; the catalog does not show the policy'::text,
         'whether its arguments can steer a file, program or network call in the body is not established'::text
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    JOIN pg_catalog.pg_language l ON l.oid = p.prolang
    JOIN pg_catalog.pg_roles o ON o.oid = p.proowner
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      coalesce(p.proacl, pg_catalog.acldefault('f'::"char", p.proowner))) acl
    LEFT JOIN pg_catalog.pg_roles g ON g.oid = acl.grantee
   WHERE NOT l.lanpltrusted
     AND l.lanname NOT IN ('internal', 'c')
     AND n.nspname NOT LIKE 'pg\_%'
     AND n.nspname <> 'information_schema'
     AND acl.privilege_type = 'EXECUTE'
     AND acl.grantee <> p.proowner
     AND (acl.grantee = 0
          OR (g.oid IS NOT NULL AND NOT g.rolsuper AND g.rolname NOT LIKE 'pg\_%'))
   ORDER BY 1, 3, 4;

  -- 11. SECURITY DEFINER without a pinned search_path. The absence is certain; whether an
  -- unqualified name is actually hijackable needs the body, which this tool does not parse.
  RETURN QUERY
  SELECT 11,
         'unpinned search_path'::text,
         format('%I.%I(%s)', n.nspname, p.proname,
                pg_catalog.pg_get_function_identity_arguments(p.oid)),
         NULL::text,
         'search_path'::text,
         format('SECURITY DEFINER function %I.%I(%s) has no pinned search_path',
                n.nspname, p.proname,
                pg_catalog.pg_get_function_identity_arguments(p.oid)),
         'certain'::text,
         format('ALTER %s %I.%I(%s) SET search_path = pg_catalog, pg_temp;',
                CASE WHEN p.prokind = 'p' THEN 'PROCEDURE' ELSE 'FUNCTION' END,
                n.nspname, p.proname,
                pg_catalog.pg_get_function_identity_arguments(p.oid)),
         true,
         'unqualified references may break; test the function after the change'::text,
         'a pinned path can still be unsafe if PUBLIC can write to it'::text,
         'whether an unqualified name is attacker-controlled is not established'::text
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
   WHERE p.prosecdef
     AND n.nspname NOT LIKE 'pg\_%'
     AND n.nspname <> 'information_schema'
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_depend dep
        WHERE dep.classid = 'pg_proc'::regclass
          AND dep.objid = p.oid
          AND dep.deptype = 'e'
     )
     AND NOT EXISTS (
       SELECT 1
         FROM unnest(coalesce(p.proconfig, ARRAY[]::text[])) AS c
        WHERE c LIKE 'search_path=%'
     )
   ORDER BY 3;

  -- 12. SECURITY DEFINER with a pinned search_path that is still unsafe. Two forms. pg_temp not
  -- listed last: when pg_temp is not listed it is searched first for tables, views and types, so a
  -- temporary object any caller creates is found before the one the function means. A listed
  -- schema in which a role other than the owner (or PUBLIC) can create objects: an object planted
  -- there under a name the body uses runs or is read with the owner's rights. "$user" is the owner,
  -- because a SECURITY DEFINER function runs as its owner. The stored setting is split on commas; a
  -- quoted schema name that itself contains a comma is not parsed.
  RETURN QUERY
  WITH secdef AS (
    SELECT p.oid, p.proowner, p.prokind, n.nspname, p.proname,
           pg_catalog.pg_get_function_identity_arguments(p.oid) AS args,
           substr(c.setting, 13) AS path
      FROM pg_catalog.pg_proc p
      JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
      CROSS JOIN LATERAL unnest(p.proconfig) AS c(setting)
     WHERE p.prosecdef
       AND c.setting LIKE 'search_path=%'
       AND n.nspname NOT LIKE 'pg\_%'
       AND n.nspname <> 'information_schema'
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_depend dep
          WHERE dep.classid = 'pg_proc'::regclass
            AND dep.objid = p.oid
            AND dep.deptype = 'e'
       )
  ), entries AS (
    SELECT s.oid, e.ord,
           CASE WHEN btrim(e.item) LIKE '"%"'
                THEN replace(substr(btrim(e.item), 2, length(btrim(e.item)) - 2), '""', '"')
                ELSE lower(btrim(e.item)) END AS name
      FROM secdef s
      CROSS JOIN LATERAL regexp_split_to_table(s.path, ',') WITH ORDINALITY AS e(item, ord)
  ), writers AS (
    SELECT s.oid, sn.nspname AS schema_name,
           CASE WHEN w.rolname = 'pg_database_owner'
                THEN (SELECT d.datdba FROM pg_catalog.pg_database d
                       WHERE d.datname = current_database())
                ELSE acl.grantee END AS writer
      FROM secdef s
      JOIN entries e ON e.oid = s.oid
      JOIN pg_catalog.pg_namespace sn
        ON sn.nspname = CASE WHEN e.name = '$user'
                             THEN (SELECT r.rolname FROM pg_catalog.pg_roles r WHERE r.oid = s.proowner)
                             ELSE e.name END
      CROSS JOIN LATERAL pg_catalog.aclexplode(
        coalesce(sn.nspacl, pg_catalog.acldefault('n'::"char", sn.nspowner))) acl
      LEFT JOIN pg_catalog.pg_roles w ON w.oid = acl.grantee
     WHERE e.name NOT IN ('pg_temp', 'pg_catalog', '')
       AND acl.privilege_type = 'CREATE'
  )
  SELECT 12,
         'unsafe search_path'::text,
         format('%I.%I(%s)', s.nspname, s.proname, s.args),
         NULL::text,
         'pg_temp'::text,
         format('SECURITY DEFINER function %I.%I(%s) has search_path = %s; pg_temp is %s, so a temporary table, view or type that a caller creates is found before the one the function means',
                s.nspname, s.proname, s.args, s.path,
                CASE WHEN EXISTS (SELECT 1 FROM entries e WHERE e.oid = s.oid AND e.name = 'pg_temp')
                     THEN 'not last' ELSE 'not listed, which puts it first' END),
         'certain'::text,
         format('ALTER %s %I.%I(%s) SET search_path = %spg_temp;',
                CASE WHEN s.prokind = 'p' THEN 'PROCEDURE' ELSE 'FUNCTION' END,
                s.nspname, s.proname, s.args,
                coalesce((SELECT string_agg(quote_ident(e.name), ', ' ORDER BY e.ord) || ', '
                            FROM entries e
                           WHERE e.oid = s.oid AND e.name NOT IN ('pg_temp', '')),
                         'pg_catalog, ')),
         true,
         'none for schema-qualified names; a body that meant a temporary object by an unqualified name stops finding it'::text,
         'low; test the function after the change'::text,
         'whether the body uses an unqualified table, view or type name is not established'::text
    FROM secdef s
   WHERE coalesce((SELECT e.name FROM entries e WHERE e.oid = s.oid ORDER BY e.ord DESC LIMIT 1), '')
         <> 'pg_temp'
  UNION ALL
  SELECT 12,
         'unsafe search_path'::text,
         format('%I.%I(%s)', s.nspname, s.proname, s.args),
         CASE WHEN x.writer = 0 THEN 'PUBLIC' ELSE g.rolname::text END,
         'CREATE'::text,
         format('SECURITY DEFINER function %I.%I(%s) runs as %I and searches %s, where %s can create objects; an object created there under a name the body uses runs or is read with the owner''s rights',
                s.nspname, s.proname, s.args, o.rolname,
                string_agg(format('schema %I', x.schema_name), ', ' ORDER BY x.schema_name),
                CASE WHEN x.writer = 0 THEN 'PUBLIC' ELSE quote_ident(g.rolname) END),
         'certain'::text,
         format('Review; remove %s from the function''s search_path, or REVOKE CREATE ON SCHEMA %s FROM %s; if that role need not create objects there.',
                string_agg(quote_ident(x.schema_name), ', ' ORDER BY x.schema_name),
                string_agg(quote_ident(x.schema_name), ', ' ORDER BY x.schema_name),
                CASE WHEN x.writer = 0 THEN 'PUBLIC' ELSE quote_ident(g.rolname) END),
         false,
         'either change can break the function or the role that creates objects in the schema'::text,
         'the role may be trusted with the owner''s rights; the catalog does not show that'::text,
         'whether the body uses an unqualified name that a planted object could match is not established; a listed schema that does not exist yet is not checked'::text
    FROM (SELECT DISTINCT oid, schema_name, writer FROM writers) x
    JOIN secdef s ON s.oid = x.oid
    JOIN pg_catalog.pg_roles o ON o.oid = s.proowner
    LEFT JOIN pg_catalog.pg_roles g ON g.oid = x.writer
   WHERE x.writer <> s.proowner
     AND (x.writer = 0
          OR (g.oid IS NOT NULL AND NOT g.rolsuper AND g.rolname NOT LIKE 'pg\_%'))
   GROUP BY s.oid, s.nspname, s.proname, s.args, o.rolname, x.writer, g.rolname
   ORDER BY 3, 4, 5;

  -- 13. A user mapping for PUBLIC on a foreign server: every role with USAGE on the server connects
  -- to the remote side as the remote user it names. pg_user_mappings shows the options only to a
  -- superuser or a member of the server's owner, so the password part is said only when readable,
  -- and only as present or absent: no option value is ever returned.
  RETURN QUERY
  SELECT 13,
         'public user mapping'::text,
         s.srvname::text,
         'PUBLIC'::text,
         'user mapping'::text,
         format('a user mapping for PUBLIC on foreign server %I %s; roles with USAGE on the server: %s',
                s.srvname,
                CASE WHEN NOT (v_is_super OR pg_catalog.pg_has_role(s.srvowner, 'USAGE'))
                       THEN 'exists; its options are not readable by this role'
                     WHEN EXISTS (SELECT 1 FROM unnest(um.umoptions) AS o(opt)
                                   WHERE o.opt LIKE 'password=%')
                       THEN 'stores a password, so every role that can use the server connects as the remote user it names'
                     ELSE 'stores no password option' END,
                coalesce((SELECT string_agg(CASE WHEN a.grantee = 0 THEN 'PUBLIC'
                                                 ELSE quote_ident(r.rolname) END,
                                            ', ' ORDER BY a.grantee <> 0, r.rolname)
                            FROM pg_catalog.aclexplode(
                                   coalesce(s.srvacl, pg_catalog.acldefault('S'::"char", s.srvowner))) a
                            LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee
                           WHERE a.privilege_type = 'USAGE'), 'none')),
         'certain'::text,
         format('DROP USER MAPPING FOR PUBLIC SERVER %I;', s.srvname),
         true,
         'roles that used the shared mapping lose remote access until each has its own user mapping'::text,
         'one shared remote login may be deliberate for a read-only reporting link'::text,
         'the remote user''s rights on the other server are not established'::text
    FROM pg_catalog.pg_user_mappings um
    JOIN pg_catalog.pg_foreign_server s ON s.oid = um.srvid
   WHERE um.umuser = 0
   ORDER BY 3;

  -- 14. PUBLIC on a foreign-data wrapper (anyone may create servers with it), a foreign server
  -- (anyone may create a user mapping and use it) or a tablespace (anyone may create objects in it).
  -- None of these has a PUBLIC grant by default, so any PUBLIC entry was granted by someone.
  RETURN QUERY
  SELECT 14, x.kind, x.object, 'PUBLIC'::text, x.privilege,
         format('PUBLIC has %s on %s %I', x.privilege, x.what, x.object),
         'certain'::text,
         format('REVOKE %s ON %s %I FROM PUBLIC;', x.privilege, upper(x.what), x.object),
         true,
         format('roles that relied on the PUBLIC grant lose %s on the %s', x.privilege, x.what)::text,
         'the grant may be deliberate for shared infrastructure'::text,
         'the application dependency is not established'::text
    FROM (
      SELECT 'public foreign-data wrapper'::text AS kind, 'foreign data wrapper'::text AS what,
             w.fdwname::text AS object, acl.privilege_type::text AS privilege
        FROM pg_catalog.pg_foreign_data_wrapper w
        CROSS JOIN LATERAL pg_catalog.aclexplode(
          coalesce(w.fdwacl, pg_catalog.acldefault('F'::"char", w.fdwowner))) acl
       WHERE acl.grantee = 0
      UNION ALL
      SELECT 'public foreign server', 'foreign server', s.srvname::text, acl.privilege_type::text
        FROM pg_catalog.pg_foreign_server s
        CROSS JOIN LATERAL pg_catalog.aclexplode(
          coalesce(s.srvacl, pg_catalog.acldefault('S'::"char", s.srvowner))) acl
       WHERE acl.grantee = 0
      UNION ALL
      SELECT 'public tablespace', 'tablespace', t.spcname::text, acl.privilege_type::text
        FROM pg_catalog.pg_tablespace t
        CROSS JOIN LATERAL pg_catalog.aclexplode(
          coalesce(t.spcacl, pg_catalog.acldefault('t'::"char", t.spcowner))) acl
       WHERE acl.grantee = 0
    ) x
   ORDER BY 2, 3, 5;

  -- 15. PUBLIC on a column. A table-level query does not see attacl.
  RETURN QUERY
  SELECT 15,
         'public column'::text,
         format('%I.%I.%I', n.nspname, c.relname, a.attname),
         'PUBLIC'::text,
         acl.privilege_type::text,
         format('PUBLIC has %s on column %I.%I.%I',
                acl.privilege_type, n.nspname, c.relname, a.attname),
         'certain'::text,
         format('REVOKE %s (%I) ON TABLE %I.%I FROM PUBLIC;',
                acl.privilege_type, a.attname, n.nspname, c.relname),
         true,
         'roles that relied on the PUBLIC column grant lose access'::text,
         'the grant may be deliberate; the catalog does not show the policy'::text,
         'the application dependency is not established'::text
    FROM pg_catalog.pg_attribute a
    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) acl
   WHERE a.attacl IS NOT NULL
     AND a.attnum > 0
     AND NOT a.attisdropped
     AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
     AND n.nspname NOT LIKE 'pg\_%'
     AND n.nspname <> 'information_schema'
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_depend dep
        WHERE dep.classid = 'pg_class'::regclass
          AND dep.objid = c.oid
          AND dep.deptype = 'e'
     )
     AND acl.grantee = 0
   ORDER BY 3, 5;

  -- 16. Row-level security that does nothing. Three forms: policies on a table whose row security
  -- is off (PostgreSQL ignores them); a permissive policy for PUBLIC whose USING is plain true with no
  -- restrictive policy beside it (every role sees every row); and row security on a table owned by
  -- a login role without FORCE ROW LEVEL SECURITY (the owner, often the application's own login,
  -- bypasses every policy). A superuser or BYPASSRLS role bypasses row security whatever is set;
  -- finding 2 reports BYPASSRLS.
  RETURN QUERY
  SELECT 16,
         'row security off'::text,
         format('%I.%I', n.nspname, c.relname),
         NULL::text,
         'row security'::text,
         format('table %I.%I has %s polic%s but row security is off, so no policy applies',
                n.nspname, c.relname,
                (SELECT count(*) FROM pg_catalog.pg_policy pol WHERE pol.polrelid = c.oid),
                CASE WHEN (SELECT count(*) FROM pg_catalog.pg_policy pol WHERE pol.polrelid = c.oid) = 1
                     THEN 'y' ELSE 'ies' END),
         'certain'::text,
         format('ALTER TABLE %I.%I ENABLE ROW LEVEL SECURITY;', n.nspname, c.relname),
         true,
         'roles other than the owner see and change only the rows the policies allow; a role no policy names sees none'::text,
         'the policies may be drafts not meant to apply yet'::text,
         'whether the policies cover every role that reads the table is not established'::text
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
   WHERE c.relkind IN ('r', 'p')
     AND NOT c.relrowsecurity
     AND EXISTS (SELECT 1 FROM pg_catalog.pg_policy pol WHERE pol.polrelid = c.oid)
     AND n.nspname NOT LIKE 'pg\_%'
     AND n.nspname <> 'information_schema'
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_depend dep
        WHERE dep.classid = 'pg_class'::regclass
          AND dep.objid = c.oid
          AND dep.deptype = 'e'
     )
  UNION ALL
  SELECT 16,
         'policy allows every row'::text,
         format('policy %I on %I.%I', pol.polname, n.nspname, c.relname),
         'PUBLIC'::text,
         CASE pol.polcmd WHEN 'r' THEN 'SELECT' ELSE 'ALL' END,
         format('permissive policy %I on %I.%I applies to PUBLIC for %s with USING (true) and no restrictive policy narrows it, so every role sees every row',
                pol.polname, n.nspname, c.relname,
                CASE pol.polcmd WHEN 'r' THEN 'SELECT' ELSE 'ALL' END),
         'certain'::text,
         format('Review; give policy %I on %I.%I a real USING expression, or limit it with ALTER POLICY %I ON %I.%I TO <role>;',
                pol.polname, n.nspname, c.relname, pol.polname, n.nspname, c.relname),
         false,
         'roles outside the narrowed policy lose rows they see today'::text,
         'the table may be meant to be readable by every role, with row security only for writes'::text,
         'which roles should see which rows is not established'::text
    FROM pg_catalog.pg_policy pol
    JOIN pg_catalog.pg_class c ON c.oid = pol.polrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
   WHERE c.relrowsecurity
     AND pol.polpermissive
     AND pol.polcmd IN ('*', 'r')
     AND 0::oid = ANY (pol.polroles)
     AND pg_catalog.pg_get_expr(pol.polqual, pol.polrelid) = 'true'
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_policy r
        WHERE r.polrelid = pol.polrelid
          AND NOT r.polpermissive
          AND r.polcmd IN ('*', 'r')
     )
     AND n.nspname NOT LIKE 'pg\_%'
     AND n.nspname <> 'information_schema'
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_depend dep
        WHERE dep.classid = 'pg_class'::regclass
          AND dep.objid = c.oid
          AND dep.deptype = 'e'
     )
  UNION ALL
  SELECT 16,
         'row security not forced'::text,
         format('%I.%I', n.nspname, c.relname),
         o.rolname::text,
         'row security'::text,
         format('table %I.%I has row security on, but its owner %I is a login role and row security is not forced, so sessions that log in as %I bypass every policy',
                n.nspname, c.relname, o.rolname, o.rolname),
         'certain'::text,
         format('ALTER TABLE %I.%I FORCE ROW LEVEL SECURITY;', n.nspname, c.relname),
         true,
         'the owner sees and changes only the rows the policies allow; migrations that run as the owner may need their own policy or role'::text,
         'the owner may be a migration account that never serves application traffic'::text,
         'whether the application logs in as the owner is not established'::text
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_catalog.pg_roles o ON o.oid = c.relowner
   WHERE c.relkind IN ('r', 'p')
     AND c.relrowsecurity
     AND NOT c.relforcerowsecurity
     AND o.rolcanlogin
     AND NOT o.rolsuper
     AND NOT o.rolbypassrls
     AND n.nspname NOT LIKE 'pg\_%'
     AND n.nspname <> 'information_schema'
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_depend dep
        WHERE dep.classid = 'pg_class'::regclass
          AND dep.objid = c.oid
          AND dep.deptype = 'e'
     )
   ORDER BY 2, 3, 4;

  -- 17. An untrusted procedural language is installed, by hand or by an extension (plperlu and
  -- plpython3u always come as extensions). PostgreSQL refuses GRANT and REVOKE on an untrusted
  -- language, so only superusers can create functions in it; anyone with EXECUTE can still run those
  -- functions, which findings 9 and 10 list. A review item: it never alerts.
  RETURN QUERY
  SELECT 17,
         'untrusted language'::text,
         l.lanname::text,
         NULL::text,
         'installed'::text,
         format('language %I is untrusted%s; only superusers can create functions in it, and its functions run as the operating-system user of the server',
                l.lanname,
                coalesce((SELECT format(', installed by extension %I', e.extname)
                            FROM pg_catalog.pg_depend dep
                            JOIN pg_catalog.pg_extension e ON e.oid = dep.refobjid
                           WHERE dep.classid = 'pg_language'::regclass
                             AND dep.objid = l.oid
                             AND dep.refclassid = 'pg_extension'::regclass
                             AND dep.deptype = 'e'
                           LIMIT 1), '')),
         'certain'::text,
         'Review; keep it only if a superuser workflow needs it, and check which roles can execute its functions. Drop it only if no object depends on it.'::text,
         false,
         'none'::text,
         'the language may be required by a controlled superuser workflow'::text,
         'the "open to PUBLIC" variant is not possible: PostgreSQL refuses GRANT and REVOKE on an untrusted language'::text
    FROM pg_catalog.pg_language l
   WHERE NOT l.lanpltrusted
     AND l.lanname NOT IN ('internal', 'c')
   ORDER BY 3;

  -- 18. PUBLIC in a default ACL. It affects future objects, not current ones.
  RETURN QUERY
  SELECT 18,
         'public default acl'::text,
         format('default privileges for %I%s on %s', o.rolname,
                CASE WHEN d.defaclnamespace = 0 THEN ''
                     ELSE format(' in schema %I', n.nspname) END,
                CASE d.defaclobjtype
                  WHEN 'r' THEN 'TABLES'
                  WHEN 'S' THEN 'SEQUENCES'
                  WHEN 'f' THEN 'FUNCTIONS'
                  WHEN 'T' THEN 'TYPES'
                  WHEN 'n' THEN 'SCHEMAS'
                  ELSE 'TABLES'
                END),
         'PUBLIC'::text,
         acl.privilege_type::text,
         format('default privileges for role %I%s grant %s to PUBLIC',
                o.rolname,
                CASE WHEN d.defaclnamespace = 0 THEN ''
                     ELSE format(' in schema %I', n.nspname) END,
                acl.privilege_type),
         'certain'::text,
         format('ALTER DEFAULT PRIVILEGES FOR ROLE %I%s REVOKE %s ON %s FROM PUBLIC;',
                o.rolname,
                CASE WHEN d.defaclnamespace = 0 THEN ''
                     ELSE format(' IN SCHEMA %I', n.nspname) END,
                acl.privilege_type,
                CASE d.defaclobjtype
                  WHEN 'r' THEN 'TABLES'
                  WHEN 'S' THEN 'SEQUENCES'
                  WHEN 'f' THEN 'FUNCTIONS'
                  WHEN 'T' THEN 'TYPES'
                  WHEN 'n' THEN 'SCHEMAS'
                  ELSE 'TABLES'
                END),
         true,
         'objects created later by that owner lose the grant'::text,
         'the default may be deliberate for a shared schema'::text,
         'which future objects need the grant is not established'::text
    FROM pg_catalog.pg_default_acl d
    JOIN pg_catalog.pg_roles o ON o.oid = d.defaclrole
    LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) acl
   WHERE acl.grantee = 0
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_depend dep
        WHERE dep.classid = 'pg_default_acl'::regclass
          AND dep.objid = d.oid
          AND dep.deptype = 'e'
     )
   ORDER BY 3, 5;

  -- 19. PUBLIC on a large object.
  RETURN QUERY
  SELECT 19,
         'public large object'::text,
         l.oid::text,
         'PUBLIC'::text,
         acl.privilege_type::text,
         format('PUBLIC has %s on large object %s', acl.privilege_type, l.oid),
         'certain'::text,
         format('REVOKE %s ON LARGE OBJECT %s FROM PUBLIC;', acl.privilege_type, l.oid),
         true,
         'roles that relied on the PUBLIC grant lose access'::text,
         'the grant may be deliberate; the catalog does not show the policy'::text,
         'the application dependency is not established'::text
    FROM pg_catalog.pg_largeobject_metadata l
    CROSS JOIN LATERAL pg_catalog.aclexplode(l.lomacl) acl
   WHERE l.lomacl IS NOT NULL
     AND acl.grantee = 0
   ORDER BY 3, 5;
  -- 20. md5 credential. The setting is readable by any role; pg_authid is not.
  -- The setting row is read from reset_val so a caller's SET password_encryption cannot hide the
  -- server default the finding is about.
  IF v_is_super THEN
    RETURN QUERY
    SELECT 20,
           'md5 credential'::text,
           a.rolname::text,
           NULL::text,
           'md5'::text,
           'the stored credential begins with md5'::text,
           'certain'::text,
           'The role resets its own credential after password_encryption is scram-sha-256; no statement here handles the secret.'::text,
           false,
           'one credential reset per affected role'::text,
           'the old hash can remain in backups and WAL'::text,
           'the role owner and a suitable maintenance window are not established'::text
      FROM pg_catalog.pg_authid a
     WHERE a.rolpassword LIKE 'md5%'
     ORDER BY 3;
  ELSE
    RETURN QUERY
    SELECT 20,
           'md5 credential'::text,
           'pg_authid'::text,
           NULL::text,
           'md5'::text,
           'pg_authid is superuser-only, so the stored credential algorithm was not read'::text,
           'not established'::text,
           'Run the md5 check as a superuser.'::text,
           false,
           'none'::text,
           'none'::text,
           'the credential algorithm is not established'::text;
  END IF;

  IF (SELECT s.reset_val
        FROM pg_catalog.pg_settings s
       WHERE s.name = 'password_encryption') = 'md5' THEN
    RETURN QUERY
    SELECT 20,
           'md5 setting'::text,
           'password_encryption'::text,
           NULL::text,
           'md5'::text,
           'password_encryption is md5, so future credentials are stored as md5'::text,
           'certain'::text,
           CASE WHEN v_is_super
                THEN 'ALTER SYSTEM SET password_encryption = ''scram-sha-256'';'
                ELSE 'Run ALTER SYSTEM SET password_encryption = ''scram-sha-256''; as a superuser.'
           END::text,
           v_is_super,
           'reload; each role then resets its own credential'::text,
           'clients using md5 authentication must move to SCRAM first'::text,
           'the client authentication configuration is not read'::text;
  END IF;

  -- 21. A superuser that cannot log in. Membership can still SET ROLE to it.
  RETURN QUERY
  SELECT 21,
         'superuser cannot log in'::text,
         r.rolname::text,
         NULL::text,
         'superuser'::text,
         'rolsuper is true and rolcanlogin is false'::text,
         'certain'::text,
         format('ALTER ROLE %I NOSUPERUSER;', r.rolname),
         true,
         'removes superuser rights; check membership and automation first'::text,
         'a member or automation may depend on SET ROLE to this account'::text,
         'membership and application dependency are not established'::text
    FROM pg_catalog.pg_roles r
   WHERE r.rolsuper
     AND NOT r.rolcanlogin
     AND r.rolname NOT LIKE 'pg\_%'
   ORDER BY 3;

  -- 22. An expired login role. It is a separate review question from an idle role.
  RETURN QUERY
  SELECT 22,
         'expired login role'::text,
         r.rolname::text,
         NULL::text,
         'expired'::text,
         format('rolvaliduntil %s is in the past', r.rolvaliduntil),
         'certain'::text,
         'Review; renew or remove the role; no automatic NOLOGIN.'::text,
         false,
         'the role may still authenticate by another method'::text,
         'removing it can break automation'::text,
         'the authentication method is not read'::text
    FROM pg_catalog.pg_roles r
   WHERE r.rolcanlogin
     AND r.rolvaliduntil IS NOT NULL
     AND r.rolvaliduntil < now()
     AND r.rolname NOT LIKE 'pg\_%'
   ORDER BY 3;

  -- 23. A superuser with no current client session. usesysid is visible to ordinary roles, so
  -- absence is certain; last login and "unused" are never established.
  RETURN QUERY
  SELECT 23,
         'superuser with no current session'::text,
         r.rolname::text,
         NULL::text,
         'superuser'::text,
         'rolsuper and rolcanlogin are true; pg_stat_activity shows no client session for this role'::text,
         'certain'::text,
         'Review; no automatic NOSUPERUSER.'::text,
         false,
         'a break-glass account may be idle by design'::text,
         'disabling it can remove the account the next incident needs'::text,
         'last login and "unused" are not established; there is no login-history catalog'::text
    FROM pg_catalog.pg_roles r
   WHERE r.rolsuper
     AND r.rolcanlogin
     AND r.rolname NOT LIKE 'pg\_%'
     AND (r.rolvaliduntil IS NULL OR r.rolvaliduntil >= now())
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_stat_activity a
        WHERE a.usesysid = r.oid
          AND a.backend_type = 'client backend'
     )
   ORDER BY 3;

  -- 24. A login role with no current client session. Same limits as the superuser row.
  RETURN QUERY
  SELECT 24,
         'login role with no current session'::text,
         r.rolname::text,
         NULL::text,
         'login'::text,
         'rolcanlogin is true; pg_stat_activity shows no client session for this role'::text,
         'certain'::text,
         'Review; no automatic NOLOGIN.'::text,
         false,
         'the role may be used rarely or by an external client'::text,
         'disabling it can break an automation account'::text,
         'last login and "never logged in" are not established; there is no login-history catalog'::text
    FROM pg_catalog.pg_roles r
   WHERE r.rolcanlogin
     AND NOT r.rolsuper
     AND r.rolname NOT LIKE 'pg\_%'
     AND (r.rolvaliduntil IS NULL OR r.rolvaliduntil >= now())
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_stat_activity a
        WHERE a.usesysid = r.oid
          AND a.backend_type = 'client backend'
     )
   ORDER BY 3;


  -- 25. A login role that owns objects. An owner holds every privilege on what it owns, bypasses
  -- row security unless it is forced, and can drop or alter the object; a REVOKE cannot narrow that.
  -- Applications are safer logging in as a role that only has grants. Ownership is read from
  -- pg_shdepend for this database and the shared catalogs. A review item: it never alerts.
  RETURN QUERY
  SELECT 25,
         'login role owns objects'::text,
         r.rolname::text,
         NULL::text,
         'owner'::text,
         format('login role %I owns %s in this database or the shared catalogs',
                r.rolname,
                (SELECT string_agg(format('%s %s%s', x.cnt, x.what,
                                          CASE WHEN x.cnt = 1 THEN '' ELSE 's' END),
                                   ', ' ORDER BY x.what)
                   FROM (SELECT CASE sd.classid
                                  WHEN 'pg_class'::regclass THEN 'relation'
                                  WHEN 'pg_proc'::regclass THEN 'function'
                                  WHEN 'pg_namespace'::regclass THEN 'schema'
                                  WHEN 'pg_type'::regclass THEN 'type'
                                  WHEN 'pg_database'::regclass THEN 'database'
                                  ELSE 'other object' END AS what,
                                count(*) AS cnt
                           FROM pg_catalog.pg_shdepend sd
                          WHERE sd.refclassid = 'pg_authid'::regclass
                            AND sd.refobjid = r.oid
                            AND sd.deptype = 'o'
                            AND sd.dbid IN (0, (SELECT d.oid FROM pg_catalog.pg_database d
                                                 WHERE d.datname = current_database()))
                          GROUP BY 1) x)),
         'certain'::text,
         format('Review; move ownership to a role that cannot log in, for example REASSIGN OWNED BY %I TO <owner role>; in each database, then grant %I what it needs.',
                r.rolname, r.rolname),
         false,
         'DDL and migrations run by the login must then SET ROLE to the owner role'::text,
         'the role may be a migration or administration account that is meant to own objects'::text,
         'objects in other databases are not counted; this reads the current database only'::text
    FROM pg_catalog.pg_roles r
   WHERE r.rolcanlogin
     AND NOT r.rolsuper
     AND r.rolname NOT LIKE 'pg\_%'
     AND EXISTS (
       SELECT 1 FROM pg_catalog.pg_shdepend sd
        WHERE sd.refclassid = 'pg_authid'::regclass
          AND sd.refobjid = r.oid
          AND sd.deptype = 'o'
          AND sd.dbid IN (0, (SELECT d.oid FROM pg_catalog.pg_database d
                               WHERE d.datname = current_database()))
     )
   ORDER BY 3;

END
$fn$;

COMMENT ON FUNCTION @extschema@.privilege_drift() IS
  'Who can do more than they should? One row per exposure, worst first. Read-only.';

-- Accepted findings: a finding a human has marked as deliberate, with a reason and an optional
-- expiry. An accepted finding stays in every report, marked as accepted; it does not alert, and it
-- alerts again when the acceptance expires or is removed. A caller without SELECT on the table sees
-- no acceptance at all, so findings show and alert as unaccepted: the safe direction.
CREATE TABLE @extschema@.privilege_drift_accepted (
  kind        text NOT NULL,
  object      text NOT NULL,
  grantee     text NOT NULL DEFAULT '',
  privilege   text NOT NULL,
  reason      text NOT NULL CHECK (pg_catalog.btrim(reason) OPERATOR(pg_catalog.<>) ''),
  accepted_by name NOT NULL DEFAULT current_user,
  accepted_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  expires_at  timestamptz,
  PRIMARY KEY (kind, object, grantee, privilege),
  CHECK (expires_at IS NULL OR expires_at OPERATOR(pg_catalog.>) accepted_at)
);

COMMENT ON TABLE @extschema@.privilege_drift_accepted IS
  'Findings marked as deliberate, keyed by the finding identity, with the reason, who accepted it and an optional expiry. Write a reason, never a credential.';

REVOKE ALL ON TABLE @extschema@.privilege_drift_accepted FROM PUBLIC;
SELECT pg_catalog.pg_extension_config_dump('@extschema@.privilege_drift_accepted', '');

CREATE FUNCTION @extschema@.privilege_drift_accept(
  p_kind       text,
  p_object     text,
  p_grantee    text,
  p_privilege  text,
  p_reason     text,
  p_expires_at timestamptz DEFAULT NULL
)
RETURNS SETOF @extschema@.privilege_drift_accepted
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
  IF p_reason IS NULL OR pg_catalog.btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'privilege_drift_accept: a reason is required'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF p_expires_at IS NOT NULL AND p_expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'privilege_drift_accept: the expiry % is not in the future', p_expires_at
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  -- Only a current, certain finding can be accepted: a typo must not accept nothing in silence, and
  -- a not-established row is a gap in what the caller can see, not a decision.
  IF NOT EXISTS (
    SELECT 1 FROM @extschema@.privilege_drift() d
     WHERE d.kind = p_kind AND d.object = p_object
       AND coalesce(d.grantee, '') = coalesce(p_grantee, '')
       AND d.privilege = p_privilege
       AND d.certainty = 'certain'
  ) THEN
    RAISE EXCEPTION 'privilege_drift_accept: no current certain finding % / % / % / %',
      p_kind, p_object, coalesce(p_grantee, '-'), p_privilege
      USING ERRCODE = 'no_data_found';
  END IF;

  RETURN QUERY
  INSERT INTO @extschema@.privilege_drift_accepted AS a
    (kind, object, grantee, privilege, reason, accepted_by, accepted_at, expires_at)
  VALUES (p_kind, p_object, coalesce(p_grantee, ''), p_privilege, p_reason,
          current_user, pg_catalog.now(), p_expires_at)
  ON CONFLICT (kind, object, grantee, privilege) DO UPDATE
     SET reason = EXCLUDED.reason, accepted_by = EXCLUDED.accepted_by,
         accepted_at = EXCLUDED.accepted_at, expires_at = EXCLUDED.expires_at
  RETURNING a.*;
END
$fn$;

COMMENT ON FUNCTION @extschema@.privilege_drift_accept(text, text, text, text, text, timestamptz) IS
  'Mark one current certain finding as deliberate, with a reason and an optional expiry. It stays in the reports, marked accepted, and stops alerting until the expiry.';

CREATE FUNCTION @extschema@.privilege_drift_unaccept(
  p_kind      text,
  p_object    text,
  p_grantee   text,
  p_privilege text
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  v_n int;
BEGIN
  DELETE FROM @extschema@.privilege_drift_accepted a
   WHERE a.kind = p_kind AND a.object = p_object
     AND a.grantee = coalesce(p_grantee, '') AND a.privilege = p_privilege;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n > 0;
END
$fn$;

COMMENT ON FUNCTION @extschema@.privilege_drift_unaccept(text, text, text, text) IS
  'Remove one acceptance; the finding alerts again at the next privilege_drift_notify(). Returns false when there was none.';

REVOKE EXECUTE ON FUNCTION @extschema@.privilege_drift_accept(text, text, text, text, text, timestamptz) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION @extschema@.privilege_drift_unaccept(text, text, text, text) FROM PUBLIC;

CREATE FUNCTION @extschema@.privilege_drift_text()
RETURNS SETOF text
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
  IF NOT pg_catalog.has_table_privilege('@extschema@.privilege_drift_accepted', 'SELECT') THEN
    RETURN QUERY
    SELECT format('%s: %s%s; %s. Certainty: %s. Act: %s Cost: %s Risk: %s Unknown: %s',
                  d.kind, d.object,
                  CASE WHEN d.grantee IS NOT NULL THEN format(' for %s', d.grantee) ELSE '' END,
                  d.evidence, d.certainty, d.act, d.cost, d.risk, d.unknowns)
      FROM @extschema@.privilege_drift() d
     ORDER BY d.rank, d.object, d.privilege;
    RETURN;
  END IF;
  RETURN QUERY
  SELECT format('%s: %s%s; %s. Certainty: %s. Act: %s Cost: %s Risk: %s Unknown: %s%s',
                d.kind, d.object,
                CASE WHEN d.grantee IS NOT NULL THEN format(' for %s', d.grantee) ELSE '' END,
                d.evidence, d.certainty, d.act, d.cost, d.risk, d.unknowns,
                CASE WHEN a.kind IS NULL THEN ''
                     WHEN (a.expires_at IS NULL OR a.expires_at > pg_catalog.now())
                     THEN format(' Accepted by %s on %s%s: %s', a.accepted_by,
                                 to_char(a.accepted_at, 'YYYY-MM-DD'),
                                 CASE WHEN a.expires_at IS NULL THEN ''
                                      ELSE format(' until %s', to_char(a.expires_at, 'YYYY-MM-DD HH24:MI')) END,
                                 a.reason)
                     ELSE format(' Acceptance expired %s: %s',
                                 to_char(a.expires_at, 'YYYY-MM-DD HH24:MI'), a.reason)
                END)
    FROM @extschema@.privilege_drift() d
    LEFT JOIN @extschema@.privilege_drift_accepted a
      ON a.kind = d.kind AND a.object = d.object
     AND a.grantee = coalesce(d.grantee, '') AND a.privilege = d.privilege
   ORDER BY d.rank, d.object, d.privilege;
END
$fn$;

COMMENT ON FUNCTION @extschema@.privilege_drift_text() IS
  'One sentence per exposure, worst first, with the acceptance when there is one. Read-only.';

REVOKE EXECUTE ON FUNCTION @extschema@.privilege_drift() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION @extschema@.privilege_drift_text() FROM PUBLIC;

-- Act. It prints one reviewed statement per actionable finding, with its cost and risk.
-- It never runs the statement and never changes a role, grant, default ACL or credential.
CREATE FUNCTION @extschema@.privilege_drift_command()
RETURNS TABLE (
  rank           integer,
  kind           text,
  object         text,
  grantee        text,
  privilege      text,
  command        text,
  runnable       boolean,
  cost           text,
  risk           text,
  certainty      text,
  unknowns       text,
  accepted       boolean,
  accepted_until timestamptz
)
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
  IF NOT pg_catalog.has_table_privilege('@extschema@.privilege_drift_accepted', 'SELECT') THEN
    RETURN QUERY
    SELECT d.rank, d.kind, d.object, d.grantee, d.privilege,
           d.act, d.actionable, d.cost, d.risk, d.certainty, d.unknowns,
           false, NULL::timestamptz
      FROM @extschema@.privilege_drift() d
     WHERE d.actionable
     ORDER BY d.rank, d.object, d.privilege;
    RETURN;
  END IF;
  RETURN QUERY
  SELECT d.rank, d.kind, d.object, d.grantee, d.privilege,
         d.act, d.actionable, d.cost, d.risk, d.certainty, d.unknowns,
         a.kind IS NOT NULL, a.expires_at
    FROM @extschema@.privilege_drift() d
    LEFT JOIN @extschema@.privilege_drift_accepted a
      ON a.kind = d.kind AND a.object = d.object
     AND a.grantee = coalesce(d.grantee, '') AND a.privilege = d.privilege
     AND (a.expires_at IS NULL OR a.expires_at > pg_catalog.now())
   WHERE d.actionable
   ORDER BY d.rank, d.object, d.privilege;
END
$fn$;

COMMENT ON FUNCTION @extschema@.privilege_drift_command() IS
  'One printed REVOKE or ALTER per actionable finding, with its cost, risk and acceptance. It never runs anything.';

REVOKE EXECUTE ON FUNCTION @extschema@.privilege_drift_command() FROM PUBLIC;

-- Review. One snapshot header per sample; one history row per finding. The
-- history stores the finding identity only: no Act text, no credential, no hash, no query text.
CREATE TABLE @extschema@.privilege_drift_snapshot (
  sampled_at    timestamptz PRIMARY KEY,
  findings      int NOT NULL,
  clean         boolean NOT NULL,
  unestablished int NOT NULL,
  complete      boolean NOT NULL
);

COMMENT ON TABLE @extschema@.privilege_drift_snapshot IS
  'One row per privilege_drift_sample() call. clean = no certain, alertable exposure; complete = no not-established row. The review kinds do not make a sample unclean or incomplete.';

CREATE TABLE @extschema@.privilege_drift_history (
  id         bigserial PRIMARY KEY,
  sampled_at timestamptz NOT NULL REFERENCES @extschema@.privilege_drift_snapshot(sampled_at) ON DELETE CASCADE,
  rank       int NOT NULL,
  kind       text NOT NULL,
  object     text NOT NULL,
  grantee    text NOT NULL DEFAULT '',
  privilege  text NOT NULL,
  certainty  text NOT NULL,
  accepted   boolean NOT NULL DEFAULT false
);

COMMENT ON TABLE @extschema@.privilege_drift_history IS
  'The finding identity at each sample. It stores role and object names only: no Act text, no credential, no hash and no query text.';

REVOKE ALL ON TABLE @extschema@.privilege_drift_snapshot FROM PUBLIC;
REVOKE ALL ON TABLE @extschema@.privilege_drift_history FROM PUBLIC;

SELECT pg_catalog.pg_extension_config_dump('@extschema@.privilege_drift_snapshot', '');
SELECT pg_catalog.pg_extension_config_dump('@extschema@.privilege_drift_history', '');

CREATE FUNCTION @extschema@.privilege_drift_sample(
  p_sampled_at timestamptz DEFAULT NULL
)
RETURNS TABLE (
  sampled_at    timestamptz,
  findings      int,
  clean         boolean,
  unestablished int,
  complete      boolean
)
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  v_at            timestamptz;
  v_count         int;
  v_clean         boolean;
  v_unestablished int;
  v_complete      boolean;
BEGIN
  v_at := coalesce(p_sampled_at, now());

  IF EXISTS (SELECT 1 FROM @extschema@.privilege_drift_snapshot s WHERE s.sampled_at = v_at) THEN
    RAISE EXCEPTION 'privilege_drift_sample: a sample already exists at %', v_at
      USING ERRCODE = 'unique_violation';
  END IF;

  INSERT INTO @extschema@.privilege_drift_snapshot
    (sampled_at, findings, clean, unestablished, complete)
  VALUES (v_at, 0, true, 0, true);

  INSERT INTO @extschema@.privilege_drift_history
    (sampled_at, rank, kind, object, grantee, privilege, certainty)
  SELECT v_at, d.rank, d.kind, d.object, coalesce(d.grantee, ''), d.privilege, d.certainty
    FROM @extschema@.privilege_drift() d;
  GET DIAGNOSTICS v_count = ROW_COUNT;

  -- Mark the findings accepted at this sample. Without SELECT on the acceptances none is marked,
  -- so the sample errs towards unclean.
  IF pg_catalog.has_table_privilege('@extschema@.privilege_drift_accepted', 'SELECT') THEN
    UPDATE @extschema@.privilege_drift_history h
       SET accepted = true
      FROM @extschema@.privilege_drift_accepted a
     WHERE h.sampled_at = v_at
       AND a.kind = h.kind AND a.object = h.object
       AND a.grantee = h.grantee AND a.privilege = h.privilege
       AND (a.expires_at IS NULL OR a.expires_at > v_at);
  END IF;

  -- clean means no certain, alertable exposure. complete means no not-established row. They are
  -- separate: a non-superuser can see "clean" while the md5 check is still unseen.
  SELECT NOT EXISTS (
           SELECT 1
             FROM @extschema@.privilege_drift_history h
            WHERE h.sampled_at = v_at
              AND h.certainty = 'certain'
              AND NOT h.accepted
              AND h.kind NOT IN ('superuser with no current session',
                                 'login role with no current session',
                                 'expired login role',
                                 'untrusted language',
                                 'login role owns objects')
         ),
         count(*) FILTER (WHERE h.certainty = 'not established'),
         NOT EXISTS (
           SELECT 1
             FROM @extschema@.privilege_drift_history h2
            WHERE h2.sampled_at = v_at
              AND h2.certainty = 'not established'
         )
    INTO v_clean, v_unestablished, v_complete
    FROM @extschema@.privilege_drift_history h
   WHERE h.sampled_at = v_at;

  UPDATE @extschema@.privilege_drift_snapshot s
     SET findings = v_count, clean = v_clean,
         unestablished = v_unestablished, complete = v_complete
   WHERE s.sampled_at = v_at;

  RETURN QUERY SELECT v_at, v_count, v_clean, v_unestablished, v_complete;
END
$fn$;

COMMENT ON FUNCTION @extschema@.privilege_drift_sample(timestamptz) IS
  'Record one sample: the finding identity, the count and the clean marker. The only writer of the history.';

CREATE FUNCTION @extschema@.privilege_drift_prune(
  p_older_than interval DEFAULT '30 days'
)
RETURNS TABLE (
  snapshots    bigint,
  history_rows bigint
)
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  v_cutoff  timestamptz;
  v_history bigint;
  v_samples bigint;
BEGIN
  IF p_older_than IS NULL THEN
    RAISE EXCEPTION 'privilege_drift_prune: the interval must not be NULL'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF p_older_than < interval '0' THEN
    RAISE EXCEPTION 'privilege_drift_prune: the interval must not be negative'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;

  v_cutoff := now() - p_older_than;
  DELETE FROM @extschema@.privilege_drift_history h WHERE h.sampled_at < v_cutoff;
  GET DIAGNOSTICS v_history = ROW_COUNT;
  DELETE FROM @extschema@.privilege_drift_snapshot s WHERE s.sampled_at < v_cutoff;
  GET DIAGNOSTICS v_samples = ROW_COUNT;
  RETURN QUERY SELECT v_samples, v_history;
END
$fn$;

COMMENT ON FUNCTION @extschema@.privilege_drift_prune(interval) IS
  'Delete samples and their history older than the interval and return the rows removed. The default retention is 30 days; nothing schedules it.';

REVOKE EXECUTE ON FUNCTION @extschema@.privilege_drift_sample(timestamptz) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION @extschema@.privilege_drift_prune(interval) FROM PUBLIC;

-- What changed between two samples: the findings that appeared, the ones that went away and the
-- ones whose certainty changed. It reads the history only; it never runs the reader.
CREATE FUNCTION @extschema@.privilege_drift_changes(
  p_since timestamptz,
  p_until timestamptz DEFAULT NULL
)
RETURNS TABLE (
  change           text,
  rank             int,
  kind             text,
  object           text,
  grantee          text,
  privilege        text,
  certainty_before text,
  certainty_after  text,
  seen_at          timestamptz,
  from_sample      timestamptz,
  to_sample        timestamptz
)
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  v_from timestamptz;
  v_to   timestamptz;
BEGIN
  IF p_since IS NULL THEN
    RAISE EXCEPTION 'privilege_drift_changes: the start time must not be NULL'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF p_until IS NOT NULL AND p_until < p_since THEN
    RAISE EXCEPTION 'privilege_drift_changes: the end time % is before the start time %', p_until, p_since
      USING ERRCODE = 'invalid_parameter_value';
  END IF;

  -- The baseline is the last sample at or before the start; the end is the last sample at or before
  -- the end time. Without both, "no change" cannot be told from "not sampled", so it refuses.
  SELECT max(s.sampled_at) INTO v_from
    FROM @extschema@.privilege_drift_snapshot s
   WHERE s.sampled_at <= p_since;
  IF v_from IS NULL THEN
    RAISE EXCEPTION 'privilege_drift_changes: no sample at or before %; the earliest sample is %',
      p_since, coalesce((SELECT min(s.sampled_at)::text FROM @extschema@.privilege_drift_snapshot s), 'none')
      USING ERRCODE = 'no_data_found';
  END IF;

  SELECT max(s.sampled_at) INTO v_to
    FROM @extschema@.privilege_drift_snapshot s
   WHERE s.sampled_at <= coalesce(p_until, 'infinity'::timestamptz);
  IF v_to = v_from THEN
    RAISE EXCEPTION 'privilege_drift_changes: no sample after %; run privilege_drift_sample() first', v_from
      USING ERRCODE = 'no_data_found';
  END IF;

  RETURN QUERY
  WITH before AS (
    SELECT h.rank, h.kind, h.object, h.grantee, h.privilege, h.certainty
      FROM @extschema@.privilege_drift_history h
     WHERE h.sampled_at = v_from
  ), after AS (
    SELECT h.rank, h.kind, h.object, h.grantee, h.privilege, h.certainty
      FROM @extschema@.privilege_drift_history h
     WHERE h.sampled_at = v_to
  ), joined AS (
    SELECT CASE WHEN b.kind IS NULL THEN 'appeared'
                WHEN a.kind IS NULL THEN 'gone'
                ELSE 'certainty changed' END AS change,
           coalesce(a.rank, b.rank) AS rank,
           coalesce(a.kind, b.kind) AS kind,
           coalesce(a.object, b.object) AS object,
           coalesce(a.grantee, b.grantee) AS grantee,
           coalesce(a.privilege, b.privilege) AS privilege,
           b.certainty AS certainty_before,
           a.certainty AS certainty_after
      FROM before b
      FULL JOIN after a
        ON a.kind = b.kind AND a.object = b.object
       AND a.grantee = b.grantee AND a.privilege = b.privilege
     WHERE b.kind IS NULL OR a.kind IS NULL OR a.certainty <> b.certainty
  )
  SELECT j.change, j.rank, j.kind, j.object, nullif(j.grantee, ''), j.privilege,
         j.certainty_before, j.certainty_after,
         CASE WHEN j.change = 'gone'
              THEN (SELECT max(h.sampled_at) FROM @extschema@.privilege_drift_history h
                     WHERE h.sampled_at >= v_from AND h.sampled_at <= v_to
                       AND h.kind = j.kind AND h.object = j.object
                       AND h.grantee = j.grantee AND h.privilege = j.privilege)
              ELSE (SELECT min(h.sampled_at) FROM @extschema@.privilege_drift_history h
                     WHERE h.sampled_at > v_from AND h.sampled_at <= v_to
                       AND h.kind = j.kind AND h.object = j.object
                       AND h.grantee = j.grantee AND h.privilege = j.privilege
                       AND h.certainty = j.certainty_after)
         END,
         v_from, v_to
    FROM joined j
   ORDER BY CASE j.change WHEN 'appeared' THEN 1 WHEN 'certainty changed' THEN 2 ELSE 3 END,
            j.rank, j.object, j.privilege;
END
$fn$;

COMMENT ON FUNCTION @extschema@.privilege_drift_changes(timestamptz, timestamptz) IS
  'Findings that appeared, went away or changed certainty between the last sample at or before the start and the last sample at or before the end (default: the latest). Reads the history only; refuses when either sample is missing. A gone not-established row means the check was not seen, not that it is clean.';

REVOKE EXECUTE ON FUNCTION @extschema@.privilege_drift_changes(timestamptz, timestamptz) FROM PUBLIC;

-- Alert: one standing alert per subject. Any role can subscribe to a channel, so a payload
-- never names a role or object (the md5 finding names roles only a superuser may see): it carries the
-- kind, the certainty and the alert_id of the privilege_drift_alert row that holds the names.
-- Only certain findings alert; the review kinds (the two no-session kinds, expired login role,
-- untrusted language and login role owns objects) and every not-established row are history-only.
-- There is no escalation: level is 1 and previous_level is null at onset. A new privilege is a new
-- subject.
CREATE FUNCTION @extschema@.privilege_drift_subject(
  p_kind      text,
  p_object    text,
  p_grantee   text,
  p_privilege text
)
RETURNS text
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $fn$
  SELECT format('privilege %s | %s | %s | %s',
                replace(replace(p_kind, '\', '\\'), '|', '\|'),
                replace(replace(p_object, '\', '\\'), '|', '\|'),
                replace(replace(coalesce(nullif(p_grantee, ''), '-'), '\', '\\'), '|', '\|'),
                replace(replace(p_privilege, '\', '\\'), '|', '\|'));
$fn$;

COMMENT ON FUNCTION @extschema@.privilege_drift_subject(text, text, text, text) IS
  'Internal stable subject for one finding. It includes the grantee and is the alert dedup key.';

CREATE TABLE @extschema@.privilege_drift_alert (
  subject       text PRIMARY KEY,
  alert_id      bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
  kind          text NOT NULL,
  object        text NOT NULL,
  grantee       text NOT NULL DEFAULT '',
  privilege     text NOT NULL,
  level         int NOT NULL,
  first_seen    timestamptz NOT NULL,
  last_notified timestamptz NOT NULL,
  certainty     text NOT NULL
);

COMMENT ON TABLE @extschema@.privilege_drift_alert IS
  'Findings currently alerting, keyed by the stable subject. alert_id is the only identity a payload carries; the names stay here. It stores the standing incident state, not a history, and carries no credential, hash or query text.';

REVOKE ALL ON TABLE @extschema@.privilege_drift_alert FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION @extschema@.privilege_drift_subject(text, text, text, text) FROM PUBLIC;

CREATE FUNCTION @extschema@.privilege_drift_notify()
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  r          record;
  v_inserted int;
  v_count    bigint := 0;
  v_subject  text;
  v_alert_id bigint;
  v_read_accepted boolean :=
    pg_catalog.has_table_privilege('@extschema@.privilege_drift_accepted', 'SELECT');
BEGIN
  FOR r IN
    SELECT d.*,
           @extschema@.privilege_drift_subject(d.kind, d.object, coalesce(d.grantee, ''), d.privilege) AS subject
      FROM @extschema@.privilege_drift() d
     WHERE d.certainty = 'certain'
       AND d.kind NOT IN ('superuser with no current session',
                          'login role with no current session',
                          'expired login role',
                          'untrusted language',
                          'login role owns objects')
     ORDER BY d.rank, d.object, d.privilege
  LOOP
    IF v_read_accepted AND EXISTS (
      SELECT 1 FROM @extschema@.privilege_drift_accepted a
       WHERE a.kind = r.kind AND a.object = r.object
         AND a.grantee = coalesce(r.grantee, '') AND a.privilege = r.privilege
         AND (a.expires_at IS NULL OR a.expires_at > pg_catalog.now())
    ) THEN
      CONTINUE;
    END IF;

    INSERT INTO @extschema@.privilege_drift_alert
      (subject, kind, object, grantee, privilege, level, first_seen, last_notified, certainty)
    VALUES (r.subject, r.kind, r.object, coalesce(r.grantee, ''), r.privilege,
            1, now(), now(), r.certainty)
    ON CONFLICT (subject) DO NOTHING
    RETURNING alert_id INTO v_alert_id;
    GET DIAGNOSTICS v_inserted = ROW_COUNT;
    IF v_inserted = 0 THEN
      CONTINUE;
    END IF;

    PERFORM pg_catalog.pg_notify('privilege_drift', json_build_object(
      'tool', 'pg_privilege_drift',
      'channel', 'privilege_drift',
      'event', 'alerting',
      'subject',        format('privilege %s #%s', r.kind, v_alert_id),
      'sampled_at',     now(),
      'level',          1,
      'previous_level', NULL,
      'kind',           r.kind,
      'certainty',      r.certainty,
      'alert_id',       v_alert_id,
      'read',           'privilege_drift_alert'
    )::text);
    v_count := v_count + 1;
  END LOOP;
  RETURN v_count;
END
$fn$;

COMMENT ON FUNCTION @extschema@.privilege_drift_notify() IS
  'Send alerting once per new certain, alertable finding on the privilege_drift channel. Any role can subscribe to the channel, so the payload carries the kind, the certainty and the alert_id, never a role or object name; the names are in privilege_drift_alert. No escalation.';

CREATE FUNCTION @extschema@.privilege_drift_notify_resolved()
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
  a         record;
  v_count   bigint := 0;
  v_is_super boolean;
  v_cleared_by text;
  v_read_accepted boolean :=
    pg_catalog.has_table_privilege('@extschema@.privilege_drift_accepted', 'SELECT');
BEGIN
  SELECT r.rolsuper INTO v_is_super
    FROM pg_catalog.pg_roles r
   WHERE r.rolname = current_user;
  v_is_super := coalesce(v_is_super, false);

  FOR a IN SELECT * FROM @extschema@.privilege_drift_alert ORDER BY subject LOOP
    -- A non-superuser cannot see pg_authid; an md5 role alert is merely not established for that
    -- caller and must not be cleared. The setting row has its own kind and can be cleared by any
    -- role because reset_val is readable.
    IF a.kind = 'md5 credential' AND NOT v_is_super THEN
      CONTINUE;
    END IF;

    -- An active acceptance clears a standing alert, so the finding can alert again when the
    -- acceptance expires.
    IF v_read_accepted AND EXISTS (
      SELECT 1 FROM @extschema@.privilege_drift_accepted x
       WHERE x.kind = a.kind AND x.object = a.object
         AND x.grantee = a.grantee AND x.privilege = a.privilege
         AND (x.expires_at IS NULL OR x.expires_at > pg_catalog.now())
    ) THEN
      v_cleared_by := 'accepted';
    ELSIF EXISTS (
      SELECT 1
        FROM @extschema@.privilege_drift() d
       WHERE d.certainty = 'certain'
         AND d.kind NOT IN ('superuser with no current session',
                            'login role with no current session',
                            'expired login role',
                            'untrusted language',
                            'login role owns objects')
         AND @extschema@.privilege_drift_subject(d.kind, d.object, coalesce(d.grantee, ''), d.privilege) = a.subject
    ) THEN
      CONTINUE;
    ELSE
      v_cleared_by := 'gone';
    END IF;

    DELETE FROM @extschema@.privilege_drift_alert x WHERE x.subject = a.subject;
    PERFORM pg_catalog.pg_notify('privilege_drift', json_build_object(
      'tool',       'pg_privilege_drift',
      'channel',    'privilege_drift',
      'event', 'cleared',
      'subject',    format('privilege %s #%s', a.kind, a.alert_id),
      'sampled_at', now(),
      'level',      a.level,
      'kind',       a.kind,
      'certainty',  a.certainty,
      'alert_id',   a.alert_id,
      'cleared_by', v_cleared_by
    )::text);
    v_count := v_count + 1;
  END LOOP;
  RETURN v_count;
END
$fn$;

COMMENT ON FUNCTION @extschema@.privilege_drift_notify_resolved() IS
  'Send cleared once for each stored alert whose subject is no longer a certain, alertable finding or is now accepted (cleared_by gone or accepted), then forget it.';

REVOKE EXECUTE ON FUNCTION @extschema@.privilege_drift_notify() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION @extschema@.privilege_drift_notify_resolved() FROM PUBLIC;
