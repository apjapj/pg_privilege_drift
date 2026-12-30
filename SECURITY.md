# Security policy

## Supported versions

| Version | Supported | Why |
|---|---|---|
| 0.1.0 (unreleased) | **yes** | the current tree; the first release is not tagged yet |

Fixes are made on `main` and released as a new version. Released tags are not edited.

## Reporting a vulnerability

**Do not open a public issue.** There are two ways to report privately, and either is fine.

**By e-mail: security@slonik.vip.** This works today, and it keeps working: the
address does not depend on anything about this repository.

**By GitHub:** the **Report a vulnerability** button, on this repository's Security tab, under
Advisories. A report there is a private advisory that only you and the maintainers can see, and you
are credited on it. GitHub offers this on public repositories only, so it appears here once this
repository is public; the e-mail above is the channel that works either way.

Either way, please include the pg_privilege_drift version (`SELECT extversion FROM pg_extension WHERE extname =
'pg_privilege_drift'`), the PostgreSQL major version, the roles the statements ran as and their grants, and the
smallest set of statements that shows the problem.

You will get an acknowledgement within 7 days. This is a small project maintained in spare time, so
there is no fixed date for a fix; you will be told what is planned, and credited in the CHANGELOG
unless you ask not to be.

## What counts

pg_privilege_drift is pure SQL and runs inside the database with the privileges INSTALL.md describes, so the
issues that matter most are about privilege:

- a role reading something its grants should hide, for example `privilege_drift_history`,
  `privilege_drift_snapshot` or `privilege_drift_alert` without a grant;
- `privilege_drift_sample()`, `privilege_drift_prune()`, `privilege_drift_notify()` or
  `privilege_drift_notify_resolved()` usable to do more than its documented grants, including clearing
  an alert the caller cannot see (no function is `SECURITY DEFINER`, and every function pins
  `search_path`);
- a role able to write history, clear an alert or prune without the grant INSTALL.md says it needs;
- a role able to read a credential hash through the reader; the tool reads only the three-character
  `md5` prefix of `pg_authid.rolpassword`, and only as a superuser;
- an update script that changes or drops grants silently.

Privilege findings shown to a role that is entitled to see them are not a vulnerability, and neither is a
monitoring query's cost on a large server; those are ordinary issues.
