# defects: re-injecting the bugs the tests already caught

Each pair here is one defect: `<id>.patch` reverses the fix against
`pg_privilege_drift--0.1.0.sql`, and `<id>.meta` names the test that must fail while the patch is
applied. `scripts/check-defects.sh` runs the named test on the pristine tree (the control, which must
pass) and on the patched tree (which must fail), then reports how many recorded defects are still
caught.

```
make defects PG=14
make defects PG=18
```

A defect the suite no longer catches is a regression: the command exits non-zero. A defect that
cannot run is reported and never counted as caught.

| id | found | test |
|---|---|---|
| `public-execute-non-secdef` | Stage 2 Diagnose review, 2026-11-06 | `test/02_diagnose.sql` |
| `public-usage-baseline` | Stage 2 Diagnose review, 2026-11-06 | `test/02_diagnose.sql` |
| `clear-md5-not-established` | complete audit, 2026-11-07 | `test/10_alert_md5_guard.sql` |
| `pinned-search-path` | Stage 2 Diagnose review, 2026-11-06 | `test/02_diagnose.sql` |
| `command-includes-review` | Stage 3 Act review, 2026-11-06 | `test/03_command.sql` |
| `sample-never-clean` | v0.2 data-plane review, 2026-11-06 | `test/05_review.sql` |
| `alert-includes-review` | v0.2 alert-plane review, 2026-11-06 | `test/06_alert.sql` |
| `membership-no-chain` | PR 1 five-findings review, 2026-11-07 | `test/08_new_findings.sql` |
| `column-acl-ignored` | PR 1 five-findings review, 2026-11-07 | `test/08_new_findings.sql` |
| `procedure-uses-function` | PR 2 variant review, 2026-11-07 | `test/09_variants.sql` |
| `membership-revoke-skips-path` | power-paths review, 2026-12-28 | `test/08_new_findings.sql` |
| `predefined-revoke-skips-path` | power-paths review, 2026-12-28 | `test/11_power_paths.sql` |
| `superuser-secdef-any-owner` | power-paths review, 2026-12-28 | `test/11_power_paths.sql` |
| `changes-ignores-certainty` | changes review, 2026-12-28 | `test/12_changes.sql` |
| `changes-baseline-after-start` | changes review, 2026-12-28 | `test/12_changes.sql` |
| `accepted-never-expires` | accepted-findings review, 2026-12-28 | `test/13_accepted.sql` |
| `accepted-keeps-standing-alert` | accepted-findings review, 2026-12-28 | `test/13_accepted.sql` |
| `sample-counts-accepted` | accepted-findings review, 2026-12-28 | `test/13_accepted.sql` |
| `search-path-extension-first` | family release audit (FAM-2), 2026-12-28 | `test/14_search_path_hijack.sql` |
| `payload-names-object` | security audit before release (PD-1), 2026-12-28 | `test/15_alert_listener.sql` |
