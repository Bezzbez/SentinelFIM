# Testing and Assessment

This document describes the automated tests, the security assessment and the measured
performance of FIMS 2.0. All results were obtained on the development computer, on
synthetic data in temporary directories; nothing here is estimated.

## Test environment

| | |
|---|---|
| Computer | AMD Ryzen 5 4600H (6 cores, 12 threads), 31 GiB RAM, NVMe SSD |
| System | Windows 11 Home, Microsoft Defender real-time protection **on** |
| Python | 3.14.3 in a virtual environment; packages as pinned in `requirements-dev.txt` |
| Not tested | Linux, macOS, network drives, other antivirus products |

## Automated tests

```powershell
python -m pytest                     # about 2 minutes
python -m coverage run -m pytest; python -m coverage report
```

Result on 2026-12-22: **514 passed, 3 skipped** (POSIX-only tests), in about 95 seconds; branch
coverage **95 %** of `src/`. pyflakes and pycodestyle report nothing.

| File | Tests | Covers |
|---|---|---|
| `test_scanner.py`, `test_hashing.py` | 17 | Walking directories, links, junctions, swaps during reading, unreadable paths, named pipes, chunked hashing |
| `test_comparison.py`, `test_baseline.py` | 16 | Classification of changes, baseline format, atomic saving, paths outside the scope |
| `test_trusted_baseline.py` | 37 | HMAC, forgery, rollback, downgrade, deletion, key rotation, history, concurrent approval, key directory permissions |
| `test_detection.py` | 17 | Severity rules, sequences, documentation of every rule |
| `test_watcher.py`, `test_event_queue.py`, `test_event_handler.py`, `test_monitoring.py` | 65 | Notifications, debouncing, overflow, moves, recovery, real monitor processes |
| `test_database.py`, `test_logger.py` | 34 | Storage, filters, pages, injection, schema upgrades, damaged files, concurrent writers, log rotation |
| `test_reporter.py`, `test_summary.py` | 34 | Reports, security summaries, reproducibility, escaping |
| `test_dashboard.py` | 56 | Login, sessions, CSRF, host check, headers, every page, settings, real server |
| `test_main.py`, `test_config_loader.py`, `test_environment.py` | 30 | Commands, exit codes, configuration validation |
| `test_security.py` | 3 | Passwords, file contents and hostile file names followed through every output |
| `test_architecture.py` | 2 | Every package imports only from the packages below it |

Many tests are parametrized, so pytest counts more cases than functions. They use real
files in pytest's temporary directories, real processes for the monitor and the server,
and never the user's keys (`tests/conftest.py` redirects the key directory).

Tests that cannot run on Windows are skipped there with a stated reason (POSIX
permissions, named pipes); they have not run yet, since nothing was tested on Linux.

## Security assessment

Each threat in [THREAT_MODEL.md](THREAT_MODEL.md) names the tests that check its
mitigation. The categories asked for in the project brief map to them as follows:

| Category | What is tested | Tests |
|---|---|---|
| Path traversal | Report names with `..`, encoded separators, drive paths, NUL, streams; links in the report directory; baseline paths outside the scope; dashboard directories outside `allowed_roots`, junctions and UNC paths | `test_dashboard.py::test_other_files_cannot_be_read`, `test_link_in_the_report_directory_is_ignored`, settings tests; `test_baseline.py::test_rejects_paths_outside_the_scope` |
| Symbolic links | File and directory links recorded, not followed; root replaced by a link; file swapped for a link before opening | `test_scanner.py` (4 tests), `test_event_handler.py` |
| Malformed baseline | Not JSON, wrong types, missing fields, unknown fields, damaged signature, wrong format version | `test_baseline.py`, `test_trusted_baseline.py::test_damaged_baseline`, `test_malformed_authentication_is_rejected` |
| Tampering | Every field changed, old baseline restored, signature removed, baseline deleted, verification forged, archive swapped | `test_trusted_baseline.py` (12 tests), `test_dashboard.py::test_tampered_baseline` |
| Authentication failures | Wrong password, damaged password file, growing delays, lockout recorded as an event | `test_dashboard.py::test_repeated_wrong_passwords`, `test_delay_grows_and_ends`, `test_damaged_password_file_lets_nobody_in` |
| Session security | Cookie flags, new ID at login, idle and absolute expiry, logout, password change, session limit | `test_dashboard.py::test_cookie_is_protected`, `test_cookie_changes_at_login`, `test_sessions_end`, `test_number_of_sessions_is_limited` |
| CSRF | Every form without or with a wrong token; GET never changes state | `test_dashboard.py::test_forms_of_other_sites_are_refused`, `test_actions_cannot_be_started_by_a_link` |
| SQL injection | Search text, filters and sort keys with SQL; file names with SQL through the whole chain | `test_database.py::test_search_text_is_only_text`, `test_dashboard.py::test_hostile_filters_are_only_text`, `test_security.py::test_hostile_file_names_stay_text_everywhere` |
| Unauthorized dashboard actions | Every page and action without a login; other host names; settings without the password; directories outside `allowed_roots` | `test_dashboard.py::test_every_page_needs_a_login`, `test_other_host_names_are_refused`, settings tests |
| Race conditions | Two baselines approved at once; reading while approving; files changed during hashing; two verifications at once; several database writers; two processes writing the log | `test_trusted_baseline.py`, `test_scanner.py`, `test_dashboard.py::test_only_one_verification_at_a_time`, `test_database.py::test_several_writers_and_a_reader`, `test_logger.py` |
| Resource exhaustion | Event floods (bounded queue), huge requests, unreasonable page sizes, session limit, deeply nested JSON, large files | `test_event_queue.py`, `test_dashboard.py::test_large_request_is_refused`, `test_database.py::test_unreasonable_pages_are_refused`, measurements below |
| Logging information exposure | Keys, passwords and file contents never in output, logs, database or reports; key directory hidden in summaries; control characters escaped | `test_trusted_baseline.py::test_secret_never_appears_in_output_or_project_files`, `test_security.py`, `test_summary.py`, `test_reporter.py` |

### Manual checks

| Check | Result |
|---|---|
| Deeply nested JSON (200,000 levels) as configuration, baseline, trust record, latest verification and monitor status | Each refused with a clear message and exit code 2; no crash |
| Dashboard in Microsoft Edge: login, overview, live refresh, sorting, verification, reports, settings, phone width | No console errors, no request to another host |
| Dashboard port already in use by another program | Refused to start; Windows exclusive address use prevents port sharing |
| Server header and error pages | No version disclosed; details hidden from visitors who are not logged in |

### Findings fixed during the assessment

| Finding | Fix |
|---|---|
| Paging links in the dashboard accepted `_scheme` and similar parameters, which could produce a `javascript:` link | Links are built only from a whitelist of filter names |
| A request with a foreign `Host` header caused an internal error instead of a refusal | The host is checked first and refused with status 400 |
| The overview took 4 to 12 s with a million events | New indexes (schema version 2); now 0.14 to 1.6 s |
| A test of the event search failed now and then (once in 4 runs when reproduced): its search text could also occur in a random event ID | The test searches for text that only a path can contain; the search itself was correct |
| A missing baseline was reported as "Not usable" (critical), alarming new users | Shown as "Missing" with what to do, unless a baseline was approved before, which stays critical |

## Performance

Each command ran as its own process. Times are wall-clock; CPU is user plus system time
of the FIMS process; memory is its peak working set. Files contain random data.

### Directories of small files (4 KiB each)

| Files | First `baseline` after the files were written | `baseline` again | `verify` | `verify` with 1 % changed | Peak memory |
|---|---|---|---|---|---|
| 100 | 0.9 s | 0.2–0.8 s | 0.2–1.9 s | 1.0–2.5 s | 26 MiB |
| 10,000 | 64–98 s (CPU 6–7 s) | 2.0–3.2 s | 2.2–3.8 s | 2.9–4.6 s | 45 MiB |
| 50,000 | 465 s (CPU 33 s) | 10.0 s | 10.8–11.5 s | 11.6 s | 119 MiB |

Ranges cover the runs made: two for 100 and 10,000 files, one (with two verifications)
for 50,000. **The first read of freshly written files is slow because of the
antivirus, not FIMS**: Defender scans each new file when it is first opened, so the
process spends most of that time waiting (CPU time is a small fraction of the wall time),
and reading the same files again is 30 to 45 times faster. Expect the first baseline of a
newly copied tree to take longer on any computer with real-time antivirus scanning.

Afterwards, FIMS checks about 4,500 to 5,000 small files per second on one core, and
memory grows by about 1.9 KiB per file, for the baseline held in memory.

### Large files

| File | `baseline` | `verify` | Peak memory |
|---|---|---|---|
| 1 GiB | 0.96 s | 0.93 s | 26 MiB |
| 4 GiB | 3.65 s | 3.31 s | 26 MiB |

About 1.2 GiB/s; memory does not depend on the file size, because files are hashed in
256 KiB chunks. The files had just been written, so they were probably read from the
operating system's cache; a cold read is limited by the disk.

### Real-time monitoring under load

The monitor watched 10,000 existing files (default settings: 1 s debounce, complete scan
every 5 minutes). Then 5,000 new files were written in one folder, all modified, and the
folder deleted. "Recorded" means stored in the event database, counted by distinct path.

| Step | Duration of the change | All 5,000 events recorded after |
|---|---|---|
| Create 5,000 files | 4.5 s | 44 s |
| Modify them all | 3.3 s | 44 s |
| Delete the folder | 1.1 s | 8 s |

No event was lost, the queue did not overflow, and FIMS added one HIGH `mass-change`
sequence for the burst (each burst is reported once). Creations and modifications are
slower than deletions because FIMS reads and hashes every file, and these were again
freshly written files that the antivirus scanned on first access.

| Monitor process | Measured |
|---|---|
| Start with 10,000 files (complete scan) | 2.3 s, CPU 2.4 s |
| Idle for 2 minutes | no measurable CPU (2.34 s in total after 128 s, against 2.38 s after 8 s) |
| The burst run above, 129 s in total | CPU 37 s, peak memory 44 MiB |
| Complete scan every 5 minutes, 10,000 files | about 2.2 s CPU each (as `verify`), under 1 % of one core on average |

Each event was also printed and written to the log, which is part of the measured time.

### Event database and dashboard

Measured in stages 4 and 5 with 1,000,000 synthetic events over 89 days; details in
[DATABASE.md](DATABASE.md) and [DASHBOARD.md](DASHBOARD.md).

| Operation | Time |
|---|---|
| Filters and pages | under 0.3 s |
| Text search | 0.9 s |
| Upgrading the schema to version 2 | 8 s |
| Deleting 504,000 events (`database prune`) | 29 s |
| Dashboard overview, 24 hours / 90 days | 0.14 s / 1.6 s |
| Dashboard alerts and history, first page | 0.03 s |

A million events use about 450 MiB on disk.

## Known gaps

- Nothing was tested on Linux or macOS; the CI workflow in `.github/workflows/tests.yml`
  runs the suite on Ubuntu as well, but has not run yet.
- Performance was measured on one computer, with one antivirus product.
- No independent penetration test or code review was done. The security tests check the
  threats that were identified; they cannot show that there are no others.
