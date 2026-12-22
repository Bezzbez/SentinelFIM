# FIMS 1.x Audit and 2.0 Upgrade Plan

Date: 2026-12-21. Status: **plan approved; stages 1 to 9 implemented.** Sections 1 to 6 describe
FIMS 1.x as it was before that. At the owner's request, stages are not committed to Git;
stage 0 was replaced by a ZIP copy of the original project.

Findings marked *tested* were reproduced on a scratch copy of the project (Windows 11,
Python 3.14.3). Findings marked *read* come from reading the code only.

## 1. Current architecture

About 1,050 lines in ten flat modules under `src/`, standard library only.

```text
main.py ── config_loader.py ──> Config
   │
   ├─ baseline:  scanner.scan ──> baseline.create_baseline ──> save_baseline
   ├─ scan:      scanner.scan ──> stdout
   ├─ verify:    load_baseline + scanner.scan ──> monitor.compare
   │                 └─> log findings, print, reporter.save_latest
   └─ report:    reporter.load_latest ──> reporter.save_report (JSON or TXT)

Shared: models.py (frozen dataclasses), storage.py (atomic writes, JSON checks),
        hashing.py (chunked SHA-256), logger_config.py (JSON Lines log)
```

Dependencies point one way, there are no import cycles, and the comparison logic in
`monitor.py` does no input or output. The real-time watcher can reuse it as it is.

## 2. Existing functionality

- Commands `baseline`, `scan`, `verify` and `report`, with exit codes 0, 1 and 2.
- Categories NEW, MODIFIED, DELETED, METADATA_CHANGED, UNCHANGED and ERROR.
- Already in place although the 2.0 brief lists them as new work: structured JSON
  logging, link and junction handling, detection of files that change while being read,
  atomic baseline writes, strict validation of the configuration and the baseline, and
  protection against log and report forging through file names.

## 3. Code quality

The code is consistent, typed and documented. There is no significant duplication and
there are no unnecessary dependencies.

| ID | Finding | Evidence |
|---|---|---|
| Q1 | The 1 MiB read buffer dominates scans of small files. 2,000 files of 4 KiB: 1.98 s, against 0.56 s with 64 KiB chunks | tested |
| Q2 | Ctrl-C escapes `main()` as a traceback and is not logged. Continuous monitoring needs a clean shutdown | tested |
| Q3 | `config_loader.py` requires every key and rejects unknown ones. New 2.0 settings must be optional, or existing configuration files stop working | read |
| Q4 | `log_event` hides write failures: the caller is not told that the log is full | tested |
| Q5 | `fims.log` grows without limit | read |
| Q6 | A rename appears as an unrelated DELETED and NEW pair | tested |

Measured scan times, 4 KiB files:

| Files | First scan after creating them | Later scans |
|---|---|---|
| 1,000 | 11.3 s | 1.2–1.3 s |
| 10,000 | 110.3 s | 11.3–11.5 s |

The cause of the slow first scan was not established; antivirus scanning of new files is
a plausible one. One 512 MiB file took 0.87 s with a peak of 2.1 MiB of Python memory.

## 4. Security

| ID | Severity | Finding | Evidence |
|---|---|---|---|
| S1 | High | The baseline is not authenticated. After changing a file and its baseline entry, `verify` returned 0. Already documented as a known limitation | tested |
| S2 | High | `baseline --overwrite` accepts tampered files without showing what changed, and keeps no previous version. The only trace is a log line | tested |
| S3 | High | The configuration is not protected. Removing a directory from it and pointing `baseline_directory` elsewhere gave a clean `verify` | tested |
| S4 | Medium | Excluded items are never mentioned. `payload.tmp` and an executable inside `.git` left `verify` at 0 with no notice | tested |
| S5 | Medium | `latest_verification.json` is not authenticated. After editing it, `report` wrote a clean report | tested |
| S6 | Medium | NTFS alternate data streams are missed once the modification time is restored | tested |
| S7 | Medium | Windows permission changes are missed. Granting Everyone full control left `verify` at 0 | tested |
| S8 | Low | Two simultaneous `baseline` commands without `--overwrite` can both succeed, because the check and the write are separate steps | tested |
| S9 | Low | New empty directories are not reported | tested |
| S10 | Low | Logs, reports and baselines reveal paths and hashes, and only inherit the permissions of their folder. Git already ignores them | read |

Areas checked without finding a problem:

- **Path traversal:** baseline paths outside the scope are rejected.
- **Links:** symbolic links and junctions are recorded and never followed.
- **File swaps:** a file replaced while being opened is reported as an error.
- **Injection:** control characters in file names cannot forge log or report lines.

## 5. Testing

137 tests passed and 1 was skipped (named pipes, POSIX only). Coverage is 98% of
statements and branches combined.

Missing:

- An end-to-end test for each of S1–S9. High coverage did not reveal them.
- Concurrency, interruption and log-failure tests.
- Repeatable performance tests.
- Any run on Linux, which the README already states.
- `test_running_inside_virtual_environment` will fail wherever no virtual environment is
  used, such as a typical CI job or container.

## 6. Repository

- **Nothing is committed.** The repository has no commits, so there is no history to
  preserve and no way back if a change goes wrong.
- No remote is configured, and the GitHub CLI is not installed.
- `.gitignore` covers keys and generated data, but not SQLite files.

## 7. Component classification

| Component | Decision | Change |
|---|---|---|
| `scanner.py` | EXTEND | Make single-file inspection public for the watcher; count exclusions (S4) |
| `hashing.py` | IMPROVE | Smaller default chunk, after measuring large files too (Q1) |
| `monitor.py` | KEEP | Reused for reconciliation |
| `baseline.py` | EXTEND | Format 2 with HMAC, versions and history (S1, S2, S8) |
| `storage.py` | KEEP | |
| `models.py` | EXTEND | Optional configuration fields |
| `config_loader.py` | EXTEND | Optional settings with safe defaults (Q3) |
| `logger_config.py` | IMPROVE | Rotation; report write failures (Q4, Q5) |
| `reporter.py` | EXTEND | Event-based reports; authenticated latest result (S5) |
| `main.py` | EXTEND | New commands; Ctrl-C handling (Q2) |
| Existing tests | KEEP | They are the regression suite |

Nothing needs to be replaced.

## 8. Proposed architecture

```text
src/
  (the ten existing modules, at their current paths)
  realtime/    watcher.py  event_handler.py  event_queue.py
  security/    key_manager.py  authentication.py
  detection/   events.py  detector.py  severity.py  correlation.py
  database.py
  dashboard/   app.py  auth.py  templates/  static/
```

```text
watchdog ─> event_queue (debounce, bounded) ─> inspect file ─┐
                                                             ├─> detector ─> SQLite ─> dashboard
timer ────> scan + compare with the baseline ────────────────┘       └─────> log     └─> reports
```

### Differences from the brief

| Topic | Decision | Reason |
|---|---|---|
| `src/core/` | Do not create it | Moving working modules breaks every import and adds no behaviour |
| Dependencies | `watchdog` and Flask, imported only by the commands that need them | The four existing commands keep working without them |
| Event types | Add `FILE_METADATA_CHANGED` | The brief omits it, and FIMS already detects this |
| Stage order | Define the event structure in stage 1 | The watcher needs it; stages 3 and 4 then add rules and storage |
| Chart.js | Ship a local copy | Works offline and allows a strict content security policy |

### Key design rules

**Verification status.** `OBSERVED` means the operating system sent a notification.
`VERIFIED_CHANGE` means the file was hashed and differs. `CONFIRMED_VIOLATION` means it
differs from an *authenticated* baseline. None of them means "malicious".

**Lost notifications.** If the queue or the operating system buffer overflows, FIMS
records it and runs a full reconciliation. It never drops events silently.

**HMAC key.** Stored outside the project, in a per-user directory with restricted
access, or in a directory chosen through an environment variable. The highest baseline version seen
is stored next to the key, so that restoring an older signed baseline is detected.

**Existing baselines.** Format 1 still loads, marked UNAUTHENTICATED. Once a key exists,
format 1 is refused until it is migrated explicitly; otherwise an attacker could simply
remove the signature.

**Configuration.** The signed baseline already contains the scope. Tying the trust record
to the location of the configuration, and listing scope changes before a new baseline is
approved, addresses S3.

**Dashboard.** Listens on 127.0.0.1 only and requires a login. Monitored directories can
be chosen only within roots that the configuration file allows, because free choice would
give the browser access to the whole filesystem. Creating or replacing a baseline stays
in the command line.

### Limits that will remain

- An attacker running as the same user, or as administrator, can read the key.
- S6 and S7 need Windows-specific code. They will be documented as limitations and
  reconsidered after stage 7.
- FIMS cannot tell who made a change.

## 9. Roadmap

Every stage ends with the full test suite passing and updated documentation.

Q4 and Q5 (log write failures and rotation) moved to stage 4: rotating a log that two FIMS
processes have open fails on Windows, and the database will then be the main event store.

| Stage | Work | Finished when |
|---|---|---|
| 0 | Keep a copy of the original project (done) | The original version can be restored |
| 1 (done) | `monitor` command, event structure, queue, reconciliation; Q1, Q2, S4 | Create, modify, delete, move and burst tests pass on real files |
| 2 (done) | Keys, HMAC, rotation, history, migration; S1, S2, S3, S5, S8 | Forgery, rollback and downgrade tests fail closed |
| 3 (done) | Detection rules, severity, correlation | Every severity traces to a documented rule |
| 4 (done) | SQLite with migrations, search, pagination | Injection and corrupted-database tests pass |
| 5 (done) | Dashboard | Login, CSRF and authorization tests pass; checked in a browser |
| 6 (done) | Reports built from events | Same data gives the same report |
| 7 (done) | Security and performance assessment | Measured results in `TESTING.md` |
| 8 (done) | Remaining documentation, screenshots | A new user can follow it |
| 9 (done, not published) | License, CI proposal, release | Nothing secret or personal in the repository |

## 10. Files

**Preserved:** `monitor.py`, `storage.py`, `src/__init__.py`, the demo files,
`.gitattributes`, `pytest.ini`, and the behaviour covered by the existing tests.

**Modified:** `scanner.py`, `hashing.py`, `baseline.py`, `models.py`,
`config_loader.py`, `logger_config.py`, `reporter.py`, `main.py`, `config/config.json`,
`requirements.txt`, `.gitignore`, `README.md`, `docs/requirements.md` (it currently
rules out real-time monitoring and runtime dependencies), and
`tests/test_environment.py` (the virtual environment check).

**Created:** the modules in section 8 with their tests, `requirements-dev.txt`, and
`ARCHITECTURE`, `INSTALLATION`, `USER_GUIDE`, `SECURITY`, `THREAT_MODEL`, `TESTING` and
`DEVELOPMENT` in `docs/`.
