# Requirements and Design Decisions

## Scope

FIMS checks the integrity of authorized directories, on demand or continuously. It
does not identify who made a change, or prevent changes.

## Functional requirements

| ID | Requirement |
|---|---|
| FR-1 | Recursively scan authorized directories, applying exclusions |
| FR-2 | Compute SHA-256 using chunked reading |
| FR-3 | Create, save, load and validate baselines |
| FR-4 | Classify each file into one of the categories below |
| FR-5 | Log events with timestamp, path, category, hashes and status |
| FR-6 | Generate JSON and TXT reports with recommended actions |
| FR-7 | Provide the `baseline`, `scan`, `verify`, `report`, `monitor`, `status`, `history`, `key`, `events`, `database`, `password` and `dashboard` commands |
| FR-8 | Monitor continuously, combining notifications with periodic complete scans |
| FR-9 | Report when monitoring is interrupted and restored, including after a crash |
| FR-10 | Mention excluded items in every verification |
| FR-11 | Authenticate baselines, and refuse forged, older or unsigned ones |
| FR-12 | Show the changes that a new baseline accepts, and keep the previous ones |
| FR-13 | Give each event a severity that follows from a documented rule |
| FR-14 | Recognize suspicious sequences of events |
| FR-15 | Store events in a database, and search, filter and page through them |
| FR-16 | Limit the size of the log file |
| FR-17 | Show monitoring, events, files, reports and settings in a web dashboard that requires a login |
| FR-18 | Summarize a period in JSON and TXT, with recommendations; the same data gives the same summary |

## Non-functional requirements

| ID | Requirement |
|---|---|
| NFR-1 Security | Never write to monitored directories; validate all external input |
| NFR-2 Reliability | One unreadable file never aborts a scan and is always reported |
| NFR-3 Performance | Memory use does not grow with file size |
| NFR-4 Portability | Run on Windows and Linux, documenting differences |
| NFR-5 Maintainability | Modular; only `monitor` needs more than the standard library |
| NFR-6 Testability | Tests use temporary directories only |

## Change categories

| Category | Meaning |
|---|---|
| NEW | Present now, absent from the baseline |
| MODIFIED | Content hash differs from the baseline |
| DELETED | In the baseline, absent now |
| METADATA_CHANGED | Same content hash, different metadata |
| UNCHANGED | No detected difference |
| ERROR | The file could not be inspected |

## Command behavior

| Command | Behavior |
|---|---|
| `baseline` | Create and sign a trusted snapshot; refuse to overwrite one without an explicit flag |
| `scan` | List current files and hashes without comparing them |
| `verify` | Compare the current state with the baseline |
| `report` | Produce JSON or TXT from the latest verification, or with `--summary` a security summary of a period |
| `monitor` | Report changes as they happen; only one monitor can run at a time |
| `status` | Show whether the monitor is running, and its latest figures |
| `history` | List and check the previous baselines |
| `key` | Show where the signing key is, or replace it |
| `events` | Search the recorded events |
| `database` | Check, back up or shorten the event database |
| `password` | Set the password of the dashboard |
| `dashboard` | Serve the dashboard on 127.0.0.1 until Ctrl-C |

Exit codes: 0 when there is nothing to report, 1 for differences or unreadable paths,
2 when the command failed, 130 when it was interrupted. `status` returns 0 only if the
monitor is running.

## Design decisions

| Decision | Reason |
|---|---|
| Separate `config_loader.py` | Configuration is untrusted input, validated in one place |
| Separate `storage.py` | Atomic writes and validation of saved JSON are shared by baselines and results |
| Separate `models.py` | Modules share one definition of each data structure |
| Links are not followed by default | A link could lead the scanner out of scope or into a loop |
| Output directories may not be inside a monitored directory | Keeps monitoring data separate from monitored data |
| Files below an unreadable directory are ERROR, not DELETED | Their state is unknown |
| `verify` refuses a baseline made with other directories or exclusions | Newly excluded files would look deleted |
| `baseline` fails if a monitored directory cannot be scanned | A disconnected drive must not replace a good baseline |
| Python 3.12.4 or later | 3.12 provides `Path.is_junction()` for detecting Windows junctions; 3.12.4 makes the key directory private on Windows |
| Notifications only say which path to inspect | They can be duplicated, reordered or lost; the state of the file cannot |
| `monitor` reuses the comparison of `verify` | Both commands classify a change the same way |
| A full queue is replaced by a complete scan | Bounds memory without silently dropping changes |
| Each monitored directory is identified at every check | A renamed directory stays watched under its new name, without any error |
| Reads do not trigger notifications | FIMS reads the files itself, and could otherwise react to its own work |
| The monitor keeps the baseline in memory | Only a newly approved baseline can influence a running monitor |
| The approved version number is stored next to the key | An older baseline has a valid signature too |
| The trust record belongs to the location of the configuration | Editing the configuration cannot escape it |
| No key in an environment variable | Child processes and crash reports would receive it |
| `verify` and `monitor` share the detection engine | The same change has the same severity in both |
| The log file is the complete record, the database a searchable copy | A damaged database must not stop monitoring or hide an event |
| The log file is open only while writing | Windows does not rename an open file, which prevents rotation |
| The dashboard cannot approve a baseline | Approval decides what is normal, so it stays with someone at the computer |
| The dashboard adds directories only inside `allowed_roots` | A session must not open the whole filesystem |
| Dashboard sessions are kept in memory | Logging out, a new password and a restart end them for certain |
| The database is in the log directory by default | Existing configurations keep working |
| The first scan never counts as a mass change | It finds differences of any age at once |
| Baselines are signed with HMAC, not a digital signature | The same person approves and verifies, and the standard library suffices |

## Limitations of real-time monitoring

- Notifications carry no proof. A missed one is found by the next complete scan, so the
  scan interval is the longest delay to expect.
- Several changes to one file within the debounce time are reported as one.
- A move into or out of the monitored directories appears as a creation or a deletion, as
  does any move found by a complete scan.
- A new link is not reported as an event; `verify` lists it. A file replaced by a link is
  reported as deleted.
- FIMS opens a file to hash it. On Windows, another program that renames or deletes the
  file at that moment can be refused.
- Permission and alternate data stream changes are at most `OBSERVED`, and only while the
  monitor runs. `verify` does not detect them.

## Threat model

**In scope:** accidental changes, an attacker who can modify the monitored files, the
baseline and the configuration but cannot read the signing key, malformed baseline
files, and malicious paths or links.

**Out of scope:** administrator- or kernel-level attackers, attackers who can read the
signing key or replace FIMS itself, and memory-only malware.

See [SECURITY.md](SECURITY.md) for how the baseline is protected and what this cannot
prevent.
