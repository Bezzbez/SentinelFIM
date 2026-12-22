# User Guide

This guide follows the daily use of FIMS. [INSTALLATION.md](INSTALLATION.md) covers the
setup. Run every command from the project folder, with the virtual environment active.

## The idea in one paragraph

You approve the current state of some directories as the **baseline**. FIMS records the
SHA-256 hash and metadata of every file and signs the record. Later, it compares the
directories with that record, either when you ask (`verify`) or continuously
(`monitor`), and reports every difference as a **security event** with a severity. A
difference is not necessarily an attack: you decide whether it was legitimate, and if so,
approve a new baseline.

## Checking on demand

```powershell
python -m src.main verify
```

```text
Verified at:      2026-12-22T05:08:57+00:00
Baseline created: 2026-12-22T05:08:23+00:00
Baseline status:  version 1, authenticated

Summary
-------
NEW               1
MODIFIED          1
DELETED           1
METADATA_CHANGED  0
UNCHANGED         26
ERROR             0

Findings
--------
[DELETED] finance/report.pdf
  Baseline: 5d3aec1760881bd77f501e89882ce19154c62df43e2b41f47171136256c3bbcf
  Action:   Confirm that the removal was authorized; if not, restore the file.
[NEW] website/assets/upload.php
  Current:  11507a0e2f5e69d5dfa40a62a1bd7b6ee57e6bcd85c67c9b8431b36fff21c437
  Action:   Confirm that the file is expected; if not, isolate and examine it.
[MODIFIED] website/index.html
  ...

Assessment
----------
1 HIGH, 2 MEDIUM
[HIGH] website/assets/upload.php (executable-changed, file-changed)
```

| Category | Meaning | What to do |
|---|---|---|
| `NEW` | Not in the baseline | Find out who created it |
| `MODIFIED` | Different content | Compare with a backup; was it an update? |
| `DELETED` | In the baseline, missing now | Restore it if it was not removed on purpose |
| `METADATA_CHANGED` | Same content, other time or permissions | Usually harmless; check permission changes |
| `ERROR` | Could not be read | Check permissions; its state is unknown |

The exit code is 0 when nothing changed, 1 when something did, and 2 when the check
itself failed, which makes `verify` usable from scripts and Task Scheduler.

## Monitoring continuously

```powershell
python -m src.main monitor
```

The monitor first compares everything with the baseline, then reports changes within
about a second, and repeats a complete scan every five minutes in case a notification was
lost. Stop it with Ctrl-C. From another terminal:

```powershell
python -m src.main status
```

Only one monitor runs per project. It notices if the baseline is tampered with, and
starts using a newly approved baseline by itself.

## Reading events

Every event is logged to `logs/fims.log` and stored in `logs/fims.db`.

```powershell
python -m src.main events                         # the latest 20
python -m src.main events --alerts                # HIGH and CRITICAL (alert_severity)
python -m src.main events --severity MEDIUM --since 2026-12-01
python -m src.main events --search tool.ps1 --details
python -m src.main events --page 2
```

Severities, the rules behind them and the sequences FIMS recognizes (mass renames, mass
changes, changes undone quickly) are explained in [DETECTION.md](DETECTION.md). Every
event also tells how far it was checked: `CONFIRMED_VIOLATION`, `VERIFIED_CHANGE` or
`OBSERVED`.

## Approving changes

When every difference is legitimate, approve the current state:

```powershell
python -m src.main baseline --overwrite --reason "Installed update 2.4"
```

FIMS lists every change you are about to accept and asks for confirmation. Earlier
baselines are kept, signed, in `baselines/history/`:

```powershell
python -m src.main history
```

If a difference is not legitimate, do **not** approve it: restore the file from a backup
and investigate how it changed.

## Reports

```powershell
python -m src.main report                           # the latest verification, TXT
python -m src.main report --format json
python -m src.main report --summary --days 30       # security summary with recommendations
```

Reports are saved in `reports/` and never overwritten. [REPORTING.md](REPORTING.md)
describes their content.

## The dashboard

```powershell
python -m src.main password        # once
python -m src.main dashboard       # http://127.0.0.1:8765/
```

| Page | Use it to |
|---|---|
| Overview | See at a glance whether the monitor runs, the baseline is authentic and what happened recently |
| Alerts | Work through the HIGH and CRITICAL events |
| Events | Search, filter and sort every event |
| Files | See which files differ from the baseline, and verify now |
| Reports | Create, view and download reports and summaries |
| Settings | Change monitored directories, exclusions and detection thresholds |

The dashboard is reachable from this computer only, and cannot approve a baseline: that
stays on the command line, where the list of changes is shown. See
[DASHBOARD.md](DASHBOARD.md).

## Maintenance

| Task | Command |
|---|---|
| Check the event database | `python -m src.main database info` |
| Back it up, also while monitoring | `python -m src.main database backup D:\backup\fims.db` |
| Delete events older than a year | `python -m src.main database prune --older-than 365` |
| See where the key is | `python -m src.main key show` |
| Replace the key (for example after a suspected leak) | `python -m src.main key rotate` |
| Change the dashboard password | `python -m src.main password` |

Back up the key directory whenever you rotate the key.

## When something goes wrong

| Message | Meaning | What to do |
|---|---|---|
| `baseline ... was changed or damaged after it was approved`, `... is not the approved one`, `... signed with an unknown key` (BASELINE_TAMPERED) | The baseline is not the one you approved | Treat everything as suspicious. Find out who could write to `baselines/`; restore it from a backup, or approve a new one with `--replace-untrusted` after checking the files |
| `no key for baseline` | The key directory is missing or another one is in use | Restore the key directory from its backup, or check `FIMS_KEY_DIRECTORY` |
| `warning: the baseline is not authenticated` | A 1.x baseline | Approve a signed one with `baseline --overwrite` |
| `monitored directories or exclusions changed since the baseline was created` | The configuration differs from the baseline | Approve a new baseline for the new scope |
| `event database ...: database is locked` | Another program holds it | FIMS keeps the events and retries; they are always in the log file |
| `another monitor is already running` | Only one monitor per project | Use `status`, or stop the other one |
| Dashboard: "Too many wrong passwords" | Login paused after 5 failures | Wait; the pause is recorded as an event |

## Good practice

- Create the first baseline from a state you trust; FIMS trusts whatever it is shown.
- Keep a backup of the key directory offline, and never share it.
- Exclude files that change constantly (caches, temporary files), or their events will
  hide the important ones.
- Review alerts promptly, and approve new baselines only after reviewing every change.
- Monitor only systems you own or are authorized to administer.
