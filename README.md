# File Integrity Monitoring System (FIMS)

FIMS detects created, modified, moved and deleted files by comparing SHA-256 hashes with
a signed baseline, on demand or in real time. It grades every change by severity,
recognizes patterns such as ransomware-like mass renames, keeps a searchable event
history, and shows everything in a local web dashboard.

![The dashboard overview, with synthetic data](docs/images/overview.png)

> **Status:** version 2.0. Developed and tested on Windows 11 with Python 3.14; Linux and
> macOS have not been tested yet. A defensive tool for systems you own or administer.

## Features

| | |
|---|---|
| **Baseline you can trust** | HMAC-SHA256 signature with a key kept outside the project; rollback and downgrade protection; signed history; key rotation |
| **Real-time monitoring** | File system notifications, debouncing, a bounded queue, and periodic complete scans that catch anything the notifications missed |
| **Graded events** | INFO to CRITICAL from documented rules, mapped to MITRE ATT&CK techniques; sequences such as mass renames, mass changes and reverted changes |
| **Event history** | SQLite with schema migrations; filters and pages over a million events in under 0.3 s, text search in about 1 s |
| **Web dashboard** | Local only, password with scrypt, server-side sessions, CSRF tokens, strict CSP; an overall verdict, charts, severity mix, most active paths, alert feed, events, files, reports and settings |
| **Reports** | Verification reports and period summaries with recommendations, in JSON and TXT, reproducible from the same data |
| **Careful with data** | Never stores file contents, keys or passwords in logs and reports; hostile file names are escaped everywhere |

## Quick start (Windows PowerShell)

Requires Python 3.12.4 or later.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

python -m src.main baseline --reason "First baseline"   # approve the current state
python -m src.main verify                               # compare with it
python -m src.main monitor                              # or watch continuously
```

The included configuration monitors the demonstration folder `monitored_files/`. To monitor
your own directories, copy it to `config/me.local.json`, which Git ignores, and pass
`--config config/me.local.json` before each command. Do not put real paths in
`config/config.json`: it is published with the repository.
[INSTALLATION.md](docs/INSTALLATION.md) covers the setup in detail, including **backing up
the signing key**.

## Commands

```powershell
python -m src.main baseline              # create or replace (--overwrite) the trusted snapshot
python -m src.main verify                # compare the current state with it
python -m src.main monitor               # watch continuously, until Ctrl-C
python -m src.main status                # is the monitor running?
python -m src.main events --alerts       # search the recorded events
python -m src.main report --summary      # security summary of the last 7 days (--days 30)
python -m src.main report --format json  # report of the latest verification
python -m src.main password              # set the dashboard password
python -m src.main dashboard             # http://127.0.0.1:8765/
python -m src.main database info         # check the event database (also: backup, prune)
python -m src.main history               # list and check the previous baselines
python -m src.main key show              # where the signing key is (never the key itself)
python -m src.main key rotate            # replace the signing key
python -m src.main scan                  # list current files and hashes
```

| Exit code | Meaning |
|---|---|
| 0 | Nothing to report |
| 1 | Differences found, or some paths could not be read |
| 2 | The command failed, for example because there is no baseline |
| 130 | Interrupted with Ctrl-C |

A monitor event looks like this; the last word tells how far FIMS could check it, and none
of them means that the change is malicious:

```text
2026-12-21T19:30:37+00:00 MEDIUM FILE_MODIFIED monitored_files/welcome.txt [REALTIME, CONFIRMED_VIOLATION]
```

The [user guide](docs/USER_GUIDE.md) explains the daily use.

## Documentation

| Document | Content |
|---|---|
| [Installation](docs/INSTALLATION.md) | Requirements, setup, key backup, running at logon, upgrading |
| [User guide](docs/USER_GUIDE.md) | Verifying, monitoring, events, approving changes, troubleshooting |
| [Architecture](docs/ARCHITECTURE.md) | Modules, data flows, where data lives |
| [Security](docs/SECURITY.md) | How the baseline is protected, and what that does not prevent |
| [Threat model](docs/THREAT_MODEL.md) | Assets, actors, threats, mitigations and residual risks |
| [Detection](docs/DETECTION.md) | Severities, rules, sequences and how to tune them |
| [Dashboard](docs/DASHBOARD.md) | Pages, configuration and security measures |
| [Database](docs/DATABASE.md) | Event store, log file, backup and retention |
| [Reporting](docs/REPORTING.md) | Reports and security summaries |
| [Testing](docs/TESTING.md) | Test suite, security tests and measured performance |
| [Development](docs/DEVELOPMENT.md) | Setup, conventions, adding rules |
| [Release checklist](docs/RELEASE.md) | Publishing on GitHub without leaking anything |
| [Requirements](docs/requirements.md) and [audit](docs/AUDIT.md) | Design decisions and the 2.0 upgrade plan |

## Testing

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest
```

More than 500 tests cover the commands, a real monitor process, a real dashboard server,
and attacks such as forged and rolled-back baselines, CSRF, DNS rebinding, SQL and
template injection through file names, and path traversal.
[TESTING.md](docs/TESTING.md) lists them by threat, with measured performance.

## Limitations

- **The signing key is a file.** An attacker who can read it, such as an administrator or
  a program running under your account, can forge a baseline. See
  [SECURITY.md](docs/SECURITY.md) for ways to reduce this risk.
- The event database, the log and reports are not authenticated.
- FIMS detects changes; it does not prevent them, and cannot tell who made them.
- Detection rules are heuristics: legitimate updates cause alerts, and an attacker who
  knows the thresholds can stay below them.

## License

[MIT](LICENSE). The dashboard includes [Chart.js](https://www.chartjs.org/) 4.6.3, also
under the MIT license (`src/dashboard/static/chart.LICENSE.txt`).

## Authorized use

Monitor only machines and directories that you own or are authorized to administer.
