# Reports

FIMS writes two kinds of report to `report_directory` (`reports/` by default). Both
exist in JSON, for programs, and TXT, for people. A report is never overwritten: each
one is a new file named after the moment it was created, in UTC.

| Kind | File | Content |
|---|---|---|
| Verification report | `report-<time>Z.json` / `.txt` | One verification: every difference and the recommended action |
| Security summary | `summary-<time>Z.json` / `.txt` | A period: recommendations, baseline, monitoring, the latest verification and the events |

## Creating them

```powershell
python -m src.main report                          # the latest verification, TXT
python -m src.main report --format json
python -m src.main report --summary                # the last 7 days, TXT
python -m src.main report --summary --days 30 --format json
python -m src.main report --summary --since 2026-12-01 --until 2026-12-21
```

`--since` and `--until` take a date or a time with a time zone; a date given to `--until`
means the end of that day (UTC). The command prints where it saved the summary and its
recommendations.

In the dashboard, the **Reports** page creates both kinds, for 7, 30 or 90 days, and
lists, shows and downloads the existing ones. It offers only files whose names have one
of the forms above and that are regular files, never links.

## What a security summary contains

| Section | Content |
|---|---|
| Recommendations | What to do, the most urgent first, each with the facts it is based on |
| Scope | Monitored directories, exclusions, the severity from which events are alerts |
| Baseline | Whether it is authentic, not signed, tampered or missing; version, approval time, reason, number of files |
| Monitoring | Running, not running or stopped unexpectedly; start, last update, last complete scan, directories with problems |
| Latest verification | When, whether it is in the period and used the current baseline, files checked, counts per category, the differences (first 100) |
| Security events | Totals per severity and type, how many different files were created, modified and deleted, detection rules that matched, the paths with the most events, events per day |
| Alerts | The events at or above `alert_severity`, the most severe first (first 100) |
| Monitoring errors | Baseline tampering, failed verifications, interrupted monitoring, unreadable paths |
| Limitations | What the summary cannot show |

Lists stop at 100 entries; the counts always include everything, and the TXT form says how
many were left out. The `events` command and the dashboard list the rest.

### Recommendations

Recommendations are derived by fixed rules from the content of the summary
(`recommend()` in `src/reporting/summary.py`), for example:

| Priority | When |
|---|---|
| CRITICAL | The baseline is tampered or cannot be verified; it was found tampered in the period; files received the same new extension in large numbers (`mass-rename`) |
| HIGH | No baseline; the baseline is not signed; the monitoring stopped or lost a directory; programs or scripts changed; content changed without a new modification time; many files changed at once; the dashboard was locked after wrong passwords; the event database is unreadable |
| MEDIUM | The latest verification found differences or used an earlier baseline; settings were changed in the dashboard; files were changed and changed back; paths were unreadable |
| LOW | No verification in the period; the monitor is not running; notifications were lost because there were too many |

A recommendation is a reason to look, not a finding of an attack: the events describe what
a change could mean, and only a person who knows the system can tell whether it was
legitimate. When nothing applies, the summary says "Nothing needs attention."

## Reproducibility

The summary is built once as data, from which both forms are rendered, so the JSON and the
TXT always agree. Built again from the same baseline, verification, database and period, it
is identical apart from `generated_at`: the order of every list is fixed (recommendations
by priority, then by rule; rules and paths by count, then by name; days by date) and
nothing depends on the time it is built. `tests/test_summary.py` checks this.

To reproduce a summary later, keep a backup of the database (`database backup`) and the
`reports/latest_verification.json` of that time, and give the same `--since` and `--until`.
The JSON contains `format_version` (currently 1), which will change if its structure does.

## What reports do not contain

- The content of any file: only paths, sizes in the baseline, SHA-256 hashes and
  descriptions.
- Keys or the trust record. The path of the key directory is replaced by
  `<key directory>` wherever it would appear, for example in an error message.
- Control characters from file names: in TXT they are escaped (`\n`, `\u202e`), so a
  file name cannot add lines to the report. JSON escapes them by its own rules.

The paths of monitored files remain, and may themselves be sensitive. Treat reports like
the log file before sharing them.

## Limits

- The summary is as complete as the event database. Events that could not be written
  (see [the database document](DATABASE.md)) or that were pruned are missing, and the
  database is not authenticated: someone who can write to it can remove events.
- The baseline and monitoring sections describe the moment the summary was created, not
  the period.
- Only the latest verification is included. Earlier ones appear as events.
