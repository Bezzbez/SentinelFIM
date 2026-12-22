# Detection: Severities, Rules and Sequences

Every event receives a severity from the rules below. A rule describes what a change
*could* mean. It never proves an attack: software updates and administrators cause the
same events.

## Severities

| Severity | Principle | What to do |
|---|---|---|
| INFO | The state is as approved, or FIMS works normally | Nothing |
| LOW | Not confirmed, or only metadata | Review when convenient |
| MEDIUM | Files differ from the baseline, or could not be checked | Check that it was intended |
| HIGH | The change could run code or was hidden, or FIMS was blind | Check promptly |
| CRITICAL | The protection was attacked, or destruction is likely | Act now |

An event whose severity reaches `alert_severity` (default HIGH) has the result `ALERT`;
the others are `RECORDED`. All are logged.

## Rules for single events

All rules that match are recorded in the event, and the highest severity applies. If none
matches, the severity is INFO.

| Rule | Severity | Applies to | Reason | ATT&CK technique it may indicate |
|---|---|---|---|---|
| `baseline-tampered` | CRITICAL | The baseline is not the approved one | Hides any other change | T1565.001 |
| `baseline-unverifiable` | HIGH | The baseline is missing, damaged or has no key | Changes cannot be judged | T1562 |
| `monitoring-blind` | HIGH | A crash, or a monitored directory that disappeared | Changes can go unnoticed | T1562.001 |
| `monitoring-overloaded` | MEDIUM | Too many notifications at once | A complete scan already followed | |
| `repeated-login-failures` | HIGH | Five wrong passwords for the dashboard in a row | Someone may be guessing | T1110 |
| `configuration-changed` | MEDIUM | Settings were changed in the dashboard | Can weaken the monitoring | T1562.001 |
| `path-unreadable` | MEDIUM | A file or directory cannot be read | Its state is unknown | T1222 |
| `executable-changed` | HIGH | A program or script was created, modified or moved | It could run code | T1105, T1554 |
| `time-not-updated` | HIGH | New content, but the old modification time | Normal writing updates the time | T1070.006 |
| `file-changed` | MEDIUM | Any other new, modified, moved or deleted file | Differs from the last known state | T1565.001 |
| `metadata-changed` | LOW | Same content; time, mode or permissions differ | The content is intact | T1222 |
| `not-confirmed` | LOW | The system reported it, FIMS could not confirm it | Too little is known | |

A file that returns to the content in an authenticated baseline is INFO.

Programs and scripts are recognized by their extension only, not by their content.

## Sequences

Some events mean more together. FIMS then adds an event of type `SUSPICIOUS_SEQUENCE`,
which names up to 20 of the related events. Times refer to `window_seconds` (default 60).

| Rule | Severity | Condition | Reason | ATT&CK technique it may indicate |
|---|---|---|---|---|
| `mass-rename` | CRITICAL | 10 files receive the same new extension | Typical of ransomware | T1486 |
| `mass-change` | HIGH | 50 existing files are modified, moved or deleted | Destruction or encryption | T1485, T1486 |
| `change-after-protection-failure` | CRITICAL or HIGH | A file change is found while the baseline or the monitoring is not reliable | Protection may have been disabled first | T1562.001 |
| `change-reverted` | MEDIUM | A file differs from the baseline, then matches it again | A change that was meant to go unnoticed | T1070 |

`change-after-protection-failure` is CRITICAL after `BASELINE_TAMPERED`, otherwise HIGH.
Each failure, and each burst, is reported once.

New files alone never count as a mass change: copying a folder is normal. The first scan
of the monitor and the `verify` command do not count either, because they find changes of
any age at once. They do recognize `mass-rename`.

### Known false alarms

- Compressing 10 logs at once, so that `a.log` becomes `a.log.gz`, looks like `mass-rename`.
- Renaming a folder with 50 files, or updating software, looks like `mass-change`.
- After a crash of the monitor, older differences can trigger
  `change-after-protection-failure`; the event says so.

## Configuration

Everything is optional. These are the defaults, with one example rule:

```json
"detection": {
  "alert_severity": "HIGH",
  "window_seconds": 60,
  "mass_change_files": 50,
  "mass_rename_files": 10,
  "executable_extensions": [".exe", ".dll", ".ps1"],
  "rules": [
    {
      "name": "payment settings",
      "paths": ["monitored_files/payment/*"],
      "event_types": ["FILE_MODIFIED", "FILE_DELETED"],
      "severity": "CRITICAL"
    }
  ]
}
```

The default list of extensions is longer than shown; it is in `src/core/models.py`. Setting
`executable_extensions` replaces the whole list.

Your rules decide the severity, whether higher or lower, and the first one that matches
wins. Use them for critical files and for files that change often. In `paths`, `*` also
matches `/`. Without `event_types`, a rule applies to all events about those paths. Your
rules do not affect sequences.

**The configuration is not signed.** An attacker who can edit it can lower severities.
The events are still recorded, but no longer as alerts. Protect the file with permissions,
or place its directory in the monitored directories of another FIMS project.
