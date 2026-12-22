# Event Database and Log File

FIMS writes every security event to two places:

| | Log file `fims.log` | Database `fims.db` |
|---|---|---|
| Purpose | Complete record | Searching |
| Content | All events and commands | Security events only |
| Repeated findings | Every time | Once |
| If it cannot be written | The command fails | Commands fail; `monitor` continues |

Both are in `log_directory`. To put the database elsewhere, set `database_directory` in
the configuration. Neither may be inside a monitored directory. Use a local disk: SQLite
does not support this mode of operation on network drives.

`verify` and the start of `monitor` find the same unresolved difference each time. The
database stores it once, unless something else happened to that file in between.

## Searching

```powershell
python -m src.main events                                  # the latest 20
python -m src.main events --alerts --since 2026-12-01
python -m src.main events --severity medium --type FILE_DELETED
python -m src.main events --search payment --details
python -m src.main events --limit 100 --page 3
```

Dates and times are in UTC, unless they contain another offset. `--until` includes the
whole day if you give only a date.

## If the database fails

`monitor` warns once, keeps up to 10,000 events in memory, and tries again every 10
seconds. When it stops, it tells how many events are only in the log file. Other commands
show their result first and then end with code 2.

If `database info` finds a damaged file, move it away. FIMS creates a new one, and the
earlier events remain in the log files.

## Backup

```powershell
python -m src.main database backup D:\backup\fims-2026-12-31.db
```

This also works while the monitor runs. Do not copy `fims.db` with other tools while FIMS
is running: the latest events are in a second file, `fims.db-wal`. To restore, stop FIMS
and put the copy in place of `fims.db`, after removing `fims.db-wal` and `fims.db-shm`.

## Retention

FIMS never deletes events from the database by itself, because old events can be evidence.
Delete them when your retention period ends, preferably after a backup:

```powershell
python -m src.main database prune --older-than 365
```

The log file records each deletion. A million events use about 450 MiB. On the
development computer, filters and pages then took less than 0.3 seconds, a text search
0.9 seconds, and deleting half of the events 29 seconds.

The log file is limited. When it reaches its maximum size, FIMS renames it to `fims.log.1`
and deletes the oldest one. These are the defaults:

```json
"logging": {
  "max_megabytes": 10,
  "backups": 5
}
```

**A burst of events can push older entries out of the log.** An attacker could cause one
on purpose. If you need a complete history, increase `backups` and copy the files regularly.

## Security

The database and the log are not authenticated or encrypted. Someone who can write to them
can change or delete events, and `database info` finds damage but not manipulation. They
reveal file paths and hashes, but never file contents or keys. To protect the history from
an attacker on this computer, copy it regularly to another one.

All values in queries are passed as parameters, never as part of the SQL text.

## Schema versions

| Version | Change |
|---|---|
| 1 | The events table, with indexes for time, severity, type and path |
| 2 | Three indexes that let the dashboard count without reading the whole table |

Upgrading a database with a million events to version 2 took 8 seconds and added about
150 MiB. Meanwhile, other FIMS processes wait for it; the monitor keeps its events in
memory until the database is available again.

The file contains its schema version. FIMS upgrades an older database when it opens it, in
one transaction, so a failed upgrade changes nothing. It refuses a database from a newer
version of FIMS or from another program.
