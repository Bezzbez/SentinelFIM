# Web Dashboard

The dashboard shows the state of FIMS in a browser: monitoring, baseline, alerts, files,
reports and settings. It reads the same files and database as the command line, so both
always agree.

## Starting it

```powershell
python -m pip install -r requirements.txt   # Flask and waitress
python -m src.main password                 # once: at least 12 characters
python -m src.main dashboard                # then open http://127.0.0.1:8765/
```

`--port` chooses another port. The dashboard does not start the monitor; run
`python -m src.main monitor` in a second terminal for real-time events.

## Pages

Screenshots, taken with synthetic data:
[overview](images/overview.png), [alerts](images/alerts.png), [event](images/event.png),
[file integrity](images/files.png), [reports](images/reports.png), [login](images/login.png).

The overall verdict only sums up what the page shows. "No problems found" means that the
monitor runs, the baseline is authentic, the latest verification found no differences and
there were no high or critical events in the period; it is not a promise that the computer
is safe.

| Page | Shows | Can do |
|---|---|---|
| Overview | A verdict on the overall state with its reasons ("No problems found", "Review recommended" or "Attention needed"); monitor, baseline and last verification; event counts for 24 hours to 90 days; events over time and by type; the severity mix; the most active paths; the latest alerts; recent events | Refreshes itself every 15 seconds |
| Alerts | Events whose severity reaches `alert_severity` | Filter, search, sort, open an event |
| File integrity | Every file of the baseline with its state in the last verification | Filter, search, verify now |
| Event history | All events, latest first | Filter, search, open an event |
| Reports | Reports written by FIMS | Create a TXT or JSON report, view, download |
| Settings | Monitored directories, exclusions, intervals, alert threshold, log size | Change them, with the password |

Times are in UTC everywhere, as in the log file.

The number of new, modified and deleted files counts *different files* with such events
in the period. One file modified three times counts once; the "Security events" tile
counts every event.

## What the dashboard cannot do

On purpose, some actions remain on the command line, where only someone at the computer
can do them:

- **Approving a baseline.** Whoever approves the baseline decides what counts as normal.
  If the dashboard could do it, a stolen session could hide any change.
- **Adding arbitrary directories.** The dashboard can only add directories inside
  `dashboard.allowed_roots` (see below). Otherwise a browser session could watch any
  folder on the computer, and the event details would reveal its file names and hashes.
- **Rotating the key, pruning or backing up the database, setting the password.**

When the settings change which files are covered, verification and the monitor refuse
to run until a new baseline is approved: an exclusion added in the browser cannot
silently hide a file.

## Configuration

```json
"dashboard": {
  "allowed_roots": ["D:/Shared"],
  "session_minutes": 15
}
```

| Setting | Default | Meaning |
|---|---|---|
| `allowed_roots` | none | Directories inside which the dashboard may add monitored directories. Without it, directories can only be removed in the dashboard. |
| `session_minutes` | 15 | A session ends after this time without activity. The automatic refresh of the overview does not count as activity. |

Neither can be changed in the dashboard. Changes in the settings take full effect after
the monitor and the dashboard are restarted.

## Security

| Threat | Protection |
|---|---|
| Other computers | Listens only on 127.0.0.1. This cannot be configured, because without HTTPS the password would cross the network unencrypted. |
| Another program taking over the port | On Windows the port is opened exclusively. |
| Guessing the password | scrypt hash with 32 MiB per attempt; after 5 wrong passwords, a pause of 30 seconds that doubles each time, up to 15 minutes. Each pause is recorded as a HIGH event. |
| Stolen or abandoned sessions | Sessions live in the memory of the dashboard and end after 15 minutes of inactivity, 8 hours in total, at logout, at a restart and when the password changes. The cookie only holds a random identifier and is `HttpOnly` and `SameSite=Strict`. |
| Other websites sending forms (CSRF) | Every form carries a secret token of the session. Actions use POST only. |
| Other websites reading the dashboard (DNS rebinding) | Requests with a host name other than `127.0.0.1` or `localhost` are refused. |
| Malicious file names (XSS) | All text is escaped, control and direction characters are made visible, and the content security policy forbids inline scripts. Chart.js is included in the project; the dashboard loads nothing from the internet. |
| Reading arbitrary files | Reports are chosen from a list of files whose names FIMS created. A name from the address is never used to build a path. |
| Weakening the monitoring | Changing settings requires the password again, and every change is recorded as a MEDIUM event with the old and new values. |
| Information in error messages | Paths and reasons are shown only after login; unexpected errors show nothing. |

Remaining limits:

- **Every program on this computer can connect to the port.** It still needs the password.
- **The connection is not encrypted.** It never leaves the computer, but a program with
  administrator rights could read it.
- **Cookies do not distinguish ports.** Another local web application on 127.0.0.1
  receives the session cookie of the dashboard. Run untrusted local web applications
  under another account.
- **The password pause applies to everyone.** A local program could keep the dashboard
  locked by entering wrong passwords; the HIGH events reveal this.
- **One password, no user accounts.** Everyone who knows it has the same rights.

## Performance

Measured on the development computer (Windows 11), with 1,000,000 synthetic events
spread over 89 days and a baseline of 50,000 files. Times are for a page that was opened
before; the first one after a start also loads the baseline.

| Page | Time |
|---|---|
| Overview, 24 hours / 7 days / 30 days / 90 days | 0.14 / 0.22 / 0.57 / 1.6 s |
| Alerts, Event history, first page | 0.03 s |
| Alerts sorted by severity or path (250,000 alerts) | 0.27 s |
| Search for a path | 0.6 s |
| Event history, page 20,000 | 0.19 s |
| File integrity, Reports | 0.15 s, 0.02 s |
| Login (deliberately slow hash) | 0.14 s |

The overview counts every event of its period, so its time grows with the number of
events in the period. With fewer than about 10,000 events a day, all pages take well
under a second. The baseline and the latest verification are read again only when their
content changes. The overview refreshes itself only after the previous refresh has
finished.
