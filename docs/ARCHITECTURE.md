# Architecture

FIMS is a single Python package (`src/`) with one entry point, `python -m src.main`. Every
command loads the configuration, does its work and exits, except `monitor` and
`dashboard`, which run until stopped. There is no service to install and no network
access, apart from the dashboard listening on 127.0.0.1.

## Overview

```mermaid
flowchart LR
    subgraph Inputs
        FS[(Monitored<br>directories)]
        CFG[config/config.json]
    end
    subgraph Core
        SC[scanner + hashing]
        CMP[monitor.compare]
        TB[security/trusted_baseline]
        DET[detection: detector + correlation]
    end
    subgraph Realtime[monitor command]
        W[realtime/watcher] --> Q[realtime/event_queue]
        Q --> H[realtime/event_handler]
        S[realtime/service]
    end
    subgraph Storage
        BL[(baselines/)]
        KEY[(key directory<br>outside the project)]
        LOG[(logs/fims.log)]
        DB[(logs/fims.db)]
        REP[(reports/)]
    end
    FS --> SC --> CMP
    FS -. notifications .-> W
    H --> SC
    TB <--> BL
    TB <--> KEY
    CMP --> DET
    H --> DET
    DET --> LOG
    DET --> DB
    CMP --> REP
    DB --> SUM[summary] --> REP
    DB --> DASH[dashboard]
    REP --> DASH
```

## Packages

The code is grouped by responsibility, in layers. A package may import only from the
packages below it, never from those above; `tests/test_architecture.py` enforces this.

```mermaid
flowchart TB
    CLI["cli<br>arguments, commands"] --> DASH
    CLI --> REP
    DASH["dashboard<br>Flask app, pages"] --> REP
    REP["reporting<br>reporter, summary, verification"] --> RT
    RT["realtime<br>watcher, queue, handler, service, status"] --> DET
    RT --> SEC
    REP --> STO
    DET["detection<br>detector, correlation"] --> CORE
    SEC["security<br>key manager, trusted baseline, password"] --> CORE
    STO["storage<br>event database, log"] --> CORE
    CORE["core<br>models, events, severity, configuration, parsing,<br>files and locks, HMAC, scanner, hashing, comparison, baseline"]
```

Arrows show the main dependencies; a package may also use any package further down.

| Package | Modules | Responsibility |
|---|---|---|
| `src/main.py` | | Entry point, `python -m src.main`; only calls `cli` |
| `cli/` | `arguments.py`, `commands.py` | Parse the command line, run one command, map errors to exit codes |
| `dashboard/` | `app.py`, `auth.py`, `views.py`, `state.py`, `settings.py`, `server.py`, `templates/`, `static/` | Flask application served by waitress: login, sessions, CSRF, pages, settings |
| `reporting/` | `reporter.py`, `summary.py`, `verification.py` | The signed latest verification and its reports; security summaries; the checks shared by the commands and the dashboard |
| `realtime/` | `watcher.py`, `event_queue.py`, `event_handler.py`, `service.py`, `status.py` | Notifications, debouncing, bounded queue, periodic complete scans, status file |
| `detection/` | `detector.py`, `correlation.py` | Severity rules for single events; sequences such as mass renames |
| `security/` | `key_manager.py`, `trusted_baseline.py`, `password.py` | Keys and trust record outside the project; approval, history, rotation; the dashboard password hash |
| `storage/` | `database.py`, `logger_config.py` | The SQLite event store; the JSON-lines log with rotation |
| `core/` | `models.py`, `events.py`, `severity.py`, `config_loader.py`, `parsing.py`, `files.py`, `authentication.py`, `scanner.py`, `hashing.py`, `comparison.py`, `baseline.py` | The data types; validating `config.json` as untrusted input; dates and numbers typed by people; atomic writes and file locks; HMAC-SHA256; walking directories without following links; SHA-256 in 256 KiB chunks; classifying each path; saving and loading baselines |

`core`, `storage`, `security`, `detection` and `reporting` use the standard library only.
watchdog is used only by `realtime`, Flask and waitress only by `dashboard`; the commands
that do not need them never import them, which a test checks. Business logic stays outside
`dashboard/`, which only calls the other packages and renders the result.

## Main flows

### Baseline and verification

1. `baseline` scans the directories, shows what changed since the previous baseline,
   and, after confirmation, signs the new one with the current key. The trust record in
   the key directory stores its version and hash, so an older or another baseline is
   refused later (rollback protection). Earlier baselines move to `baselines/history/`.
2. `verify` loads the baseline, checks its signature and the trust record, scans,
   compares, turns each difference into a security event, and saves the result as
   `reports/latest_verification.json`, signed with the same key so that a forged result
   is rejected by `report` and the dashboard.
3. `report` renders that result; `report --summary` combines it with the event database.

### Real-time monitoring

```mermaid
sequenceDiagram
    participant OS as Operating system
    participant W as Watcher (watchdog thread)
    participant Q as EventQueue
    participant S as MonitorService (main thread)
    participant H as ChangeProcessor
    participant D as DetectionEngine
    OS->>W: notification (path)
    W->>Q: add path (bounded; overflow → complete scan)
    loop every 0.2 s
        S->>Q: paths quiet for debounce_seconds
        Q-->>S: pending changes
        S->>H: process(change)
        H->>H: inspect the file, compare with its last known state
        H->>D: SecurityEvent
        D-->>S: event with severity, rules, related events
        S->>S: print, log, record in the database
    end
    Note over S,H: every reconcile_interval_seconds, and after an overflow,<br>a complete scan finds anything the notifications missed
```

Notifications are only hints: an event is created from the state FIMS inspects itself,
never from the notification. The monitor also checks its own baseline every second and
reports tampering, and writes `logs/monitor_status.json` so that `status` and the
dashboard can tell whether it runs or stopped unexpectedly. A file lock ensures that
only one monitor runs per project.

### Dashboard requests

```mermaid
flowchart LR
    B[Browser] -->|127.0.0.1 only| WT[waitress]
    WT --> P[_protect: host check, session, CSRF]
    P -->|refused| E[400 / 401 / login page]
    P --> V[views]
    V --> ST[state: cached baseline and verification]
    V --> DBQ[EventStore: one connection per request]
    V --> T[Jinja2 templates, autoescaped]
```

Every request passes `_protect` in `dashboard/app.py` before any page code runs. The
dashboard reads the same files and database as the commands; the only things it writes
are reports, the configuration (after the password is entered again) and events.

## Data and where it lives

| Data | Location | Written by | Protection |
|---|---|---|---|
| Configuration | `config/config.json` | the user, the dashboard settings page | validated on every load; changes in the dashboard are recorded as events |
| Baseline | `baselines/baseline.json`, `baselines/history/` | `baseline` | HMAC-SHA256, version in the trust record |
| Keys, trust record, dashboard password hash | `%LOCALAPPDATA%\FIMS` (`FIMS_KEY_DIRECTORY`) | `baseline`, `key rotate`, `password` | outside the project; private to the account |
| Latest verification | `reports/latest_verification.json` | `verify`, the dashboard | HMAC-SHA256 |
| Reports and summaries | `reports/report-*`, `reports/summary-*` | `report`, the dashboard | none; never overwritten |
| Log | `logs/fims.log` (+ 5 rotated files) | every command | none |
| Events | `logs/fims.db` (SQLite, WAL) | `verify`, `monitor`, `baseline`, the dashboard | none; parameterized queries |
| Monitor status | `logs/monitor_status.json` | `monitor` | none; informative only |

FIMS refuses configurations where the baseline, report, log or database directory is
inside a monitored directory, and a key directory inside the project.

## Design choices

The reasons for the main decisions are listed in
[requirements.md](requirements.md#design-decisions); the most important ones:

- **No server process for the core.** Every command is a short process, which keeps the
  attack surface small and makes the behavior easy to test.
- **HMAC instead of digital signatures.** The same account approves and verifies, so a
  shared secret is enough and the standard library provides it.
- **SQLite instead of a database server.** One file, transactions, no network port.
- **Server-side sessions and hand-written CSRF tokens** instead of extra Flask extensions:
  fewer dependencies, and sessions that really end at logout.
- **Fixed detection rules.** Every severity can be traced to a documented rule
  ([DETECTION.md](DETECTION.md)); there is no machine learning to explain.
