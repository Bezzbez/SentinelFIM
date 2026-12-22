# Development

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pytest
```

`requirements-dev.txt` adds pytest, coverage, pyflakes and pycodestyle to the runtime
packages. All versions are pinned. VS Code picks up `.vscode/settings.json`, which selects
the virtual environment and pytest.

## Checks before every change

```powershell
python -m pytest                                  # about 2 minutes
python -m pyflakes src tests                      # unused names, undefined names
python -m pycodestyle src tests                   # PEP 8, lines up to 100 characters
python -m coverage run -m pytest; python -m coverage report
```

`setup.cfg` holds the settings of pycodestyle and coverage. All of them must pass; a test
that fails is fixed, never skipped. Tests that need POSIX (permissions, named pipes) are
skipped on Windows with a reason, and three are skipped there today.

## Project layout

```text
src/
  main.py        entry point: python -m src.main
  cli/           command line: arguments, commands
  dashboard/     Flask application, templates, static files
  reporting/     latest verification, reports, security summaries
  realtime/      notifications, queue, monitor service, status
  detection/     severity rules, sequences
  security/      keys, trusted baselines, dashboard password
  storage/       event database, log
  core/          data types, configuration, files and locks, HMAC, scanning, comparison
tests/           test_<module>.py for each module, plus test_security.py
docs/            this documentation
config/          config.json
monitored_files/ harmless demonstration files
```

[ARCHITECTURE.md](ARCHITECTURE.md) explains how they work together.

## Conventions

- PEP 8 with lines up to 100 characters; type hints on every function; docstrings
  that say *why* when it is not obvious.
- Business logic stays out of `dashboard/`, which only calls the other packages. Keep
  dependencies pointing downwards, as drawn in [ARCHITECTURE.md](ARCHITECTURE.md).
- No new runtime dependency without a clear security or reliability benefit. The core
  commands must keep working with the standard library alone; a test checks that they do
  not import watchdog, Flask or waitress.
- Everything read from outside is validated: configuration, JSON documents, database
  rows, file names, form fields. File names reach text output only through
  `src.reporting.reporter.printable()`.
- SQL is always parameterized; sort columns come from a whitelist.
- Write files that matter with `write_atomic` or `replace_file` from `src/core/files.py`, under a
  `FileLock` when another process may write them too.
- Never print, log or store a key, a password or file content. Errors about secrets must
  not quote them.
- An event describes what a change *could* mean. Do not name something an attack, and
  give every new severity a documented rule in [DETECTION.md](DETECTION.md); a test
  checks that every rule is documented.

## Tests

| Kind | Where | Notes |
|---|---|---|
| Unit | `tests/test_<module>.py` | Real files in pytest's `tmp_path`; no mocks of the file system |
| Integration | `test_main.py`, `test_monitoring.py`, `test_dashboard.py` | Run the commands, a real monitor process, a real server |
| Security | throughout, and `test_security.py` | Listed by threat in [THREAT_MODEL.md](THREAT_MODEL.md) |

The fixture `key_directory` in `tests/conftest.py` points `FIMS_KEY_DIRECTORY` at a
temporary directory for every test, so tests never touch your real keys. Tests that need
the strong password hash say so; the others use a weaker scrypt setting to run quickly.

Timing-dependent tests (monitoring, locks) wait for a condition with a deadline instead
of sleeping a fixed time; they passed 24 times in a row under load during development.

## Adding a detection rule

1. Add the rule to `src/detection/detector.py` (single events) or
   `src/detection/correlation.py` (sequences).
2. Document it in the tables of [DETECTION.md](DETECTION.md).
3. Add tests for when it applies and when it does not, in `tests/test_detection.py`.
4. If it deserves a recommendation, add one in `recommend()` in `src/reporting/summary.py`.

## Changing the database schema

Increase `SCHEMA_VERSION` in `src/storage/database.py` and add a migration step. Migrations run in
one transaction, so a failure leaves the old schema; add a test that upgrades a database
of the previous version, and document the version in [DATABASE.md](DATABASE.md).

## Changing a file format

The baseline, trust record, verification and summary each carry a format version. Read
the previous version, or refuse it with a clear message; never guess.
