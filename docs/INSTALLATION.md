# Installation

## Requirements

| | |
|---|---|
| Operating system | Windows 10 or 11 (developed and tested). Linux and macOS should work, but have not been tested yet. |
| Python | 3.12.4 or later (developed with 3.14) |
| Disk | A few MiB for FIMS; the event database grows by about 450 bytes per event |
| Account | An ordinary user account. Administrator rights are not needed, and not recommended. |

Third-party packages, pinned in `requirements.txt`:

| Package | Used by | Why |
|---|---|---|
| watchdog 7.1.1 | `monitor` | File system notifications on Windows, Linux and macOS |
| Flask 3.1.3 | `dashboard`, `password` | Web framework, with Jinja2 autoescaping |
| waitress 3.0.2 | `dashboard` | A production WSGI server that runs on Windows |

`baseline`, `verify`, `report`, `scan`, `events`, `database`, `history`, `key` and
`status` need only the standard library. Chart.js 4.6.3 is included in
`src/dashboard/static/`, so the dashboard loads nothing from the internet.

## Steps (Windows PowerShell)

```powershell
git clone <repository URL> FileIntegrityMonitor
cd FileIntegrityMonitor
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

If PowerShell refuses to run `Activate.ps1`, allow local scripts for your account:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

On Linux or macOS, the same with `python3 -m venv .venv` and `source .venv/bin/activate`.

To run the tests as well, install `requirements-dev.txt` instead, then `python -m pytest`.

## First configuration

The included `config/config.json` monitors the demonstration folder `monitored_files/`. It is
published with the repository, so keep your real paths out of it and use a personal
configuration: Git ignores `config/*.local.json`.

1. Copy the included configuration, once:

   ```powershell
   Copy-Item config/config.json config/me.local.json
   ```

   In the copy, list the directories to monitor in `monitored_directories` (absolute, or
   relative to the project folder). Write Windows paths with forward slashes, such as
   `C:/path/to/folder`. If you also want to use the demonstration, set `baseline_directory`,
   `report_directory` and `log_directory` to `baselines/local`, `reports/local` and
   `logs/local`, so that the two do not share data.

   Pass `--config config/me.local.json` **before** the name of every command, also those in
   the other documents. Without it, FIMS uses `config/config.json`, and the settings page of
   the dashboard saves your changes there. Each configuration file has its own signing key,
   baseline approval and dashboard password; if you move or rename the file, FIMS treats it
   as a new one.
2. Create and sign the first baseline. Check the files first: whatever is there now is
   what FIMS will trust.

   ```powershell
   python -m src.main --config config/me.local.json baseline --reason "First baseline"
   ```

   FIMS prints where it keeps the signing key, by default `%LOCALAPPDATA%\FIMS`.
   **Back up that directory to a safe place**, and never publish it: without it, the
   baseline cannot be verified, and with it, anyone can forge one.
3. Check that everything works:

   ```powershell
   python -m src.main --config config/me.local.json verify     # exit code 0: nothing changed
   ```

4. Optional: set a dashboard password (at least 12 characters), then start the monitor
   and the dashboard in two terminals.

   ```powershell
   python -m src.main --config config/me.local.json password
   python -m src.main --config config/me.local.json monitor
   python -m src.main --config config/me.local.json dashboard  # then open http://127.0.0.1:8765/
   ```

The [user guide](USER_GUIDE.md) explains the daily use.

## Choosing where the key is kept

Set the environment variable `FIMS_KEY_DIRECTORY` to keep the keys somewhere else, for
example on a removable drive that is connected only when you approve a baseline. It must
be outside the project. Every command that loads the baseline needs it, including
`monitor`.

## Running the monitor at logon

FIMS does not install a service. To start the monitor when you log on, create a task in
Task Scheduler that runs, in the project folder:

```text
Program:   C:\path\to\FileIntegrityMonitor\.venv\Scripts\python.exe
Arguments: -m src.main --config config/me.local.json monitor
Start in:  C:\path\to\FileIntegrityMonitor
```

Run it under your own account, not SYSTEM, so that it uses your key directory.

## Upgrading from FIMS 1.x

FIMS 2.0 reads 1.x configurations and baselines. An unsigned 1.x baseline still works,
with a warning, until you approve a signed one:

```powershell
python -m src.main baseline --overwrite --reason "Upgrade to a signed baseline"
```

Details are in [SECURITY.md](SECURITY.md#upgrading-from-fims-1x).

## Uninstalling

Stop the monitor and the dashboard, then delete the project folder and the key directory
(`python -m src.main key show` prints where it is). Keep a copy of `logs/` and `reports/`
first if you need the history.
