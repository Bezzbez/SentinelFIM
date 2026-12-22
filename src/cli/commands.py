"""Command-line entry point."""

import argparse
import getpass
import json
import logging
import signal
import sys
import threading
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from src.cli.arguments import parse_arguments
from src.core.baseline import (
    BASELINE_FILENAME,
    BaselineError,
    check_can_save,
    create_baseline,
)
from src.core.comparison import ScopeMismatchError, compare
from src.core.config_loader import ConfigError, load_config
from src.core.events import (
    EventSource,
    EventType,
    ProcessingResult,
    SecurityEvent,
    Verification,
)
from src.core.models import Baseline, Category, Config, ScanResult
from src.core.scanner import scan
from src.core.severity import Severity
from src.realtime.status import RUNNING, MonitorLock, StatusError, is_locked, read_status
from src.reporting.reporter import (
    ResultError,
    load_latest,
    printable,
    render_txt,
    save_report,
)
from src.reporting.summary import Period, build_summary, save_summary
from src.reporting.verification import (
    current_key,
    load_checked_baseline,
    record_event,
    save_verification,
    verify,
)
from src.security.key_manager import TrustError, TrustStore
from src.security.trusted_baseline import (
    approve,
    fingerprint,
    list_history,
    load_trusted,
    rotate_key,
)
from src.storage.database import (
    DATABASE_FILENAME,
    SCHEMA_VERSION,
    DatabaseError,
    EventFilter,
    EventRecorder,
    EventStore,
)
from src.storage.logger_config import (
    close_logger,
    configure_logger,
    count_failures,
    log_event,
    log_security_event,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_FAILURE = 2  # argparse also uses 2, for invalid arguments
EXIT_INTERRUPTED = 130  # the usual code after Ctrl-C

# 3.12 provides Path.is_junction(). From 3.12.4, mkdir(mode=0o700) also makes a directory
# private on Windows; before that, the key directory would get the access list of its parent.
MINIMUM_PYTHON = (3, 12, 4)


class CommandError(Exception):
    """A command cannot be completed."""


_EXPECTED_ERRORS = (
    BaselineError,
    CommandError,
    DatabaseError,
    ResultError,
    ScopeMismatchError,
    StatusError,
    TrustError,
    OSError,
)


def main(argv: Sequence[str] | None = None, project_root: Path = PROJECT_ROOT) -> int:
    """Run one command and return the process exit code."""
    for stream in (sys.stdout, sys.stderr):
        # A file name the terminal cannot display must not crash the program.
        stream.reconfigure(errors="backslashreplace")
    if sys.version_info < MINIMUM_PYTHON:
        version = ".".join(map(str, MINIMUM_PYTHON))
        return _fail(CommandError(f"FIMS needs Python {version} or later"))
    args = parse_arguments(argv, project_root)

    try:
        config = load_config(args.config, project_root)
        args.store = TrustStore.for_project(config, args.config, project_root)
        args.project_root = project_root
        logger = configure_logger(config.log_directory, config.logging)
    except (ConfigError, TrustError, OSError) as exc:
        return _fail(exc)
    try:
        code = _run(args, config, logger)
        if failures := count_failures(logger):
            # The log is the complete record, so losing part of it is a failure.
            return _fail(CommandError(f"{failures} log entries could not be written"))
        return code
    finally:
        close_logger(logger)


def _run(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    try:
        return _COMMANDS[args.command](args, config, logger)
    except _EXPECTED_ERRORS as exc:
        # Logged too: a missing or damaged baseline may itself be an attack.
        log_event(
            logger, logging.ERROR, event="command_failed", command=args.command, reason=str(exc)
        )
        return _fail(exc)
    except KeyboardInterrupt:
        log_event(logger, logging.WARNING, event="command_interrupted", command=args.command)
        print("interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED


def _run_baseline(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    path = config.baseline_directory / BASELINE_FILENAME
    # Checked before the scan as well, which can take long.
    check_can_save(path, overwrite=args.overwrite or args.replace_untrusted)
    reviewed = fingerprint(path)
    previous = _load_previous(args, config, logger)
    result = scan(config)
    _print_problems(result)

    # Without this, a disconnected drive could replace a good baseline by an empty one.
    unavailable = {error.path for error in result.errors}.intersection(config.scope.directories)
    if unavailable:
        raise CommandError(
            f"baseline not saved, cannot scan: {', '.join(sorted(unavailable))}"
        )

    changes = _review(previous, result) if previous else {}
    if changes and not args.yes and sys.stdin.isatty() and not _confirm(
        "Approve all of this as trusted? [y/N] "
    ):
        raise CommandError("baseline not saved: the changes were not approved")

    replaced = reviewed is not None
    baseline = replace(create_baseline(result), reason=args.reason)
    baseline = approve(baseline, path, args.store, expected=reviewed)
    log_event(
        logger,
        logging.WARNING if replaced or result.errors else logging.INFO,
        event="baseline_created",
        replaced=replaced,
        version=baseline.version,
        reason=baseline.reason,
        changes=changes,
        files=len(result.files),
        errors=[{"path": error.path, "reason": error.reason} for error in result.errors],
    )
    print(f"Baseline version {baseline.version} of {len(result.files)} file(s) saved to {path}")
    accepted = ", ".join(f"{count} {name}" for name, count in changes.items())
    detail = f"version {baseline.version} was approved, accepting {accepted or 'no changes'}"
    if baseline.reason:
        detail += f", reason: {baseline.reason}"
    _record_update(config, logger, detail)
    if baseline.version == 1:
        print(f"The key that authenticates it is in {args.store.directory}")
        print("Keep a copy of that directory in a safe place, and never publish it.")
    return EXIT_FINDINGS if result.errors else EXIT_OK


def _load_previous(
    args: argparse.Namespace, config: Config, logger: logging.Logger
) -> Baseline | None:
    """Load the baseline that is about to be replaced, if it can be trusted."""
    path = config.baseline_directory / BASELINE_FILENAME
    if not path.exists() and args.store.read() is None:
        return None
    try:
        return _load_baseline(args, config, logger)
    except BaselineError as exc:
        if args.replace_untrusted:
            print(f"warning: {printable(str(exc))}", file=sys.stderr)
            print("warning: the changes since then cannot be shown", file=sys.stderr)
            return None
        raise CommandError(
            f"{exc}. Check the monitored files by other means, then use --replace-untrusted"
        ) from exc


def _load_baseline(args: argparse.Namespace, config: Config, logger: logging.Logger) -> Baseline:
    baseline = load_checked_baseline(config, args.store, logger)
    if not baseline.authenticated:
        print(
            "warning: the baseline is not authenticated; baseline --overwrite signs a new one",
            file=sys.stderr,
        )
    return baseline


def _record_update(config: Config, logger: logging.Logger, detail: str) -> None:
    event_type, source = EventType.BASELINE_UPDATED, EventSource.COMMAND
    event = SecurityEvent(event_type, source, Verification.NOT_APPLICABLE, detail=detail)
    record_event(config, logger, event)


def _review(previous: Baseline, result: ScanResult) -> dict[str, int]:
    """Show what a new baseline would accept, and return the number of changes."""
    old, new = previous.scope, result.scope
    if old != new:
        # Shown first: a smaller scope hides changes instead of listing them.
        print("The monitored directories or exclusions change:")
        for name in ("directories", "exclude_directories", "exclude_patterns"):
            before, after = set(getattr(old, name)), set(getattr(new, name))
            for sign, items in (("-", before - after), ("+", after - before)):
                for item in sorted(items):
                    print(f"  {sign} {name}: {printable(item)}")
    changes = compare(replace(previous, scope=new), result)
    if changes.findings:
        print("Changes that the new baseline accepts as trusted:")
        for finding in changes.findings:
            print(f"  [{finding.category}] {printable(finding.path)}")
    counts = {name: count for name, count in changes.summary.items() if count}
    counts.pop(Category.UNCHANGED.value, None)
    return {**counts, **({"SCOPE": 1} if old != new else {})}


def _confirm(question: str) -> bool:
    try:
        return input(question).strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _run_scan(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    result = scan(config)
    for path, record in result.files.items():
        print(f"{record.sha256}  {printable(path)}")
    _print_problems(result)
    log_event(
        logger,
        logging.ERROR if result.errors else logging.INFO,
        event="scan_completed",
        files=len(result.files),
        errors=[{"path": error.path, "reason": error.reason} for error in result.errors],
    )
    return EXIT_FINDINGS if result.errors else EXIT_OK


def _run_verify(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    baseline = _load_baseline(args, config, logger)
    result, events = verify(config, baseline, logger)
    # Shown before it is saved, so that a full disk cannot hide the findings.
    print(render_txt(result), end="")
    _print_assessment(events)
    save_verification(config, args.store, result, events)
    return EXIT_FINDINGS if result.findings else EXIT_OK


def _run_report(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    if args.summary:
        return _run_summary(args, config, logger)
    if args.since or args.until:
        raise CommandError("--since and --until need --summary")
    result = load_latest(config.report_directory, current_key(args.store))
    path = save_report(result, config.report_directory, args.format)
    print(f"Report of the verification at {result.verified_at} saved to {path}")
    return EXIT_OK


def _run_summary(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    end = args.until or datetime.now(UTC).replace(microsecond=0)
    start = args.since or end - timedelta(days=args.days)
    if start > end:
        raise CommandError("the period ends before it starts")
    summary = build_summary(config, args.store, Period(start, end))
    path = save_summary(summary, config.report_directory, args.format)
    log_event(logger, logging.INFO, event="summary_created", path=str(path))
    print(f"Security summary of {summary['period']['start']} to {summary['period']['end']} "
          f"saved to {path}")
    for item in summary["recommendations"]:
        print(f"[{item['priority']}] {printable(item['finding'])}")
    return EXIT_OK


def _run_history(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    archived = list_history(config.baseline_directory / BASELINE_FILENAME, args.store)
    if not archived:
        print("No previous baselines.")
    for item in archived:
        if item.baseline:
            baseline = item.baseline
            text = f"authentic, created {baseline.created_at}, {len(baseline.files)} file(s)"
            text += f", reason: {printable(baseline.reason)}" if baseline.reason else ""
        else:
            text = f"PROBLEM: {printable(item.problem)}"
        print(f"{printable(item.name)}: {text}")
    # Files that were already not authentic when they were archived are expected.
    unexpected = [i for i in archived if not i.baseline and not i.known_unverified]
    return EXIT_FINDINGS if unexpected else EXIT_OK


def _run_key(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    if args.action == "rotate":
        baseline = rotate_key(config.baseline_directory / BASELINE_FILENAME, args.store)
        log_event(logger, logging.WARNING, event="key_rotated", version=baseline.version)
        print(f"New key created; the baseline is now version {baseline.version}.")
        _record_update(config, logger, f"version {baseline.version} was signed with a new key")
    record = args.store.read()
    print(f"Key directory: {args.store.directory}")
    if record is None or record.current is None or record.current_key is None:
        print("No key yet: the baseline command creates one.")
        return EXIT_OK
    # The identifier is random and reveals nothing about the key.
    print(f"Current key:   {record.current.key_id}, created {record.current_key.created_at}")
    print(f"Older keys:    {len(record.keys) - 1}")
    print(f"Baseline:      version {record.current.version}")
    return EXIT_OK


def _run_events(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    path = config.database_directory / DATABASE_FILENAME
    if not path.is_file():
        print("No events were recorded yet.")
        return EXIT_OK
    criteria = EventFilter(
        minimum_severity=args.severity,
        event_type=args.type,
        alerts_only=args.alerts,
        text=args.search,
        since=args.since,
        until=args.until,
    )
    with EventStore(path) as store:
        total = store.count(criteria)
        events = store.find(criteria, limit=args.limit, offset=(args.page - 1) * args.limit)
    for event in events:
        print(_describe(event))
        if args.details:
            for name, value in asdict(event).items():
                if value not in (None, "", ()):
                    print(f"    {name}: {printable(json.dumps(value).strip(chr(34)))}")
    pages = max(1, -(-total // args.limit))
    print(f"Page {args.page} of {pages}, {total} event(s)")
    return EXIT_OK


def _open_existing(config: Config) -> EventStore:
    path = config.database_directory / DATABASE_FILENAME
    if not path.is_file():
        raise CommandError(f"there is no event database yet: {path}")
    return EventStore(path)


def _run_database_info(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    with _open_existing(config) as store:
        problems = store.check()
        print(f"Database: {store.path}")
        print(f"Size:     {store.path.stat().st_size / 1024 / 1024:.1f} MiB")
        print(f"Schema:   version {SCHEMA_VERSION}")
        print(f"Events:   {store.count()}")
        for label, descending in (("Oldest", False), ("Latest", True)):
            for event in store.find(limit=1, descending=descending):
                print(f"{label}:   {event.timestamp}")
    print("Check:    " + ("; ".join(printable(p) for p in problems) or "no problems found"))
    return EXIT_FINDINGS if problems else EXIT_OK


def _run_database_backup(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    destination = args.destination.resolve()
    for directory in config.monitored_directories:
        if destination.is_relative_to(directory.path.resolve()):
            raise CommandError("the backup must be outside the monitored directories")
    with _open_existing(config) as store:
        store.back_up(destination)
        count = store.count()
    log_event(logger, logging.INFO, event="database_backed_up", destination=str(destination))
    print(f"{count} event(s) copied to {destination}")
    return EXIT_OK


def _run_database_prune(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    limit = min(args.older_than, 36_500)
    moment = datetime.now(UTC) - timedelta(days=limit)
    with _open_existing(config) as store:
        count = store.count(EventFilter(until=moment))
        question = f"Permanently delete about {count} event(s) older than {limit} days? [y/N] "
        if count and not args.yes and sys.stdin.isatty() and not _confirm(question):
            raise CommandError("nothing was deleted: not confirmed")
        deleted = store.delete_before(moment)
    # Deleting history can also hide something, so this is always logged.
    log_event(logger, logging.WARNING, event="events_pruned", deleted=deleted, days=limit)
    print(f"{deleted} event(s) deleted")
    return EXIT_OK


def _run_monitor(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    try:
        # Imported here, so that the other commands work without watchdog.
        from src.realtime.service import MonitorService
    except ModuleNotFoundError as exc:
        raise _missing_package("monitor", exc) from exc

    recorder = EventRecorder(config.database_directory / DATABASE_FILENAME)

    def flush(*, now: bool = False) -> None:
        if message := recorder.flush(now=now):
            log_event(logger, logging.WARNING, event="database_state", detail=message)
            print(f"warning: {printable(message)}", file=sys.stderr, flush=True)

    def report(event: SecurityEvent) -> None:
        recorder.add(event)
        log_security_event(logger, event)
        print(_describe(event), flush=True)

    def ready() -> None:
        log_event(logger, logging.INFO, event="monitoring_started")
        print("Monitoring. Press Ctrl-C to stop.", flush=True)

    # The status command and the dashboard hold the lock for a moment to test it.
    with MonitorLock(config.log_directory, timeout=1.0):
        path = config.baseline_directory / BASELINE_FILENAME
        baseline = _load_baseline(args, config, logger)
        service = MonitorService(
            config, baseline, report, lambda: load_trusted(path, args.store), flush
        )
        try:
            with _termination_as_interrupt():
                service.run(threading.Event(), ready)
        except KeyboardInterrupt:
            pass  # the normal way to stop
        finally:
            flush(now=True)
            recorder.close()
    if recorder.missing:
        print(f"error: {recorder.missing} event(s) are only in the log file", file=sys.stderr)
    log_event(logger, logging.INFO, event="monitoring_stopped", events=dict(service.events))
    print(f"Monitoring stopped after {service.events.total()} event(s).")
    return EXIT_FINDINGS if service.events else EXIT_OK


def _run_password(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    try:
        from src.security.password import MINIMUM_LENGTH, PasswordStore
    except ModuleNotFoundError as exc:
        raise _missing_package("password", exc) from exc
    try:
        prompt = f"New dashboard password, at least {MINIMUM_LENGTH} characters: "
        password = getpass.getpass(prompt)
        repeated = getpass.getpass("Repeat it: ")
    except EOFError:
        raise CommandError("no password was entered") from None
    if password != repeated:
        raise CommandError("the passwords are different; nothing was changed")
    try:
        PasswordStore(args.store).save(password)
    except ValueError as exc:
        raise CommandError(str(exc)) from exc
    log_event(logger, logging.WARNING, event="dashboard_password_changed")
    print("Password saved. Everyone who was logged in must log in again.")
    return EXIT_OK


def _run_dashboard(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    try:
        from src.dashboard.server import serve
        from src.security.password import PasswordStore
    except ModuleNotFoundError as exc:
        raise _missing_package("dashboard", exc) from exc
    if not PasswordStore(args.store).exists():
        raise CommandError("set a password first: python -m src.main password")

    def ready(url: str) -> None:
        log_event(logger, logging.INFO, event="dashboard_started", url=url)
        print(f"Dashboard: {url}\nPress Ctrl-C to stop.", flush=True)

    with _termination_as_interrupt():
        serve(args.config, args.project_root, args.store, logger, args.port, ready)
    log_event(logger, logging.INFO, event="dashboard_stopped")
    print("Dashboard stopped.")
    return EXIT_OK


def _missing_package(command: str, exc: ModuleNotFoundError) -> CommandError:
    return CommandError(
        f"{command} needs the {exc.name} package: python -m pip install -r requirements.txt"
    )


def _run_status(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    running = is_locked(config.log_directory)
    status = read_status(config.log_directory)
    if running:
        print("Monitor:             running")
    elif status and status["state"] == RUNNING:
        print("Monitor:             NOT running, it stopped unexpectedly")
    else:
        print("Monitor:             not running")
    if status:
        print(f"Started:             {status['started_at']}")
        print(f"Last update:         {status['updated_at']}")
        print(f"Last complete scan:  {status['last_reconciliation'] or 'none'}")
        print(f"Not as in baseline:  {printable(str(status['differs_from_baseline']))} path(s)")
        if running:
            for label, problem in status["directories"].items():
                state = printable(str(problem)) if problem else "watched"
                print(f"Directory:           {printable(label)}: {state}")
        for name, count in status["events"].items():
            print(f"Events:              {printable(name)}: {printable(str(count))}")
    return EXIT_OK if running else EXIT_FINDINGS


def _print_assessment(events: Sequence[SecurityEvent]) -> None:
    """Show how many events have each severity, and explain the alerts."""
    if not events:
        return
    counts = Counter(event.severity for event in events)
    summary = [f"{counts[level]} {level}" for level in reversed(Severity) if counts[level]]
    print(f"\nAssessment\n----------\n{', '.join(summary)}")
    for event in sorted(events, key=lambda e: e.severity.rank, reverse=True):
        if event.result is ProcessingResult.ALERT:
            subject = printable(event.path) if event.path is not None else event.detail
            print(f"[{event.severity}] {subject} ({printable(', '.join(event.rules))})")


def _describe(event: SecurityEvent) -> str:
    text = f"{event.timestamp} {event.severity} {event.event_type}"
    if event.path is not None:
        text += f" {printable(event.path)}"
    if event.previous_path is not None:
        text += f" (was {printable(event.previous_path)})"
    if event.detail:
        text += f": {printable(event.detail)}"
    return f"{text} [{event.source}, {event.verification}]"


@contextmanager
def _termination_as_interrupt() -> Iterator[None]:
    """Stop as cleanly after a termination request as after Ctrl-C."""

    def interrupt(*_: object) -> None:
        raise KeyboardInterrupt

    # SIGBREAK exists on Windows only: Ctrl-Break, or the console being closed.
    names = [name for name in ("SIGTERM", "SIGBREAK") if hasattr(signal, name)]
    previous = {name: signal.signal(getattr(signal, name), interrupt) for name in names}
    try:
        yield
    finally:
        for name, handler in previous.items():
            signal.signal(getattr(signal, name), handler)


def _print_problems(result: ScanResult) -> None:
    for error in result.errors:
        print(f"ERROR {printable(error.path)}: {printable(error.reason)}", file=sys.stderr)
    for link in result.skipped_links:
        print(f"LINK {printable(link)}: not followed", file=sys.stderr)
    if result.excluded:
        print(f"{len(result.excluded)} excluded item(s) not checked", file=sys.stderr)


def _fail(exc: Exception) -> int:
    print(f"error: {printable(str(exc))}", file=sys.stderr)
    return EXIT_FAILURE


def _run_database(args: argparse.Namespace, config: Config, logger: logging.Logger) -> int:
    actions = {
        "info": _run_database_info,
        "backup": _run_database_backup,
        "prune": _run_database_prune,
    }
    return actions[args.action](args, config, logger)


_COMMANDS: dict[str, Callable[[argparse.Namespace, Config, logging.Logger], int]] = {
    "baseline": _run_baseline,
    "scan": _run_scan,
    "verify": _run_verify,
    "report": _run_report,
    "history": _run_history,
    "key": _run_key,
    "events": _run_events,
    "database": _run_database,
    "monitor": _run_monitor,
    "password": _run_password,
    "dashboard": _run_dashboard,
    "status": _run_status,
}
