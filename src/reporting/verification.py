"""What the command line and the dashboard have in common."""

import logging
import sys
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any

from src.core.authentication import SigningKey
from src.core.baseline import BASELINE_FILENAME, BaselineError
from src.core.comparison import compare
from src.core.events import EventSource, EventType, SecurityEvent, Verification
from src.core.models import Baseline, Config, VerificationResult
from src.core.scanner import scan
from src.detection.detector import DetectionEngine, assess_verification
from src.realtime.status import RUNNING, StatusError, is_locked, read_status
from src.reporting.reporter import LATEST_FILENAME, ResultError, load_latest, printable, save_latest
from src.security.key_manager import TrustError, TrustStore
from src.security.trusted_baseline import (
    BaselineTamperedError,
    BaselineUnverifiableError,
    load_trusted,
)
from src.storage.database import DATABASE_FILENAME, DatabaseError, EventStore
from src.storage.logger_config import log_security_event, log_verification


@dataclass(frozen=True)
class BaselineState:
    """level is "good", "warning" or "critical"; baseline is None if it is unusable."""

    level: str
    label: str
    detail: str = ""
    baseline: Baseline | None = None


@dataclass(frozen=True)
class MonitorState:
    """level is as above; status is what the monitor recorded last."""

    level: str
    label: str
    status: dict[str, Any] = field(default_factory=dict)
    problem: str = ""


def describe_baseline(path: Path, store: TrustStore) -> BaselineState:
    """Check the baseline without recording anything, to show its state."""
    try:
        baseline = load_trusted(path, store)
    except BaselineTamperedError as exc:
        return BaselineState("critical", "Tampered", str(exc))
    except BaselineUnverifiableError as exc:
        return BaselineState("critical", "Cannot be verified", str(exc))
    except (BaselineError, TrustError, OSError) as exc:
        if _never_approved(path, store):
            detail = "No baseline was approved yet. Create one: python -m src.main baseline"
            return BaselineState("warning", "Missing", detail)
        return BaselineState("critical", "Not usable", str(exc))
    if not baseline.authenticated:
        detail = "Whoever can write to the file could hide changes. Approve a signed one."
        return BaselineState("warning", "Not signed", detail, baseline)
    return BaselineState("good", f"Authentic, version {baseline.version}", "", baseline)


def _never_approved(path: Path, store: TrustStore) -> bool:
    """A missing baseline is only expected if none was ever approved for the project."""
    try:
        return not path.exists() and not store.exists()
    except (TrustError, OSError):
        return False


def load_latest_checked(
    config: Config, store: TrustStore
) -> tuple[VerificationResult | None, str]:
    """Return the latest verification, or None and what is wrong with it, if anything."""
    if not (config.report_directory / LATEST_FILENAME).exists():
        return None, ""
    try:
        return load_latest(config.report_directory, current_key(store)), ""
    except (ResultError, TrustError) as exc:
        return None, str(exc)


def describe_monitor(config: Config) -> MonitorState:
    try:
        running = is_locked(config.log_directory)
        status = read_status(config.log_directory) or {}
    except (StatusError, OSError) as exc:
        return MonitorState("critical", "Unknown", problem=str(exc))
    if running:
        if any(status.get("directories", {}).values()):
            return MonitorState("critical", "Running with problems", status)
        return MonitorState("good", "Running", status)
    if status.get("state") == RUNNING:
        return MonitorState("critical", "Stopped unexpectedly", status)
    return MonitorState("warning", "Not running", status)


def is_current(baseline: Baseline | None, latest: VerificationResult | None) -> bool:
    """Whether the latest verification used the present baseline."""
    return (
        baseline is not None
        and latest is not None
        and latest.baseline_version == baseline.version
        and latest.baseline_created_at == baseline.created_at
    )


def current_key(store: TrustStore) -> SigningKey | None:
    record = store.read()
    return record.current_key if record else None


def record_event(config: Config, logger: logging.Logger, event: SecurityEvent) -> None:
    """Assess a single event, log it and store it."""
    events = DetectionEngine(config.detection).process(event)
    for assessed in events:
        log_security_event(logger, assessed)
    with EventStore(config.database_directory / DATABASE_FILENAME) as store:
        store.add(events)


def load_checked_baseline(config: Config, store: TrustStore, logger: logging.Logger) -> Baseline:
    """Load the baseline, and record a security event if it cannot be trusted."""
    try:
        return load_trusted(config.baseline_directory / BASELINE_FILENAME, store)
    except (BaselineTamperedError, BaselineUnverifiableError) as exc:
        tampered = isinstance(exc, BaselineTamperedError)
        event = SecurityEvent(
            EventType.BASELINE_TAMPERED if tampered else EventType.BASELINE_VERIFICATION_FAILED,
            EventSource.COMMAND,
            Verification.NOT_APPLICABLE,
            detail=str(exc),
        )
        try:
            record_event(config, logger, event)
        except DatabaseError as error:
            # The baseline is the more important problem, and is reported by the caller.
            print(f"error: {printable(str(error))}", file=sys.stderr)
        raise


def verify(
    config: Config, baseline: Baseline, logger: logging.Logger
) -> tuple[VerificationResult, list[SecurityEvent]]:
    """Scan, compare with the baseline, and log the assessed differences."""
    scan_result = scan(config)
    result = compare(baseline, scan_result)
    events = assess_verification(config.detection, baseline, scan_result, result)
    log_verification(logger, result, events)
    return result, events


def save_verification(
    config: Config,
    store: TrustStore,
    result: VerificationResult,
    events: list[SecurityEvent],
) -> None:
    """Keep the result for reports, and its events for searching."""
    save_latest(result, config.report_directory, current_key(store))
    with EventStore(config.database_directory / DATABASE_FILENAME) as database:
        database.add(events)
