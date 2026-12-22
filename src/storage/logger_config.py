"""Configure security event logging without recording file contents."""

import json
import logging
import sys
import time
from collections.abc import Iterable
from dataclasses import asdict
from pathlib import Path

from src.core.events import SecurityEvent
from src.core.files import FileLock, replace_file
from src.core.models import LoggingSettings, VerificationResult, utc_now
from src.core.severity import Severity

LOG_FILENAME = "fims.log"

_LOCK_SECONDS = 5.0
_ROTATION_RETRY_SECONDS = 60.0

_LEVELS = {"OK": logging.INFO, "ALERT": logging.WARNING, "ERROR": logging.ERROR}
_SEVERITY_LEVELS = {
    Severity.INFO: logging.INFO,
    Severity.LOW: logging.WARNING,
    Severity.MEDIUM: logging.WARNING,
    Severity.HIGH: logging.ERROR,
    Severity.CRITICAL: logging.CRITICAL,
}


class LogFileHandler(logging.Handler):
    """Append to a file of limited size, which several FIMS processes may share.

    The file is open only while writing. Windows does not let a file be renamed while
    any process has it open, so a monitor that kept it open would prevent rotation.
    """

    def __init__(self, path: Path, settings: LoggingSettings) -> None:
        super().__init__()
        self._path = path
        self._max_bytes = int(settings.max_megabytes * 1024 * 1024)
        self._backups = settings.backups
        self._rotate_after = 0.0
        self.failures = 0
        with open(path, "ab"):
            pass  # fail now rather than at the first event

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = f"{self.format(record)}\n".encode("utf-8")
            # Without the lock, two processes could write over each other on Windows.
            with FileLock(self._path.with_name(f"{self._path.name}.lock"), _LOCK_SECONDS):
                self._rotate_if_needed(len(line))
                with open(self._path, "ab") as stream:
                    stream.write(line)
        except Exception as exc:
            self.failures += 1
            if self.failures == 1:  # a full disk must not flood the terminal
                print(f"error: cannot write to {self._path}: {exc}", file=sys.stderr)

    def _rotate_if_needed(self, added: int) -> None:
        if time.monotonic() < self._rotate_after or not self._path.exists():
            return
        size = self._path.stat().st_size
        if not size or size + added <= self._max_bytes:
            return
        try:
            for number in range(self._backups - 1, 0, -1):
                older = self._backup(number)
                if older.exists():
                    replace_file(older, self._backup(number + 1))
            replace_file(self._path, self._backup(1))
        except OSError:
            # Another program is reading it. A log that is too long is better than a
            # missing entry, so go on and try again later.
            self._rotate_after = time.monotonic() + _ROTATION_RETRY_SECONDS

    def _backup(self, number: int) -> Path:
        return self._path.with_name(f"{self._path.name}.{number}")


def configure_logger(
    log_directory: Path, settings: LoggingSettings = LoggingSettings()
) -> logging.Logger:
    """Return a logger that appends to the log file in log_directory."""
    log_directory.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("fims")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    close_logger(logger)  # calling this twice must not write every event twice
    handler = LogFileHandler(log_directory / LOG_FILENAME, settings)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    return logger


def close_logger(logger: logging.Logger) -> None:
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()


def count_failures(logger: logging.Logger) -> int:
    """Return how many entries could not be written."""
    return sum(h.failures for h in logger.handlers if isinstance(h, LogFileHandler))


def log_security_event(logger: logging.Logger, event: SecurityEvent) -> None:
    log_event(logger, _SEVERITY_LEVELS[event.severity], event="security_event", **asdict(event))


def log_verification(
    logger: logging.Logger, result: VerificationResult, events: Iterable[SecurityEvent] = ()
) -> None:
    """Log each finding, then a summary that also counts the unchanged files.

    The assessment of a finding is added to its entry. Events that are not about one
    finding, such as a suspicious sequence, have entries of their own.
    """
    findings = {finding.path for finding in result.findings}
    assessments = {}
    for event in events:
        if event.path in findings:
            assessments[event.path] = {
                "event_id": event.event_id,
                "severity": event.severity,
                "rules": event.rules,
            }
        else:
            log_security_event(logger, event)
    for finding in result.findings:
        log_event(
            logger,
            _LEVELS[finding.status],
            event="finding",
            path=finding.path,
            category=finding.category,
            baseline_sha256=finding.baseline_sha256,
            current_sha256=finding.current_sha256,
            status=finding.status,
            detail=finding.detail,
            **assessments.get(finding.path, {}),
        )
    log_event(
        logger,
        logging.INFO,
        event="verification_completed",
        summary=result.summary,
        excluded=len(result.excluded),
    )


def log_event(logger: logging.Logger, level: int, **event: object) -> None:
    """Append one event to the log."""
    # One JSON object per line. JSON escapes line breaks, so a crafted file name
    # cannot add a fake log entry.
    entry = {"timestamp": utc_now(), "level": logging.getLevelName(level), **event}
    logger.log(level, "%s", json.dumps(entry))
