"""What the pages show, and the verification that runs in the background."""

import hashlib
import logging
import threading
from dataclasses import dataclass
from pathlib import Path

from flask import current_app

from src.core.baseline import BASELINE_FILENAME, BaselineError
from src.core.comparison import ScopeMismatchError
from src.core.config_loader import ConfigError, load_config
from src.core.models import Baseline, Category, Config, VerificationResult
from src.dashboard.auth import PasswordChecker, Sessions
from src.realtime.status import StatusError
from src.reporting.reporter import LATEST_FILENAME, ResultError
from src.reporting.verification import (
    BaselineState,
    MonitorState,
    describe_baseline,
    describe_monitor,
    is_current,
    load_checked_baseline,
    load_latest_checked,
    save_verification,
    verify,
)
from src.security.key_manager import TrustError, TrustStore
from src.storage.database import DATABASE_FILENAME, DatabaseError, EventStore

__all__ = ["BaselineState", "MonitorState", "is_current"]

NOT_VERIFIED = "NOT_VERIFIED"

ERRORS = (
    BaselineError,
    ConfigError,
    DatabaseError,
    ResultError,
    ScopeMismatchError,
    StatusError,
    TrustError,
    OSError,
)


@dataclass(frozen=True)
class FileRow:
    """One line of the file inventory. state is a Category or NOT_VERIFIED."""

    path: str
    state: str
    size: int | None = None
    sha256: str | None = None
    detail: str = ""


class BackgroundVerification:
    """Run one verification at a time, so that a large one does not block a page."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.running = False
        self.message = ""
        self.level = "good"  # of the message, as in BaselineState

    def start(self, config: Config, store: TrustStore, logger: logging.Logger) -> bool:
        """Start in another thread. Return False if one is already running."""
        with self._lock:
            if self.running:
                return False
            self.running = True
        # A daemon thread does not delay Ctrl-C. Files are replaced only when complete.
        threading.Thread(target=self._run, args=(config, store, logger), daemon=True).start()
        return True

    def _run(self, config: Config, store: TrustStore, logger: logging.Logger) -> None:
        try:
            baseline = load_checked_baseline(config, store, logger)
            result, events = verify(config, baseline, logger)
            save_verification(config, store, result, events)
            unchanged = result.summary[Category.UNCHANGED]
            self.message = (
                f"Verification finished: {len(result.findings)} difference(s), "
                f"{unchanged} file(s) unchanged."
            )
            self.level = "warning" if result.findings else "good"
        except ERRORS as exc:
            self.message, self.level = f"Verification failed: {exc}", "critical"
        except Exception:
            # Without this, the page would claim forever that it is running.
            logging.getLogger("src.dashboard").exception("verification failed unexpectedly")
            self.message, self.level = "Verification failed; see the terminal.", "critical"
        finally:
            self.running = False


class Dashboard:
    """Everything that the requests share."""

    def __init__(
        self,
        config_path: Path,
        project_root: Path,
        store: TrustStore,
        logger: logging.Logger,
        passwords: PasswordChecker,
        sessions: Sessions,
    ) -> None:
        self.config_path = config_path
        self.project_root = project_root
        self.store = store
        self.logger = logger
        self.passwords = passwords
        self.sessions = sessions
        self.verification = BackgroundVerification()
        self._lock = threading.Lock()
        self._loaded: tuple[tuple[str | None, ...], BaselineState] | None = None
        self._latest: tuple[tuple[str | None, ...], VerificationResult | None, str] | None = None

    def config(self) -> Config:
        """Load the configuration, which may have changed since the last request."""
        return load_config(self.config_path, self.project_root)

    def baseline(self, config: Config) -> BaselineState:
        """Load and check the baseline, unless neither it nor the key has changed."""
        path = config.baseline_directory / BASELINE_FILENAME
        # The content decides, because modification times can be forged.
        identity = (str(path), _digest(path), _digest(self.store.path))
        with self._lock:
            if self._loaded is None or self._loaded[0] != identity:
                self._loaded = (identity, describe_baseline(path, self.store))
            return self._loaded[1]

    def latest(self, config: Config) -> tuple[VerificationResult | None, str]:
        """Return the latest verification, or None and what is wrong with it, if anything."""
        path = config.report_directory / LATEST_FILENAME
        identity = (str(path), _digest(path), _digest(self.store.path))
        with self._lock:
            if self._latest is None or self._latest[0] != identity:
                self._latest = (identity, *load_latest_checked(config, self.store))
            return self._latest[1], self._latest[2]

    def monitor(self, config: Config) -> MonitorState:
        return describe_monitor(config)

    def open_events(self, config: Config) -> EventStore | None:
        """Open the database, or return None if nothing was recorded yet."""
        path = config.database_directory / DATABASE_FILENAME
        return EventStore(path) if path.is_file() else None


def current_dashboard() -> Dashboard:
    """Return the state of the application that handles this request."""
    return current_app.extensions["fims"]


def file_rows(baseline: Baseline | None, latest: VerificationResult | None) -> list[FileRow]:
    """Combine the files of the baseline with what the latest verification found.

    The files that need attention come first.
    """
    results = {result.path: result for result in latest.results} if latest else {}
    records = baseline.files if baseline else {}
    rows = []
    for path in sorted(records.keys() | results.keys()):
        record, result = records.get(path), results.get(path)
        known_sha256 = record.sha256 if record else None
        rows.append(
            FileRow(
                path,
                result.category.value if result else NOT_VERIFIED,
                record.size if record else None,
                result.current_sha256 or known_sha256 if result else known_sha256,
                result.detail if result else "",
            )
        )
    return sorted(rows, key=lambda row: row.state in (Category.UNCHANGED, NOT_VERIFIED))


def _digest(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None
