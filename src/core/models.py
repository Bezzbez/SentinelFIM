"""Shared data structures exchanged between modules."""

from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from src.core.severity import Severity


def utc_now() -> str:
    """Return the current UTC time as an ISO 8601 string."""
    return datetime.now(UTC).isoformat(timespec="seconds")


class Category(StrEnum):
    """Change categories defined in docs/requirements.md."""

    NEW = "NEW"
    MODIFIED = "MODIFIED"
    DELETED = "DELETED"
    METADATA_CHANGED = "METADATA_CHANGED"
    UNCHANGED = "UNCHANGED"
    ERROR = "ERROR"


@dataclass(frozen=True)
class MonitoredDirectory:
    """A directory to scan.

    The label is the directory as written in the configuration, with forward
    slashes. File paths are reported as "<label>/<path inside the directory>".
    """

    label: str
    path: Path


@dataclass(frozen=True)
class Scope:
    """What a scan covers. Two scans are comparable only if their scopes match."""

    directories: tuple[str, ...]
    exclude_directories: tuple[str, ...]
    exclude_patterns: tuple[str, ...]


@dataclass(frozen=True)
class MonitoringSettings:
    """How the monitor command behaves. Every setting has a default."""

    # How long a path must be quiet before it is inspected.
    debounce_seconds: float = 1.0
    # Time between complete scans, which find what notifications missed.
    reconcile_interval_seconds: float = 300.0
    # Changed paths waiting for inspection; beyond this, a complete scan replaces them.
    max_pending_paths: int = 10_000


# Extensions that Windows, a script host or a web server can run directly.
_EXECUTABLE_EXTENSIONS = (
    ".exe .dll .sys .com .scr .msi .cpl .bat .cmd .ps1 .psm1 .vbs .vbe .js .jse .wsf .hta "
    ".lnk .jar .sh .so .py .php .jsp .asp .aspx"
)


@dataclass(frozen=True)
class CustomRule:
    """A rule of the user: the severity of events about certain paths."""

    name: str
    paths: tuple[str, ...]
    severity: Severity
    event_types: tuple[str, ...] = ()  # empty means all


@dataclass(frozen=True)
class DetectionSettings:
    """How events are assessed. Every setting has a default."""

    alert_severity: Severity = Severity.HIGH
    window_seconds: float = 60.0
    mass_change_files: int = 50
    mass_rename_files: int = 10
    executable_extensions: tuple[str, ...] = tuple(_EXECUTABLE_EXTENSIONS.split())
    rules: tuple[CustomRule, ...] = ()


@dataclass(frozen=True)
class LoggingSettings:
    """How much the log may grow before older entries are deleted."""

    max_megabytes: float = 10.0
    backups: int = 5


@dataclass(frozen=True)
class DashboardSettings:
    """Limits of the dashboard, which can only be changed in the configuration file."""

    # Directories inside which the dashboard may add monitored directories.
    allowed_roots: tuple[Path, ...] = ()
    # A session ends after this time without activity.
    session_minutes: float = 15.0


@dataclass(frozen=True)
class Config:
    """Validated configuration."""

    monitored_directories: tuple[MonitoredDirectory, ...]
    exclude_directories: tuple[str, ...]
    exclude_patterns: tuple[str, ...]
    baseline_directory: Path
    report_directory: Path
    log_directory: Path
    database_directory: Path
    monitoring: MonitoringSettings = MonitoringSettings()
    detection: DetectionSettings = DetectionSettings()
    logging: LoggingSettings = LoggingSettings()
    dashboard: DashboardSettings = DashboardSettings()

    @property
    def scope(self) -> Scope:
        # Sorted, so reordering the configuration does not change the scope.
        return Scope(
            directories=tuple(sorted(d.label for d in self.monitored_directories)),
            exclude_directories=tuple(sorted(self.exclude_directories)),
            exclude_patterns=tuple(sorted(self.exclude_patterns)),
        )


@dataclass(frozen=True)
class FileRecord:
    """Content hash and metadata of one file."""

    sha256: str
    size: int
    mtime_ns: int
    mode: int


@dataclass(frozen=True)
class ScanError:
    """A path that could not be inspected.

    hides_contents is True for a directory that exists but cannot be listed: the
    state of the files below it is then unknown, which is not the same as deleted.
    """

    path: str
    reason: str
    hides_contents: bool = False


@dataclass(frozen=True)
class ScanResult:
    """Everything one scan found, including what it could not inspect."""

    scope: Scope
    files: dict[str, FileRecord]
    errors: tuple[ScanError, ...] = ()
    skipped_links: tuple[str, ...] = ()
    excluded: tuple[str, ...] = ()


@dataclass(frozen=True)
class Baseline:
    """A trusted snapshot of the monitored files.

    version counts the approvals; it is 0 for a baseline that is not signed.
    authenticated is True only after its signature has been checked.
    """

    created_at: str
    scope: Scope
    files: dict[str, FileRecord]
    version: int = 0
    reason: str = ""
    authenticated: bool = False


@dataclass(frozen=True)
class FileResult:
    """The classification of one path."""

    path: str
    category: Category
    baseline_sha256: str | None = None
    current_sha256: str | None = None
    detail: str = ""

    @property
    def status(self) -> str:
        if self.category is Category.UNCHANGED:
            return "OK"
        if self.category is Category.ERROR:
            return "ERROR"
        return "ALERT"


@dataclass(frozen=True)
class VerificationResult:
    """The outcome of comparing one scan with a baseline."""

    verified_at: str
    baseline_created_at: str
    results: tuple[FileResult, ...]
    skipped_links: tuple[str, ...] = ()
    excluded: tuple[str, ...] = ()
    baseline_version: int = 0
    baseline_authenticated: bool = False

    @property
    def summary(self) -> dict[str, int]:
        """Number of paths in each category, including the empty categories."""
        counts = Counter(result.category for result in self.results)
        return {category.value: counts[category] for category in Category}

    @property
    def findings(self) -> tuple[FileResult, ...]:
        """Every result that needs attention, i.e. all except UNCHANGED."""
        return tuple(r for r in self.results if r.category is not Category.UNCHANGED)
