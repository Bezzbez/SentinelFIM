"""Turn changed paths into security events.

Events are derived from the state of the files, not from the notifications, which
can be duplicated, reordered or lost. Each path is inspected and compared with its
last known state, starting from the baseline. The comparison is the one that the
verify command uses.

Everything here runs in one thread, so the known state needs no lock.
"""

import os
import stat
import time
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import Path

from src.core.comparison import ScopeMismatchError, compare
from src.core.events import (
    EventSource,
    EventType,
    Fact,
    SecurityEvent,
    Verification,
    event_from_finding,
)
from src.core.models import (
    Baseline,
    Category,
    Config,
    FileRecord,
    MonitoredDirectory,
    ScanResult,
)
from src.core.scanner import Exclusions, inspect_file, scan, scan_directories
from src.realtime.event_queue import EventQueue, PendingChange

# A file that is still being written is inspected again, waiting longer each time.
MAX_ATTEMPTS = 5


class ChangeProcessor:
    """Compare paths with their last known state and emit an event per difference."""

    def __init__(
        self,
        config: Config,
        baseline: Baseline,
        queue: EventQueue,
        emit: Callable[[SecurityEvent], None],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._baseline = baseline
        self._queue = queue
        self._emit = emit
        self._clock = clock
        self._exclusions = Exclusions(config)
        self._known = dict(baseline.files)
        # How many known files are below each directory, to recognize directories.
        self._directories = Counter(p for path in self._known for p in _parents(path))
        self._errors: dict[str, str] = {}
        self._reported_at: dict[str, float] = {}

    @property
    def differs_from_baseline(self) -> int:
        """Number of paths whose last known state is not the one in the baseline."""
        trusted = self._baseline.files
        paths = trusted.keys() | self._known.keys()
        return sum(trusted.get(path) != self._known.get(path) for path in paths)

    @property
    def baseline(self) -> Baseline:
        return self._baseline

    def adopt(self, baseline: Baseline) -> None:
        """Compare with a newly approved baseline from now on."""
        if baseline.scope != self._baseline.scope:
            raise ScopeMismatchError("it covers other directories or exclusions")
        self._baseline = baseline

    def reconcile(self, source: EventSource = EventSource.RECONCILIATION) -> None:
        """Scan everything and report each difference that is not known yet."""
        started = self._clock()
        result = scan(self._config)
        self._apply(self._known, result, source)

        roots = self._config.scope.directories
        still_failing = {}
        for error in result.errors:
            if error.hides_contents or error.path in roots:
                self._report_error(error.path, error.reason, source)
            else:
                # Possibly only busy: inspect it again before reporting an error.
                self._queue.add(error.path, "retry")
            if error.path in self._errors:
                still_failing[error.path] = self._errors[error.path]
        self._errors = still_failing
        self._reported_at = {p: t for p, t in self._reported_at.items() if t >= started}

    def process(self, change: PendingChange) -> None:
        """Inspect one path, or try again later if it is not readable yet."""
        try:
            if change.moved_to and self._process_move(change.path, change.moved_to):
                return
            if change.moved_from and self._process_move(change.moved_from, change.path):
                return
            self._process_path(change)
        except OSError as exc:
            if change.attempts + 1 < MAX_ATTEMPTS:
                self._queue.retry(change)
            else:
                self._report_error(change.path, exc.strerror or str(exc), EventSource.REALTIME)
        else:
            self._errors.pop(change.path, None)

    def _process_path(self, change: PendingChange) -> None:
        path = change.path
        location = self._locate(path)
        if location is None or self._is_below_link(path):
            return  # if a directory became a link, its own notification reports it
        name = location.name
        files: dict[str, FileRecord] = {}
        links: tuple[str, ...] = ()
        exists = True
        try:
            info = os.lstat(location)
        except (FileNotFoundError, NotADirectoryError):
            exists = False
        else:
            if stat.S_ISLNK(info.st_mode) or location.is_junction():
                links = (path,)
            elif stat.S_ISDIR(info.st_mode):
                if not self._exclusions.directory(name):
                    self._process_directory(path, location)
                    return
            elif not self._exclusions.file(name):
                files[path] = inspect_file(location)

        known = self._known_below(path)
        result = ScanResult(self._config.scope, files, skipped_links=links)
        if self._apply(known, result, EventSource.REALTIME):
            return
        if self._reported_at.get(path, float("-inf")) >= change.first_seen:
            return  # a late notification about a change that was already reported
        if not exists:
            excluded = self._exclusions.file(name) or self._exclusions.directory(name)
            if "created" in change.kinds and not change.moved_to and not excluded:
                self._emit_observed(
                    EventType.FILE_CREATED, path, "gone before it could be inspected"
                )
        elif files and change.kinds & {"modified", "attrib"}:
            self._emit_observed(
                EventType.FILE_METADATA_CHANGED,
                path,
                "a change was notified, but content, size, time and mode are the same; "
                "permissions or an alternate data stream may have changed",
            )

    def _process_directory(self, path: str, location: Path) -> None:
        known = self._known_below(path)
        result = scan_directories(self._config, [MonitoredDirectory(path, location)])
        self._apply(known, result, EventSource.REALTIME)
        for error in result.errors:
            if error.hides_contents:
                self._report_error(error.path, error.reason, EventSource.REALTIME)
            else:
                self._queue.add(error.path, "retry")

    def _process_move(self, source: str, destination: str) -> bool:
        """Report a move if the files confirm it; return whether nothing is left to do."""
        case_only = os.path.normcase(source) == os.path.normcase(destination)
        if source in self._directories:
            for path in sorted(self._known_below(source)):
                self._move_file(path, destination + path.removeprefix(source), case_only)
            return False  # the rest of both directories is still to be compared
        if self._move_file(source, destination, case_only):
            return True
        # Here the old name still finds the file, on a filesystem that ignores case.
        return case_only and destination in self._known

    def _move_file(self, source: str, destination: str, case_only: bool) -> bool:
        record = self._known.get(source)
        old, new = self._locate(source), self._locate(destination)
        if record is None or destination in self._known or old is None or new is None:
            return False
        if not case_only and os.path.lexists(old):
            return False  # something else has the old name now: report both paths
        if self._exclusions.file(new.name) or self._is_below_link(destination):
            return False
        try:
            info = os.lstat(new)
        except (FileNotFoundError, NotADirectoryError):
            return False
        if not stat.S_ISREG(info.st_mode):
            return False
        current = inspect_file(new)
        self._forget(source)
        self._remember(destination, current)
        self._emit(
            SecurityEvent(
                EventType.FILE_MOVED,
                EventSource.REALTIME,
                self._verification(source, destination),
                path=destination,
                previous_path=source,
                previous_sha256=record.sha256,
                current_sha256=current.sha256,
                detail="" if current.sha256 == record.sha256 else "the content changed as well",
                facts=self._facts(source, destination),
            )
        )
        return True

    def _apply(
        self, known: dict[str, FileRecord], result: ScanResult, source: EventSource
    ) -> bool:
        """Report how a scan differs from what was known; return whether it does."""
        before = Baseline(self._baseline.created_at, self._baseline.scope, known)
        changed = False
        for finding in compare(before, result).findings:
            if finding.category is Category.ERROR:
                continue  # the state is unknown, so the last known one is kept
            changed = True
            # Read before it is replaced: known can be the dictionary being updated.
            old, new = known.get(finding.path), result.files.get(finding.path)
            if finding.category is Category.DELETED:
                self._forget(finding.path)
            else:
                self._remember(finding.path, result.files[finding.path])
            self._emit(
                event_from_finding(
                    finding,
                    source,
                    self._verification(finding.path),
                    self._facts(finding.path),
                    old,
                    new,
                )
            )
        return changed

    def _verification(self, *paths: str) -> Verification:
        """Tell whether the known state of these paths contradicts a trusted baseline."""
        if self._baseline.authenticated and not self._facts(*paths):
            return Verification.CONFIRMED_VIOLATION
        return Verification.VERIFIED_CHANGE

    def _facts(self, *paths: str) -> tuple[Fact, ...]:
        # An unsigned baseline could be forged, so agreeing with it is no reassurance.
        if not self._baseline.authenticated:
            return ()
        for path in paths:
            trusted, known = self._baseline.files.get(path), self._known.get(path)
            if (trusted and trusted.sha256) != (known and known.sha256):
                return ()
        return (Fact.MATCHES_BASELINE,)

    def _emit_observed(self, event_type: EventType, path: str, detail: str) -> None:
        self._emit(
            SecurityEvent(
                event_type, EventSource.REALTIME, Verification.OBSERVED, path=path, detail=detail
            )
        )

    def _report_error(self, path: str, reason: str, source: EventSource) -> None:
        if self._errors.get(path) == reason:
            return  # an error that lasts is reported once
        self._errors[path] = reason
        self._emit(
            SecurityEvent(
                EventType.SCAN_ERROR,
                source,
                Verification.NOT_APPLICABLE,
                path=path,
                detail=reason,
            )
        )

    def _known_below(self, path: str) -> dict[str, FileRecord]:
        """Return the known files at this path or below it."""
        if path in self._directories:
            prefix = f"{path}/"
            return {p: r for p, r in self._known.items() if p == path or p.startswith(prefix)}
        return {path: self._known[path]} if path in self._known else {}

    def _remember(self, path: str, record: FileRecord) -> None:
        if path not in self._known:
            self._directories.update(_parents(path))
        self._known[path] = record
        self._reported_at[path] = self._clock()

    def _forget(self, path: str) -> None:
        del self._known[path]
        self._reported_at[path] = self._clock()
        for parent in _parents(path):
            self._directories[parent] -= 1
            if not self._directories[parent]:
                del self._directories[parent]

    def _locate(self, path: str) -> Path | None:
        for directory in self._config.monitored_directories:
            if path == directory.label:
                return directory.path
            if path.startswith(f"{directory.label}/"):
                return directory.path / path.removeprefix(f"{directory.label}/")
        return None

    def _is_below_link(self, path: str) -> bool:
        """Notifications name paths, so a parent may have become a link since."""
        for parent in _parents(path):
            location = self._locate(parent)
            if location and (location.is_symlink() or location.is_junction()):
                return True
        return False


def _parents(path: str) -> Iterator[str]:
    while "/" in path:
        path = path.rpartition("/")[0]
        yield path
