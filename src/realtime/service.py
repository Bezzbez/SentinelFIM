"""Run the monitor: notifications, periodic scans, recovery and status."""

import os
import threading
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from src.core.baseline import BASELINE_FILENAME, BaselineError
from src.core.comparison import ScopeMismatchError
from src.core.events import EventSource, EventType, Fact, SecurityEvent, Verification
from src.core.models import Baseline, Config, utc_now
from src.detection.detector import DetectionEngine
from src.realtime.event_handler import ChangeProcessor
from src.realtime.event_queue import EventQueue
from src.realtime.status import RUNNING, STOPPED, StatusError, read_status, write_status
from src.realtime.watcher import Watcher
from src.security.trusted_baseline import BaselineTamperedError

_POLL_SECONDS = 0.2
_CHECK_SECONDS = 1.0
_HEARTBEAT_SECONDS = 10.0
_STATUS_ATTEMPTS = 5
_FLUSH_SECONDS = 1.0


class MonitorService:
    """Monitor until told to stop. The caller must hold the MonitorLock."""

    def __init__(
        self,
        config: Config,
        baseline: Baseline,
        report: Callable[[SecurityEvent], None],
        reload_baseline: Callable[[], Baseline] | None = None,
        flush: Callable[[], None] = lambda: None,
    ) -> None:
        """Compare with baseline; reload_baseline loads and checks its file again.

        flush is called regularly, to store the events that were reported.
        """
        self._flush = flush
        self._flushed_at = time.monotonic()
        self._config = config
        self._report = report
        self.events: Counter[str] = Counter()
        self._engine = DetectionEngine(config.detection)
        self._queue = EventQueue(
            config.monitoring.debounce_seconds, config.monitoring.max_pending_paths
        )
        self._processor = ChangeProcessor(config, baseline, self._queue, self._emit)
        self._watcher = Watcher(config, self._queue)
        self._started_at = utc_now()
        self._last_reconciliation: str | None = None
        self._reload_baseline = reload_baseline
        self._baseline_path = config.baseline_directory / BASELINE_FILENAME
        self._baseline_signature: tuple[int, ...] | None = None
        self._loaded = baseline
        self._baseline_problem = ""

    def run(self, stop: threading.Event, ready: Callable[[], None] = lambda: None) -> None:
        """Monitor until stop is set. ready is called after the first complete scan."""
        interrupted = self._detect_interruption()
        try:
            # Watching starts before the first scan, so no change falls in between.
            self._check_watcher()
            self._write_status(RUNNING, required=True)
            self._reconcile(EventSource.STARTUP)
            if interrupted:
                self._emit_state(EventType.MONITORING_RESTORED, None, "monitoring restarted")
            self._write_status(RUNNING)
            self._flush()
            ready()
            self._loop(stop)
        except BaseException as exc:
            # Ctrl-C is the normal way to stop. After any other exception, a failure to
            # record the stop must not replace the error that ended monitoring.
            self._stop(quietly=not isinstance(exc, KeyboardInterrupt))
            raise
        self._stop()

    def _stop(self, *, quietly: bool = False) -> None:
        self._watcher.stop()
        try:
            self._write_status(STOPPED)
        except OSError:
            if not quietly:
                raise
            # The status still says RUNNING, so the next start reports an interruption.

    def _loop(self, stop: threading.Event) -> None:
        now = time.monotonic()
        next_check = now + _CHECK_SECONDS
        next_heartbeat = now + _HEARTBEAT_SECONDS
        next_scan = now + self._config.monitoring.reconcile_interval_seconds
        while not stop.wait(_POLL_SECONDS):
            changes = []
            if time.monotonic() >= next_check:
                changes = self._check_watcher()
                if _signature(self._baseline_path) != self._baseline_signature:
                    self._check_baseline()
                next_check = time.monotonic() + _CHECK_SECONDS

            lost = self._queue.take_lost()
            if lost:
                self._emit_state(
                    EventType.MONITORING_INTERRUPTED,
                    None,
                    "too many changes at once, some notifications were lost",
                    Fact.OVERLOAD,
                )
            if changes or lost or time.monotonic() >= next_scan:
                self._reconcile()
                next_scan = time.monotonic() + self._config.monitoring.reconcile_interval_seconds
                self._write_status(RUNNING)
            for label, problem in changes:
                if not problem:
                    self._emit_state(
                        EventType.MONITORING_RESTORED, label, "watched again, complete scan done"
                    )
            if lost:
                self._emit_state(EventType.MONITORING_RESTORED, None, "complete scan done")

            for change in self._queue.take_ready():
                self._processor.process(change)
            self._flush()

            if time.monotonic() >= next_heartbeat:
                self._write_status(RUNNING)
                next_heartbeat = time.monotonic() + _HEARTBEAT_SECONDS

    def _check_watcher(self) -> list[tuple[str, str | None]]:
        changes = self._watcher.check()
        for label, problem in changes:
            if problem:
                self._emit_state(EventType.MONITORING_INTERRUPTED, label, problem)
        return changes

    def _check_baseline(self) -> None:
        """Check the baseline file again: it is as valuable a target as the files."""
        if self._reload_baseline is None:
            return
        self._baseline_signature = _signature(self._baseline_path)
        try:
            baseline = self._reload_baseline()
            if not baseline.authenticated and baseline != self._loaded:
                raise BaselineError("the baseline, which is not authenticated, was changed")
        except (BaselineError, OSError) as exc:
            problem = str(exc)
            if problem != self._baseline_problem:  # a lasting problem is reported once
                self._baseline_problem = problem
                tampered = isinstance(exc, BaselineTamperedError)
                self._emit_state(
                    EventType.BASELINE_TAMPERED
                    if tampered
                    else EventType.BASELINE_VERIFICATION_FAILED,
                    None,
                    f"{problem}; monitoring continues with the baseline in memory",
                )
            return

        if self._baseline_problem:
            self._baseline_problem = ""
            self._emit_state(EventType.BASELINE_UPDATED, None, "the baseline is valid again")
        if baseline == self._loaded:
            return
        self._loaded = baseline
        try:
            self._processor.adopt(baseline)
            detail = f"version {baseline.version} was approved and is now used"
        except ScopeMismatchError as exc:
            detail = f"version {baseline.version} is not used until a restart: {exc}"
        self._emit_state(EventType.BASELINE_UPDATED, None, detail)

    def _reconcile(self, source: EventSource = EventSource.RECONCILIATION) -> None:
        self._check_baseline()
        self._processor.reconcile(source)
        self._last_reconciliation = utc_now()

    def _detect_interruption(self) -> bool:
        """Report whether the previous monitor ended without stopping normally."""
        try:
            previous = read_status(self._config.log_directory)
        except StatusError as exc:
            detail = str(exc)
        else:
            if previous is None or previous["state"] != RUNNING:
                return False
            detail = f"the previous monitor stopped unexpectedly after {previous['updated_at']}"
        self._emit_state(EventType.MONITORING_INTERRUPTED, None, detail)
        return True

    def _emit_state(
        self, event_type: EventType, path: str | None, detail: str, *facts: Fact
    ) -> None:
        self._emit(
            SecurityEvent(
                event_type,
                EventSource.MONITOR,
                Verification.NOT_APPLICABLE,
                path=path,
                detail=detail,
                facts=facts,
            )
        )

    def _emit(self, event: SecurityEvent) -> None:
        for assessed in self._engine.process(event):
            self.events[assessed.event_type.value] += 1
            self._report(assessed)
        # Large bursts take longer than one round of the loop.
        if time.monotonic() - self._flushed_at >= _FLUSH_SECONDS:
            self._flush()
            self._flushed_at = time.monotonic()

    def _write_status(self, state: str, *, required: bool = False) -> None:
        for _ in range(_STATUS_ATTEMPTS):
            try:
                self._try_write_status(state)
                return
            except PermissionError as exc:
                # Windows refuses to replace a file while the status command reads it.
                error = exc
                time.sleep(0.05)
        if required:
            raise error
        # Otherwise monitoring matters more: the next heartbeat writes it again.

    def _try_write_status(self, state: str) -> None:
        write_status(
            self._config.log_directory,
            state=state,
            started_at=self._started_at,
            updated_at=utc_now(),
            last_reconciliation=self._last_reconciliation,
            directories=self._watcher.problems,
            pending_paths=len(self._queue),
            events=dict(self.events),
            differs_from_baseline=self._processor.differs_from_baseline,
        )


def _signature(path: Path) -> tuple[int, ...] | None:
    """Return what changes when a file is written, without reading it."""
    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_ino, info.st_size, info.st_mtime_ns
