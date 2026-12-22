"""Collect notifications until the paths they concern are quiet.

A notification only means "look at this path again". Several notifications about
one path are therefore merged, and the queue never holds more than one entry per
path. This removes duplicates and bounds the memory used.
"""

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

# A path that never becomes quiet is inspected anyway after this many debounce periods.
MAX_WAIT_FACTOR = 10


@dataclass
class PendingChange:
    """A path to inspect, and what was reported about it."""

    path: str
    first_seen: float
    last_seen: float
    kinds: set[str] = field(default_factory=set)
    moved_from: str | None = None
    moved_to: str | None = None
    attempts: int = 0


class EventQueue:
    """Thread-safe: the watcher threads add changes and the monitor takes them."""

    def __init__(
        self,
        debounce: float,
        max_pending: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._debounce = debounce
        self._max_pending = max_pending
        self._clock = clock
        self._lock = threading.Lock()
        self._pending: dict[str, PendingChange] = {}
        self._lost = False

    def __len__(self) -> int:
        with self._lock:
            return len(self._pending)

    def add(self, path: str, kind: str) -> None:
        with self._lock:
            self._add(path, kind)

    def add_move(self, source: str, destination: str) -> None:
        with self._lock:
            # After "a to b" and "b to c", the file known as "a" is now "c".
            pending = self._pending.get(source)
            origin = (pending.moved_from if pending else None) or source
            first = self._add(origin, "moved")
            if origin != source:
                self._add(source, "moved").moved_from = None
            last = self._add(destination, "moved")
            if self._lost:
                return  # the queue was just emptied, and a complete scan will follow
            if origin == destination:  # moved back
                first.moved_to = first.moved_from = None
            else:
                first.moved_to = destination
                last.moved_from = origin

    def mark_lost(self) -> None:
        """Record that notifications were lost, so only a complete scan can help."""
        with self._lock:
            self._lost = True

    def take_lost(self) -> bool:
        """Return whether notifications were lost since the previous call."""
        with self._lock:
            lost, self._lost = self._lost, False
            return lost

    def take_ready(self) -> list[PendingChange]:
        """Remove and return the paths that are ready to be inspected."""
        with self._lock:
            now = self._clock()
            ready = [change for change in self._pending.values() if self._is_ready(change, now)]
            for change in ready:
                del self._pending[change.path]
            return ready

    def retry(self, change: PendingChange) -> None:
        """Put back a path that could not be inspected yet, to wait longer."""
        with self._lock:
            newer = self._pending.get(change.path)
            if newer:
                change.kinds |= newer.kinds
                change.moved_from = newer.moved_from or change.moved_from
                change.moved_to = newer.moved_to or change.moved_to
            change.attempts += 1
            change.last_seen = self._clock()
            self._pending[change.path] = change

    def _add(self, path: str, kind: str) -> PendingChange:
        now = self._clock()
        change = self._pending.get(path)
        if change is None:
            if len(self._pending) >= self._max_pending:
                # A complete scan covers all of these paths, and more cheaply.
                self._pending.clear()
                self._lost = True
            change = self._pending[path] = PendingChange(path, now, now)
        change.last_seen = now
        change.kinds.add(kind)
        return change

    def _is_ready(self, change: PendingChange, now: float) -> bool:
        if change.attempts:
            return now - change.last_seen >= self._debounce * 2**change.attempts
        return (
            now - change.last_seen >= self._debounce
            or now - change.first_seen >= self._debounce * MAX_WAIT_FACTOR
        )
