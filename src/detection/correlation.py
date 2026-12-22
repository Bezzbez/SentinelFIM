"""Recognize sequences of events that mean more together than separately."""

import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PurePosixPath

from src.core.events import (
    EventSource,
    EventType,
    Fact,
    SecurityEvent,
    Verification,
)
from src.core.models import DetectionSettings
from src.core.severity import Severity

_MAX_RELATED = 20
_MAX_REMEMBERED = 10_000
_MAX_EXTENSIONS = 100

_DESTRUCTIVE = {EventType.FILE_MODIFIED, EventType.FILE_DELETED, EventType.FILE_MOVED}
# What ends each kind of protection failure.
_PROTECTION_FAILURES = {
    EventType.BASELINE_TAMPERED: EventType.BASELINE_UPDATED,
    EventType.BASELINE_VERIFICATION_FAILED: EventType.BASELINE_UPDATED,
    EventType.MONITORING_INTERRUPTED: EventType.MONITORING_RESTORED,
}
# These find differences of any age at once, so their number says nothing about speed.
_UNKNOWN_TIME = {EventSource.STARTUP, EventSource.COMMAND}


@dataclass(frozen=True)
class Sequence:
    rule: str
    severity: Severity
    event: SecurityEvent


class _Window:
    """Remember a value for each key, for a limited time and a limited number of keys."""

    def __init__(self, seconds: float) -> None:
        self._seconds = seconds
        self._items: OrderedDict[str, tuple[float, str]] = OrderedDict()

    def add(self, key: str, value: str, now: float) -> None:
        self._items.pop(key, None)
        self._items[key] = (now, value)
        if len(self._items) > _MAX_REMEMBERED:
            self._items.popitem(last=False)

    def pop(self, key: str, now: float) -> str | None:
        """Forget a key and return its value."""
        self.expire(now)
        entry = self._items.pop(key, None)
        return entry[1] if entry else None

    def expire(self, now: float) -> None:
        while self._items:
            oldest = next(iter(self._items))
            if now - self._items[oldest][0] <= self._seconds:
                break
            del self._items[oldest]

    def values(self) -> list[str]:
        return [value for _, value in self._items.values()]

    def __len__(self) -> int:
        return len(self._items)


class _Burst:
    """Report once when a window reaches a threshold, until it falls below again."""

    def __init__(self, seconds: float, threshold: int) -> None:
        self._window = _Window(seconds)
        self._threshold = threshold
        self._reported = False

    def add(self, item: str, event_id: str, now: float) -> list[str] | None:
        """Return the related events when the threshold is reached."""
        self._window.expire(now)
        if len(self._window) < self._threshold:
            self._reported = False
        self._window.add(item, event_id, now)
        if self._reported or len(self._window) < self._threshold:
            return None
        self._reported = True
        return self._window.values()


class Correlator:
    def __init__(
        self, settings: DetectionSettings, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._settings = settings
        self._clock = clock
        seconds = settings.window_seconds
        self._changed = _Burst(seconds, settings.mass_change_files)
        self._renamed: dict[str, _Burst] = {}
        self._created = _Window(seconds)  # "a.txt" to ".locked", for "a.txt.locked"
        self._deleted = _Window(seconds)
        self._violated = _Window(seconds)
        self._failures: dict[tuple[EventType, str | None], SecurityEvent] = {}

    def process(self, event: SecurityEvent, *, is_change: bool) -> list[Sequence]:
        now = self._clock()
        if event.event_type in _PROTECTION_FAILURES:
            if Fact.OVERLOAD not in event.facts:
                end = _PROTECTION_FAILURES[event.event_type]
                self._failures[end, event.path] = event
            return []
        self._failures.pop((event.event_type, event.path), None)
        path = event.path
        if path is None:
            return []
        if not is_change:
            return self._check_revert(event, path, now)
        found = [
            self._check_mass_change(event, path, now),
            self._check_mass_rename(event, path, now),
            self._check_protection_failure(event),
        ]
        self._violated.add(path, event.event_id, now)
        return [sequence for sequence in found if sequence]

    def _check_mass_change(self, event: SecurityEvent, path: str, now: float) -> Sequence | None:
        """Many existing files changed quickly: mass deletion, encryption or replacement."""
        if event.event_type not in _DESTRUCTIVE or event.source in _UNKNOWN_TIME:
            return None
        related = self._changed.add(event.previous_path or path, event.event_id, now)
        if related is None:
            return None
        return _sequence(
            "mass-change",
            Severity.HIGH,
            f"at least {len(related)} files were modified, deleted or moved within "
            f"{self._settings.window_seconds:g} seconds",
            related,
        )

    def _check_mass_rename(self, event: SecurityEvent, path: str, now: float) -> Sequence | None:
        """Many files received the same new extension, as ransomware often does."""
        original, suffix = self._find_new_extension(event, path, now)
        if not original or not suffix:
            return None
        if suffix not in self._renamed and len(self._renamed) >= _MAX_EXTENSIONS:
            del self._renamed[next(iter(self._renamed))]
        burst = self._renamed.setdefault(
            suffix, _Burst(self._settings.window_seconds, self._settings.mass_rename_files)
        )
        related = burst.add(original, event.event_id, now)
        if related is None:
            return None
        return _sequence(
            "mass-rename",
            Severity.CRITICAL,
            f"at least {len(related)} files received the extension {suffix} within "
            f"{self._settings.window_seconds:g} seconds",
            related,
        )

    def _find_new_extension(
        self, event: SecurityEvent, path: str, now: float
    ) -> tuple[str | None, str]:
        """Return the original path and the new extension, if this event completes that."""
        suffix = PurePosixPath(path).suffix
        if event.event_type is EventType.FILE_MOVED and event.previous_path:
            changed = suffix.lower() != PurePosixPath(event.previous_path).suffix.lower()
            return (event.previous_path if changed else None), suffix.lower()
        # A move can also appear as "a.txt" deleted and "a.txt.locked" created, in
        # either order: ransomware may write a new file, and complete scans see no moves.
        if event.event_type is EventType.FILE_CREATED and suffix:
            original = path.removesuffix(suffix)
            if self._deleted.pop(original, now):
                return original, suffix.lower()
            self._created.add(original, suffix.lower(), now)
        elif event.event_type is EventType.FILE_DELETED:
            if new_suffix := self._created.pop(path, now):
                return path, new_suffix
            self._deleted.add(path, event.event_id, now)
        return None, ""

    def _check_protection_failure(self, event: SecurityEvent) -> Sequence | None:
        """Files changed while FIMS or its baseline was not reliable."""
        if not self._failures:
            return None
        failures = list(self._failures.values())
        self._failures.clear()  # one report for each failure
        tampered = any(f.event_type is EventType.BASELINE_TAMPERED for f in failures)
        names = " and ".join(sorted({f.event_type.value for f in failures}))
        older = "; it may be older" if event.source is EventSource.STARTUP else ""
        return _sequence(
            "change-after-protection-failure",
            Severity.CRITICAL if tampered else Severity.HIGH,
            f"a file change was found after {names}{older}",
            [*(f.event_id for f in failures), event.event_id],
            event.path,
        )

    def _check_revert(self, event: SecurityEvent, path: str, now: float) -> list[Sequence]:
        """A file was changed and soon put back: a change that wanted to go unnoticed."""
        if Fact.MATCHES_BASELINE not in event.facts or event.current_sha256 is None:
            return []
        if event.event_type is EventType.FILE_METADATA_CHANGED:
            return []
        changed_by = self._violated.pop(event.previous_path or path, now)
        if changed_by is None:
            return []
        return [
            _sequence(
                "change-reverted",
                Severity.MEDIUM,
                f"changed and then put back within {self._settings.window_seconds:g} seconds",
                [changed_by, event.event_id],
                path,
            )
        ]


def _sequence(
    rule: str, severity: Severity, detail: str, related: list[str], path: str | None = None
) -> Sequence:
    return Sequence(
        rule,
        severity,
        SecurityEvent(
            EventType.SUSPICIOUS_SEQUENCE,
            EventSource.CORRELATION,
            Verification.NOT_APPLICABLE,
            path=path,
            detail=detail,
            related_events=tuple(related[-_MAX_RELATED:]),
        ),
    )
