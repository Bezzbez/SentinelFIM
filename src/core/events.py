"""The structure of a security event."""

import uuid
from dataclasses import dataclass, field
from enum import StrEnum

from src.core.models import Category, FileRecord, FileResult, utc_now
from src.core.severity import Severity


class EventType(StrEnum):
    """What happened. None of these means that the change is malicious."""

    FILE_CREATED = "FILE_CREATED"
    FILE_MODIFIED = "FILE_MODIFIED"
    FILE_DELETED = "FILE_DELETED"
    FILE_MOVED = "FILE_MOVED"
    FILE_METADATA_CHANGED = "FILE_METADATA_CHANGED"
    SCAN_ERROR = "SCAN_ERROR"
    SUSPICIOUS_SEQUENCE = "SUSPICIOUS_SEQUENCE"  # see correlation.py
    BASELINE_UPDATED = "BASELINE_UPDATED"
    BASELINE_TAMPERED = "BASELINE_TAMPERED"
    BASELINE_VERIFICATION_FAILED = "BASELINE_VERIFICATION_FAILED"
    MONITORING_INTERRUPTED = "MONITORING_INTERRUPTED"
    MONITORING_RESTORED = "MONITORING_RESTORED"
    CONFIGURATION_CHANGED = "CONFIGURATION_CHANGED"  # in the dashboard
    LOGIN_BLOCKED = "LOGIN_BLOCKED"  # too many wrong passwords for the dashboard


class EventSource(StrEnum):
    """How FIMS learned about it."""

    REALTIME = "REALTIME"  # a notification from the operating system
    RECONCILIATION = "RECONCILIATION"  # a complete scan while monitoring
    STARTUP = "STARTUP"  # the first scan, which finds changes of any age
    CORRELATION = "CORRELATION"  # derived from other events
    MONITOR = "MONITOR"  # the monitor, about itself or the baseline
    COMMAND = "COMMAND"  # another command, such as verify
    DASHBOARD = "DASHBOARD"  # the dashboard, about its use


class Verification(StrEnum):
    """How far the event has been checked."""

    # The operating system reported it; FIMS could not confirm it.
    OBSERVED = "OBSERVED"
    # FIMS inspected the file and it differs from its last known state.
    VERIFIED_CHANGE = "VERIFIED_CHANGE"
    # In addition, its content or existence contradicts an authenticated baseline.
    CONFIRMED_VIOLATION = "CONFIRMED_VIOLATION"
    # The event is not about a change to a file.
    NOT_APPLICABLE = "NOT_APPLICABLE"


class Fact(StrEnum):
    """What was noticed while inspecting, for the detection rules to judge."""

    MATCHES_BASELINE = "MATCHES_BASELINE"  # the content is as approved, or again
    TIME_UNCHANGED = "TIME_UNCHANGED"  # new content, but the old modification time
    OVERLOAD = "OVERLOAD"  # notifications were lost because there were too many


class ProcessingResult(StrEnum):
    """What was done with the event."""

    RECORDED = "RECORDED"
    ALERT = "ALERT"  # its severity reaches the configured alert_severity


@dataclass(frozen=True)
class SecurityEvent:
    """One event. path is None when the event concerns the monitor as a whole.

    The detection engine sets severity, rules and result.
    """

    event_type: EventType
    source: EventSource
    verification: Verification
    path: str | None = None
    previous_path: str | None = None
    previous_sha256: str | None = None
    current_sha256: str | None = None
    detail: str = ""
    facts: tuple[Fact, ...] = ()
    related_events: tuple[str, ...] = ()
    severity: Severity = Severity.INFO
    rules: tuple[str, ...] = ()
    result: ProcessingResult = ProcessingResult.RECORDED
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=utc_now)


_TYPE_OF_CATEGORY = {
    Category.NEW: EventType.FILE_CREATED,
    Category.MODIFIED: EventType.FILE_MODIFIED,
    Category.DELETED: EventType.FILE_DELETED,
    Category.METADATA_CHANGED: EventType.FILE_METADATA_CHANGED,
    Category.ERROR: EventType.SCAN_ERROR,
}


def event_from_finding(
    finding: FileResult,
    source: EventSource,
    verification: Verification,
    facts: tuple[Fact, ...],
    old: FileRecord | None,
    new: FileRecord | None,
) -> SecurityEvent:
    """Describe one difference found by a comparison of old and new."""
    if finding.category is Category.MODIFIED and old and new and old.mtime_ns == new.mtime_ns:
        facts += (Fact.TIME_UNCHANGED,)
    return SecurityEvent(
        _TYPE_OF_CATEGORY[finding.category],
        source,
        verification,
        path=finding.path,
        previous_sha256=finding.baseline_sha256,
        current_sha256=finding.current_sha256,
        detail=finding.detail,
        facts=facts,
    )
