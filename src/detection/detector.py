"""Give each event a severity, according to the rules in docs/DETECTION.md.

A rule describes what a change could mean. It never proves an attack.
"""

from collections.abc import Callable
from dataclasses import dataclass, replace
from fnmatch import fnmatch
from pathlib import PurePosixPath

from src.core.events import (
    EventSource,
    EventType,
    Fact,
    ProcessingResult,
    SecurityEvent,
    Verification,
    event_from_finding,
)
from src.core.models import Baseline, Category, DetectionSettings, ScanResult, VerificationResult
from src.core.severity import Severity
from src.detection.correlation import Correlator

_FILE_CHANGES = {
    EventType.FILE_CREATED,
    EventType.FILE_MODIFIED,
    EventType.FILE_DELETED,
    EventType.FILE_MOVED,
}


@dataclass(frozen=True)
class Rule:
    name: str
    severity: Severity
    matches: Callable[[SecurityEvent, DetectionSettings], bool]


def _is_change(event: SecurityEvent) -> bool:
    """Whether a file was really changed, and not back to its approved state."""
    return (
        event.event_type in _FILE_CHANGES
        and event.verification is not Verification.OBSERVED
        and Fact.MATCHES_BASELINE not in event.facts
    )


def _is_executable(event: SecurityEvent, settings: DetectionSettings) -> bool:
    if not _is_change(event) or event.event_type is EventType.FILE_DELETED:
        return False
    suffix = PurePosixPath(event.path or "").suffix.lower()
    return suffix in settings.executable_extensions


# Every rule that matches is recorded, and the highest severity applies.
RULES = (
    Rule(
        "baseline-tampered",
        Severity.CRITICAL,
        lambda e, _: e.event_type is EventType.BASELINE_TAMPERED,
    ),
    Rule(
        "baseline-unverifiable",
        Severity.HIGH,
        lambda e, _: e.event_type is EventType.BASELINE_VERIFICATION_FAILED,
    ),
    Rule(
        "monitoring-blind",
        Severity.HIGH,
        lambda e, _: (
            e.event_type is EventType.MONITORING_INTERRUPTED and Fact.OVERLOAD not in e.facts
        ),
    ),
    Rule(
        "monitoring-overloaded",
        Severity.MEDIUM,
        lambda e, _: e.event_type is EventType.MONITORING_INTERRUPTED and Fact.OVERLOAD in e.facts,
    ),
    Rule(
        "repeated-login-failures",
        Severity.HIGH,
        lambda e, _: e.event_type is EventType.LOGIN_BLOCKED,
    ),
    Rule(
        "configuration-changed",
        Severity.MEDIUM,
        lambda e, _: e.event_type is EventType.CONFIGURATION_CHANGED,
    ),
    Rule("path-unreadable", Severity.MEDIUM, lambda e, _: e.event_type is EventType.SCAN_ERROR),
    Rule("executable-changed", Severity.HIGH, _is_executable),
    Rule(
        "time-not-updated",
        Severity.HIGH,
        lambda e, _: _is_change(e) and Fact.TIME_UNCHANGED in e.facts,
    ),
    Rule("file-changed", Severity.MEDIUM, lambda e, _: _is_change(e)),
    Rule(
        "metadata-changed",
        Severity.LOW,
        lambda e, _: e.event_type is EventType.FILE_METADATA_CHANGED,
    ),
    Rule("not-confirmed", Severity.LOW, lambda e, _: e.verification is Verification.OBSERVED),
)


class DetectionEngine:
    """Assess events one at a time, in the order in which they are found."""

    def __init__(
        self, settings: DetectionSettings, clock: Callable[[], float] | None = None
    ) -> None:
        self._settings = settings
        self._correlator = Correlator(settings, clock) if clock else Correlator(settings)

    def process(self, event: SecurityEvent) -> list[SecurityEvent]:
        """Return the assessed event, followed by any sequence that it completes."""
        severity, rules = self._assess(event)
        assessed = [self._finish(event, severity, rules)]
        # Only changes count towards a sequence. A rule of the user may lower the
        # severity of one file, but must not hide a sequence.
        for sequence in self._correlator.process(event, is_change=_is_change(event)):
            assessed.append(self._finish(sequence.event, sequence.severity, (sequence.rule,)))
        return assessed

    def _assess(self, event: SecurityEvent) -> tuple[Severity, tuple[str, ...]]:
        matching = [rule for rule in RULES if rule.matches(event, self._settings)]
        severity = max((rule.severity for rule in matching), key=lambda s: s.rank, default=None)
        names = tuple(rule.name for rule in matching)
        # A rule of the user knows the environment, so the first that matches decides.
        for custom in self._settings.rules:
            if custom.event_types and event.event_type not in custom.event_types:
                continue
            paths = [p for p in (event.path, event.previous_path) if p is not None]
            if any(fnmatch(path, pattern) for path in paths for pattern in custom.paths):
                return custom.severity, (*names, f"custom:{custom.name}")
        return severity or Severity.INFO, names

    def _finish(
        self, event: SecurityEvent, severity: Severity, rules: tuple[str, ...]
    ) -> SecurityEvent:
        alert = severity.rank >= self._settings.alert_severity.rank
        result = ProcessingResult.ALERT if alert else ProcessingResult.RECORDED
        return replace(event, severity=severity, rules=rules, result=result)


def assess_verification(
    settings: DetectionSettings,
    baseline: Baseline,
    scan_result: ScanResult,
    result: VerificationResult,
) -> list[SecurityEvent]:
    """Assess what one verification found, as the monitor would."""
    engine = DetectionEngine(settings)
    confirmed = (
        Verification.CONFIRMED_VIOLATION
        if baseline.authenticated
        else Verification.VERIFIED_CHANGE
    )
    # The same content does not contradict the baseline, and an error proves nothing.
    verification = {
        Category.METADATA_CHANGED: Verification.VERIFIED_CHANGE,
        Category.ERROR: Verification.NOT_APPLICABLE,
    }
    events = []
    for finding in result.findings:
        event = event_from_finding(
            finding,
            EventSource.COMMAND,
            verification.get(finding.category, confirmed),
            (),
            baseline.files.get(finding.path),
            scan_result.files.get(finding.path),
        )
        events += engine.process(event)
    return events
