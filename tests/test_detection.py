"""Tests for src/detection: severities, rules and sequences."""

import re
from dataclasses import replace
from pathlib import Path

import pytest

from src.core.events import EventSource, EventType, Fact, SecurityEvent, Verification
from src.core.models import CustomRule, DetectionSettings
from src.core.severity import Severity
from src.detection.detector import RULES, DetectionEngine

DOCUMENTATION = Path(__file__).parent.parent / "docs" / "DETECTION.md"


def event(event_type="FILE_MODIFIED", path="data/a.txt", *facts, **values):
    values.setdefault("source", EventSource.REALTIME)
    values.setdefault("verification", Verification.CONFIRMED_VIOLATION)
    if event_type != "FILE_DELETED":
        values.setdefault("current_sha256", "a" * 64)
    return SecurityEvent(EventType(event_type), path=path, facts=facts, **values)


class Engine:
    def __init__(self, **settings):
        self.now = 0.0
        self.engine = DetectionEngine(DetectionSettings(**settings), clock=lambda: self.now)

    def sequences(self, *events):
        """Process events and return the rules of the sequences found."""
        found = [e for item in events for e in self.engine.process(item)[1:]]
        assert all(e.event_type is EventType.SUSPICIOUS_SEQUENCE for e in found)
        return [e.rules[0] for e in found]


def assess(item, **settings):
    return DetectionEngine(DetectionSettings(**settings)).process(item)[0]


# Single events


@pytest.mark.parametrize(
    ("item", "severity"),
    [
        (event("BASELINE_TAMPERED", None), "CRITICAL"),
        (event("BASELINE_VERIFICATION_FAILED", None), "HIGH"),
        (event("MONITORING_INTERRUPTED", "data"), "HIGH"),
        (event("MONITORING_INTERRUPTED", None, Fact.OVERLOAD), "MEDIUM"),
        (event("MONITORING_RESTORED", None), "INFO"),
        (event("BASELINE_UPDATED", None), "INFO"),
        (event("SCAN_ERROR"), "MEDIUM"),
        (event("FILE_CREATED"), "MEDIUM"),
        (event("FILE_DELETED"), "MEDIUM"),
        (event("FILE_METADATA_CHANGED"), "LOW"),
        (event("FILE_CREATED", verification=Verification.OBSERVED), "LOW"),
        (event("FILE_MODIFIED", "data/a.txt", Fact.TIME_UNCHANGED), "HIGH"),
        (event("FILE_MODIFIED", "data/a.txt", Fact.MATCHES_BASELINE), "INFO"),
        (event("FILE_MODIFIED", "data/a.exe", Fact.MATCHES_BASELINE), "INFO"),
        (event("FILE_CREATED", "data/Invoice.pdf.EXE"), "HIGH"),
        (event("FILE_MOVED", "data/a.ps1", previous_path="data/a.txt"), "HIGH"),
        (event("FILE_MOVED", "data/a.txt", previous_path="data/a.ps1"), "MEDIUM"),
        (event("FILE_DELETED", "data/a.exe"), "MEDIUM"),
        (event("FILE_CREATED", "data.exe/a"), "MEDIUM"),
    ],
)
def test_severity(item, severity):
    assert assess(item).severity == severity


def test_every_matching_rule_is_recorded():
    assessed = assess(event("FILE_MODIFIED", "data/a.exe", Fact.TIME_UNCHANGED))
    assert assessed.rules == ("executable-changed", "time-not-updated", "file-changed")


def test_alert_threshold():
    item = event()
    assert assess(item).result == "RECORDED"
    assert assess(item, alert_severity=Severity.MEDIUM).result == "ALERT"


def test_custom_rules_raise_and_lower():
    rules = (
        CustomRule("secret", ("*/secret/*",), Severity.CRITICAL),
        CustomRule("noisy", ("data/*",), Severity.LOW, ("FILE_MODIFIED",)),
    )
    assert assess(event(path="data/secret/a"), rules=rules).severity == "CRITICAL"
    assert assess(event(path="data/a.exe"), rules=rules).severity == "LOW"
    assert assess(event("FILE_DELETED"), rules=rules).severity == "MEDIUM"
    # Moving a file out of a critical place concerns that place.
    moved = event("FILE_MOVED", "data/a", previous_path="data/secret/a")
    assert assess(moved, rules=rules).rules[-1] == "custom:secret"
    assert assess(event("BASELINE_TAMPERED", None), rules=rules).severity == "CRITICAL"


def test_documentation_lists_every_rule_with_its_severity():
    text = DOCUMENTATION.read_text(encoding="utf-8")
    documented = dict(re.findall(r"^\| `([a-z-]+)` \| ([A-Z]+)", text, re.MULTILINE))
    assert {rule.name: rule.severity.value for rule in RULES}.items() <= documented.items()
    sequences = {"mass-rename", "mass-change", "change-after-protection-failure", "change-reverted"}
    assert documented.keys() == {rule.name for rule in RULES} | sequences


# Sequences


@pytest.mark.parametrize("event_type", ["FILE_MODIFIED", "FILE_DELETED"])
def test_mass_change_is_reported_once_per_burst(event_type):
    engine = Engine(mass_change_files=5)
    burst = [event(event_type, f"data/{n}") for n in range(20)]
    assert engine.sequences(*burst[:4]) == []
    assert engine.sequences(*burst[4:]) == ["mass-change"]
    engine.now = 1000
    assert engine.sequences(*burst) == ["mass-change"]


def test_slow_repeated_and_new_files_are_not_a_mass_change():
    engine = Engine(mass_change_files=5, window_seconds=60)
    assert engine.sequences(*[event(path="data/same")] * 50) == []
    engine.now = 1000
    assert engine.sequences(*[event("FILE_CREATED", f"data/{n}") for n in range(50)]) == []
    for number in range(50):
        engine.now += 20
        assert engine.sequences(event(path=f"data/{number}")) == []


@pytest.mark.parametrize("source", [EventSource.STARTUP, EventSource.COMMAND])
def test_accumulated_differences_are_not_a_mass_change(source):
    items = [event(path=f"data/{n}", source=source) for n in range(50)]
    assert Engine(mass_change_files=5).sequences(*items) == []


def rename_events(form, number):
    old, new = f"data/{number}.txt", f"data/{number}.txt.LOCKED"
    if form == "moved":
        return [event("FILE_MOVED", new, previous_path=old)]
    pair = [event("FILE_DELETED", old), event("FILE_CREATED", new)]
    return pair if form == "deleted first" else pair[::-1]


@pytest.mark.parametrize("form", ["moved", "deleted first", "created first"])
@pytest.mark.parametrize("source", [EventSource.REALTIME, EventSource.STARTUP])
def test_mass_rename(form, source):
    engine = Engine(mass_rename_files=3)
    items = [replace(e, source=source) for n in range(5) for e in rename_events(form, n)]
    assert engine.sequences(*items) == ["mass-rename"]


def test_ordinary_renames_are_not_a_mass_rename():
    engine = Engine(mass_rename_files=3)
    same = [event("FILE_MOVED", f"b/{n}.txt", previous_path=f"a/{n}.txt") for n in range(9)]
    different = [event("FILE_MOVED", f"b/{n}.x{n}", previous_path=f"a/{n}.txt") for n in range(9)]
    unrelated = [event("FILE_CREATED", f"c/{n}.log.gz") for n in range(9)]
    assert engine.sequences(*same, *different, *unrelated) == []


def test_many_different_extensions_do_not_use_unlimited_memory():
    engine = Engine()
    for n in range(1000):
        engine.sequences(event("FILE_MOVED", f"b/{n}.x{n}", previous_path=f"a/{n}.txt"))
    assert len(engine.engine._correlator._renamed) <= 100


@pytest.mark.parametrize(
    ("failure", "severity"),
    [
        ("BASELINE_TAMPERED", "CRITICAL"),
        ("BASELINE_VERIFICATION_FAILED", "HIGH"),
        ("MONITORING_INTERRUPTED", "HIGH"),
    ],
)
def test_change_after_a_protection_failure(failure, severity):
    engine = Engine()
    cause = event(failure, None)
    assert engine.sequences(cause) == []
    engine.now = 100_000  # the failure lasts until it is resolved
    change = event()
    (sequence,) = engine.engine.process(change)[1:]
    assert sequence.severity == severity
    assert sequence.related_events == (cause.event_id, change.event_id)
    assert engine.sequences(event(path="data/b")) == []  # once for each failure


@pytest.mark.parametrize(
    ("failure", "end"),
    [
        (event("BASELINE_TAMPERED", None), event("BASELINE_UPDATED", None)),
        (event("MONITORING_INTERRUPTED", "data"), event("MONITORING_RESTORED", "data")),
    ],
)
def test_resolved_failure_has_no_effect(failure, end):
    assert Engine().sequences(failure, end, event()) == []


def test_other_directory_and_overload():
    engine = Engine()
    interrupted = event("MONITORING_INTERRUPTED", "one")
    restored = event("MONITORING_RESTORED", "two")
    assert engine.sequences(interrupted, restored, event()) == ["change-after-protection-failure"]
    overload = event("MONITORING_INTERRUPTED", None, Fact.OVERLOAD)
    assert engine.sequences(overload, event()) == []


def test_change_that_is_soon_put_back():
    engine = Engine(window_seconds=60)
    back = event("FILE_MODIFIED", "data/a.txt", Fact.MATCHES_BASELINE)
    assert engine.sequences(back) == []
    assert engine.sequences(event(), back) == ["change-reverted"]
    assert engine.sequences(event()) == []
    engine.now = 61
    assert engine.sequences(back) == []


def test_custom_rule_cannot_hide_a_sequence():
    rules = (CustomRule("quiet", ("*",), Severity.INFO),)
    engine = Engine(mass_change_files=5, rules=rules)
    items = [event(path=f"data/{n}") for n in range(5)]
    assert engine.sequences(*items) == ["mass-change"]


def test_related_events_are_limited():
    engine = Engine(mass_change_files=100)
    results = [engine.engine.process(event(path=f"data/{n}")) for n in range(100)]
    assert len(results[-1][1].related_events) == 20
