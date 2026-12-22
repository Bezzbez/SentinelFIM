"""Tests for src/realtime/event_handler.py: real files, simulated notifications."""

import os
import shutil
import subprocess
import sys

import pytest

from src.core.baseline import create_baseline
from src.core.events import EventSource, EventType, Verification
from src.core.scanner import scan
from src.realtime import event_handler
from src.realtime.event_handler import MAX_ATTEMPTS, ChangeProcessor
from src.realtime.event_queue import EventQueue
from tests.test_scanner import make_directory_link


class Monitor:
    """A processor with a queue whose clock moves only when changes are processed."""

    def __init__(self, config):
        self.now = 0.0
        self.events = []
        self.queue = EventQueue(1.0, 1000, clock=lambda: self.now)
        baseline = create_baseline(scan(config))
        self.processor = ChangeProcessor(
            config, baseline, self.queue, self.events.append, clock=lambda: self.now
        )

    def process(self):
        """Process everything pending, and return a summary of the new events."""
        self.events.clear()
        while len(self.queue):
            self.now += 100
            for change in self.queue.take_ready():
                self.processor.process(change)
        return self.summary()

    def reconcile(self):
        self.events.clear()
        self.now += 100
        self.processor.reconcile()
        return self.summary()

    def summary(self):
        return [(e.event_type.value, e.path) for e in self.events]


@pytest.fixture
def monitor(config):
    return Monitor(config)


def test_modification(monitor, data, config):
    before = scan(config).files["data/a.txt"].sha256
    (data / "a.txt").write_bytes(b"changed")
    monitor.queue.add("data/a.txt", "modified")
    assert monitor.process() == [("FILE_MODIFIED", "data/a.txt")]
    (event,) = monitor.events
    assert event.previous_sha256 == before
    assert event.current_sha256 == scan(config).files["data/a.txt"].sha256
    assert event.source is EventSource.REALTIME
    assert event.verification is Verification.VERIFIED_CHANGE


def test_creation_and_deletion(monitor, data):
    (data / "new.txt").write_bytes(b"x")
    monitor.queue.add("data/new.txt", "created")
    assert monitor.process() == [("FILE_CREATED", "data/new.txt")]
    (data / "new.txt").unlink()
    monitor.queue.add("data/new.txt", "deleted")
    assert monitor.process() == [("FILE_DELETED", "data/new.txt")]


def test_each_change_is_reported_once(monitor, data):
    (data / "a.txt").write_bytes(b"changed")
    monitor.queue.add("data/a.txt", "modified")
    assert len(monitor.process()) == 1
    assert monitor.reconcile() == []


def test_a_late_notification_about_a_reported_change_is_ignored(monitor, data):
    (data / "a.txt").write_bytes(b"changed")
    (data / "sub" / "b.txt").unlink()
    monitor.queue.add("data/a.txt", "modified")
    monitor.queue.add("data/sub/b.txt", "created")  # duplicated, long after the fact
    assert len(monitor.reconcile()) == 2
    assert monitor.process() == []


def test_reconciliation_finds_what_was_not_notified(monitor, data):
    (data / "a.txt").write_bytes(b"changed")
    (data / "sub" / "b.txt").unlink()
    assert monitor.reconcile() == [
        ("FILE_MODIFIED", "data/a.txt"),
        ("FILE_DELETED", "data/sub/b.txt"),
    ]
    assert {e.source for e in monitor.events} == {EventSource.RECONCILIATION}


def test_unverifiable_change_is_only_observed(monitor):
    monitor.queue.add("data/a.txt", "attrib")
    assert monitor.process() == [("FILE_METADATA_CHANGED", "data/a.txt")]
    assert monitor.events[0].verification is Verification.OBSERVED


def test_short_lived_file_is_only_observed(monitor):
    monitor.queue.add("data/gone.txt", "created")
    assert monitor.process() == [("FILE_CREATED", "data/gone.txt")]
    assert monitor.events[0].verification is Verification.OBSERVED


@pytest.mark.parametrize("name", ["x.tmp", ".git"])
def test_excluded_items_are_ignored(monitor, data, name):
    (data / ".git").mkdir()
    (data / ".git" / "HEAD").write_bytes(b"x")
    (data / "x.tmp").write_bytes(b"x")
    monitor.queue.add(f"data/{name}", "created")
    monitor.queue.add("data/absent.tmp", "created")
    assert monitor.process() == []


def test_move(monitor, data):
    (data / "a.txt").rename(data / "z.txt")
    monitor.queue.add_move("data/a.txt", "data/z.txt")
    assert monitor.process() == [("FILE_MOVED", "data/z.txt")]
    (event,) = monitor.events
    assert event.previous_path == "data/a.txt"
    assert event.previous_sha256 == event.current_sha256
    assert monitor.reconcile() == []


def test_move_that_also_changes_the_content(monitor, data):
    (data / "a.txt").rename(data / "z.txt")
    (data / "z.txt").write_bytes(b"changed")
    monitor.queue.add_move("data/a.txt", "data/z.txt")
    assert monitor.process() == [("FILE_MOVED", "data/z.txt")]
    assert "content" in monitor.events[0].detail


def test_move_onto_a_known_file(monitor, data):
    os.replace(data / "a.txt", data / "sub" / "b.txt")
    monitor.queue.add_move("data/a.txt", "data/sub/b.txt")
    assert sorted(monitor.process()) == [
        ("FILE_DELETED", "data/a.txt"),
        ("FILE_MODIFIED", "data/sub/b.txt"),
    ]


def test_save_through_a_temporary_file_is_one_modification(monitor, data):
    (data / "a.new").write_bytes(b"changed")
    monitor.queue.add("data/a.new", "created")
    os.replace(data / "a.new", data / "a.txt")
    monitor.queue.add_move("data/a.new", "data/a.txt")
    assert monitor.process() == [("FILE_MODIFIED", "data/a.txt")]


def test_old_name_is_used_again_after_a_move(monitor, data):
    (data / "a.txt").rename(data / "z.txt")
    (data / "a.txt").write_bytes(b"decoy")
    monitor.queue.add_move("data/a.txt", "data/z.txt")
    assert sorted(monitor.process()) == [
        ("FILE_CREATED", "data/z.txt"),
        ("FILE_MODIFIED", "data/a.txt"),
    ]


def test_case_only_rename(monitor, data):
    (data / "a.txt").rename(data / "A.txt")
    monitor.queue.add_move("data/a.txt", "data/A.txt")
    assert monitor.process() == [("FILE_MOVED", "data/A.txt")]
    assert monitor.reconcile() == []


def test_directory_move(monitor, data):
    (data / "sub").rename(data / "sub2")
    monitor.queue.add_move("data/sub", "data/sub2")
    assert monitor.process() == [("FILE_MOVED", "data/sub2/b.txt")]


def test_directory_creation_and_deletion(monitor, data):
    (data / "new" / "deep").mkdir(parents=True)
    (data / "new" / "deep" / "x").write_bytes(b"x")
    monitor.queue.add("data/new", "created")
    assert monitor.process() == [("FILE_CREATED", "data/new/deep/x")]
    shutil.rmtree(data / "new")
    monitor.queue.add("data/new", "deleted")
    assert monitor.process() == [("FILE_DELETED", "data/new/deep/x")]


def test_replacement_by_a_link_is_not_followed(monitor, data, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "b.txt").write_bytes(b"secret")
    shutil.rmtree(data / "sub")
    make_directory_link(data / "sub", outside)
    # The second notification names a file that is now reached through the link.
    monitor.queue.add("data/sub/b.txt", "modified")
    monitor.queue.add("data/sub", "created")
    assert monitor.process() == [("FILE_DELETED", "data/sub/b.txt")]
    assert "link" in monitor.events[0].detail


def test_busy_file_is_retried_then_reported(monitor, data, monkeypatch):
    real_inspect = event_handler.inspect_file
    failures = [OSError("file changed while being read")] * 2

    def inspect(path):
        if failures:
            raise failures.pop()
        return real_inspect(path)

    monkeypatch.setattr(event_handler, "inspect_file", inspect)
    (data / "a.txt").write_bytes(b"changed")
    monitor.queue.add("data/a.txt", "modified")
    assert monitor.process() == [("FILE_MODIFIED", "data/a.txt")]

    failures.extend([OSError("busy")] * MAX_ATTEMPTS)
    monitor.queue.add("data/a.txt", "modified")
    assert monitor.process() == [("SCAN_ERROR", "data/a.txt")]
    assert monitor.events[0].detail == "busy"


def test_lasting_error_is_reported_once(monitor, data):
    shutil.rmtree(data)
    assert ("SCAN_ERROR", "data") in monitor.reconcile()
    assert monitor.reconcile() == []
    data.mkdir()
    monitor.reconcile()
    shutil.rmtree(data)
    assert monitor.reconcile() == [("SCAN_ERROR", "data")]


def test_unreadable_directory_keeps_the_known_state(monitor, monkeypatch):
    real_scandir = os.scandir

    def fake_scandir(path):
        if os.path.basename(path) == "sub":
            raise PermissionError(13, "Permission denied")
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", fake_scandir)
    assert monitor.reconcile() == [("SCAN_ERROR", "data/sub")]
    monkeypatch.undo()
    assert monitor.reconcile() == []


def test_errors_inside_a_new_directory_are_reported(monitor, data, monkeypatch):
    (data / "new" / "closed").mkdir(parents=True)
    (data / "new" / "busy.txt").write_bytes(b"x")
    real_scandir = os.scandir

    def fake_scandir(path):
        if os.path.basename(path) == "closed":
            raise PermissionError(13, "Permission denied")
        return real_scandir(path)

    def fake_inspect(path):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(os, "scandir", fake_scandir)
    monkeypatch.setattr(event_handler, "inspect_file", fake_inspect)
    monkeypatch.setattr("src.core.scanner.inspect_file", fake_inspect)
    monitor.queue.add("data/new", "created")
    assert monitor.process() == [
        ("SCAN_ERROR", "data/new/closed"),
        ("SCAN_ERROR", "data/new/busy.txt"),
    ]


def test_differences_from_the_baseline_are_counted(monitor, data):
    original = (data / "a.txt").stat()
    (data / "a.txt").write_bytes(b"changed")
    (data / "new.txt").write_bytes(b"x")
    monitor.reconcile()
    assert monitor.processor.differs_from_baseline == 2
    (data / "a.txt").write_bytes(b"alpha")
    os.utime(data / "a.txt", ns=(original.st_atime_ns, original.st_mtime_ns))
    monitor.reconcile()
    assert monitor.processor.differs_from_baseline == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows permissions")
def test_permission_change_is_observed(monitor, data):
    subprocess.run(
        ["icacls", str(data / "a.txt"), "/grant", "*S-1-1-0:(R)"], check=True, capture_output=True
    )
    monitor.queue.add("data/a.txt", "attrib")
    assert monitor.process() == [("FILE_METADATA_CHANGED", "data/a.txt")]
    assert monitor.events[0].event_type is EventType.FILE_METADATA_CHANGED
