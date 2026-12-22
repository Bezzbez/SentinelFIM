"""Tests for src/realtime/watcher.py."""

import pytest
from watchdog.events import (
    DirModifiedEvent,
    DirMovedEvent,
    EventsLostEvent,
    FileClosedNoWriteEvent,
    FileCreatedEvent,
    FileModifiedEvent,
    FileMovedEvent,
    FileOpenedEvent,
)

from src.core.scanner import Exclusions
from src.realtime.event_queue import EventQueue
from src.realtime.watcher import Watcher, _Handler
from tests.test_scanner import make_directory_link


@pytest.fixture
def queue():
    return EventQueue(debounce=0.0, max_pending=1000)


@pytest.fixture
def notify(config, queue):
    """Return a function that delivers one notification and returns the queued paths."""
    handler = _Handler(config.monitored_directories[0], queue, Exclusions(config))

    def deliver(event):
        handler.dispatch(event)
        return {c.path: (c.moved_from, c.moved_to) for c in queue.take_ready()}

    return deliver


@pytest.fixture
def watcher(config, queue):
    watcher = Watcher(config, queue)
    yield watcher
    watcher.stop()


def test_paths_are_translated(notify, data):
    path = str(data / "sub" / "b.txt")
    assert notify(FileModifiedEvent(path)) == {"data/sub/b.txt": (None, None)}


def test_irrelevant_notifications_are_ignored(notify, data, tmp_path):
    for event in (
        FileOpenedEvent(str(data / "a.txt")),
        FileClosedNoWriteEvent(str(data / "a.txt")),
        DirModifiedEvent(str(data / "sub")),
        FileCreatedEvent(str(data / ".git" / "HEAD")),
        FileCreatedEvent(str(tmp_path / "database")),  # only starts like "data"
        FileModifiedEvent(str(data)),
    ):
        assert notify(event) == {}


def test_moves_across_the_limits_of_monitoring(notify, data):
    inside, excluded = str(data / "a.txt"), str(data / ".git" / "a.txt")
    assert notify(FileMovedEvent(inside, excluded)) == {"data/a.txt": (None, None)}
    assert notify(FileMovedEvent(excluded, inside)) == {"data/a.txt": (None, None)}
    assert notify(FileMovedEvent("", inside)) == {"data/a.txt": (None, None)}
    assert notify(DirMovedEvent(str(data / "sub"), str(data / ".git"))) == {
        "data/sub": (None, None)
    }


def test_lost_notifications_request_a_complete_scan(notify, queue, data):
    assert notify(EventsLostEvent(str(data), is_directory=True)) == {}
    assert queue.take_lost()


def test_check_reports_only_transitions(watcher):
    assert watcher.check() == [("data", None)]
    assert watcher.check() == []


def test_stopped_notifications_are_noticed_and_restarted(watcher):
    watcher.check()
    (emitter,) = watcher._roots[0]._observer.emitters
    emitter.stop()
    emitter.join()
    assert watcher.check() == [("data", "notifications stopped")]
    assert watcher.check() == [("data", None)]


def test_replaced_directory_is_noticed(watcher, data, tmp_path):
    watcher.check()
    data.rename(tmp_path / "moved")
    data.mkdir()
    assert watcher.check() == [("data", "the monitored directory was replaced")]
    assert watcher.check() == [("data", None)]


def test_link_and_file_are_not_watched(watcher, data, tmp_path):
    data.rename(tmp_path / "moved")
    make_directory_link(data, tmp_path / "moved")
    assert "link" in watcher.check()[0][1]
    data.rmdir() if data.is_junction() else data.unlink()
    data.write_bytes(b"x")
    assert "not a directory" in watcher.check()[0][1]


def test_one_missing_directory_does_not_affect_the_others(settings, write_config, queue, data):
    settings["monitored_directories"] = ["absent", "data"]
    watcher = Watcher(write_config(), queue)
    try:
        changes = dict(watcher.check())
        assert changes["absent"]
        assert changes["data"] is None
    finally:
        watcher.stop()
