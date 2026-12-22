"""Tests for src/storage/database.py and the commands that use it."""

import json
import os
import sqlite3
import stat
import sys
import threading
from datetime import UTC, datetime, timedelta

import pytest

from src.cli.commands import EXIT_FAILURE, EXIT_FINDINGS, EXIT_OK, main
from src.core.events import (
    EventSource,
    EventType,
    Fact,
    ProcessingResult,
    SecurityEvent,
    Verification,
)
from src.core.severity import Severity
from src.storage import database
from src.storage.database import (
    DATABASE_FILENAME,
    MAX_PAGE_SIZE,
    SCHEMA_VERSION,
    DatabaseError,
    EventFilter,
    EventRecorder,
    EventStore,
)


@pytest.fixture
def path(tmp_path):
    return tmp_path / "events" / DATABASE_FILENAME


@pytest.fixture
def store(path):
    with EventStore(path) as store:
        yield store


@pytest.fixture
def run(config, tmp_path):
    def run_command(*arguments):
        return main(["--config", str(tmp_path / "config.json"), *arguments], tmp_path)

    return run_command


def make(path="data/a.txt", **values):
    values = {
        "event_type": EventType.FILE_MODIFIED,
        "source": EventSource.REALTIME,
        "verification": Verification.VERIFIED_CHANGE,
        **values,
    }
    return SecurityEvent(path=path, **values)


def day(number):
    return datetime(2026, 1, number, tzinfo=UTC)


# Storing and finding


def test_round_trip(store):
    event = make(
        previous_path="data/é ‮'; DROP TABLE events; --",
        previous_sha256="a" * 64,
        current_sha256="b" * 64,
        detail="line\nbreak",
        facts=(Fact.TIME_UNCHANGED,),
        related_events=("x", "y"),
        severity=Severity.HIGH,
        rules=("time-not-updated",),
        result=ProcessingResult.ALERT,
    )
    assert store.add([event]) == 1
    assert store.get(event.event_id) == event
    assert store.find() == [event]
    assert store.get("absent") is None


def test_name_that_is_not_valid_unicode(store):
    store.add([make("data/bad\udcff")])
    assert store.find()[0].path == "data/bad\\udcff"
    assert store.count(EventFilter(text="\udcff")) == 1


def test_adding_twice_stores_once(store):
    event = make()
    assert store.add([event, event]) == 1
    assert store.add([event]) == 0


def test_events_survive_closing(path):
    with EventStore(path) as store:
        store.add([make()])
    with EventStore(path) as store:
        assert store.count() == 1


def test_a_failing_batch_stores_nothing(store):
    broken = make(event_id=None)
    object.__setattr__(broken, "timestamp", object())
    with pytest.raises(DatabaseError):
        store.add([make(), broken])
    assert store.count() == 0
    assert store.add([make()]) == 1


@pytest.mark.parametrize("source", [EventSource.COMMAND, EventSource.STARTUP])
def test_repeated_finding_is_stored_once(store, source):
    changed = {"source": source, "current_sha256": "a" * 64}
    assert store.add([make(**changed)]) == 1
    assert store.add([make(**changed)]) == 0
    assert store.add([make("data/b.txt", **changed)]) == 1
    assert store.add([make(source=source, current_sha256="b" * 64)]) == 1
    assert store.add([make(**changed)]) == 1  # changed back since
    assert store.add([make(**{**changed, "source": EventSource.REALTIME})]) == 1


@pytest.fixture
def filled(store):
    store.add(
        [
            make(
                f"data/{n}.txt",
                timestamp=database._to_timestamp(day(n)),
                severity=list(Severity)[n % 5],
                event_type=EventType.FILE_DELETED if n % 2 else EventType.FILE_CREATED,
                result=ProcessingResult.ALERT if n % 5 >= 3 else ProcessingResult.RECORDED,
            )
            for n in range(1, 11)
        ]
    )
    return store


@pytest.mark.parametrize(
    ("criteria", "expected"),
    [
        (EventFilter(), 10),
        (EventFilter(minimum_severity=Severity.HIGH), 4),
        (EventFilter(event_type=EventType.FILE_DELETED), 5),
        (EventFilter(event_type=EventType.FILE_DELETED, alerts_only=True), 2),
        (EventFilter(source=EventSource.COMMAND), 0),
        (EventFilter(text="DATA/1"), 2),
        (EventFilter(since=day(3), until=day(5)), 3),
    ],
)
def test_filters(filled, criteria, expected):
    assert filled.count(criteria) == expected
    assert len(filled.find(criteria)) == expected


def test_times_are_compared_across_time_zones(filled):
    from datetime import timezone

    moment = day(3).astimezone(timezone(timedelta(hours=9)))
    assert filled.count(EventFilter(since=moment, until=moment)) == 1
    with pytest.raises(ValueError, match="time zone"):
        filled.count(EventFilter(since=datetime(2026, 1, 1)))


@pytest.mark.parametrize("text", ["%", "_", "\\", "' OR 1=1 --", '"', "data/a.txt' --"])
def test_search_text_is_only_text(store, text):
    store.add([make()])
    assert store.count(EventFilter(text=text)) == 0
    store.add([make(f"data/{text}")])
    assert store.count(EventFilter(text=text)) == 1


def test_pages_are_complete_and_do_not_overlap(filled):
    pages = [filled.find(limit=3, offset=offset) for offset in range(0, 12, 3)]
    assert [len(page) for page in pages] == [3, 3, 3, 1]
    assert [e.path for page in pages for e in page] == [f"data/{n}.txt" for n in range(10, 0, -1)]


def test_sorting(filled):
    ranks = [e.severity.rank for e in filled.find(sort="severity")]
    assert ranks == sorted(ranks, reverse=True)
    assert filled.find(sort="path", descending=False)[0].path == "data/1.txt"
    with pytest.raises(KeyError):
        filled.find(sort="id; DROP TABLE events")


@pytest.mark.parametrize(("limit", "offset"), [(0, 0), (MAX_PAGE_SIZE + 1, 0), (1, -1)])
def test_unreasonable_pages_are_refused(store, limit, offset):
    with pytest.raises(ValueError, match="limit"):
        store.find(limit=limit, offset=offset)


def test_frequent_queries_use_an_index(store):
    conditions = ("timestamp >= ''", "severity >= 3", "event_type = ''", "path = ''", "result = ''")
    for condition in conditions:
        plan = store._connection.execute(
            f"EXPLAIN QUERY PLAN SELECT * FROM events WHERE {condition}"
        ).fetchall()
        assert "USING INDEX" in plan[0][-1]


# The file


def test_schema_is_created_and_upgraded(path, monkeypatch):
    with EventStore(path) as store:
        store.add([make()])
    addition = ("ALTER TABLE events ADD COLUMN note TEXT",)
    monkeypatch.setattr(database, "_MIGRATIONS", (*database._MIGRATIONS, addition))
    monkeypatch.setattr(database, "SCHEMA_VERSION", SCHEMA_VERSION + 1)
    for _ in range(2):  # the second time there is nothing to do
        with EventStore(path) as store:
            assert store.count() == 1
            assert store._pragma("user_version") == SCHEMA_VERSION + 1
            store._connection.execute("SELECT note FROM events")


def test_failed_upgrade_changes_nothing(path, monkeypatch):
    with EventStore(path) as store:
        store.add([make()])
    broken = ("ALTER TABLE events ADD COLUMN note TEXT", "NOT SQL")
    with monkeypatch.context() as patch:
        patch.setattr(database, "_MIGRATIONS", (*database._MIGRATIONS, broken))
        patch.setattr(database, "SCHEMA_VERSION", SCHEMA_VERSION + 1)
        with pytest.raises(DatabaseError):
            EventStore(path)
    with EventStore(path) as store:
        assert store.count() == 1


def test_newer_and_foreign_databases_are_refused(path, tmp_path):
    with EventStore(path) as store:
        store._connection.execute("PRAGMA user_version = 99")
    with pytest.raises(DatabaseError, match="newer version"):
        EventStore(path)
    foreign = tmp_path / "foreign.db"
    connection = sqlite3.connect(foreign)
    connection.execute("CREATE TABLE notes (text)")
    connection.close()
    with pytest.raises(DatabaseError, match="another program"):
        EventStore(foreign)


@pytest.mark.parametrize("content", [b"not a database" * 100, b"SQLite format 3\0" + b"\xff" * 500])
def test_damaged_file(path, content):
    path.parent.mkdir()
    path.write_bytes(content)
    with pytest.raises(DatabaseError):
        EventStore(path)
    assert path.read_bytes() == content


@pytest.mark.parametrize(
    ("column", "value"),
    [("severity", 99), ("event_type", "X"), ("facts", "{"), ("rules", "1"), ("source", "")],
)
def test_damaged_row_is_an_error(store, column, value):
    store.add([make()])
    store._connection.execute(f"UPDATE events SET {column} = ?", (value,))
    with pytest.raises(DatabaseError, match="damaged"):
        store.find()


def test_several_writers_and_a_reader(path):
    EventStore(path).close()
    failures = []

    def work(number):
        try:
            with EventStore(path) as store:
                for n in range(50):
                    store.add([make(f"{number}/{n}")])
                    store.find(limit=5)
        except Exception as exc:
            failures.append(exc)

    threads = [threading.Thread(target=work, args=(number,)) for number in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert failures == []
    with EventStore(path) as store:
        assert store.count() == 200


def test_backup_and_deletion(filled, tmp_path):
    copy = tmp_path / "copy.db"
    filled.back_up(copy)
    assert filled.delete_before(day(6)) == 5
    assert filled.count() == 5
    with EventStore(copy) as store:
        assert store.count() == 10
        assert store.check() == []
    before = copy.read_bytes()
    with pytest.raises(DatabaseError):
        filled.back_up(copy)
    assert copy.read_bytes() == before


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_database_is_private(store):
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600


# Recording while the database fails


def test_recorder_waits_for_the_database(path):
    now = [0.0]
    path.parent.mkdir()
    path.write_bytes(b"damaged" * 100)
    recorder = EventRecorder(path, max_waiting=3, clock=lambda: now[0])
    recorder.add(make())
    assert "log file" in recorder.flush()
    path.unlink()
    assert recorder.flush() is None  # not tried again so soon
    assert not path.exists()
    for _ in range(3):
        recorder.add(make())
    assert recorder.missing == 4
    now[0] = 10
    assert "works again" in recorder.flush()
    assert (recorder.missing, recorder.dropped) == (1, 1)
    recorder.close()
    with EventStore(path) as store:
        assert store.count() == 3


# The commands


def test_verify_records_events_once(run, data, capsys):
    run("baseline")
    (data / "tool.exe").write_bytes(b"x")
    for _ in range(3):
        assert run("verify") == EXIT_FINDINGS
    capsys.readouterr()
    assert run("events") == EXIT_OK
    output = capsys.readouterr().out
    assert "Page 1 of 1, 2 event(s)" in output  # the approval, and the new file
    assert run("events", "--alerts", "--search", "TOOL", "--details") == EXIT_OK
    output = capsys.readouterr().out
    assert "HIGH FILE_CREATED data/tool.exe" in output
    assert "rules: " in output and "event_id: " in output


def test_events_options(run, data, capsys):
    run("baseline")
    for number in range(5):
        (data / f"new{number}").write_bytes(b"x")
    run("verify")
    capsys.readouterr()
    run("events", "--type", "file_created", "--limit", "2", "--page", "3")
    output = capsys.readouterr().out
    assert len(output.splitlines()) == 2
    assert "Page 3 of 3, 5 event(s)" in output
    today = datetime.now(UTC).date().isoformat()
    run("events", "--since", today, "--until", today, "--severity", "medium")
    assert "5 event(s)" in capsys.readouterr().out
    run("events", "--until", "2020-01-01")
    assert "0 event(s)" in capsys.readouterr().out


@pytest.mark.parametrize(
    "arguments",
    [
        ("--severity", "extreme"),
        ("--type", "x"),
        ("--since", "yesterday"),
        ("--since", "0001-01-01T00:00:00+14:00"),
        ("--limit", "0"),
        ("--limit", "501"),
        ("--page", "-1"),
        ("--page", "9" * 5000),
    ],
)
def test_invalid_event_options(run, arguments):
    with pytest.raises(SystemExit) as caught:
        run("events", *arguments)
    assert caught.value.code == EXIT_FAILURE


def test_commands_without_a_database(run, capsys):
    assert run("events") == EXIT_OK
    assert "No events" in capsys.readouterr().out
    assert run("database", "info") == EXIT_FAILURE


def test_damaged_database_does_not_hide_findings(run, data, config, capsys):
    run("baseline")
    (config.database_directory / DATABASE_FILENAME).write_bytes(b"damaged" * 1000)
    (data / "a.txt").write_bytes(b"changed")
    assert run("verify") == EXIT_FAILURE
    captured = capsys.readouterr()
    assert "[MODIFIED] data/a.txt" in captured.out
    assert "event database" in captured.err
    assert run("report") == EXIT_OK
    assert run("events") == EXIT_FAILURE


def test_database_commands(run, data, tmp_path, monkeypatch, config, capsys):
    run("baseline")
    assert run("database", "info") == EXIT_OK
    assert "no problems found" in capsys.readouterr().out
    copy = tmp_path / "copy.db"
    assert run("database", "backup", str(copy)) == EXIT_OK
    assert run("database", "backup", str(copy)) == EXIT_FAILURE
    assert run("database", "backup", str(data / "copy.db")) == EXIT_FAILURE
    assert not (data / "copy.db").exists()

    with EventStore(config.database_directory / DATABASE_FILENAME) as store:
        store.add([make(timestamp="2020-01-01T00:00:00+00:00")])
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    assert run("database", "prune", "--older-than", "30") == EXIT_FAILURE
    capsys.readouterr()
    assert run("database", "prune", "--older-than", "30", "--yes") == EXIT_OK
    assert "1 event(s) deleted" in capsys.readouterr().out
    log = (config.log_directory / "fims.log").read_text(encoding="utf-8").splitlines()
    assert json.loads(log[-1])["event"] == "events_pruned"


def test_database_directory_setting(settings, write_config, tmp_path):
    assert write_config().database_directory == tmp_path / "logs"
    settings["database_directory"] = "db"
    assert write_config().database_directory == tmp_path / "db"
    settings["database_directory"] = "data/db"
    with pytest.raises(Exception, match="database_directory must not be inside"):
        write_config()
    assert os.listdir(tmp_path) == ["config.json"]
