"""Store security events in SQLite, and search them.

The database is a convenient copy for searching. The log file receives every event
first, so a missing or damaged database never hides one.
"""

import json
import sqlite3
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

from src.core.events import (
    EventSource,
    EventType,
    Fact,
    ProcessingResult,
    SecurityEvent,
    Verification,
)
from src.core.severity import Severity

DATABASE_FILENAME = "fims.db"
MAX_PAGE_SIZE = 500

_BUSY_SECONDS = 5.0
_APPLICATION_ID = 0x46494D53  # "FIMS", so that another program's database is recognized

# Each entry upgrades the schema by one version. Never change an entry that was
# released: databases that already have it would not receive the change. Add another.
_MIGRATIONS: tuple[tuple[str, ...], ...] = (
    (
        """
        CREATE TABLE events (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id        TEXT NOT NULL UNIQUE,
            timestamp       TEXT NOT NULL,
            event_type      TEXT NOT NULL,
            severity        INTEGER NOT NULL,
            source          TEXT NOT NULL,
            verification    TEXT NOT NULL,
            result          TEXT NOT NULL,
            path            TEXT,
            previous_path   TEXT,
            previous_sha256 TEXT,
            current_sha256  TEXT,
            detail          TEXT NOT NULL,
            facts           TEXT NOT NULL,
            rules           TEXT NOT NULL,
            related_events  TEXT NOT NULL
        )
        """,
        "CREATE INDEX events_by_timestamp ON events (timestamp)",
        "CREATE INDEX events_by_severity ON events (severity)",
        "CREATE INDEX events_by_type ON events (event_type)",
        "CREATE INDEX events_by_path ON events (path)",
    ),
    # Version 2: counting for the dashboard, without reading the whole table.
    (
        "CREATE INDEX events_for_summary ON events (timestamp, severity, event_type, path)",
        "CREATE INDEX events_for_files ON events (event_type, path, timestamp)",
        # Within one result, the index is in the order of id: no sorting for a page.
        "CREATE INDEX events_by_result ON events (result)",
    ),
)
SCHEMA_VERSION = len(_MIGRATIONS)

_COLUMNS = (
    "event_id",
    "timestamp",
    "event_type",
    "severity",
    "source",
    "verification",
    "result",
    "path",
    "previous_path",
    "previous_sha256",
    "current_sha256",
    "detail",
    "facts",
    "rules",
    "related_events",
)
_INSERT = (
    f"INSERT OR IGNORE INTO events ({', '.join(_COLUMNS)}) "
    f"VALUES ({', '.join('?' * len(_COLUMNS))})"
)
_SEARCHED = ("path", "previous_path", "detail", "event_id", "current_sha256", "previous_sha256")

# The only columns that can be used for sorting, since names cannot be parameters.
SORT_COLUMNS = {
    "time": "id",
    "severity": "severity",
    "type": "event_type",
    "path": "path",
}


@dataclass
class Summary:
    """Numbers of events. files counts different paths of created, modified and deleted files."""

    by_time: Counter[tuple[str, Severity]] = field(default_factory=Counter)
    by_severity: Counter[Severity] = field(default_factory=Counter)
    by_type: Counter[str] = field(default_factory=Counter)
    files: Counter[str] = field(default_factory=Counter)


class DatabaseError(Exception):
    """The event database cannot be used."""


@dataclass(frozen=True)
class EventFilter:
    """Which events to return. Every condition that is set must be met."""

    minimum_severity: Severity | None = None
    event_type: EventType | None = None
    source: EventSource | None = None
    alerts_only: bool = False
    text: str = ""  # anywhere in a path, detail, hash or event ID; case is ignored
    since: datetime | None = None
    until: datetime | None = None


class EventStore:
    """One connection to the database, to be used by one thread."""

    def __init__(self, path: Path) -> None:
        """Open the database, creating or upgrading it if necessary."""
        self.path = path
        with _translated_errors(path):
            path.parent.mkdir(parents=True, exist_ok=True)
            # Created here, because SQLite would let every account read it on Linux.
            path.touch(mode=0o600)
            self._connection = sqlite3.connect(path, timeout=_BUSY_SECONDS, isolation_level=None)
            try:
                self._prepare()
            except BaseException:
                self._connection.close()
                raise

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        self._connection.close()

    def add(self, events: Iterable[SecurityEvent]) -> int:
        """Store events in one transaction, and return how many were new.

        verify and the start of the monitor find the same unresolved differences each
        time. Such an event is skipped if it repeats the latest one about its path.
        """
        added = 0
        with _translated_errors(self.path), self._transaction():
            for event in events:
                if not self._is_repeated(event):
                    added += self._connection.execute(_INSERT, _to_row(event)).rowcount
        return added

    def find(
        self,
        criteria: EventFilter = EventFilter(),
        *,
        limit: int = 50,
        offset: int = 0,
        sort: str = "time",
        descending: bool = True,
    ) -> list[SecurityEvent]:
        """Return one page of the matching events, by default the latest first."""
        if not 1 <= limit <= MAX_PAGE_SIZE or offset < 0:
            raise ValueError(f"limit must be from 1 to {MAX_PAGE_SIZE}, and offset not negative")
        direction = "DESC" if descending else "ASC"
        where, parameters = _conditions(criteria)
        # Only fixed text from this module is inserted here; values are parameters.
        query = (
            f"SELECT {', '.join(_COLUMNS)} FROM events{where} "
            f"ORDER BY {SORT_COLUMNS[sort]} {direction}, id {direction} LIMIT ? OFFSET ?"
        )
        with _translated_errors(self.path):
            rows = self._connection.execute(query, (*parameters, limit, offset)).fetchall()
            return [_from_row(row) for row in rows]

    def count(self, criteria: EventFilter = EventFilter()) -> int:
        where, parameters = _conditions(criteria)
        with _translated_errors(self.path):
            query = f"SELECT COUNT(*) FROM events{where}"
            return self._connection.execute(query, parameters).fetchone()[0]

    def summarize(
        self, criteria: EventFilter = EventFilter(), *, hourly: bool = False
    ) -> "Summary":
        """Count the matching events by day or hour in UTC, severity and type."""
        where, parameters = _conditions(criteria)
        # The start of a timestamp is its date, or its date and hour.
        length = len("2026-12-31T23") if hourly else len("2026-12-31")
        # The + keeps SQLite from reading the whole table in the order of an index
        # on severity or type, instead of only the period through events_for_summary.
        query = (
            "SELECT substr(timestamp, 1, ?) AS moment, severity, event_type, COUNT(*) "
            f"FROM events{where} GROUP BY moment, +severity, +event_type"
        )
        changes = (EventType.FILE_CREATED, EventType.FILE_MODIFIED, EventType.FILE_DELETED)
        where = f"{where} AND" if where else " WHERE"
        paths = (
            f"SELECT event_type, COUNT(DISTINCT path) FROM events{where} "
            f"event_type IN ({', '.join('?' * len(changes))}) GROUP BY event_type"
        )
        summary = Summary()
        with _translated_errors(self.path):
            for moment, rank, event_type, count in self._connection.execute(
                query, (length, *parameters)
            ):
                severity = list(Severity)[rank] if 0 <= rank < len(Severity) else None
                if severity is None:
                    raise DatabaseError(f"event database {self.path}: unknown severity {rank}")
                summary.by_time[moment, severity] += count
                summary.by_severity[severity] += count
                summary.by_type[event_type] += count
            rows = self._connection.execute(paths, (*parameters, *changes)).fetchall()
        summary.files = Counter(dict(rows))
        return summary

    def count_rules(self, criteria: EventFilter = EventFilter()) -> Counter[str]:
        """Return how many matching events each detection rule applied to."""
        where, parameters = _conditions(criteria)
        query = f"SELECT rules, COUNT(*) FROM events{where} GROUP BY rules"
        counts: Counter[str] = Counter()
        with _translated_errors(self.path):
            for rules, count in self._connection.execute(query, parameters):
                try:
                    names = json.loads(rules)
                except ValueError:
                    raise DatabaseError(f"event database {self.path}: damaged rules") from None
                for name in names:
                    counts[str(name)] += count
        return counts

    def count_paths(
        self, criteria: EventFilter = EventFilter(), *, limit: int = 10
    ) -> list[tuple[str, int]]:
        """Return the paths with the most matching events, and their numbers."""
        where, parameters = _conditions(criteria)
        where = f"{where} AND path IS NOT NULL" if where else " WHERE path IS NOT NULL"
        query = (
            f"SELECT path, COUNT(*) AS number FROM events{where} "
            "GROUP BY path ORDER BY number DESC, path LIMIT ?"
        )
        with _translated_errors(self.path):
            return self._connection.execute(query, (*parameters, limit)).fetchall()

    def get(self, event_id: str) -> SecurityEvent | None:
        query = f"SELECT {', '.join(_COLUMNS)} FROM events WHERE event_id = ?"
        with _translated_errors(self.path):
            row = self._connection.execute(query, (_storable(event_id),)).fetchone()
            return _from_row(row) if row else None

    def delete_before(self, moment: datetime) -> int:
        """Delete older events, give the space back, and return how many there were."""
        with _translated_errors(self.path):
            with self._transaction():
                deleted = self._connection.execute(
                    "DELETE FROM events WHERE timestamp < ?", (_to_timestamp(moment),)
                ).rowcount
            self._connection.execute("VACUUM")
        return deleted

    def back_up(self, destination: Path) -> None:
        """Write a consistent copy to a new file, even while the monitor runs."""
        with _translated_errors(destination):
            # Mode "x" fails rather than overwriting an earlier backup.
            with open(destination, "xb"):
                pass
            try:
                with closing(sqlite3.connect(destination)) as copy:
                    self._connection.backup(copy)
            except BaseException:
                destination.unlink(missing_ok=True)
                raise

    def check(self) -> list[str]:
        """Return the problems that SQLite finds in the file, if any."""
        with _translated_errors(self.path):
            rows = self._connection.execute("PRAGMA integrity_check(10)").fetchall()
        return [message for (message,) in rows if message != "ok"]

    def _prepare(self) -> None:
        execute = self._connection.execute
        if self._pragma("user_version") == 0 and self._pragma("application_id") == 0:
            if execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0]:
                raise DatabaseError(f"{self.path} belongs to another program")
        elif self._pragma("application_id") != _APPLICATION_ID:
            raise DatabaseError(f"{self.path} belongs to another program")
        # With a write-ahead log, the dashboard can read while the monitor writes.
        execute("PRAGMA journal_mode = WAL")
        # A power failure can lose the latest events, but not damage the file. They
        # are still in the log file.
        execute("PRAGMA synchronous = NORMAL")
        if self._pragma("user_version") != SCHEMA_VERSION:
            self._migrate()

    def _migrate(self) -> None:
        with self._transaction():
            # Read inside the transaction: another process may just have done this.
            version = self._pragma("user_version")
            if version > SCHEMA_VERSION:
                raise DatabaseError(f"{self.path} was written by a newer version of FIMS")
            for statements in _MIGRATIONS[version:]:
                for statement in statements:
                    self._connection.execute(statement)
            self._connection.execute(f"PRAGMA application_id = {_APPLICATION_ID}")
            self._connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _pragma(self, name: str) -> int:
        return self._connection.execute(f"PRAGMA {name}").fetchone()[0]

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            if self._connection.in_transaction:
                self._connection.execute("ROLLBACK")
            raise
        self._connection.execute("COMMIT")

    def _is_repeated(self, event: SecurityEvent) -> bool:
        if event.source not in (EventSource.COMMAND, EventSource.STARTUP):
            return False
        if event.path is None:
            return False
        latest = self._connection.execute(
            "SELECT event_type, current_sha256, detail, severity FROM events "
            "WHERE path = ? AND event_type != ? ORDER BY id DESC LIMIT 1",
            (_storable(event.path), EventType.SUSPICIOUS_SEQUENCE.value),
        ).fetchone()
        return latest == (
            event.event_type.value,
            event.current_sha256,
            _storable(event.detail),
            event.severity.rank,
        )


def _conditions(criteria: EventFilter) -> tuple[str, list[Any]]:
    """Return a WHERE clause with placeholders, and the values for them."""
    clauses: list[str] = []
    parameters: list[Any] = []
    if criteria.minimum_severity is not None:
        clauses.append("severity >= ?")
        parameters.append(criteria.minimum_severity.rank)
    if criteria.event_type is not None:
        clauses.append("event_type = ?")
        parameters.append(criteria.event_type.value)
    if criteria.source is not None:
        clauses.append("source = ?")
        parameters.append(criteria.source.value)
    if criteria.alerts_only:
        clauses.append("result = ?")
        parameters.append(ProcessingResult.ALERT.value)
    if criteria.since is not None:
        clauses.append("timestamp >= ?")
        parameters.append(_to_timestamp(criteria.since))
    if criteria.until is not None:
        clauses.append("timestamp <= ?")
        parameters.append(_to_timestamp(criteria.until))
    if criteria.text:
        # % and _ are wildcards of LIKE; the user means the characters themselves.
        text = _storable(criteria.text)
        for special in ("\\", "%", "_"):
            text = text.replace(special, f"\\{special}")
        clauses.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in _SEARCHED) + ")")
        parameters += [f"%{text}%"] * len(_SEARCHED)
    return (f" WHERE {' AND '.join(clauses)}" if clauses else ""), parameters


def _to_row(event: SecurityEvent) -> tuple[Any, ...]:
    return (
        event.event_id,
        event.timestamp,
        event.event_type.value,
        event.severity.rank,
        event.source.value,
        event.verification.value,
        event.result.value,
        None if event.path is None else _storable(event.path),
        None if event.previous_path is None else _storable(event.previous_path),
        event.previous_sha256,
        event.current_sha256,
        _storable(event.detail),
        json.dumps(event.facts),
        json.dumps(event.rules),
        json.dumps(event.related_events),
    )


def _from_row(row: Sequence[Any]) -> SecurityEvent:
    values = dict(zip(_COLUMNS, row, strict=True))
    try:
        rank = values["severity"]
        if type(rank) is not int or not 0 <= rank < len(Severity):
            raise ValueError("unknown severity")
        return SecurityEvent(
            **{
                **values,
                "event_type": EventType(values["event_type"]),
                "severity": list(Severity)[rank],
                "source": EventSource(values["source"]),
                "verification": Verification(values["verification"]),
                "result": ProcessingResult(values["result"]),
                "facts": tuple(Fact(fact) for fact in json.loads(values["facts"])),
                "rules": tuple(map(str, json.loads(values["rules"]))),
                "related_events": tuple(map(str, json.loads(values["related_events"]))),
            }
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise DatabaseError(f"event {values['event_id']!r} is damaged: {exc}") from exc


def _storable(text: str) -> str:
    """Replace what UTF-8 cannot represent, which some file names contain."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def _to_timestamp(moment: datetime) -> str:
    """Use the format of the events, whose alphabetical order is chronological."""
    if moment.tzinfo is None:
        raise ValueError("a time zone is required")
    return moment.astimezone(UTC).isoformat(timespec="seconds")


@contextmanager
def _translated_errors(path: Path) -> Iterator[None]:
    try:
        yield
    except sqlite3.Error as exc:
        raise DatabaseError(f"event database {path}: {exc}") from exc
    except OSError as exc:
        raise DatabaseError(f"event database {path}: {exc.strerror or exc}") from exc


class EventRecorder:
    """Store events for a program that must go on if the database fails.

    Events that cannot be stored are kept, up to a limit, and tried again later.
    """

    def __init__(
        self,
        path: Path,
        *,
        max_waiting: int = 10_000,
        retry_seconds: float = 10.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._path = path
        self._max_waiting = max_waiting
        self._retry_seconds = retry_seconds
        self._clock = clock
        self._store: EventStore | None = None
        self._waiting: deque[SecurityEvent] = deque()
        self._retry_at: float | None = None  # set while the database fails
        self.dropped = 0

    @property
    def missing(self) -> int:
        """How many events are not in the database."""
        return len(self._waiting) + self.dropped

    def add(self, event: SecurityEvent) -> None:
        self._waiting.append(event)
        if len(self._waiting) > self._max_waiting:
            self._waiting.popleft()
            self.dropped += 1

    def flush(self, *, now: bool = False) -> str | None:
        """Store the events that are waiting.

        Return a message when the database starts to fail, or works again. While it
        fails, it is only tried from time to time, unless now is set.
        """
        if not self._waiting:
            return None
        failing = self._retry_at is not None
        if self._retry_at is not None and not now and self._clock() < self._retry_at:
            return None
        try:
            if self._store is None:
                self._store = EventStore(self._path)
            self._store.add(self._waiting)
        except DatabaseError as exc:
            self.close()  # opened again next time, in case the file was replaced
            self._retry_at = self._clock() + self._retry_seconds
            return None if failing else f"{exc}; events are still written to the log file"
        self._waiting.clear()
        self._retry_at = None
        return "event database works again" if failing else None

    def close(self) -> None:
        store, self._store = self._store, None
        if store:
            store.close()
