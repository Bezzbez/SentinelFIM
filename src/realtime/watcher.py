"""Receive filesystem notifications through the watchdog library."""

import os
import stat
import sys
from pathlib import PurePath

from watchdog.events import (
    EVENT_TYPE_ATTRIB,
    EVENT_TYPE_CLOSED_NO_WRITE,
    EVENT_TYPE_MODIFIED,
    EVENT_TYPE_OPENED,
    EventsLostEvent,
    FileSystemEvent,
    FileSystemEventHandler,
    FileSystemMovedEvent,
)
from watchdog.observers.api import BaseObserver

from src.core.models import Config, MonitoredDirectory
from src.core.scanner import Exclusions
from src.realtime.event_queue import EventQueue

_STOP_TIMEOUT = 5.0


class Watcher:
    """Watch each monitored directory separately, so one failure affects only one."""

    def __init__(self, config: Config, queue: EventQueue) -> None:
        exclusions = Exclusions(config)
        self._roots = [_Root(d, queue, exclusions) for d in config.monitored_directories]

    def check(self) -> list[tuple[str, str | None]]:
        """Start or restart what is not running.

        Return (label, problem) for each directory whose state changed since the
        previous call. The problem is None if the directory is now watched.
        """
        changes = []
        for root in self._roots:
            previous = root.problem
            root.check()
            if root.problem != previous:
                changes.append((root.directory.label, root.problem))
        return changes

    @property
    def problems(self) -> dict[str, str | None]:
        return {root.directory.label: root.problem for root in self._roots}

    def stop(self) -> None:
        for root in self._roots:
            root.stop()


class _Root:
    def __init__(
        self, directory: MonitoredDirectory, queue: EventQueue, exclusions: Exclusions
    ) -> None:
        self.directory = directory
        self.problem: str | None = "not started"
        self._handler = _Handler(directory, queue, exclusions)
        self._observer: BaseObserver | None = None
        self._identity: os.stat_result | None = None

    def check(self) -> None:
        try:
            if self._observer is None:
                self._start()
            else:
                self._check_running(self._observer)
            self.problem = None
        except Exception as exc:
            # Also covers errors specific to one platform's notification system.
            self.problem = getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
            self.stop()

    def stop(self) -> None:
        observer, self._observer = self._observer, None
        if observer and observer.is_alive():
            observer.stop()
            observer.join(_STOP_TIMEOUT)

    def _start(self) -> None:
        self._identity = self._inspect()
        observer = _create_observer()
        observer.schedule(self._handler, str(self.directory.path), recursive=True)
        observer.start()
        self._observer = observer

    def _check_running(self, observer: BaseObserver) -> None:
        # A directory that is renamed stays watched under its new name, without any
        # error. Only comparing identities shows that the path leads elsewhere.
        if not os.path.samestat(self._inspect(), self._identity):
            raise OSError("the monitored directory was replaced")
        if not observer.is_alive() or not all(e.is_alive() for e in observer.emitters):
            raise OSError("notifications stopped")

    def _inspect(self) -> os.stat_result:
        info = os.lstat(self.directory.path)
        if stat.S_ISLNK(info.st_mode) or self.directory.path.is_junction():
            raise OSError("the monitored directory is a link, which is not followed")
        if not stat.S_ISDIR(info.st_mode):
            raise OSError("the monitored directory is not a directory")
        return info


class _Handler(FileSystemEventHandler):
    """Translate notifications into queue entries, without inspecting any file."""

    def __init__(
        self, directory: MonitoredDirectory, queue: EventQueue, exclusions: Exclusions
    ) -> None:
        self._directory = directory
        self._queue = queue
        self._exclusions = exclusions

    def on_any_event(self, event: FileSystemEvent) -> None:
        kind = event.event_type
        if isinstance(event, EventsLostEvent):
            self._queue.mark_lost()
            return
        if kind in (EVENT_TYPE_OPENED, EVENT_TYPE_CLOSED_NO_WRITE):
            return  # only reads: FIMS causes these itself
        if event.is_directory and kind in (EVENT_TYPE_MODIFIED, EVENT_TYPE_ATTRIB):
            return  # the files concerned have their own notifications

        source = self._label(event.src_path, event.is_directory)
        if not isinstance(event, FileSystemMovedEvent):
            if source:
                self._queue.add(source, kind)
            return
        destination = self._label(event.dest_path, event.is_directory)
        if source and destination:
            self._queue.add_move(source, destination)
        elif source:
            self._queue.add(source, "deleted")
        elif destination:
            self._queue.add(destination, "created")

    def _label(self, path: str | bytes, is_directory: bool) -> str | None:
        """Return the path as reports show it, or None if it is not monitored."""
        if not path:
            return None  # half of a move whose other half is unknown
        relative = PurePath(os.fsdecode(path))
        if not relative.is_relative_to(self._directory.path):
            return None
        parts = relative.relative_to(self._directory.path).parts
        directories = parts if is_directory else parts[:-1]
        if not parts or any(self._exclusions.directory(name) for name in directories):
            return None
        return "/".join((self._directory.label, *parts))


def _create_observer() -> BaseObserver:
    if sys.platform == "win32":
        from watchdog.observers.read_directory_changes import WindowsApiObserver
        from watchdog.observers.winapi import (
            FILE_NOTIFY_CHANGE_LAST_ACCESS,
            WATCHDOG_FILE_NOTIFY_FLAGS,
        )

        # Hashing a file reads it. Notifications about reads could make FIMS
        # inspect the same file again and again.
        return WindowsApiObserver(
            notify_filter=WATCHDOG_FILE_NOTIFY_FLAGS & ~FILE_NOTIFY_CHANGE_LAST_ACCESS
        )
    from watchdog.observers import Observer

    return Observer()
