"""Record whether the monitor is running, for the status command and after a crash."""

import json
import os
from pathlib import Path
from typing import Any, Self

from src.core.files import (
    FileLock,
    LockedError,
    check_keys,
    check_timestamp,
    check_version,
    read_json,
    write_atomic,
)

STATUS_FILENAME = "monitor_status.json"
LOCK_FILENAME = "monitor.lock"
FORMAT_VERSION = 1

RUNNING = "RUNNING"
STOPPED = "STOPPED"

_KEYS = {
    "format_version",
    "state",
    "pid",
    "started_at",
    "updated_at",
    "last_reconciliation",
    "directories",
    "pending_paths",
    "events",
    "differs_from_baseline",
}


class StatusError(Exception):
    """The monitor cannot be locked, or its status is malformed."""


class MonitorLock(FileLock):
    """Allow only one monitor at a time."""

    def __init__(self, directory: Path, timeout: float = 0.0) -> None:
        super().__init__(directory / LOCK_FILENAME, timeout)

    def __enter__(self) -> Self:
        try:
            return super().__enter__()
        except LockedError as exc:
            raise StatusError("another monitor is already running") from exc


def is_locked(directory: Path) -> bool:
    """Return whether a monitor is running."""
    if not (directory / LOCK_FILENAME).exists():
        return False
    try:
        with MonitorLock(directory):
            return False
    except StatusError:
        return True


def write_status(directory: Path, **values: Any) -> None:
    status = {"format_version": FORMAT_VERSION, "pid": os.getpid(), **values}
    write_atomic(directory / STATUS_FILENAME, json.dumps(status, indent=2) + "\n")


def read_status(directory: Path) -> dict[str, Any] | None:
    """Return the last recorded status, or None if there is none."""
    path = directory / STATUS_FILENAME
    try:
        status = read_json(path)
        check_version(status, FORMAT_VERSION)
        check_keys(status, _KEYS, "status")
        for name in ("started_at", "updated_at"):
            check_timestamp(status[name], name)
        if status["last_reconciliation"] is not None:
            check_timestamp(status["last_reconciliation"], "last_reconciliation")
        if status["state"] not in (RUNNING, STOPPED):
            raise ValueError("unknown state")
        for name in ("directories", "events"):
            if not isinstance(status[name], dict):
                raise ValueError(f"{name} must be an object")
    except FileNotFoundError:
        return None
    except ValueError as exc:
        raise StatusError(f"invalid status {path}: {exc}") from exc
    return status
