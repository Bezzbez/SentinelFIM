"""Write files atomically, lock them, and check the JSON files FIMS writes itself.

The functions that check data raise ValueError; each caller turns it into an
error that names the kind of file concerned.
"""

import json
import os
import re
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO, Self

_SHA256 = re.compile(r"[0-9a-f]{64}")
_REPLACE_TIMEOUT = 1.0


def write_atomic(path: Path, content: str | bytes) -> None:
    """Create or replace a file in one step.

    The content is written to a temporary file which then replaces the destination,
    so an interruption never leaves a half-written file.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    # Same directory: a rename is atomic only within one filesystem.
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.stem}-")
    try:
        with open(descriptor, "wb") as stream:
            stream.write(content.encode("utf-8") if isinstance(content, str) else content)
            stream.flush()
            os.fsync(stream.fileno())
        replace_file(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def replace_file(source: str | Path, destination: Path) -> None:
    """Replace a file. Windows refuses while another program, such as an antivirus or a
    backup, reads the destination, which normally takes only a moment.
    """
    deadline = time.monotonic() + _REPLACE_TIMEOUT
    while True:
        try:
            os.replace(source, destination)
            return
        except PermissionError:
            if sys.platform != "win32" or time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


class LockedError(OSError):
    """Another process holds the lock."""


class FileLock:
    """Exclude other processes for the duration of a with statement.

    The operating system releases the lock when the process ends, even in a crash.
    """

    def __init__(self, path: Path, timeout: float = 0.0) -> None:
        self._path = path
        self._timeout = timeout
        self._stream: BinaryIO | None = None

    def __enter__(self) -> Self:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self._timeout
        stream = open(self._path, "ab")
        try:
            while not _try_lock(stream):
                if time.monotonic() >= deadline:
                    raise LockedError(f"in use by another FIMS process: {self._path}")
                time.sleep(0.05)
        except BaseException:
            stream.close()
            raise
        self._stream = stream
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self._stream:
            self._stream.close()  # also releases the lock
            self._stream = None


def _try_lock(stream: BinaryIO) -> bool:
    try:
        if sys.platform == "win32":
            import msvcrt

            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"not valid JSON: {exc}") from exc


def check_version(value: Any, supported: int) -> None:
    """Check format_version before anything else: other versions may differ in keys."""
    if isinstance(value, dict) and value.get("format_version") != supported:
        raise ValueError(f"unsupported format_version: {value.get('format_version')!r}")


def check_keys(value: Any, expected: set[str], name: str) -> None:
    if not isinstance(value, dict) or value.keys() != expected:
        raise ValueError(f"{name} must be an object with keys: {', '.join(sorted(expected))}")


def check_strings(value: Any, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"{name} must be a list of strings")
    return tuple(value)


def check_timestamp(value: Any, name: str) -> str:
    try:
        aware = datetime.fromisoformat(value).tzinfo is not None
    except (TypeError, ValueError):
        aware = False
    if not aware:
        raise ValueError(f"{name} is not a timestamp with a time zone: {value!r}")
    return value


def check_sha256(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ValueError(f"invalid SHA-256 for {name}")
    return value
