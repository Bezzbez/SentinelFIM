"""Walk monitored directories and collect file metadata, read-only."""

import os
import stat
from collections.abc import Iterable
from fnmatch import fnmatch
from pathlib import Path

from src.core.hashing import sha256_stream
from src.core.models import Config, FileRecord, MonitoredDirectory, ScanError, ScanResult


class Exclusions:
    """Decide which names the configuration excludes."""

    def __init__(self, config: Config) -> None:
        self._directories = {os.path.normcase(name) for name in config.exclude_directories}
        self._patterns = config.exclude_patterns

    def directory(self, name: str) -> bool:
        return os.path.normcase(name) in self._directories

    def file(self, name: str) -> bool:
        return any(fnmatch(name, pattern) for pattern in self._patterns)


def scan(config: Config) -> ScanResult:
    """Scan every monitored directory.

    A path that cannot be inspected is recorded as an error and the scan goes on.
    Links and excluded items are recorded but never followed or read.
    """
    return scan_directories(config, config.monitored_directories)


def scan_directories(config: Config, directories: Iterable[MonitoredDirectory]) -> ScanResult:
    """Scan the given directories, which may be parts of the monitored ones."""
    files: dict[str, FileRecord] = {}
    errors: list[ScanError] = []
    links: list[str] = []
    excluded: list[str] = []
    for directory in directories:
        if error := _check_root(directory):
            errors.append(error)
        else:
            _scan_tree(directory, Exclusions(config), files, errors, links, excluded)
    return ScanResult(
        scope=config.scope,
        files=dict(sorted(files.items())),
        errors=tuple(sorted(errors, key=lambda error: error.path)),
        skipped_links=tuple(sorted(links)),
        excluded=tuple(sorted(excluded)),
    )


def _check_root(directory: MonitoredDirectory) -> ScanError | None:
    path, label = directory.path, directory.label
    try:
        info = path.lstat()
    except FileNotFoundError:
        # The files are known to be absent, so they still count as deleted.
        return ScanError(label, "monitored directory does not exist")
    except OSError as exc:
        return ScanError(label, _reason(exc), hides_contents=True)
    if stat.S_ISLNK(info.st_mode) or path.is_junction():
        return ScanError(
            label, "monitored directory is a link, which is not followed", hides_contents=True
        )
    if not stat.S_ISDIR(info.st_mode):
        return ScanError(label, "monitored directory is not a directory")
    return None


def _scan_tree(
    root: MonitoredDirectory,
    exclusions: Exclusions,
    files: dict[str, FileRecord],
    errors: list[ScanError],
    links: list[str],
    excluded: list[str],
) -> None:
    # An explicit stack instead of recursion: very deep trees cannot crash the scan.
    pending = [(root.path, root.label)]
    while pending:
        directory, label = pending.pop()
        try:
            with os.scandir(directory) as iterator:
                entries = list(iterator)
        except OSError as exc:
            errors.append(ScanError(label, _reason(exc), hides_contents=True))
            continue

        for entry in entries:
            entry_label = f"{label}/{entry.name}"
            try:
                if entry.is_symlink() or entry.is_junction():
                    links.append(entry_label)
                elif entry.is_dir(follow_symlinks=False):
                    if exclusions.directory(entry.name):
                        excluded.append(entry_label)
                    else:
                        pending.append((Path(entry.path), entry_label))
                elif exclusions.file(entry.name):
                    excluded.append(entry_label)
                else:
                    files[entry_label] = inspect_file(entry.path)
            except OSError as exc:
                errors.append(ScanError(entry_label, _reason(exc)))


def inspect_file(path: str | Path) -> FileRecord:
    """Hash one regular file; raise OSError if that cannot be done reliably."""
    before_open = os.lstat(path)
    if not stat.S_ISREG(before_open.st_mode):
        # Opening a named pipe, for example, could block forever.
        raise OSError("not a regular file")

    with open(path, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(before_open, opened):
            # The path was swapped, possibly for a link leading out of scope.
            raise OSError("file was replaced while being opened")
        digest = sha256_stream(stream)
        after_read = os.fstat(stream.fileno())

    if (opened.st_size, opened.st_mtime_ns) != (after_read.st_size, after_read.st_mtime_ns):
        raise OSError("file changed while being read")
    return FileRecord(
        sha256=digest,
        size=opened.st_size,
        mtime_ns=opened.st_mtime_ns,
        mode=stat.S_IMODE(opened.st_mode),
    )


def _reason(exc: OSError) -> str:
    return exc.strerror or str(exc)
