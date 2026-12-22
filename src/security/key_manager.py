"""Keep the keys, and what was approved with them, outside the project.

Each project has one trust record. Besides the keys, it holds the version of the
baseline approved last: an older baseline carries a valid tag too, and only this
number shows that it is not the current one.

Limits: the record is protected by file permissions only. Whoever can read it, such
as an administrator or a program running as the same user, can forge a baseline.
"""

import hashlib
import json
import os
import secrets
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.core.authentication import SigningKey
from src.core.files import (
    FileLock,
    check_keys,
    check_timestamp,
    check_version,
    read_json,
    write_atomic,
)
from src.core.models import Config, utc_now

DIRECTORY_VARIABLE = "FIMS_KEY_DIRECTORY"
FORMAT_VERSION = 1
_KEY_BYTES = 32  # as long as the SHA-256 output, as RFC 2104 recommends
_LOCK_TIMEOUT = 10.0


class TrustError(Exception):
    """The trust record cannot be used."""


@dataclass(frozen=True)
class Approval:
    """Identifies one approved baseline."""

    version: int
    key_id: str


@dataclass(frozen=True)
class TrustRecord:
    """The keys of one project and the baseline approved with them.

    pending is set while a new baseline is being written, so that a crash at any
    moment leaves either the old or the new baseline acceptable.
    """

    keys: dict[str, SigningKey]
    current: Approval | None = None
    pending: Approval | None = None

    @property
    def last_version(self) -> int:
        return max((a.version for a in (self.current, self.pending) if a), default=0)

    @property
    def current_key(self) -> SigningKey | None:
        return self.keys[self.current.key_id] if self.current else None


def generate_key() -> SigningKey:
    return SigningKey(secrets.token_hex(8), utc_now(), secrets.token_bytes(_KEY_BYTES))


def default_directory() -> Path:
    """Return the key directory: chosen by the user, or private to the account."""
    if chosen := os.environ.get(DIRECTORY_VARIABLE):
        return Path(os.path.abspath(chosen))
    if sys.platform == "win32":
        # Local rather than roaming: the key must not be copied to other machines.
        base = os.environ.get("LOCALAPPDATA")
        return Path(base) / "FIMS" if base else Path.home() / "AppData" / "Local" / "FIMS"
    base = os.environ.get("XDG_DATA_HOME")
    return Path(base) / "fims" if base else Path.home() / ".local" / "share" / "fims"


class TrustStore:
    """Read and write the trust record of one project."""

    def __init__(self, directory: Path, project: str) -> None:
        self.directory = directory
        self._project = project
        name = hashlib.sha256(project.encode("utf-8", "surrogatepass")).hexdigest()[:32]
        self.path = directory / f"trust-{name}.json"

    @classmethod
    def for_project(cls, config: Config, config_path: Path, project_root: Path) -> "TrustStore":
        """Open the store, refusing a key directory that would expose the keys.

        The project is identified by the location of its configuration, not by the
        content. Editing the configuration therefore cannot escape the record.
        """
        directory = default_directory()
        real = directory.resolve()
        exposed = [project_root, config.baseline_directory, config.report_directory]
        exposed += [config.log_directory, config.database_directory]
        exposed += [directory.path for directory in config.monitored_directories]
        if any(real.is_relative_to(path.resolve()) for path in exposed):
            raise TrustError(
                f"the key directory must be outside the project and its data: {directory}"
            )
        parts = (os.path.normcase(os.path.realpath(p)) for p in (config_path, project_root))
        return cls(directory, "\n".join(parts))

    def lock(self) -> FileLock:
        """Prevent other FIMS commands from using this record at the same time."""
        self.create_directory()
        return FileLock(self.path.with_suffix(".lock"), timeout=_LOCK_TIMEOUT)

    def exists(self) -> bool:
        """Return whether a baseline was approved here, even if the record is unreadable.

        Path.exists() would answer False when access is denied, and an unreadable
        record would then count as a project without authentication.
        """
        try:
            self.path.lstat()
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise TrustError(f"cannot read {self.path}: {exc.strerror or exc}") from exc
        return True

    def read(self) -> TrustRecord | None:
        """Lock the record, if there is one, and load it."""
        if not self.exists():
            return None
        with self.lock():
            return self.load()

    def load(self) -> TrustRecord | None:
        """Return the record, or None if no baseline was ever approved here.

        The caller must hold the lock: Windows does not let another command replace
        the record while it is being read.
        """
        try:
            data = read_json(self.path)
            self.check_private(self.directory)
            self.check_private(self.path)
            return self._parse(data)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise TrustError(f"cannot read {self.path}: {exc.strerror or exc}") from exc
        except ValueError as exc:
            raise TrustError(f"invalid trust record {self.path}: {exc}") from exc

    def save(self, record: TrustRecord) -> None:
        self.create_directory()
        self.check_private(self.directory)
        data = {
            "format_version": FORMAT_VERSION,
            "project": self._project,
            "keys": {
                key.key_id: {"created_at": key.created_at, "secret": key.secret.hex()}
                for key in record.keys.values()
            },
            "current": _approval_to_json(record.current),
            "pending": _approval_to_json(record.pending),
        }
        try:
            write_atomic(self.path, json.dumps(data, indent=2) + "\n")
        except OSError as exc:
            raise TrustError(f"cannot save {self.path}: {exc.strerror or exc}") from exc

    def create_directory(self) -> None:
        """Create the key directory, private to this account."""
        try:
            self.directory.parent.mkdir(parents=True, exist_ok=True)
            # Only this account may enter. On Windows this mode also sets the access
            # list, since Python 3.12.4; files created inside inherit it.
            self.directory.mkdir(mode=0o700, exist_ok=True)
        except OSError as exc:
            raise TrustError(f"cannot create {self.directory}: {exc.strerror or exc}") from exc

    @staticmethod
    def check_private(path: Path) -> None:
        """Refuse a file or directory that other accounts can access."""
        if sys.platform == "win32":
            return  # the mode says nothing about Windows access lists
        if stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise TrustError(f"other accounts can access {path}; restrict it with chmod go=")

    def _parse(self, data: Any) -> TrustRecord:
        check_version(data, FORMAT_VERSION)
        names = {"format_version", "project", "keys", "current", "pending"}
        check_keys(data, names, "trust record")
        if data["project"] != self._project:
            raise ValueError("it belongs to another project")
        if not isinstance(data["keys"], dict):
            raise ValueError("keys must be an object")
        keys = {key_id: _parse_key(key_id, value) for key_id, value in data["keys"].items()}
        return TrustRecord(
            keys,
            _parse_approval(data["current"], keys),
            _parse_approval(data["pending"], keys),
        )


# The messages below never contain the values, which may be secret.


def _parse_key(key_id: str, value: Any) -> SigningKey:
    check_keys(value, {"created_at", "secret"}, "key")
    created_at = check_timestamp(value["created_at"], "created_at")
    try:
        secret = bytes.fromhex(value["secret"])
    except (TypeError, ValueError):
        raise ValueError("a key is not hexadecimal") from None
    if len(secret) != _KEY_BYTES:
        raise ValueError(f"a key is not {_KEY_BYTES} bytes long")
    return SigningKey(key_id, created_at, secret)


def _parse_approval(value: Any, keys: dict[str, SigningKey]) -> Approval | None:
    if value is None:
        return None
    check_keys(value, {"version", "key_id"}, "approval")
    if type(value["version"]) is not int or value["version"] < 1:
        raise ValueError("version must be a positive integer")
    if not isinstance(value["key_id"], str) or value["key_id"] not in keys:
        raise ValueError("an approval uses an unknown key")
    return Approval(value["version"], value["key_id"])


def _approval_to_json(approval: Approval | None) -> dict[str, Any] | None:
    return approval and {"version": approval.version, "key_id": approval.key_id}
