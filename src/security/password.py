"""The password of the dashboard, kept as a hash next to the signing keys."""

import json
import unicodedata

from werkzeug.security import check_password_hash, generate_password_hash

from src.core.files import check_keys, check_timestamp, check_version, read_json, write_atomic
from src.core.models import utc_now
from src.security.key_manager import TrustError, TrustStore

FORMAT_VERSION = 1
MINIMUM_LENGTH = 12
MAXIMUM_LENGTH = 256
# scrypt needs 32 MiB of memory for each attempt, which makes guessing expensive.
_METHOD = "scrypt:32768:8:1"


class PasswordStore:
    """Read and write the password hash of one project."""

    def __init__(self, store: TrustStore) -> None:
        self._store = store
        self.path = store.path.with_name(store.path.name.replace("trust-", "dashboard-", 1))

    def exists(self) -> bool:
        return self.load() is not None

    def save(self, password: str) -> None:
        """Store a new password. Raise ValueError if it is too short or too long."""
        if not MINIMUM_LENGTH <= len(password) <= MAXIMUM_LENGTH:
            raise ValueError(
                f"the password must have {MINIMUM_LENGTH} to {MAXIMUM_LENGTH} characters"
            )
        self._store.create_directory()
        self._store.check_private(self._store.directory)
        data = {
            "format_version": FORMAT_VERSION,
            "created_at": utc_now(),
            "hash": generate_password_hash(_normalized(password), _METHOD),
        }
        write_atomic(self.path, json.dumps(data, indent=2) + "\n")

    def load(self) -> str | None:
        """Return the hash, or None if no password was set."""
        try:
            data = read_json(self.path)
            self._store.check_private(self.path)
            check_version(data, FORMAT_VERSION)
            check_keys(data, {"format_version", "created_at", "hash"}, "password file")
            check_timestamp(data["created_at"], "created_at")
            if not isinstance(data["hash"], str) or not data["hash"].startswith(f"{_METHOD}$"):
                raise ValueError("unknown kind of hash")
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise TrustError(f"cannot read {self.path}: {exc.strerror or exc}") from exc
        except ValueError as exc:
            raise TrustError(f"invalid password file {self.path}: {exc}") from exc
        return data["hash"]


def is_correct(password: str, password_hash: str) -> bool:
    return len(password) <= MAXIMUM_LENGTH and check_password_hash(
        password_hash, _normalized(password)
    )


def _normalized(password: str) -> str:
    # The same character can be typed in different ways, depending on the keyboard.
    return unicodedata.normalize("NFC", password)
