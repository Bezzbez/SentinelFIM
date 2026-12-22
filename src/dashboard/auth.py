"""Who may use the dashboard: password attempts and sessions.

Sessions are kept in memory rather than in the cookie, so that logging out, a new
password and a restart really end them. The cookie only holds a random identifier.
"""

import hmac
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum, auto

from src.security.password import PasswordStore, is_correct

_FREE_ATTEMPTS = 5
_FIRST_DELAY = 30.0
_LONGEST_DELAY = 900.0
_MAXIMUM_SESSIONS = 20
_LONGEST_SESSION = 8 * 3600.0


class Attempt(Enum):
    """The outcome of checking a password."""

    ACCEPTED = auto()
    WRONG = auto()
    WRONG_AND_NOW_BLOCKED = auto()
    BLOCKED = auto()  # not even checked


class PasswordChecker:
    """Check passwords, with growing delays after several wrong ones.

    The delay applies to everyone, since all connections come from this computer.
    """

    def __init__(self, store: PasswordStore, clock: Callable[[], float] = time.monotonic) -> None:
        self._store = store
        self._clock = clock
        # Also limits the memory that hashing uses: one attempt at a time.
        self._lock = threading.Lock()
        self._failures = 0
        self._blocked_until: float | None = None

    @property
    def seconds_left(self) -> int:
        if self._blocked_until is None:
            return 0
        return max(0, round(self._blocked_until - self._clock()))

    def check(self, password: str) -> Attempt:
        with self._lock:
            if self._blocked_until is not None and self._clock() < self._blocked_until:
                return Attempt.BLOCKED
            password_hash = self._store.load()
            if password_hash and is_correct(password, password_hash):
                self._failures = 0
                self._blocked_until = None
                return Attempt.ACCEPTED
            self._failures += 1
            if self._failures < _FREE_ATTEMPTS:
                return Attempt.WRONG
            exponent = min(self._failures - _FREE_ATTEMPTS, 10)
            delay = min(_FIRST_DELAY * 2**exponent, _LONGEST_DELAY)
            self._blocked_until = self._clock() + delay
            return Attempt.WRONG_AND_NOW_BLOCKED


@dataclass
class _Session:
    password_hash: str | None
    started_at: float
    used_at: float


class Sessions:
    """The sessions that are logged in."""

    def __init__(
        self,
        store: PasswordStore,
        idle_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._store = store
        self._idle_seconds = idle_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: dict[str, _Session] = {}

    def start(self) -> str:
        """Return the identifier of a new session."""
        now = self._clock()
        session = _Session(self._store.load(), now, now)
        identifier = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[identifier] = session
            while len(self._sessions) > _MAXIMUM_SESSIONS:
                oldest = min(self._sessions, key=lambda i: self._sessions[i].used_at)
                del self._sessions[oldest]
        return identifier

    def is_valid(self, identifier: object, *, active: bool = True) -> bool:
        """Check a session. active is False for requests that the user did not cause."""
        if not isinstance(identifier, str):
            return False
        now = self._clock()
        password_hash = self._store.load()
        with self._lock:
            session = self._sessions.get(identifier)
            if session is None:
                return False
            if (
                now - session.used_at > self._idle_seconds
                or now - session.started_at > _LONGEST_SESSION
                or session.password_hash != password_hash
            ):
                del self._sessions[identifier]
                return False
            if active:
                session.used_at = now
            return True

    def end(self, identifier: object) -> None:
        if isinstance(identifier, str):
            with self._lock:
                self._sessions.pop(identifier, None)


def new_form_token() -> str:
    return secrets.token_urlsafe(32)


def is_form_token(expected: object, received: object) -> bool:
    """Whether a form was sent by a page of this session, and not by another site."""
    if not isinstance(expected, str) or not isinstance(received, str):
        return False
    return hmac.compare_digest(expected.encode(), received.encode("utf-8", "replace"))
