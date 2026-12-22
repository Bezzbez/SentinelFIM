"""Load, approve and archive authenticated baselines."""

import hashlib
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from src.core.authentication import BASELINE, FIELD, AuthenticationError, authenticate
from src.core.baseline import BaselineError, load_baseline, parse_baseline, save_baseline
from src.core.files import read_json, write_atomic
from src.core.models import Baseline
from src.security.key_manager import (
    Approval,
    TrustError,
    TrustRecord,
    TrustStore,
    generate_key,
)

HISTORY_DIRECTORY = "history"
_UNVERIFIED_PREFIX = "baseline-unverified-"


class BaselineTamperedError(BaselineError):
    """The baseline is not the one that was approved."""


class BaselineUnverifiableError(BaselineError):
    """It cannot be determined whether the baseline is the one that was approved."""


def load_trusted(path: Path, store: TrustStore) -> Baseline:
    """Load the baseline and check that it is the one approved last.

    A baseline written by FIMS 1.x is accepted, with authenticated set to False, only
    while the project has no trust record. Otherwise, removing the authentication
    would be enough to defeat it.
    """
    try:
        approved = store.exists()
    except TrustError as exc:
        raise BaselineUnverifiableError(f"cannot authenticate the baseline: {exc}") from exc
    if not approved:
        document = _read(path)
        if isinstance(document, dict) and FIELD in document:
            raise BaselineUnverifiableError(
                f"no key for baseline {path}: it was approved on another machine, account or "
                "project location, or the key was deleted"
            )
        return load_baseline(path)
    with store.lock():
        record = _load_record(store)
        if record is None:
            raise BaselineUnverifiableError("the trust record disappeared")
        return _load_approved(path, store, record)


def fingerprint(path: Path) -> str | None:
    """Identify the exact content of the baseline file, or None if there is none."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError:
        return None


def approve(
    baseline: Baseline,
    path: Path,
    store: TrustStore,
    *,
    expected: str | None,
    new_key: bool = False,
) -> Baseline:
    """Sign a baseline and make it the only trusted one. Return it with its version.

    expected is the fingerprint of the file that was reviewed. If the file changed
    since, what is about to be replaced is not what the user agreed to replace.
    """
    with store.lock():
        if fingerprint(path) != expected:
            raise BaselineError(f"baseline changed in the meantime, try again: {path}")
        record = _load_record(store) or TrustRecord({})
        _archive(path, record)

        key = None if new_key else record.current_key
        if key is None:
            key = generate_key()
        approval = Approval(record.last_version + 1, key.key_id)
        approved = replace(baseline, version=approval.version, authenticated=True)

        record = replace(record, keys={**record.keys, key.key_id: key}, pending=approval)
        store.save(record)
        save_baseline(approved, path, overwrite=True, key=key)
        store.save(replace(record, current=approval, pending=None))
        return approved


def rotate_key(path: Path, store: TrustStore) -> Baseline:
    """Replace the key, and sign the current baseline again with the new one.

    The old key is kept, because archived baselines were signed with it. It is no
    longer accepted for the current baseline.
    """
    expected = fingerprint(path)
    baseline = load_trusted(path, store)
    if not baseline.authenticated:
        raise BaselineError("there is no key yet: the next baseline --overwrite creates one")
    return approve(
        replace(baseline, reason="key rotation"), path, store, expected=expected, new_key=True
    )


@dataclass(frozen=True)
class ArchivedBaseline:
    name: str
    # None if the file is not an authentic baseline; problem then tells why.
    baseline: Baseline | None
    problem: str = ""

    @property
    def known_unverified(self) -> bool:
        """Whether the file was already not authentic when it was archived."""
        return self.name.startswith(_UNVERIFIED_PREFIX)


def list_history(path: Path, store: TrustStore) -> list[ArchivedBaseline]:
    """Check every archived baseline, and mention the versions that are missing."""
    record = store.read() or TrustRecord({})
    directory = path.parent / HISTORY_DIRECTORY
    archived = []
    found = set()
    for file in sorted(directory.glob("baseline-*.json")):
        try:
            baseline = _authenticate(_read(file), record, file)
            if file.name != _archive_name(baseline.version):
                raise BaselineTamperedError("the file name does not match the version inside")
        except BaselineError as exc:
            archived.append(ArchivedBaseline(file.name, None, str(exc)))
        else:
            found.add(baseline.version)
            archived.append(ArchivedBaseline(file.name, baseline))
    current = record.current.version if record.current else 0
    # A version number can stay unused if approving a baseline failed.
    archived += [
        ArchivedBaseline(_archive_name(version), None, "missing")
        for version in range(1, current)
        if version not in found
    ]
    return sorted(archived, key=lambda item: item.name)


def _load_record(store: TrustStore) -> TrustRecord | None:
    try:
        return store.load()
    except TrustError as exc:
        raise BaselineUnverifiableError(f"cannot authenticate the baseline: {exc}") from exc


def _load_approved(path: Path, store: TrustStore, record: TrustRecord) -> Baseline:
    document = _read(path)
    if document is None:
        raise BaselineUnverifiableError(
            f"baseline version {record.last_version} was approved, but the file is missing: {path}"
        )
    baseline = _authenticate(document, record, path)
    found = Approval(baseline.version, document[FIELD]["key_id"])
    if found == record.pending:
        # The previous approval was interrupted just before its last step.
        store.save(replace(record, current=found, pending=None))
    elif found != record.current:
        raise BaselineTamperedError(
            f"baseline {path} is version {baseline.version}, which is not the approved one: "
            "an old baseline was put back"
        )
    return baseline


def _authenticate(document: object, record: TrustRecord, path: Path) -> Baseline:
    if not isinstance(document, dict) or FIELD not in document:
        raise BaselineTamperedError(f"baseline {path} is not authenticated, but should be")
    authentication = document[FIELD]
    key_id = authentication.get("key_id") if isinstance(authentication, dict) else None
    key = record.keys.get(key_id) if isinstance(key_id, str) else None
    if key is None:
        raise BaselineTamperedError(f"baseline {path} was signed with an unknown key")
    try:
        content = authenticate(document, key, BASELINE)
    except AuthenticationError as exc:
        raise BaselineTamperedError(
            f"baseline {path} was changed or damaged after it was approved: {exc}"
        ) from exc
    try:
        return replace(parse_baseline(content), authenticated=True)
    except ValueError as exc:
        raise BaselineUnverifiableError(f"invalid baseline {path}: {exc}") from exc


def _read(path: Path) -> object:
    """Return the JSON document, or None if the file does not exist."""
    try:
        document = read_json(path)
        if document is None:
            raise ValueError("it is empty")
        return document
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise BaselineUnverifiableError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except ValueError as exc:
        raise BaselineUnverifiableError(f"invalid baseline {path}: {exc}") from exc


def _archive_name(version: int) -> str:
    return f"baseline-v{version:06}.json"


def _archive(path: Path, record: TrustRecord) -> None:
    """Keep a copy of the file about to be replaced, even if it is not authentic."""
    if not path.exists():
        return
    try:
        name = _archive_name(_authenticate(_read(path), record, path).version)
    except BaselineError:
        name = f"{_UNVERIFIED_PREFIX}{datetime.now(UTC):%Y%m%dT%H%M%S%fZ}.json"
    try:
        write_atomic(path.parent / HISTORY_DIRECTORY / name, path.read_bytes())
    except OSError as exc:
        raise BaselineError(f"cannot archive {path}: {exc.strerror or exc}") from exc
