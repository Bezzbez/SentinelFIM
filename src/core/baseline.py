"""Create, atomically save, load and validate baselines.

Format 1, from FIMS 1.x, is not authenticated. Format 2 is: src/security decides
whether a baseline can be trusted, and this module only knows how it is stored.
"""

import json
from dataclasses import asdict, fields
from pathlib import Path
from typing import Any

from src.core.authentication import BASELINE, SigningKey, sign
from src.core.files import (
    check_keys,
    check_sha256,
    check_strings,
    check_timestamp,
    check_version,
    read_json,
    write_atomic,
)
from src.core.models import Baseline, FileRecord, ScanResult, Scope, utc_now

BASELINE_FILENAME = "baseline.json"
UNSIGNED_FORMAT = 1
SIGNED_FORMAT = 2


class BaselineError(Exception):
    """The baseline cannot be saved, or is missing or malformed."""


def create_baseline(scan_result: ScanResult) -> Baseline:
    """Build a baseline from a scan. Files that could not be read are not in it."""
    return Baseline(created_at=utc_now(), scope=scan_result.scope, files=scan_result.files)


def check_can_save(path: Path, *, overwrite: bool) -> None:
    """Refuse to replace an existing baseline unless asked to."""
    if path.exists() and not overwrite:
        raise BaselineError(f"baseline already exists: {path}")


def save_baseline(
    baseline: Baseline, path: Path, *, overwrite: bool = False, key: SigningKey | None = None
) -> None:
    """Save a baseline, keeping any previous one intact if saving fails.

    Without a key it is saved in the unsigned format of FIMS 1.x.
    """
    check_can_save(path, overwrite=overwrite)
    content = asdict(baseline)
    del content["authenticated"]  # a file cannot vouch for itself
    if key:
        document = sign({"format_version": SIGNED_FORMAT, **content}, key, BASELINE)
    else:
        del content["version"], content["reason"]
        document = {"format_version": UNSIGNED_FORMAT, **content}
    text = json.dumps(document, indent=2)
    try:
        write_atomic(path, text + "\n")
    except OSError as exc:
        raise BaselineError(f"cannot save {path}: {exc.strerror or exc}") from exc


def load_baseline(path: Path) -> Baseline:
    """Load an unsigned baseline, rejecting anything that is not exactly as expected.

    This detects malformed files, not forged ones: src/security/trusted_baseline.py
    does that.
    """
    try:
        return parse_baseline(read_json(path), UNSIGNED_FORMAT)
    except FileNotFoundError as exc:
        raise BaselineError(f"no baseline found: {path}") from exc
    except OSError as exc:
        raise BaselineError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except ValueError as exc:
        raise BaselineError(f"invalid baseline {path}: {exc}") from exc


def parse_baseline(data: Any, format_version: int = SIGNED_FORMAT) -> Baseline:
    """Build a baseline from a document, whose authentication was removed."""
    check_version(data, format_version)
    names = {"format_version", "created_at", "scope", "files"}
    if format_version == SIGNED_FORMAT:
        names |= {"version", "reason"}
    check_keys(data, names, "baseline")
    version, reason = data.get("version", 0), data.get("reason", "")
    if type(version) is not int or not isinstance(reason, str):
        raise ValueError("version must be an integer and reason must be text")
    scope = _parse_scope(data["scope"])
    if not isinstance(data["files"], dict):
        raise ValueError("files must be an object")
    return Baseline(
        created_at=check_timestamp(data["created_at"], "created_at"),
        scope=scope,
        files={
            _check_path(name, scope): _parse_record(name, record)
            for name, record in data["files"].items()
        },
        version=version,
        reason=reason,
    )


def _parse_scope(value: Any) -> Scope:
    names = {field.name for field in fields(Scope)}
    check_keys(value, names, "scope")
    return Scope(**{name: check_strings(value[name], f"scope.{name}") for name in names})


def _check_path(path: str, scope: Scope) -> str:
    for directory in scope.directories:
        prefix = f"{directory}/"
        if path.startswith(prefix):
            parts = path.removeprefix(prefix).split("/")
            if not {"", ".", ".."}.intersection(parts):
                return path
    raise ValueError(f"path is outside the baseline scope: {path!r}")


def _parse_record(path: str, value: Any) -> FileRecord:
    check_keys(value, {field.name for field in fields(FileRecord)}, f"entry {path!r}")
    check_sha256(value["sha256"], repr(path))
    for name in ("size", "mtime_ns", "mode"):
        # type() rather than isinstance(): True and False are instances of int.
        if type(value[name]) is not int:
            raise ValueError(f"{name} must be an integer for {path!r}")
    # mtime_ns may legitimately be negative: it is relative to 1970.
    if value["size"] < 0 or value["mode"] < 0:
        raise ValueError(f"size and mode must not be negative for {path!r}")
    return FileRecord(**value)
