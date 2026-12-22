"""Store the latest verification and turn it into JSON and TXT reports."""

import json
from dataclasses import asdict, fields
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from src.core.authentication import (
    FIELD,
    VERIFICATION,
    AuthenticationError,
    SigningKey,
    authenticate,
    sign,
)
from src.core.files import (
    check_keys,
    check_sha256,
    check_strings,
    check_timestamp,
    check_version,
    read_json,
    write_atomic,
)
from src.core.models import Category, FileResult, VerificationResult

LATEST_FILENAME = "latest_verification.json"
FORMAT_VERSION = 1

RECOMMENDED_ACTIONS = {
    Category.NEW: "Confirm that the file is expected; if not, isolate and examine it.",
    Category.MODIFIED: "Confirm that the change was authorized; if not, restore a trusted copy.",
    Category.DELETED: "Confirm that the removal was authorized; if not, restore the file.",
    Category.METADATA_CHANGED: "Review the permissions and modification time of the file.",
    Category.ERROR: "Check that the path exists and is readable, then verify again.",
}


class ResultError(Exception):
    """The latest verification is missing or malformed."""


def save_latest(
    result: VerificationResult, directory: Path, key: SigningKey | None = None
) -> None:
    """Remember a verification, replacing the previous one, for a later report."""
    document = {"format_version": FORMAT_VERSION, **asdict(result)}
    if key:
        document = sign(document, key, VERIFICATION)
    text = json.dumps(document, indent=2)
    write_atomic(directory / LATEST_FILENAME, text + "\n")


def load_latest(directory: Path, key: SigningKey | None = None) -> VerificationResult:
    """Load the verification stored by save_latest, validating every field.

    With a key, a verification that was not signed with it is rejected.
    """
    path = directory / LATEST_FILENAME
    try:
        document = read_json(path)
        if key:
            document = authenticate(document, key, VERIFICATION)
        elif isinstance(document, dict) and FIELD in document:
            raise AuthenticationError("the key it was signed with is not available")
        return _parse_result(document)
    except AuthenticationError as exc:
        raise ResultError(f"cannot trust {path}, run verify again: {exc}") from exc
    except FileNotFoundError as exc:
        raise ResultError(f"no verification to report, run verify first: {path}") from exc
    except OSError as exc:
        raise ResultError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except ValueError as exc:
        raise ResultError(f"invalid verification {path}: {exc}") from exc


def _parse_result(data: Any) -> VerificationResult:
    check_version(data, FORMAT_VERSION)
    names = {field.name for field in fields(VerificationResult)}
    if isinstance(data, dict):
        # Absent from files written by FIMS 1.x.
        added = {"excluded": [], "baseline_version": 0, "baseline_authenticated": False}
        data = {**added, **data}
    check_keys(data, {"format_version", *names}, "verification")
    if not isinstance(data["results"], list):
        raise ValueError("results must be a list")
    version, authenticated = data["baseline_version"], data["baseline_authenticated"]
    if type(version) is not int or not isinstance(authenticated, bool):
        raise ValueError("invalid baseline_version or baseline_authenticated")
    return VerificationResult(
        verified_at=check_timestamp(data["verified_at"], "verified_at"),
        baseline_created_at=check_timestamp(data["baseline_created_at"], "baseline_created_at"),
        results=tuple(_parse_file_result(item) for item in data["results"]),
        skipped_links=check_strings(data["skipped_links"], "skipped_links"),
        excluded=check_strings(data["excluded"], "excluded"),
        baseline_version=version,
        baseline_authenticated=authenticated,
    )


def _parse_file_result(value: Any) -> FileResult:
    check_keys(value, {field.name for field in fields(FileResult)}, "result")
    path, detail = check_strings([value["path"], value["detail"]], "path and detail")
    for name in ("baseline_sha256", "current_sha256"):
        if value[name] is not None:
            check_sha256(value[name], repr(path))
    return FileResult(
        path=path,
        category=Category(value["category"]),
        baseline_sha256=value["baseline_sha256"],
        current_sha256=value["current_sha256"],
        detail=detail,
    )


def render_json(result: VerificationResult) -> str:
    """Render a report for other programs. Unchanged files are only counted."""
    report = {
        "verified_at": result.verified_at,
        "baseline_created_at": result.baseline_created_at,
        "baseline_version": result.baseline_version,
        "baseline_authenticated": result.baseline_authenticated,
        "summary": result.summary,
        "findings": [
            {
                "path": finding.path,
                "category": finding.category,
                "status": finding.status,
                "baseline_sha256": finding.baseline_sha256,
                "current_sha256": finding.current_sha256,
                "detail": finding.detail,
                "recommended_action": RECOMMENDED_ACTIONS[finding.category],
            }
            for finding in result.findings
        ],
        "skipped_links": result.skipped_links,
        "excluded": result.excluded,
    }
    return json.dumps(report, indent=2) + "\n"


def render_txt(result: VerificationResult) -> str:
    """Render a report for people. Unchanged files are only counted."""
    lines = [
        "File Integrity Monitoring Report",
        "================================",
        f"Verified at:      {result.verified_at}",
        f"Baseline created: {result.baseline_created_at}",
        f"Baseline status:  {_baseline_status(result)}",
        "",
        "Summary",
        "-------",
        *(f"{category:<17} {count}" for category, count in result.summary.items()),
        "",
        "Findings",
        "--------",
    ]
    if not result.findings:
        lines.append("No differences from the baseline.")
    for finding in result.findings:
        lines.append(f"[{finding.category}] {printable(finding.path)}")
        if finding.detail:
            lines.append(f"  Detail:   {printable(finding.detail)}")
        if finding.baseline_sha256:
            lines.append(f"  Baseline: {finding.baseline_sha256}")
        if finding.current_sha256:
            lines.append(f"  Current:  {finding.current_sha256}")
        lines.append(f"  Action:   {RECOMMENDED_ACTIONS[finding.category]}")
    if result.skipped_links:
        lines += ["", "Links not followed", "------------------"]
        lines += [printable(link) for link in result.skipped_links]
    if result.excluded:
        lines += ["", "Excluded by the configuration, not checked"]
        lines += ["------------------------------------------"]
        lines += [printable(path) for path in result.excluded]
    return "\n".join(lines) + "\n"


def _baseline_status(result: VerificationResult) -> str:
    if result.baseline_authenticated:
        return f"version {result.baseline_version}, authenticated"
    return "NOT AUTHENTICATED, a change to the baseline itself would not be noticed"


_RENDERERS = {"json": render_json, "txt": render_txt}


def save_report(result: VerificationResult, directory: Path, report_format: str) -> Path:
    """Write a "json" or "txt" report to a new file and return its path."""
    try:
        render = _RENDERERS[report_format]
    except KeyError:
        raise ValueError(f"unknown report format: {report_format!r}") from None
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"report-{datetime.now(UTC):%Y%m%dT%H%M%S%fZ}.{report_format}"
    # Mode "x" fails rather than overwriting an earlier report.
    with open(path, "x", encoding="utf-8", newline="\n") as stream:
        stream.write(render(result))
    return path


def printable(text: str) -> str:
    """Escape control characters, so that a file name cannot forge report lines."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )
