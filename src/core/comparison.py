"""Compare the current state with a baseline and classify each change."""

from collections.abc import Iterator

from src.core.models import (
    Baseline,
    Category,
    FileRecord,
    FileResult,
    ScanResult,
    VerificationResult,
    utc_now,
)


class ScopeMismatchError(Exception):
    """The configuration no longer covers the same files as the baseline."""


def compare(baseline: Baseline, scan_result: ScanResult) -> VerificationResult:
    """Classify every path found in the baseline, in the scan, or in both."""
    if baseline.scope != scan_result.scope:
        # Comparing anyway would report newly excluded files as deleted.
        raise ScopeMismatchError(
            "monitored directories or exclusions changed since the baseline was created; "
            "restore the configuration or create a new baseline"
        )

    results = {
        path: _classify(path, baseline.files.get(path), record)
        for path, record in scan_result.files.items()
    }
    for error in scan_result.errors:
        results[error.path] = FileResult(
            error.path,
            Category.ERROR,
            baseline_sha256=_hash_of(baseline.files.get(error.path)),
            detail=error.reason,
        )

    unreadable = {error.path for error in scan_result.errors if error.hides_contents}
    links = set(scan_result.skipped_links)
    for path, record in baseline.files.items():
        if path not in results:
            results[path] = _classify_absent(path, record, unreadable, links)

    return VerificationResult(
        verified_at=utc_now(),
        baseline_created_at=baseline.created_at,
        results=tuple(results[path] for path in sorted(results)),
        skipped_links=scan_result.skipped_links,
        excluded=scan_result.excluded,
        baseline_version=baseline.version,
        baseline_authenticated=baseline.authenticated,
    )


def _classify(path: str, old: FileRecord | None, new: FileRecord) -> FileResult:
    detail = ""
    if old is None:
        category = Category.NEW
    elif old.sha256 != new.sha256:
        category = Category.MODIFIED
    elif old != new:
        category = Category.METADATA_CHANGED
        changed = [n for n in ("size", "mtime_ns", "mode") if getattr(old, n) != getattr(new, n)]
        detail = f"changed: {', '.join(changed)}"
    else:
        category = Category.UNCHANGED
    return FileResult(path, category, _hash_of(old), new.sha256, detail)


def _classify_absent(
    path: str, record: FileRecord, unreadable: set[str], links: set[str]
) -> FileResult:
    """Classify a baseline file the scan did not reach."""
    category, detail = Category.DELETED, ""
    if path in links:
        detail = "replaced by a link, which is not followed"
    elif any(parent in unreadable for parent in _parents(path)):
        category, detail = Category.ERROR, "a parent directory could not be inspected"
    elif any(parent in links for parent in _parents(path)):
        detail = "a parent directory was replaced by a link, which is not followed"
    return FileResult(path, category, baseline_sha256=record.sha256, detail=detail)


def _parents(path: str) -> Iterator[str]:
    while "/" in path:
        path = path.rpartition("/")[0]
        yield path


def _hash_of(record: FileRecord | None) -> str | None:
    return record.sha256 if record else None
