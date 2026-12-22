"""Tests for src/core/comparison.py."""

import os
import shutil
from dataclasses import replace

import pytest

from src.core.baseline import create_baseline
from src.core.comparison import ScopeMismatchError, compare
from src.core.models import Category, ScanError
from src.core.scanner import scan


@pytest.fixture
def baseline(config):
    return create_baseline(scan(config))


def categories(result):
    return {r.path: r.category for r in result.results}


def by_path(result, path):
    return next(r for r in result.results if r.path == path)


def test_unchanged(baseline, config):
    result = compare(baseline, scan(config))
    assert set(categories(result).values()) == {Category.UNCHANGED}
    assert result.findings == ()
    assert result.summary["UNCHANGED"] == 2


def test_new_modified_and_deleted(baseline, config, data):
    (data / "new.txt").write_bytes(b"new")
    (data / "a.txt").write_bytes(b"ALPHA")
    (data / "sub" / "b.txt").unlink()
    result = compare(baseline, scan(config))
    assert categories(result) == {
        "data/a.txt": Category.MODIFIED,
        "data/new.txt": Category.NEW,
        "data/sub/b.txt": Category.DELETED,
    }
    modified = by_path(result, "data/a.txt")
    assert modified.baseline_sha256 == baseline.files["data/a.txt"].sha256
    assert modified.current_sha256 not in (None, modified.baseline_sha256)


def test_modification_is_detected_when_size_and_time_are_restored(baseline, config, data):
    path = data / "a.txt"
    old = path.stat()
    path.write_bytes(b"ALPHA")
    os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))
    assert path.stat().st_mtime_ns == old.st_mtime_ns
    assert categories(compare(baseline, scan(config)))["data/a.txt"] is Category.MODIFIED


def test_metadata_change(baseline, config, data):
    os.utime(data / "a.txt", ns=(0, 0))
    result = by_path(compare(baseline, scan(config)), "data/a.txt")
    assert result.category is Category.METADATA_CHANGED
    assert result.detail == "changed: mtime_ns"


def test_unreadable_file_is_an_error_not_a_deletion(baseline, config):
    current = scan(config)
    del current.files["data/a.txt"]
    current = replace(current, errors=(ScanError("data/a.txt", "Permission denied"),))
    result = by_path(compare(baseline, current), "data/a.txt")
    assert result.category is Category.ERROR
    assert result.detail == "Permission denied"
    assert result.baseline_sha256 == baseline.files["data/a.txt"].sha256


def test_files_below_an_unreadable_directory_are_errors(baseline, config):
    current = scan(config)
    del current.files["data/sub/b.txt"]
    error = ScanError("data/sub", "Permission denied", hides_contents=True)
    result = compare(baseline, replace(current, errors=(error,)))
    assert categories(result) == {
        "data/a.txt": Category.UNCHANGED,
        "data/sub": Category.ERROR,
        "data/sub/b.txt": Category.ERROR,
    }


def test_missing_root_is_an_error_and_its_files_are_deleted(baseline, config, data):
    shutil.rmtree(data)
    assert categories(compare(baseline, scan(config))) == {
        "data": Category.ERROR,
        "data/a.txt": Category.DELETED,
        "data/sub/b.txt": Category.DELETED,
    }


@pytest.mark.parametrize("link", ["data/sub", "data/sub/b.txt"])
def test_replacement_by_a_link_is_explained(baseline, config, link):
    current = scan(config)
    del current.files["data/sub/b.txt"]
    result = by_path(compare(baseline, replace(current, skipped_links=(link,))), "data/sub/b.txt")
    assert result.category is Category.DELETED
    assert "link" in result.detail


def test_refuses_to_compare_different_scopes(baseline, settings, write_config):
    settings["exclude_patterns"].append("*.txt")
    with pytest.raises(ScopeMismatchError):
        compare(baseline, scan(write_config()))
