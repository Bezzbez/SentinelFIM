"""Tests for src/core/baseline.py."""

import json
import os

import pytest

from src.core.baseline import BaselineError, create_baseline, load_baseline, save_baseline
from src.core.scanner import scan


@pytest.fixture
def baseline(config):
    return create_baseline(scan(config))


@pytest.fixture
def path(config):
    return config.baseline_directory / "baseline.json"


def test_save_and_load_round_trip(baseline, path):
    save_baseline(baseline, path)
    assert load_baseline(path) == baseline


def test_refuses_to_overwrite_without_the_flag(baseline, path):
    save_baseline(baseline, path)
    before = path.read_bytes()
    with pytest.raises(BaselineError, match="already exists"):
        save_baseline(baseline, path)
    assert path.read_bytes() == before
    save_baseline(baseline, path, overwrite=True)


def test_failed_save_keeps_the_old_baseline(baseline, path, monkeypatch):
    save_baseline(baseline, path)
    before = path.read_bytes()

    def fail(*args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(BaselineError, match="No space left"):
        save_baseline(baseline, path, overwrite=True)
    assert path.read_bytes() == before
    assert list(path.parent.iterdir()) == [path]


def test_missing_baseline(path):
    with pytest.raises(BaselineError, match="no baseline found"):
        load_baseline(path)


@pytest.mark.parametrize("content", [b"", b"{", b"[]", b"null", b"\xff\xfe", b"[" * 200_000])
def test_rejects_files_that_are_not_a_json_object(tmp_path, content):
    path = tmp_path / "baseline.json"
    path.write_bytes(content)
    with pytest.raises(BaselineError):
        load_baseline(path)


ENTRY = ("files", "data/a.txt")


@pytest.mark.parametrize(
    ("location", "value"),
    [
        (("format_version",), 2),
        (("extra",), 1),
        (("created_at",), "yesterday"),
        (("created_at",), "2026-01-01T00:00:00"),
        (("created_at",), 5),
        (("scope",), []),
        (("scope", "directories"), "data"),
        (("scope", "exclude_patterns"), [1]),
        (("files",), []),
        (ENTRY, None),
        ((*ENTRY, "extra"), 1),
        ((*ENTRY, "sha256"), "abc"),
        ((*ENTRY, "sha256"), "A" * 64),
        ((*ENTRY, "sha256"), "a" * 64 + "\n"),
        ((*ENTRY, "size"), -1),
        ((*ENTRY, "size"), True),
        ((*ENTRY, "mtime_ns"), 1.5),
        ((*ENTRY, "mode"), "0644"),
    ],
)
def test_rejects_invalid_fields(baseline, path, location, value):
    save_baseline(baseline, path)
    document = json.loads(path.read_text(encoding="utf-8"))
    target = document
    for key in location[:-1]:
        target = target[key]
    target[location[-1]] = value
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(path)


@pytest.mark.parametrize("name", ["other/a.txt", "data", "data/", "data/../x", "data//x", "/etc/x"])
def test_rejects_paths_outside_the_scope(baseline, path, name):
    save_baseline(baseline, path)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["files"][name] = document["files"]["data/a.txt"]
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(BaselineError, match="outside"):
        load_baseline(path)
