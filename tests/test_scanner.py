"""Tests for src/core/scanner.py."""

import builtins
import hashlib
import os
import subprocess
import sys

import pytest

from src.core import scanner
from src.core.scanner import scan


def make_directory_link(link, target):
    """Create a junction on Windows (no privilege needed) or a symbolic link."""
    if sys.platform == "win32":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True
        )
    else:
        link.symlink_to(target, target_is_directory=True)


def test_records_hash_and_metadata_recursively(config, data):
    result = scan(config)
    assert list(result.files) == ["data/a.txt", "data/sub/b.txt"]
    record = result.files["data/a.txt"]
    assert record.sha256 == hashlib.sha256(b"alpha").hexdigest()
    assert record.size == 5
    assert record.mtime_ns == (data / "a.txt").stat().st_mtime_ns
    assert result.errors == ()


def test_applies_exclusions(config, data):
    (data / ".git").mkdir()
    (data / ".git" / "HEAD").write_bytes(b"x")
    (data / "sub" / "x.tmp").write_bytes(b"x")
    result = scan(config)
    assert list(result.files) == ["data/a.txt", "data/sub/b.txt"]
    assert result.excluded == ("data/.git", "data/sub/x.tmp")


def test_unreadable_file_does_not_stop_the_scan(config, data, monkeypatch):
    real_open = builtins.open

    def fake_open(path, *args, **kwargs):
        if os.path.basename(path) == "a.txt":
            raise PermissionError(13, "Permission denied")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", fake_open)
    result = scan(config)
    assert list(result.files) == ["data/sub/b.txt"]
    assert [(e.path, e.reason) for e in result.errors] == [("data/a.txt", "Permission denied")]


def test_unreadable_directory_does_not_stop_the_scan(config, monkeypatch):
    real_scandir = os.scandir

    def fake_scandir(path):
        if os.path.basename(path) == "sub":
            raise PermissionError(13, "Permission denied")
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", fake_scandir)
    result = scan(config)
    assert list(result.files) == ["data/a.txt"]
    assert [(e.path, e.hides_contents) for e in result.errors] == [("data/sub", True)]


def test_file_changed_while_being_read_is_an_error(config, data, monkeypatch):
    real_hash = scanner.sha256_stream

    def hash_then_append(stream):
        digest = real_hash(stream)
        with open(stream.name, "ab") as writer:
            writer.write(b"more")
        return digest

    monkeypatch.setattr(scanner, "sha256_stream", hash_then_append)
    result = scan(config)
    assert result.files == {}
    assert {e.reason for e in result.errors} == {"file changed while being read"}


def test_file_swapped_before_opening_is_an_error(config, data, tmp_path, monkeypatch):
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"out of scope")
    real_open = builtins.open
    monkeypatch.setattr(builtins, "open", lambda path, *args: real_open(secret, *args))
    result = scan(config)
    assert result.files == {}
    assert {e.reason for e in result.errors} == {"file was replaced while being opened"}


def test_missing_root_is_reported(settings, write_config, data):
    settings["monitored_directories"] = ["absent", "data"]
    result = scan(write_config())
    assert [(e.path, e.hides_contents) for e in result.errors] == [("absent", False)]
    assert len(result.files) == 2


def test_root_that_is_a_file_is_reported(settings, write_config, data):
    settings["monitored_directories"] = ["data/a.txt"]
    assert "not a directory" in scan(write_config()).errors[0].reason


def test_directory_links_are_recorded_but_not_followed(config, data, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"x")
    make_directory_link(data / "escape", outside)
    make_directory_link(data / "loop", data)
    result = scan(config)
    assert list(result.files) == ["data/a.txt", "data/sub/b.txt"]
    assert result.skipped_links == ("data/escape", "data/loop")


def test_file_links_are_recorded_but_not_followed(config, data, tmp_path):
    target = tmp_path / "secret.txt"
    target.write_bytes(b"x")
    try:
        (data / "link.txt").symlink_to(target)
    except OSError:
        pytest.skip("creating symbolic links requires a privilege on Windows")
    result = scan(config)
    assert "data/link.txt" not in result.files
    assert result.skipped_links == ("data/link.txt",)


def test_root_replaced_by_a_link_is_not_followed(config, data, tmp_path):
    data.rename(tmp_path / "moved")
    make_directory_link(data, tmp_path / "moved")
    result = scan(config)
    assert result.files == {}
    assert result.errors[0].path == "data"
    assert result.errors[0].hides_contents


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes are POSIX only")
def test_named_pipe_is_reported_without_blocking(config, data):
    os.mkfifo(data / "pipe")
    assert [e.reason for e in scan(config).errors] == ["not a regular file"]


def test_scan_does_not_modify_the_monitored_directory(config, data):
    def snapshot():
        return {p: (p.stat().st_mtime_ns, p.stat().st_mode) for p in [data, *data.rglob("*")]}

    before = snapshot()
    scan(config)
    assert snapshot() == before
