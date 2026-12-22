"""Tests for src/cli/commands.py, running each command as a user would."""

import hashlib
import json
import os
import shutil

import pytest

from src.cli import commands as main_module
from src.cli.commands import EXIT_FAILURE, EXIT_FINDINGS, EXIT_INTERRUPTED, EXIT_OK, main
from src.core.models import ScanError, ScanResult
from src.storage.logger_config import LOG_FILENAME


@pytest.fixture
def run(config, tmp_path):
    """Return a function that runs one command in the temporary project."""

    def run_command(*arguments):
        return main(["--config", str(tmp_path / "config.json"), *arguments], tmp_path)

    return run_command


@pytest.fixture
def events(config):
    """Return a function that reads the events logged so far."""

    def read():
        text = (config.log_directory / LOG_FILENAME).read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines()]

    return read


def test_older_python_is_refused(run, capsys, monkeypatch):
    monkeypatch.setattr(main_module.sys, "version_info", (3, 12, 3, "final", 0))
    assert run("scan") == EXIT_FAILURE
    assert "Python 3.12.4 or later" in capsys.readouterr().err


def test_verify_without_changes(run, capsys):
    assert run("baseline") == EXIT_OK
    assert run("verify") == EXIT_OK
    assert "No differences" in capsys.readouterr().out


def test_verify_reports_changes(run, data, capsys, events):
    run("baseline")
    (data / "a.txt").write_bytes(b"changed")
    assert run("verify") == EXIT_FINDINGS
    assert "[MODIFIED] data/a.txt" in capsys.readouterr().out
    assert [e["path"] for e in events() if e["event"] == "finding"] == ["data/a.txt"]


def test_baseline_is_only_replaced_with_the_flag(run, data, config, capsys, events):
    run("baseline")
    path = config.baseline_directory / "baseline.json"
    before = path.read_bytes()
    (data / "a.txt").write_bytes(b"changed")
    assert run("baseline") == EXIT_FAILURE
    assert "already exists" in capsys.readouterr().err
    assert path.read_bytes() == before

    assert run("baseline", "--overwrite") == EXIT_OK
    assert run("verify") == EXIT_OK
    assert [e["replaced"] for e in events() if e["event"] == "baseline_created"] == [False, True]


def test_baseline_is_kept_when_a_monitored_directory_is_missing(run, data, config, capsys):
    run("baseline")
    path = config.baseline_directory / "baseline.json"
    before = path.read_bytes()
    shutil.rmtree(data)
    assert run("baseline", "--overwrite") == EXIT_FAILURE
    assert "not saved" in capsys.readouterr().err
    assert path.read_bytes() == before


def test_unreadable_file_is_shown_and_changes_the_exit_code(run, config, monkeypatch, capsys):
    result = ScanResult(config.scope, {}, (ScanError("data/a.txt", "Permission denied"),))
    monkeypatch.setattr(main_module, "scan", lambda config: result)
    for command in ("scan", "baseline"):
        assert run(command) == EXIT_FINDINGS
        assert "ERROR data/a.txt: Permission denied" in capsys.readouterr().err


def test_scan_lists_hashes_without_a_baseline(run, config, capsys):
    assert run("scan") == EXIT_OK
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == f"{hashlib.sha256(b'alpha').hexdigest()}  data/a.txt"
    assert len(lines) == 2
    assert not config.baseline_directory.exists()


@pytest.mark.parametrize("report_format", ["json", "txt"])
def test_report_uses_the_latest_verification(run, data, config, report_format):
    run("baseline")
    (data / "new.txt").write_bytes(b"x")
    run("verify")
    (data / "later.txt").write_bytes(b"x")  # after the verification, so not reported
    assert run("report", "--format", report_format) == EXIT_OK
    (report,) = config.report_directory.glob(f"report-*.{report_format}")
    text = report.read_text(encoding="utf-8")
    assert "data/new.txt" in text
    assert "data/later.txt" not in text


@pytest.mark.parametrize(
    ("command", "message"), [("verify", "no baseline found"), ("report", "run verify first")]
)
def test_missing_prerequisite_is_explained_and_logged(run, capsys, events, command, message):
    assert run(command) == EXIT_FAILURE
    assert message in capsys.readouterr().err
    assert (events()[-1]["event"], events()[-1]["command"]) == ("command_failed", command)


def test_verify_refuses_a_changed_scope(run, settings, write_config, capsys):
    run("baseline")
    settings["exclude_patterns"].append("*.txt")
    write_config()
    assert run("verify") == EXIT_FAILURE
    assert "exclusions changed" in capsys.readouterr().err


def test_invalid_configuration(tmp_path, capsys):
    assert main(["--config", str(tmp_path / "absent.json"), "scan"], tmp_path) == EXIT_FAILURE
    assert "cannot read" in capsys.readouterr().err


@pytest.mark.parametrize("arguments", [[], ["unknown"], ["report", "--format", "xml"]])
def test_invalid_arguments(arguments):
    with pytest.raises(SystemExit) as caught:
        main(arguments)
    assert caught.value.code == EXIT_FAILURE


def test_verify_mentions_excluded_items(run, data, capsys):
    run("baseline")
    (data / "payload.tmp").write_bytes(b"x")
    assert run("verify") == EXIT_OK
    assert "data/payload.tmp" in capsys.readouterr().out


def test_interruption_is_logged(run, monkeypatch, events):
    def interrupt(config):
        raise KeyboardInterrupt

    monkeypatch.setattr(main_module, "scan", interrupt)
    assert run("scan") == EXIT_INTERRUPTED
    assert (events()[-1]["event"], events()[-1]["command"]) == ("command_interrupted", "scan")


def test_verify_assesses_the_findings(run, data, capsys, events):
    run("baseline")
    old = (data / "a.txt").stat()
    (data / "a.txt").write_bytes(b"ALPHA")
    os.utime(data / "a.txt", ns=(old.st_atime_ns, old.st_mtime_ns))
    (data / "tool.exe").write_bytes(b"x")
    (data / "sub" / "b.txt").unlink()
    assert run("verify") == EXIT_FINDINGS
    output = capsys.readouterr().out
    assert "2 HIGH, 1 MEDIUM" in output
    assert "[HIGH] data/a.txt (time-not-updated, file-changed)" in output
    logged = {e["path"]: e["severity"] for e in events() if e["event"] == "finding"}
    assert logged == {"data/a.txt": "HIGH", "data/sub/b.txt": "MEDIUM", "data/tool.exe": "HIGH"}


def test_verify_recognizes_a_mass_rename(run, data, capsys, events):
    for number in range(12):
        (data / f"{number}.doc").write_bytes(b"x")
    run("baseline")
    for number in range(12):
        (data / f"{number}.doc").rename(data / f"{number}.doc.locked")
    run("verify")
    assert "[CRITICAL]" in capsys.readouterr().out
    sequences = [e for e in events() if e.get("event_type") == "SUSPICIOUS_SEQUENCE"]
    assert [e["rules"] for e in sequences] == [["mass-rename"]]
