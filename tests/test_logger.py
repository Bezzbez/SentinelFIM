"""Tests for the log file: size limit, sharing and failures."""

import json
import logging
import subprocess
import sys
from pathlib import Path

import pytest

from src.cli.commands import EXIT_FAILURE, main
from src.core.models import LoggingSettings
from src.storage import logger_config
from src.storage.logger_config import (
    LOG_FILENAME,
    close_logger,
    configure_logger,
    count_failures,
    log_event,
)

SMALL = LoggingSettings(max_megabytes=0.01, backups=2)


@pytest.fixture
def logger(tmp_path):
    logger = configure_logger(tmp_path, SMALL)
    yield logger
    close_logger(logger)


def numbers(path):
    return [json.loads(line)["n"] for line in path.read_text(encoding="utf-8").splitlines()]


def test_rotation_limits_the_size_and_keeps_recent_entries(logger, tmp_path):
    for n in range(1000):
        log_event(logger, logging.INFO, n=n)
    files = sorted(tmp_path.glob(f"{LOG_FILENAME}*"))
    files = [f for f in files if f.suffix != ".lock"]
    assert [f.name for f in files] == ["fims.log", "fims.log.1", "fims.log.2"]
    assert all(0 < f.stat().st_size <= 0.01 * 1024 * 1024 for f in files)
    kept = [n for f in reversed(files) for n in numbers(f)]
    assert kept == list(range(kept[0], 1000))


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows refuses the rotation")
def test_log_open_in_another_program_loses_nothing(logger, tmp_path, monkeypatch):
    monkeypatch.setattr("src.core.files._REPLACE_TIMEOUT", 0.05)
    with open(tmp_path / LOG_FILENAME, "rb"):
        for n in range(300):
            log_event(logger, logging.INFO, n=n)
    assert numbers(tmp_path / LOG_FILENAME) == list(range(300))
    assert count_failures(logger) == 0
    monkeypatch.setattr(logger_config, "_ROTATION_RETRY_SECONDS", 0)
    logger.handlers[0]._rotate_after = 0
    log_event(logger, logging.INFO, n=300)
    assert numbers(tmp_path / LOG_FILENAME) == [300]


def test_processes_share_the_log_without_losing_entries(tmp_path):
    code = """
import logging, sys
from pathlib import Path
from src.storage.logger_config import configure_logger, log_event
from src.core.models import LoggingSettings
logger = configure_logger(Path(sys.argv[1]), LoggingSettings(0.01, 1000))
for n in range(200):
    log_event(logger, logging.INFO, n=f"{sys.argv[2]}-{n}")
"""
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", code, str(tmp_path), str(number)],
            cwd=Path(__file__).parent.parent,
        )
        for number in range(3)
    ]
    assert [process.wait(60) for process in processes] == [0, 0, 0]
    files = [f for f in tmp_path.glob(f"{LOG_FILENAME}*") if f.suffix != ".lock"]
    found = [n for f in files for n in numbers(f)]
    assert len(found) == len(set(found)) == 600


def test_failure_is_reported_once_and_counted(logger, tmp_path, monkeypatch, capsys):
    def fail(*args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(logger_config.LogFileHandler, "_rotate_if_needed", fail)
    log_event(logger, logging.INFO, n=1)
    log_event(logger, logging.INFO, n=2)
    assert count_failures(logger) == 2
    assert capsys.readouterr().err.count("No space left") == 1


def test_command_fails_if_the_log_is_incomplete(config, tmp_path, monkeypatch, capsys):
    def fail(*args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(logger_config.LogFileHandler, "_rotate_if_needed", fail)
    assert main(["--config", str(tmp_path / "config.json"), "scan"], tmp_path) == EXIT_FAILURE
    captured = capsys.readouterr()
    assert "data/a.txt" in captured.out  # the result itself is still shown
    assert "log entries could not be written" in captured.err
