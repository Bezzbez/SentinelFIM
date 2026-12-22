"""Shared pytest fixtures (reusable test setup)."""

import json

import pytest

from src.core.config_loader import load_config
from src.security.key_manager import DIRECTORY_VARIABLE


@pytest.fixture(autouse=True)
def key_directory(tmp_path_factory, monkeypatch):
    """Keep every test away from the real keys of the user running the tests."""
    directory = tmp_path_factory.mktemp("keys") / "fims"
    monkeypatch.setenv(DIRECTORY_VARIABLE, str(directory))
    return directory


@pytest.fixture
def settings():
    """Valid raw settings, which a test may change before writing them."""
    return {
        "monitored_directories": ["data"],
        "exclude_directories": [".git"],
        "exclude_patterns": ["*.tmp"],
        "baseline_directory": "baselines",
        "report_directory": "reports",
        "log_directory": "logs",
    }


@pytest.fixture
def write_config(tmp_path, settings):
    """Return a function that writes the settings and loads them."""

    def write():
        path = tmp_path / "config.json"
        path.write_text(json.dumps(settings), encoding="utf-8")
        return load_config(path, tmp_path)

    return write


@pytest.fixture
def data(tmp_path):
    """A monitored directory holding two files."""
    directory = tmp_path / "data"
    (directory / "sub").mkdir(parents=True)
    (directory / "a.txt").write_bytes(b"alpha")
    (directory / "sub" / "b.txt").write_bytes(b"beta")
    return directory


@pytest.fixture
def config(data, write_config):
    return write_config()
