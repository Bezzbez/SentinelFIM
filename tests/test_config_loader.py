"""Tests for src/core/config_loader.py."""

from pathlib import Path

import pytest

from src.core.config_loader import ConfigError, load_config
from src.core.models import CustomRule, DetectionSettings, MonitoringSettings
from src.core.severity import Severity


def test_project_configuration_is_valid():
    root = Path(__file__).parent.parent
    config = load_config(root / "config" / "config.json", root)
    assert config.monitored_directories[0].path == root / "monitored_files"


def test_relative_directories_use_the_project_root(config, tmp_path):
    assert config.monitored_directories[0].path == tmp_path / "data"
    assert config.monitored_directories[0].label == "data"
    assert config.baseline_directory == tmp_path / "baselines"


@pytest.mark.parametrize("text", ["", "{", "[]", "null", '{"a": 1}', "[" * 200_000])
def test_rejects_malformed_files(tmp_path, text):
    path = tmp_path / "config.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path, tmp_path)


def test_rejects_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "absent.json", tmp_path)


def test_accepts_byte_order_mark(config, tmp_path):
    path = tmp_path / "config.json"
    path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
    assert load_config(path, tmp_path) == config


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("monitored_directories", []),
        ("monitored_directories", "data"),
        ("monitored_directories", [""]),
        ("monitored_directories", [1]),
        ("monitored_directories", ["bad\0name"]),
        ("exclude_directories", ["a/b"]),
        ("exclude_patterns", ["a\\*.txt"]),
        ("log_directory", None),
        ("unknown_setting", 1),
        ("monitoring", []),
        ("monitoring", {"unknown": 1}),
        ("monitoring", {"debounce_seconds": 0}),
        ("monitoring", {"debounce_seconds": True}),
        ("monitoring", {"debounce_seconds": "1"}),
        ("monitoring", {"debounce_seconds": float("nan")}),
        ("monitoring", {"reconcile_interval_seconds": float("inf")}),
        ("monitoring", {"max_pending_paths": 1000.5}),
        ("detection", []),
        ("detection", {"unknown": 1}),
        ("detection", {"alert_severity": "high"}),
        ("detection", {"alert_severity": None}),
        ("detection", {"mass_change_files": 1}),
        ("detection", {"window_seconds": float("nan")}),
        ("detection", {"executable_extensions": ["exe"]}),
        ("detection", {"executable_extensions": [".tar.gz"]}),
        ("detection", {"rules": {}}),
        ("detection", {"rules": [1]}),
        ("detection", {"rules": [{"name": "x", "paths": ["a"]}]}),
        ("detection", {"rules": [{"name": "x", "paths": [], "severity": "LOW"}]}),
        (
            "detection",
            {"rules": [{"name": "x", "paths": ["a"], "severity": "LOW", "event_types": ["X"]}]},
        ),
    ],
)
def test_rejects_invalid_settings(settings, write_config, key, value):
    settings[key] = value
    with pytest.raises(ConfigError):
        write_config()


def test_rejects_missing_setting(settings, write_config):
    del settings["exclude_patterns"]
    with pytest.raises(ConfigError, match="exclude_patterns"):
        write_config()


@pytest.mark.parametrize("output", ["data", "data/reports", "other/../data/reports"])
def test_rejects_output_inside_monitored_directory(settings, write_config, output):
    settings["report_directory"] = output
    with pytest.raises(ConfigError, match="report_directory"):
        write_config()


@pytest.mark.parametrize("second", ["data", "./data", "data/sub", "."])
def test_rejects_overlapping_monitored_directories(settings, write_config, second, tmp_path):
    settings["monitored_directories"] = ["data", second]
    for key in ("baseline_directory", "report_directory", "log_directory"):
        settings[key] = str(tmp_path.parent / "elsewhere")
    with pytest.raises(ConfigError, match="overlap"):
        write_config()


def test_monitoring_settings_are_optional(settings, write_config):
    assert "monitoring" not in settings  # as in a configuration written for FIMS 1.x
    assert write_config().monitoring == MonitoringSettings()
    settings["monitoring"] = {"debounce_seconds": 2}
    assert write_config().monitoring == MonitoringSettings(debounce_seconds=2)


def test_detection_settings(settings, write_config):
    assert write_config().detection == DetectionSettings()
    settings["detection"] = {
        "alert_severity": "MEDIUM",
        "executable_extensions": [".EXE"],
        "rules": [
            {"name": "x", "paths": ["a/*"], "severity": "LOW", "event_types": ["FILE_MOVED"]}
        ],
    }
    detection = write_config().detection
    assert detection.alert_severity is Severity.MEDIUM
    assert detection.executable_extensions == (".exe",)
    assert detection.rules == (CustomRule("x", ("a/*",), Severity.LOW, ("FILE_MOVED",)),)
