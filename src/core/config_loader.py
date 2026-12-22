"""Load and validate config/config.json, which is treated as untrusted input."""

import json
import os
from collections.abc import Set
from pathlib import Path, PurePath
from typing import Any

from src.core.events import EventType
from src.core.models import (
    Config,
    CustomRule,
    DashboardSettings,
    DetectionSettings,
    LoggingSettings,
    MonitoredDirectory,
    MonitoringSettings,
)
from src.core.severity import Severity

_LIST_KEYS = ("monitored_directories", "exclude_directories", "exclude_patterns")
_OUTPUT_KEYS = ("baseline_directory", "report_directory", "log_directory")
# Optional, so that configuration files written for FIMS 1.x remain valid.
_OPTIONAL_KEYS = ("monitoring", "detection", "logging", "database_directory", "dashboard")

# Accepted types and range of each monitoring setting.
_MONITORING_LIMITS = {
    "debounce_seconds": ((int, float), 0.1, 60),
    "reconcile_interval_seconds": ((int, float), 5, 86_400),
    "max_pending_paths": ((int,), 100, 1_000_000),
}
_LOGGING_LIMITS = {
    "max_megabytes": ((int, float), 0.01, 10_000),
    "backups": ((int,), 1, 1000),
}
_DASHBOARD_LIMITS = {"session_minutes": ((int, float), 1, 1440)}
_DETECTION_LIMITS = {
    "window_seconds": ((int, float), 1, 86_400),
    "mass_change_files": ((int,), 2, 10_000),
    "mass_rename_files": ((int,), 2, 10_000),
}


class ConfigError(Exception):
    """The configuration is missing, malformed or unsafe."""


def load_config(config_path: Path, project_root: Path) -> Config:
    """Load a configuration, resolving relative directories against project_root."""
    return parse_config(read_json_object(config_path), project_root)


def parse_config(data: dict[str, Any], project_root: Path) -> Config:
    """Validate the content of a configuration file."""
    # Unknown keys are rejected because a misspelled exclusion, for example,
    # would otherwise be ignored without any warning.
    expected = {*_LIST_KEYS, *_OUTPUT_KEYS}
    if missing := expected - data.keys():
        raise ConfigError(f"missing settings: {', '.join(sorted(missing))}")
    if unknown := data.keys() - expected - {*_OPTIONAL_KEYS}:
        raise ConfigError(f"unknown settings: {', '.join(sorted(unknown))}")

    names = {key: _string_list(data[key], key) for key in _LIST_KEYS}
    outputs = {key: _absolute(_string(data[key], key), project_root) for key in _OUTPUT_KEYS}
    if "database_directory" in data:
        name = _string(data["database_directory"], "database_directory")
        outputs["database_directory"] = _absolute(name, project_root)
    else:
        outputs["database_directory"] = outputs["log_directory"]

    if not names["monitored_directories"]:
        raise ConfigError("monitored_directories must not be empty")
    for key in ("exclude_directories", "exclude_patterns"):
        for name in names[key]:
            if "/" in name or "\\" in name:
                raise ConfigError(f"{key} takes names, not paths: {name!r}")

    monitored = tuple(
        MonitoredDirectory(
            label=PurePath(name).as_posix().rstrip("/"),
            path=_absolute(name, project_root),
        )
        for name in names["monitored_directories"]
    )
    _check_separation(monitored, outputs)

    return Config(
        monitored_directories=monitored,
        exclude_directories=names["exclude_directories"],
        exclude_patterns=names["exclude_patterns"],
        **outputs,
        monitoring=_monitoring_settings(data.get("monitoring", {})),
        detection=_detection_settings(data.get("detection", {})),
        logging=_logging_settings(data.get("logging", {})),
        dashboard=_dashboard_settings(data.get("dashboard", {}), project_root),
    )


def read_json_object(path: Path) -> dict[str, Any]:
    try:
        # utf-8-sig also accepts the byte order mark some Windows editors add.
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise ConfigError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a JSON object")
    return data


def _string(value: Any, key: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ConfigError(f"{key} must contain non-empty text, got {value!r}")
    return value


def _string_list(value: Any, key: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ConfigError(f"{key} must be a list")
    return tuple(_string(item, key) for item in value)


def _monitoring_settings(value: Any) -> MonitoringSettings:
    _check_object(value, "monitoring", _MONITORING_LIMITS.keys())
    _check_numbers(value, "monitoring", _MONITORING_LIMITS)
    return MonitoringSettings(**value)


def _logging_settings(value: Any) -> LoggingSettings:
    _check_object(value, "logging", _LOGGING_LIMITS.keys())
    _check_numbers(value, "logging", _LOGGING_LIMITS)
    return LoggingSettings(**value)


def _dashboard_settings(value: Any, project_root: Path) -> DashboardSettings:
    _check_object(value, "dashboard", {"allowed_roots", "session_minutes"})
    settings = dict(value)
    roots = _string_list(settings.pop("allowed_roots", []), "dashboard.allowed_roots")
    _check_numbers(settings, "dashboard", _DASHBOARD_LIMITS)
    return DashboardSettings(tuple(_absolute(r, project_root) for r in roots), **settings)


def _detection_settings(value: Any) -> DetectionSettings:
    others = {"alert_severity", "executable_extensions", "rules"}
    _check_object(value, "detection", _DETECTION_LIMITS.keys() | others)
    settings = {name: number for name, number in value.items() if name in _DETECTION_LIMITS}
    _check_numbers(settings, "detection", _DETECTION_LIMITS)
    if "alert_severity" in value:
        settings["alert_severity"] = _severity(value["alert_severity"], "detection.alert_severity")
    if "executable_extensions" in value:
        name = "detection.executable_extensions"
        extensions = _string_list(value["executable_extensions"], name)
        if not all(e.startswith(".") and "." not in e[1:] and len(e) > 1 for e in extensions):
            raise ConfigError(f'{name} takes extensions such as ".exe"')
        settings["executable_extensions"] = tuple(e.lower() for e in extensions)
    if "rules" in value:
        if not isinstance(value["rules"], list):
            raise ConfigError("detection.rules must be a list")
        settings["rules"] = tuple(_custom_rule(rule) for rule in value["rules"])
    return DetectionSettings(**settings)


def _custom_rule(value: Any) -> CustomRule:
    name = "each rule in detection.rules"
    _check_object(value, name, {"name", "paths", "severity", "event_types"})
    if missing := {"name", "paths", "severity"} - value.keys():
        raise ConfigError(f"{name} needs: {', '.join(sorted(missing))}")
    rule_name = _string(value["name"], "the name of a rule")
    paths = _string_list(value["paths"], f"the paths of rule {rule_name!r}")
    if not paths:
        raise ConfigError(f"rule {rule_name!r} has no paths")
    types = _string_list(value.get("event_types", []), f"the event_types of rule {rule_name!r}")
    if unknown := set(types) - set(EventType):
        raise ConfigError(
            f"unknown event_types in rule {rule_name!r}: {', '.join(sorted(unknown))}"
        )
    severity = _severity(value["severity"], f"the severity of rule {rule_name!r}")
    return CustomRule(rule_name, paths, severity, types)


def _severity(value: Any, name: str) -> Severity:
    if not isinstance(value, str) or value not in set(Severity):
        raise ConfigError(f"{name} must be one of {', '.join(Severity)}, got {value!r}")
    return Severity(value)


def _check_object(value: Any, name: str, allowed: Set[str]) -> None:
    if not isinstance(value, dict):
        raise ConfigError(f"{name} must be an object")
    if unknown := value.keys() - allowed:
        raise ConfigError(f"unknown settings in {name}: {', '.join(sorted(unknown))}")


def _check_numbers(value: dict[str, Any], section: str, limits: dict[str, Any]) -> None:
    for name, number in value.items():
        types, lowest, highest = limits[name]
        # type() rather than isinstance(): True and False are instances of int.
        # The range check also rejects NaN and Infinity, which Python's JSON accepts.
        if type(number) not in types or not lowest <= number <= highest:
            kind = "a number" if float in types else "a whole number"
            raise ConfigError(
                f"{section}.{name} must be {kind} from {lowest} to {highest}, got {number!r}"
            )


def _absolute(name: str, project_root: Path) -> Path:
    # abspath, unlike Path.resolve(), keeps links, so that the scanner can still
    # see that a monitored directory has been replaced by a link.
    return Path(os.path.abspath(project_root / name))


def _check_separation(
    monitored: tuple[MonitoredDirectory, ...], outputs: dict[str, Path]
) -> None:
    """Reject overlapping directories, comparing real locations behind any link."""
    try:
        real_monitored = [(d.label, d.path.resolve()) for d in monitored]
        real_outputs = [(key, path.resolve()) for key, path in outputs.items()]
    except (OSError, RuntimeError) as exc:
        raise ConfigError(f"cannot resolve a configured directory: {exc}") from exc

    for key, output in real_outputs:
        for label, directory in real_monitored:
            if output.is_relative_to(directory):
                raise ConfigError(f"{key} must not be inside monitored directory {label!r}")

    for index, (label, directory) in enumerate(real_monitored):
        for other_label, other in real_monitored[index + 1 :]:
            if directory.is_relative_to(other) or other.is_relative_to(directory):
                raise ConfigError(f"monitored directories overlap: {label!r} and {other_label!r}")
