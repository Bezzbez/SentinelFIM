"""Change the configuration file from the dashboard.

Only the settings listed here can be changed. The directories that FIMS writes to, the
detection rules of the user and the limits of the dashboard itself stay in the file.
"""

import copy
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.core.config_loader import parse_config, read_json_object
from src.core.files import write_atomic
from src.core.models import Config
from src.core.severity import Severity
from src.security.trusted_baseline import fingerprint


@dataclass(frozen=True)
class NumberSetting:
    """A number in one section of the configuration."""

    section: str
    name: str
    label: str
    help: str

    @property
    def field(self) -> str:
        return f"{self.section}.{self.name}"


LIST_SETTINGS = ("monitored_directories", "exclude_directories", "exclude_patterns")
NUMBER_SETTINGS = (
    NumberSetting(
        "monitoring",
        "reconcile_interval_seconds",
        "Seconds between complete scans",
        "Complete scans find what notifications missed.",
    ),
    NumberSetting(
        "monitoring",
        "debounce_seconds",
        "Seconds a file must be quiet",
        "How long FIMS waits before it inspects a changed file.",
    ),
    NumberSetting(
        "detection",
        "mass_change_files",
        "Files in a mass change",
        "Modified, moved or deleted within the time window.",
    ),
    NumberSetting(
        "detection",
        "mass_rename_files",
        "Files in a mass rename",
        "Given the same new extension within the time window.",
    ),
    NumberSetting(
        "detection",
        "window_seconds",
        "Time window in seconds",
        "For recognizing sequences of events.",
    ),
    NumberSetting(
        "logging",
        "max_megabytes",
        "Largest log file in MB",
        "After that, FIMS starts a new file.",
    ),
    NumberSetting(
        "logging",
        "backups",
        "Older log files to keep",
        "The oldest one is deleted.",
    ),
)


class SettingsError(Exception):
    """The new settings cannot be accepted."""


def version_of(config_path: Path) -> str:
    """Identify the content of the file, to notice changes made elsewhere."""
    return fingerprint(config_path) or ""


def current_values(config_path: Path, config: Config) -> dict[str, Any]:
    """Return what the form shows, by field name."""
    raw = read_json_object(config_path)
    values: dict[str, Any] = {name: "\n".join(raw[name]) for name in LIST_SETTINGS}
    values["alert_severity"] = config.detection.alert_severity.value
    for setting in NUMBER_SETTINGS:
        values[setting.field] = getattr(getattr(config, setting.section), setting.name)
    return values


def apply_form(config_path: Path, project_root: Path, form: Mapping[str, str]) -> dict[str, Any]:
    """Return the new content of the file, without saving it.

    Raise SettingsError or ConfigError if it is not acceptable.
    """
    if form.get("version") != version_of(config_path):
        raise SettingsError(
            "the configuration was changed by someone else; open this page again"
        )
    old = read_json_object(config_path)
    new = copy.deepcopy(old)
    for name in LIST_SETTINGS:
        lines = (line.strip() for line in form.get(name, "").splitlines())
        new[name] = list(dict.fromkeys(line for line in lines if line))

    config = parse_config(old, project_root)
    severity = form.get("alert_severity", "")
    if severity not in set(Severity):
        raise SettingsError("unknown alert severity")
    # Defaults are not written, so that the file only holds what was chosen.
    if severity != config.detection.alert_severity:
        new.setdefault("detection", {})["alert_severity"] = severity
    for setting in NUMBER_SETTINGS:
        number = _number(form.get(setting.field, ""), setting.label)
        if number != getattr(getattr(config, setting.section), setting.name):
            new.setdefault(setting.section, {})[setting.name] = number

    for name in new["monitored_directories"]:
        if name not in old["monitored_directories"]:
            _check_allowed(name, project_root, config.dashboard.allowed_roots)
    parse_config(new, project_root)
    return new


def save(config_path: Path, data: dict[str, Any]) -> None:
    write_atomic(config_path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def describe_changes(old: Config, new: Config) -> list[str]:
    """Describe each difference, for the event that records it."""
    changes = []
    for name in LIST_SETTINGS:
        before = {getattr(item, "label", item) for item in getattr(old, name)}
        after = {getattr(item, "label", item) for item in getattr(new, name)}
        changes += [f"{name}: added {item}" for item in sorted(after - before)]
        changes += [f"{name}: removed {item}" for item in sorted(before - after)]
    pairs = [(s.section, s.name) for s in NUMBER_SETTINGS] + [("detection", "alert_severity")]
    for section, name in pairs:
        before, after = (getattr(getattr(config, section), name) for config in (old, new))
        if before != after:
            changes.append(f"{section}.{name}: from {before} to {after}")
    return changes


def _number(text: str, label: str) -> int | float:
    text = text.strip()
    try:
        return int(text) if text.isascii() and text.isdigit() else float(text)
    except ValueError:
        raise SettingsError(f"{label}: enter a number") from None


def _check_allowed(name: str, project_root: Path, allowed: tuple[Path, ...]) -> None:
    # The written path is checked first: only looking at a network path would already
    # make Windows send the credentials of the user to that computer.
    path = None if "\0" in name else Path(os.path.abspath(project_root / name))
    if path is None or not any(path.is_relative_to(root) for root in allowed):
        raise SettingsError(
            f"{name} is not inside a directory that dashboard.allowed_roots in the "
            "configuration file permits"
        )
    # Then the real location, because a link inside may lead outside.
    try:
        real = path.resolve()
        permitted = any(real.is_relative_to(root.resolve()) for root in allowed)
    except (OSError, RuntimeError) as exc:
        raise SettingsError(f"cannot resolve {name}: {exc}") from exc
    if not permitted:
        raise SettingsError(f"{name} leads outside the directories that are permitted")
    if not path.is_dir():
        raise SettingsError(f"{name} is not an existing directory")
