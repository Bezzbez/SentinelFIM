"""The security summary: what happened in a period, and what to do about it.

The summary is built once as plain data, from which both the JSON and the TXT form are
rendered, so they always agree. With the same files, database and period, it is the same,
apart from the time it was generated.

It contains paths, hashes and descriptions, never the content of a file or a key.
"""

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from src.core.baseline import BASELINE_FILENAME
from src.core.events import EventType
from src.core.models import Category, Config, utc_now
from src.core.severity import Severity
from src.reporting.reporter import RECOMMENDED_ACTIONS, printable
from src.reporting.verification import (
    describe_baseline,
    describe_monitor,
    is_current,
    load_latest_checked,
)
from src.security.key_manager import TrustStore
from src.storage.database import DATABASE_FILENAME, DatabaseError, EventFilter, EventStore

FORMAT_VERSION = 1
MAX_LISTED = 100  # alerts, findings and errors listed one by one; all are counted

_ERROR_TYPES = (
    EventType.BASELINE_TAMPERED,
    EventType.BASELINE_VERIFICATION_FAILED,
    EventType.MONITORING_INTERRUPTED,
    EventType.SCAN_ERROR,
)
_FILE_TYPES = {
    "created": EventType.FILE_CREATED,
    "modified": EventType.FILE_MODIFIED,
    "deleted": EventType.FILE_DELETED,
}
LIMITATIONS = (
    "An event describes what a change could mean; it does not prove an attack.",
    "The event database and the log file are not authenticated: someone who can write "
    "to them can remove events.",
    "FIMS cannot tell who made a change.",
    "Only the monitored directories are covered, without the excluded names.",
)


@dataclass(frozen=True)
class Period:
    """From start to end, both included."""

    start: datetime
    end: datetime

    @classmethod
    def last_days(cls, days: int, now: datetime | None = None) -> "Period":
        end = (now or datetime.now(UTC)).replace(microsecond=0)
        return cls(end - timedelta(days=days), end)


def build_summary(
    config: Config,
    store: TrustStore,
    period: Period,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Collect everything the summary shows, as data that JSON can represent."""
    if period.start > period.end:
        raise ValueError("the period ends before it starts")
    baseline_state = describe_baseline(config.baseline_directory / BASELINE_FILENAME, store)
    baseline = baseline_state.baseline
    latest, latest_problem = load_latest_checked(config, store)
    monitor = describe_monitor(config)
    status = monitor.status

    summary: dict[str, Any] = {
        "report": "FIMS security summary",
        "format_version": FORMAT_VERSION,
        "generated_at": generated_at or utc_now(),
        "period": {"start": _time(period.start), "end": _time(period.end)},
        "scope": {
            "monitored_directories": [d.label for d in config.monitored_directories],
            "exclude_directories": list(config.exclude_directories),
            "exclude_patterns": list(config.exclude_patterns),
            "alert_severity": config.detection.alert_severity.value,
        },
        "baseline": {
            "state": baseline_state.label,
            "level": baseline_state.level,
            "problem": baseline_state.detail,
            "version": baseline.version if baseline else None,
            "created_at": baseline.created_at if baseline else None,
            "reason": baseline.reason if baseline else None,
            "files": len(baseline.files) if baseline else None,
        },
        "monitoring": {
            "state": monitor.label,
            "level": monitor.level,
            "problem": monitor.problem,
            "started_at": status.get("started_at"),
            "last_update": status.get("updated_at"),
            "last_complete_scan": status.get("last_reconciliation"),
            "directory_problems": {
                label: problem
                for label, problem in status.get("directories", {}).items()
                if problem
            },
        },
        "verification": _verification(latest, latest_problem, baseline, period),
        "events": _events(config, period),
    }
    summary["recommendations"] = recommend(summary)
    summary["limitations"] = list(LIMITATIONS)
    # Paths of errors may name the key directory, which a report should not reveal.
    return _without(summary, str(store.directory), "<key directory>")


def _verification(latest: Any, problem: str, baseline: Any, period: Period) -> dict[str, Any]:
    if latest is None:
        return {"available": False, "problem": problem}
    counts = latest.summary
    findings = latest.findings
    verified_at = datetime.fromisoformat(latest.verified_at)
    return {
        "available": True,
        "problem": "",
        "verified_at": latest.verified_at,
        "in_period": period.start <= verified_at <= period.end,
        "uses_current_baseline": is_current(baseline, latest),
        "baseline_authenticated": latest.baseline_authenticated,
        # A deleted file is known from the baseline, not from the scan.
        "files_checked": sum(counts.values()) - counts[Category.DELETED],
        "summary": counts,
        "differences": len(findings),
        "findings": [
            {
                "path": finding.path,
                "category": finding.category.value,
                "detail": finding.detail,
                "baseline_sha256": finding.baseline_sha256,
                "current_sha256": finding.current_sha256,
                "recommended_action": RECOMMENDED_ACTIONS[finding.category],
            }
            for finding in findings[:MAX_LISTED]
        ],
        "excluded": len(latest.excluded),
        "skipped_links": len(latest.skipped_links),
    }


def _events(config: Config, period: Period) -> dict[str, Any]:
    path = config.database_directory / DATABASE_FILENAME
    if not path.is_file():
        return {"available": False, "problem": "no events were recorded yet"}
    criteria = EventFilter(since=period.start, until=period.end)
    alerts = EventFilter(since=period.start, until=period.end, alerts_only=True)
    try:
        with EventStore(path) as store:
            counts = store.summarize(criteria)
            alert_count = store.count(alerts)
            listed_alerts = store.find(alerts, limit=MAX_LISTED, sort="severity")
            rules = store.count_rules(criteria)
            paths = store.count_paths(criteria, limit=10)
            errors = {
                kind: (
                    store.count(EventFilter(event_type=kind, since=period.start, until=period.end)),
                    store.find(
                        EventFilter(event_type=kind, since=period.start, until=period.end),
                        limit=MAX_LISTED,
                    ),
                )
                for kind in _ERROR_TYPES
            }
    except DatabaseError as exc:
        return {"available": False, "problem": str(exc)}
    return {
        "available": True,
        "problem": "",
        "total": counts.by_severity.total(),
        "alerts": alert_count,
        "by_severity": {level.value: counts.by_severity[level] for level in reversed(Severity)},
        "by_type": {kind.value: counts.by_type[kind] for kind in EventType if counts.by_type[kind]},
        "files": {name: counts.files[kind] for name, kind in _FILE_TYPES.items()},
        "by_day": [
            {
                "day": day,
                **{level.value: counts.by_time[day, level] for level in reversed(Severity)},
            }
            for day in sorted({day for day, _ in counts.by_time})
        ],
        "rules": dict(sorted(rules.items(), key=lambda item: (-item[1], item[0]))),
        "most_frequent_paths": [{"path": path, "events": count} for path, count in paths],
        "alert_list": [_event(event) for event in listed_alerts],
        "monitoring_errors": {
            kind.value: {"count": count, "events": [_event(event) for event in found]}
            for kind, (count, found) in errors.items()
        },
    }


def _event(event: Any) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "timestamp": event.timestamp,
        "severity": event.severity.value,
        "event_type": event.event_type.value,
        "path": event.path,
        "detail": event.detail,
        "rules": list(event.rules),
    }


# Recommendations


def recommend(summary: dict[str, Any]) -> list[dict[str, str]]:
    """Derive what to do from the summary, the most urgent first.

    Each recommendation names the facts it is based on, so that it can be checked.
    """
    found: list[tuple[Severity, str, str]] = []

    def add(priority: Severity, finding: str, action: str) -> None:
        found.append((priority, finding, action))

    baseline, monitoring = summary["baseline"], summary["monitoring"]
    verification, events = summary["verification"], summary["events"]
    rules: dict[str, int] = events.get("rules", {})
    errors = {kind: value["count"] for kind, value in events.get("monitoring_errors", {}).items()}

    if baseline["level"] == "critical":
        add(
            Severity.CRITICAL,
            f"The baseline is {baseline['state'].lower()}.",
            "Treat every result as unreliable until this is resolved. Compare the key "
            "directory with its backup, find out who changed the baseline, and approve a new "
            "one only after checking the files.",
        )
    if errors.get(EventType.BASELINE_TAMPERED.value):
        add(
            Severity.CRITICAL,
            f"The baseline was found tampered {errors[EventType.BASELINE_TAMPERED.value]} "
            "time(s) in this period.",
            "Investigate who could write to the baseline directory, and check the files "
            "changed around those times.",
        )
    if rules.get("mass-rename"):
        add(
            Severity.CRITICAL,
            f"Many files received the same new extension ({rules['mass-rename']} time(s)).",
            "This is typical of ransomware. Isolate the computer from the network, check the "
            "files named in the alerts, and restore them from a backup if they are encrypted.",
        )
    if rules.get("change-after-protection-failure"):
        add(
            Severity.HIGH,
            "Files changed while the baseline or the monitoring was not reliable.",
            "Check those changes with particular care: protection is sometimes disabled first.",
        )
    # Without a baseline, nothing has been recorded yet; otherwise the database was lost.
    if events.get("available") is False and baseline["state"] != "Missing":
        add(
            Severity.HIGH,
            f"The events are missing from this summary: {events['problem']}.",
            "Repair or replace the event database (database info), then create the summary "
            "again. The log file still contains the events.",
        )
    if baseline["state"] == "Missing":
        add(
            Severity.HIGH,
            "No baseline was approved yet, so nothing can be verified.",
            "Check the files, then approve them: python -m src.main baseline",
        )
    elif baseline["level"] == "warning":
        add(
            Severity.HIGH,
            "The baseline is not signed.",
            "Approve a signed one: python -m src.main baseline --overwrite",
        )
    if monitoring["state"] == "Stopped unexpectedly" or rules.get("monitoring-blind"):
        add(
            Severity.HIGH,
            "The monitoring stopped or lost a directory "
            f"({rules.get('monitoring-blind', 0)} time(s) recorded).",
            "Find out why, and verify: changes made meanwhile were only found later.",
        )
    if monitoring["directory_problems"]:
        add(
            Severity.HIGH,
            f"{len(monitoring['directory_problems'])} monitored directory(ies) have problems.",
            "Check that they exist and are readable.",
        )
    for rule, priority, finding, action in (
        (
            "executable-changed",
            Severity.HIGH,
            "Programs or scripts were created or changed ({} event(s)).",
            "Check each one against the software you expect, and scan it for malware.",
        ),
        (
            "time-not-updated",
            Severity.HIGH,
            "Files got new content but kept their old modification time ({} event(s)).",
            "Normal programs update the time; find out what wrote these files.",
        ),
        (
            "mass-change",
            Severity.HIGH,
            "Many files were changed at once ({} sequence(s)).",
            "Confirm that an update or a planned task caused it.",
        ),
        (
            "repeated-login-failures",
            Severity.HIGH,
            "The dashboard was locked after wrong passwords ({} time(s)).",
            "Find out which program on this computer entered them, and change the password.",
        ),
        (
            "configuration-changed",
            Severity.MEDIUM,
            "The settings were changed in the dashboard ({} time(s)).",
            "Confirm that each change in the events was intended.",
        ),
        (
            "change-reverted",
            Severity.MEDIUM,
            "Files were changed and then changed back ({} sequence(s)).",
            "Find out why; a change that is undone quickly may have been meant to go unseen.",
        ),
        (
            "path-unreadable",
            Severity.MEDIUM,
            "Paths could not be read ({} event(s)).",
            "Check permissions; FIMS cannot tell whether those files changed.",
        ),
        (
            "monitoring-overloaded",
            Severity.LOW,
            "Notifications were lost {} time(s) because there were too many.",
            "A complete scan followed each time. Increase monitoring.max_pending_paths if "
            "this happens often.",
        ),
    ):
        if rules.get(rule):
            add(priority, finding.format(rules[rule]), action)

    if not verification["available"]:
        reason = f" ({verification['problem']})" if verification["problem"] else ""
        add(
            Severity.MEDIUM,
            f"There is no usable verification{reason}.",
            "Run python -m src.main verify",
        )
    else:
        if not verification["uses_current_baseline"]:
            add(
                Severity.MEDIUM,
                "The latest verification used an earlier baseline.",
                "Run python -m src.main verify",
            )
        elif not verification["in_period"]:
            add(
                Severity.LOW,
                "No verification took place in this period.",
                "Verify regularly, or keep the monitor running.",
            )
        if verification["uses_current_baseline"] and verification["differences"]:
            add(
                Severity.MEDIUM,
                f"The latest verification found {verification['differences']} "
                "difference(s) from the baseline.",
                "Review each one. Approve them with baseline --overwrite only if all are "
                "legitimate; otherwise restore the files.",
            )
    if monitoring["state"] == "Not running":
        add(
            Severity.LOW,
            "The monitor is not running.",
            "Changes are only found when you verify. Start python -m src.main monitor",
        )
    if not found:
        add(Severity.INFO, "Nothing needs attention.", "No action needed.")
    # sorted() keeps the order above for the same priority, so the result is reproducible.
    found.sort(key=lambda item: -item[0].rank)
    return [
        {"priority": priority.value, "finding": finding, "action": action}
        for priority, finding, action in found
    ]


# Rendering


def render_summary_json(summary: dict[str, Any]) -> str:
    return json.dumps(summary, indent=2, ensure_ascii=False) + "\n"


def render_summary_txt(summary: dict[str, Any]) -> str:
    """Render the summary for people. Every text from outside goes through printable()."""
    period = summary["period"]
    baseline, monitoring = summary["baseline"], summary["monitoring"]
    verification, events = summary["verification"], summary["events"]
    lines = [
        "FIMS Security Summary",
        "=====================",
        f"Period:           {period['start']} to {period['end']}",
        f"Generated at:     {summary['generated_at']}",
        "Directories:      "
        + printable(", ".join(summary["scope"]["monitored_directories"])),
        "",
        *_heading("Recommendations"),
    ]
    for item in summary["recommendations"]:
        lines.append(f"[{item['priority']}] {printable(item['finding'])}")
        lines.append(f"  Action: {printable(item['action'])}")

    lines += ["", *_heading("Baseline")]
    lines.append(f"State:            {baseline['state']}")
    if baseline["problem"]:
        lines.append(f"Problem:          {printable(baseline['problem'])}")
    if baseline["version"] is not None:
        lines.append(f"Version:          {baseline['version']}")
        lines.append(f"Approved at:      {baseline['created_at']}")
        lines.append(f"Files:            {baseline['files']}")
        if baseline["reason"]:
            lines.append(f"Reason:           {printable(baseline['reason'])}")

    lines += ["", *_heading("Monitoring")]
    lines.append(f"State:            {monitoring['state']}")
    if monitoring["problem"]:
        lines.append(f"Problem:          {printable(monitoring['problem'])}")
    for label, value in (
        ("Started:", monitoring["started_at"]),
        ("Last update:", monitoring["last_update"]),
        ("Last full scan:", monitoring["last_complete_scan"]),
    ):
        if value:
            lines.append(f"{label:<17} {value}")
    for label, problem in monitoring["directory_problems"].items():
        lines.append(f"Directory:        {printable(label)}: {printable(str(problem))}")

    lines += ["", *_heading("Latest verification")]
    if not verification["available"]:
        lines.append(printable(verification["problem"]) or "None yet.")
    else:
        lines.append(f"Verified at:      {verification['verified_at']}")
        lines.append(f"Files checked:    {verification['files_checked']}")
        if not verification["uses_current_baseline"]:
            lines.append("Note:             it used an earlier baseline")
        for category, count in verification["summary"].items():
            lines.append(f"  {category:<16} {count}")
        for finding in verification["findings"]:
            lines.append(f"[{finding['category']}] {printable(finding['path'])}")
            if finding["detail"]:
                lines.append(f"  Detail: {printable(finding['detail'])}")
            lines.append(f"  Action: {finding['recommended_action']}")
        lines += _more(verification["differences"], len(verification["findings"]), "difference")
        if verification["excluded"]:
            lines.append(f"Excluded items not checked: {verification['excluded']}")

    lines += ["", *_heading("Security events")]
    if not events["available"]:
        lines.append(f"Not available: {printable(events['problem'])}")
    else:
        lines.append(f"Events:           {events['total']}, of which {events['alerts']} alert(s)")
        lines.append(
            "By severity:      "
            + ", ".join(f"{count} {level}" for level, count in events["by_severity"].items())
        )
        files = events["files"]
        lines.append(
            f"Different files:  {files['created']} created, {files['modified']} modified, "
            f"{files['deleted']} deleted"
        )
        if events["by_type"]:
            lines += ["", "By type:"]
            lines += [f"  {kind:<30} {count}" for kind, count in events["by_type"].items()]
        if events["rules"]:
            lines += ["", "Detection rules that matched:"]
            lines += [f"  {printable(rule):<30} {count}" for rule, count in events["rules"].items()]
        if events["most_frequent_paths"]:
            lines += ["", "Paths with the most events:"]
            lines += [
                f"  {item['events']:>6}  {printable(item['path'])}"
                for item in events["most_frequent_paths"]
            ]
        if events["by_day"]:
            levels = " ".join(f"{level:>8}" for level in events["by_severity"])
            lines += ["", f"Per day (UTC)     {levels}"]
            for row in events["by_day"]:
                counts = " ".join(f"{row[level]:>8}" for level in events["by_severity"])
                lines.append(f"  {row['day']}      {counts}")
        lines += ["", *_heading("Alerts")]
        if not events["alert_list"]:
            lines.append("None in this period.")
        for event in events["alert_list"]:
            lines.append(_describe(event))
        lines += _more(events["alerts"], len(events["alert_list"]), "alert")
        lines += ["", *_heading("Monitoring errors")]
        errors = events["monitoring_errors"]
        if not any(value["count"] for value in errors.values()):
            lines.append("None in this period.")
        for kind, value in errors.items():
            if value["count"]:
                lines.append(f"{kind}: {value['count']}")
                lines += [f"  {_describe(event)}" for event in value["events"]]
                lines += _more(value["count"], len(value["events"]), "event")

    lines += ["", *_heading("Limitations")]
    lines += [f"- {limitation}" for limitation in summary["limitations"]]
    return "\n".join(lines) + "\n"


def save_summary(summary: dict[str, Any], directory: Path, report_format: str) -> Path:
    """Write the summary to a new file, as save_report does, and return its path."""
    renderers = {"json": render_summary_json, "txt": render_summary_txt}
    if report_format not in renderers:
        raise ValueError(f"unknown report format: {report_format!r}")
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"summary-{datetime.now(UTC):%Y%m%dT%H%M%S%fZ}.{report_format}"
    with open(path, "x", encoding="utf-8", newline="\n") as stream:
        stream.write(renderers[report_format](summary))
    return path


def _heading(title: str) -> list[str]:
    return [title, "-" * len(title)]


def _more(total: int, listed: int, noun: str) -> list[str]:
    if total <= listed:
        return []
    return [f"... and {total - listed} more {noun}(s); the event history lists all of them."]


def _describe(event: dict[str, Any]) -> str:
    subject = event["path"] if event["path"] is not None else event["detail"]
    rules = f" ({', '.join(event['rules'])})" if event["rules"] else ""
    return printable(
        f"{event['timestamp']} [{event['severity']}] {event['event_type']} {subject}{rules}"
    )


def _time(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def _without(value: Any, secret: str, replacement: str) -> Any:
    """Replace a text everywhere in nested data."""
    if isinstance(value, str):
        return value.replace(secret, replacement) if secret else value
    if isinstance(value, dict):
        return {key: _without(item, secret, replacement) for key, item in value.items()}
    if isinstance(value, list):
        return [_without(item, secret, replacement) for item in value]
    return value
