"""The pages. Each request opens its own database connection."""

import logging
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from src.core.config_loader import ConfigError, parse_config
from src.core.events import EventSource, EventType, SecurityEvent, Verification
from src.core.models import Category, VerificationResult
from src.core.parsing import parse_last_moment, parse_moment, parse_positive
from src.core.severity import Severity
from src.dashboard import settings
from src.dashboard.auth import Attempt
from src.dashboard.state import (
    NOT_VERIFIED,
    BaselineState,
    Dashboard,
    MonitorState,
    current_dashboard,
    file_rows,
    is_current,
)
from src.reporting.reporter import save_report
from src.reporting.summary import Period, build_summary, save_summary
from src.reporting.verification import record_event
from src.security.key_manager import TrustError, TrustStore
from src.storage.database import SORT_COLUMNS, DatabaseError, EventFilter, Summary
from src.storage.logger_config import log_event

pages = Blueprint("pages", __name__)

PAGE_SIZE = 50
PERIODS = {"24h": "24 hours", "7d": "7 days", "30d": "30 days", "90d": "90 days"}
_FILTERS = ("since", "until", "severity", "type", "state", "search", "sort", "order", "page")
_REPORT_NAME = re.compile(r"(report|summary)-([0-9]{8}T[0-9]{12})Z\.(json|txt)")
SUMMARY_DAYS = (7, 30, 90)


@pages.app_context_processor
def _common() -> dict[str, Any]:
    """Provide the state of the monitor, which every page shows after the login."""
    if not g.get("logged_in"):
        return {"monitor": None}
    try:
        return {"monitor": current_dashboard().monitor(current_dashboard().config())}
    except ConfigError:
        return {"monitor": None}  # the page itself reports the problem


# Login


@pages.route("/login", methods=["GET", "POST"])
def login() -> Any:
    if g.logged_in:
        return redirect(url_for("pages.overview"), 303)
    if request.method == "GET":
        return render_template("login.html", problem="")
    if problem := _check_password("login"):
        return render_template("login.html", problem=problem), 403
    session.clear()  # nothing from before the login is kept
    session["id"] = current_dashboard().sessions.start()
    log_event(current_dashboard().logger, logging.INFO, event="dashboard_login")
    return redirect(url_for("pages.overview"), 303)


@pages.post("/logout")
def logout() -> Any:
    current_dashboard().sessions.end(session.get("id"))
    session.clear()
    return redirect(url_for("pages.login"), 303)


def _check_password(purpose: str) -> str:
    """Check the password in the form. Return what is wrong, or an empty string."""
    dashboard = current_dashboard()
    attempt = dashboard.passwords.check(request.form.get("password", ""))
    if attempt is Attempt.ACCEPTED:
        return ""
    log_event(dashboard.logger, logging.WARNING, event="dashboard_login_failed", purpose=purpose)
    if attempt is Attempt.WRONG:
        return "The password is wrong."
    if attempt is Attempt.WRONG_AND_NOW_BLOCKED:
        _record(EventType.LOGIN_BLOCKED, "several wrong passwords in a row")
    return f"Too many wrong passwords. Try again in {dashboard.passwords.seconds_left} seconds."


def _record(event_type: EventType, detail: str) -> None:
    dashboard = current_dashboard()
    event = SecurityEvent(
        event_type, EventSource.DASHBOARD, Verification.NOT_APPLICABLE, detail=detail
    )
    try:
        record_event(dashboard.config(), dashboard.logger, event)
    except (ConfigError, DatabaseError):
        current_app.logger.exception("an event was not stored")


# Overview


@pages.get("/")
def overview() -> str:
    dashboard = current_dashboard()
    config = dashboard.config()
    period = request.args.get("period", "7d")
    if period not in PERIODS:
        abort(400, "Unknown period.")
    since, moments = split_period(period, datetime.now(UTC))
    criteria = EventFilter(since=since)

    summary = Summary()
    recent: list[SecurityEvent] = []
    latest_alerts: list[SecurityEvent] = []
    paths: list[tuple[str, int]] = []
    if store := dashboard.open_events(config):
        with store:
            summary = store.summarize(criteria, hourly=period == "24h")
            recent = store.find(criteria, limit=8)
            latest_alerts = store.find(replace(criteria, alerts_only=True), limit=5)
            paths = store.count_paths(criteria, limit=6)

    baseline = dashboard.baseline(config)
    latest, latest_problem = dashboard.latest(config)
    timeline = [
        {
            "moment": moment.replace("T", " ") + (":00" if period == "24h" else ""),
            "counts": {level: summary.by_time[moment, level] for level in Severity},
        }
        for moment in moments
    ]
    types = sorted(summary.by_type.items(), key=lambda item: (-item[1], item[0]))
    severities = {level: summary.by_severity[level] for level in Severity}
    latest_is_current = is_current(baseline.baseline, latest)
    return render_template(
        "overview.html",
        posture=posture(
            dashboard.monitor(config),
            baseline,
            latest if latest_is_current else None,
            latest_problem,
            severities,
            PERIODS[period],
        ),
        mix=severity_mix(severities),
        paths=paths,
        top_path_count=max((count for _, count in paths), default=0),
        latest_alerts=latest_alerts,
        period=period,
        periods=PERIODS,
        baseline=baseline,
        latest=latest,
        latest_problem=latest_problem,
        latest_is_current=latest_is_current,
        severities=severities,
        total=summary.by_severity.total(),
        types=types,
        files=summary.files,
        timeline=timeline,
        recent=recent,
        chart_data=_chart_data(timeline, types),
    )


@dataclass(frozen=True)
class Posture:
    """The overall state, in one sentence and the reasons for it."""

    level: str  # good, warning or critical
    title: str
    reasons: tuple[str, ...]


def posture(
    monitor: MonitorState,
    baseline: BaselineState,
    latest: VerificationResult | None,
    latest_problem: str,
    severities: dict[Severity, int],
    period: str,
) -> Posture:
    """Combine what the overview shows into one verdict. It never claims more than FIMS
    knows: "no problems found" is about the checks, not a promise of safety."""
    critical: list[str] = []
    warning: list[str] = []
    if baseline.level == "critical":
        critical.append(f"Baseline: {baseline.label.lower()}")
    elif baseline.level == "warning":
        warning.append(f"Baseline: {baseline.label.lower()}")
    if monitor.level == "critical":
        critical.append(f"Monitor: {monitor.label.lower()}")
    elif monitor.level == "warning":
        warning.append(f"Monitor: {monitor.label.lower()}")
    if latest_problem:
        critical.append("The latest verification is not trusted")
    elif latest is None:
        warning.append("No verification against the current baseline")
    elif count := len(latest.findings):
        warning.append(f"{count:,} difference{'' if count == 1 else 's'} to review")
    if count := severities[Severity.CRITICAL]:
        critical.append(f"{count:,} critical event{'' if count == 1 else 's'} in the last {period}")
    if count := severities[Severity.HIGH]:
        warning.append(f"{count:,} high event{'' if count == 1 else 's'} in the last {period}")
    if critical:
        return Posture("critical", "Attention needed", (*critical, *warning))
    if warning:
        return Posture("warning", "Review recommended", tuple(warning))
    return Posture(
        "good",
        "No problems found",
        (f"Monitor running, baseline authentic, no differences, "
         f"no high or critical events in the last {period}",),
    )


def severity_mix(severities: dict[Severity, int]) -> list[dict[str, Any]]:
    """The share of each severity group, for the bar on the overview. The groups and
    colors are those of the timeline chart, with the lowest two kept apart from MEDIUM."""
    groups = (
        ("critical", "Critical", (Severity.CRITICAL,)),
        ("high", "High", (Severity.HIGH,)),
        ("medium", "Medium", (Severity.MEDIUM,)),
        ("low", "Low and info", (Severity.LOW, Severity.INFO)),
    )
    total = sum(severities.values())
    mix = []
    for key, label, levels in groups:
        count = sum(severities[level] for level in levels)
        mix.append({"key": key, "label": label, "count": count,
                    "percent": round(100 * count / total, 1) if total else 0})
    return mix


def split_period(period: str, now: datetime) -> tuple[datetime, list[str]]:
    """Return the start of a period, and the hours or days that it consists of."""
    if period == "24h":
        start = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
        return start, [f"{start + timedelta(hours=n):%Y-%m-%dT%H}" for n in range(24)]
    days = int(period.removesuffix("d"))
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=days - 1)
    return start, [f"{start + timedelta(days=n):%Y-%m-%d}" for n in range(days)]


def _chart_data(timeline: list[dict[str, Any]], types: list[tuple[str, int]]) -> dict[str, Any]:
    # Five stacked colors could not be told apart, so the three lowest are combined.
    # The table below the chart has all five.
    lower = (Severity.INFO, Severity.LOW, Severity.MEDIUM)
    return {
        "moments": [row["moment"] for row in timeline],
        "critical": [row["counts"][Severity.CRITICAL] for row in timeline],
        "high": [row["counts"][Severity.HIGH] for row in timeline],
        "lower": [sum(row["counts"][level] for level in lower) for row in timeline],
        "types": [name for name, _ in types],
        "typeCounts": [count for _, count in types],
    }


# Events


@pages.get("/alerts")
def alerts() -> str:
    return _list_events("alerts.html", alerts_only=True)


@pages.get("/events")
def events() -> str:
    return _list_events("events.html", alerts_only=False)


def _list_events(template: str, *, alerts_only: bool) -> str:
    dashboard = current_dashboard()
    criteria = EventFilter(
        minimum_severity=_choice("severity", Severity),
        event_type=_choice("type", EventType),
        alerts_only=alerts_only,
        text=request.args.get("search", "").strip()[:500],
        since=_optional("since", parse_moment),
        until=_optional("until", parse_last_moment),
    )
    sort = request.args.get("sort", "time")
    order = request.args.get("order", "desc")
    if sort not in SORT_COLUMNS or order not in ("asc", "desc"):
        abort(400, "Unknown sort order.")
    page = _optional("page", parse_positive) or 1
    total = 0
    found: list[SecurityEvent] = []
    if store := dashboard.open_events(dashboard.config()):
        with store:
            total = store.count(criteria)
            found = store.find(
                criteria,
                limit=PAGE_SIZE,
                offset=(page - 1) * PAGE_SIZE,
                sort=sort,
                descending=order == "desc",
            )
    return render_template(
        template,
        events=found,
        sort=sort,
        order=order,
        severities=list(Severity),
        types=list(EventType),
        **_paging(page, total),
    )


@pages.get("/events/<uuid:event_id>")
def event(event_id: Any) -> str:
    dashboard = current_dashboard()
    found = None
    same_path: list[SecurityEvent] = []
    if store := dashboard.open_events(dashboard.config()):
        with store:
            found = store.get(str(event_id))
            if found and found.path is not None:
                similar = store.find(EventFilter(text=found.path), limit=50)
                same_path = [e for e in similar if e.path == found.path and e != found][:10]
    if found is None:
        abort(404, "There is no event with this ID.")
    return render_template("event.html", event=found, same_path=same_path)


# Files


@pages.get("/files")
def files() -> str:
    dashboard = current_dashboard()
    config = dashboard.config()
    baseline = dashboard.baseline(config)
    latest, latest_problem = dashboard.latest(config)
    current = is_current(baseline.baseline, latest)
    rows = file_rows(baseline.baseline, latest if current else None)
    counts = Counter(row.state for row in rows)

    states = [*(category.value for category in Category), NOT_VERIFIED]
    state = request.args.get("state", "")
    if state and state not in states:
        abort(400, "Unknown state.")
    text = request.args.get("search", "").strip().lower()
    rows = [r for r in rows if (not state or r.state == state) and text in r.path.lower()]
    page = _optional("page", parse_positive) or 1
    return render_template(
        "files.html",
        config=config,
        baseline=baseline,
        latest=latest,
        latest_problem=latest_problem,
        latest_is_current=current,
        verification=dashboard.verification,
        counts=counts,
        states=[s for s in states if counts[s] or s == state],
        rows=rows[(page - 1) * PAGE_SIZE : page * PAGE_SIZE],
        **_paging(page, len(rows)),
    )


@pages.post("/verify")
def start_verification() -> Any:
    dashboard = current_dashboard()
    if not dashboard.verification.start(dashboard.config(), dashboard.store, dashboard.logger):
        flash("A verification is already running.", "warning")
    return redirect(url_for("pages.files"), 303)


# Reports


@pages.get("/reports")
def reports() -> str:
    dashboard = current_dashboard()
    config = dashboard.config()
    latest, latest_problem = dashboard.latest(config)
    found = _find_reports(config.report_directory)
    page = _optional("page", parse_positive) or 1
    return render_template(
        "reports.html",
        summary_days=SUMMARY_DAYS,
        latest=latest,
        latest_problem=latest_problem,
        reports=found[(page - 1) * PAGE_SIZE : page * PAGE_SIZE],
        **_paging(page, len(found)),
    )


@pages.post("/reports")
def create_report() -> Any:
    dashboard = current_dashboard()
    report_format = request.form.get("format", "")
    if report_format not in ("json", "txt"):
        abort(400, "Unknown report format.")
    config = dashboard.config()
    latest, problem = dashboard.latest(config)
    if latest is None:
        flash(problem or "There is no verification to report yet.", "critical")
    else:
        path = save_report(latest, config.report_directory, report_format)
        flash(f"{path.name} was created.", "good")
    return redirect(url_for("pages.reports"), 303)


@pages.post("/summaries")
def create_summary() -> Any:
    dashboard = current_dashboard()
    report_format = request.form.get("format", "")
    days = request.form.get("days", "")
    if report_format not in ("json", "txt") or days not in {str(d) for d in SUMMARY_DAYS}:
        abort(400, "Unknown format or period.")
    config = dashboard.config()
    summary = build_summary(config, dashboard.store, Period.last_days(int(days)))
    path = save_summary(summary, config.report_directory, report_format)
    log_event(dashboard.logger, logging.INFO, event="summary_created", path=str(path))
    flash(f"{path.name} was created.", "good")
    return redirect(url_for("pages.reports"), 303)


@pages.get("/reports/<name>")
def report(name: str) -> Any:
    directory = current_dashboard().config().report_directory
    # The name only selects from the list; it is never used to build a path.
    paths = {entry["name"]: entry["path"] for entry in _find_reports(directory)}
    if name not in paths:
        abort(404, "There is no report with this name.")
    download = "download" in request.args
    return send_file(paths[name], mimetype="text/plain", as_attachment=download)


def _find_reports(directory: Path) -> list[dict[str, Any]]:
    """Return the reports that FIMS wrote, the latest first. Links are ignored."""
    found = []
    for path in directory.iterdir() if directory.is_dir() else ():
        match = _REPORT_NAME.fullmatch(path.name)
        if match and path.is_file() and not path.is_symlink():
            # A name such as month 13 was not written by FIMS, and must not break the page.
            try:
                moment = datetime.strptime(match[2], "%Y%m%dT%H%M%S%f")
            except ValueError:
                continue
            found.append(
                {
                    "name": path.name,
                    "path": path,
                    "kind": "Security summary" if match[1] == "summary" else "Verification",
                    "created_at": f"{moment:%Y-%m-%dT%H:%M:%S}+00:00",
                    "format": match[3].upper(),
                    "size": path.stat().st_size,
                }
            )
    return sorted(found, key=lambda entry: entry["name"], reverse=True)


# Settings


@pages.route("/settings", methods=["GET", "POST"])
def edit_settings() -> Any:
    dashboard = current_dashboard()
    config = dashboard.config()
    values = settings.current_values(dashboard.config_path, config)
    version, problem = settings.version_of(dashboard.config_path), ""
    if request.method == "POST":
        # The password again: an unlocked screen must not be enough to weaken FIMS.
        problem = _check_password("settings")
        if not problem:
            try:
                return _save_settings(dashboard)
            except (settings.SettingsError, ConfigError, TrustError) as exc:
                problem = f"Nothing was saved: {exc}"
        # Keep what the user entered, except for the password.
        values = {name: request.form.get(name, "") for name in values}
        version = request.form.get("version", "")
    page = render_template(
        "settings.html",
        config=config,
        values=values,
        version=version,
        numbers=settings.NUMBER_SETTINGS,
        severities=list(Severity),
        problem=problem,
    )
    return page, 400 if problem else 200


def _save_settings(dashboard: Dashboard) -> Any:
    path, root = dashboard.config_path, dashboard.project_root
    old = dashboard.config()
    data = settings.apply_form(path, root, request.form)
    new = parse_config(data, root)
    # Refuses to monitor the directory that contains the keys.
    TrustStore.for_project(new, path, root)
    changes = settings.describe_changes(old, new)
    if not changes:
        flash("Nothing was changed.", "good")
        return redirect(url_for("pages.edit_settings"), 303)
    settings.save(path, data)
    _record(EventType.CONFIGURATION_CHANGED, "; ".join(changes))
    flash("Settings saved. Restart the monitor and the dashboard to apply all of them.", "good")
    if old.scope != new.scope:
        flash(
            "FIMS now covers different files, so it refuses to verify until you approve a new "
            "baseline on the command line: python -m src.main baseline --overwrite",
            "warning",
        )
    return redirect(url_for("pages.edit_settings"), 303)


# Helpers


@pages.app_template_global()
def same_page(**changes: Any) -> str:
    """Return the address of this page with some filters changed."""
    # Only known names: url_for gives others, such as _scheme, a special meaning.
    filters = {name: request.args[name] for name in _FILTERS if name in request.args}
    return url_for(request.endpoint or "pages.overview", **{**filters, **changes})


def _choice(name: str, kind: Any) -> Any:
    value = request.args.get(name, "")
    if not value:
        return None
    if value not in set(kind):
        abort(400, f"Unknown {name}.")
    return kind(value)


def _optional(name: str, parse: Callable[[str], Any]) -> Any:
    value = request.args.get(name, "").strip()
    return parse(value) if value else None


def _paging(page: int, total: int) -> dict[str, int]:
    return {"page": page, "pages": max(1, -(-total // PAGE_SIZE)), "total": total}


def format_time(timestamp: Any) -> str:
    """Show an ISO timestamp in UTC, as the command line does."""
    try:
        moment = datetime.fromisoformat(timestamp).astimezone(UTC)
    except (TypeError, ValueError, OverflowError):
        return "unknown"
    return f"{moment:%Y-%m-%d %H:%M:%S}"
