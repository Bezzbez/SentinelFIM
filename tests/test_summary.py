"""Tests for src/reporting/summary.py, the report --summary command and the dashboard form."""

import json
import re
from datetime import UTC, datetime, timedelta

import pytest

from src.cli.commands import EXIT_FAILURE, EXIT_OK, main
from src.core.baseline import BASELINE_FILENAME, create_baseline, save_baseline
from src.core.events import (
    EventSource,
    EventType,
    ProcessingResult,
    SecurityEvent,
    Verification,
)
from src.core.scanner import scan
from src.core.severity import Severity
from src.reporting.summary import (
    MAX_LISTED,
    Period,
    build_summary,
    recommend,
    render_summary_json,
    render_summary_txt,
    save_summary,
)
from src.security.key_manager import TrustStore
from src.storage.database import DATABASE_FILENAME, DatabaseError, EventFilter, EventStore

NOW = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
PERIOD = Period(NOW - timedelta(days=7), NOW)
GENERATED = "2026-06-15T12:00:00+00:00"
FORGED = "data/x\n[INFO] Nothing needs attention.\u202e"


@pytest.fixture
def config_path(config, tmp_path):
    return tmp_path / "config.json"


@pytest.fixture
def store(config, config_path, tmp_path):
    return TrustStore.for_project(config, config_path, tmp_path)


@pytest.fixture
def run(config_path, tmp_path):
    def run_command(*arguments):
        return main(["--config", str(config_path), *arguments], tmp_path)

    return run_command


@pytest.fixture
def events(config):
    with EventStore(config.database_directory / DATABASE_FILENAME) as database:
        yield database


def make(path="data/a.txt", when=NOW - timedelta(days=1), **values):
    values = {
        "event_type": EventType.FILE_MODIFIED,
        "source": EventSource.REALTIME,
        "verification": Verification.VERIFIED_CHANGE,
        "timestamp": when.isoformat(),
        **values,
    }
    return SecurityEvent(path=path, **values)


def alert(path="data/a.txt", rules=(), severity=Severity.HIGH, **values):
    return make(path, severity=severity, rules=rules, result=ProcessingResult.ALERT, **values)


def summarize(config, store):
    return build_summary(config, store, PERIOD, generated_at=GENERATED)


def findings(summary):
    return [item["finding"] for item in summary["recommendations"]]


# Content


def test_empty_project(config, store):
    summary = summarize(config, store)
    assert summary["baseline"]["state"] == "Missing"
    assert summary["baseline"]["level"] == "warning"
    assert summary["verification"]["available"] is False
    assert "No baseline was approved yet" in findings(summary)[0]
    assert summary["events"] == {"available": False, "problem": "no events were recorded yet"}
    assert summary["monitoring"]["state"] == "Not running"
    priorities = [item["priority"] for item in summary["recommendations"]]
    assert priorities == sorted(priorities, key=lambda p: -Severity(p).rank)
    render_summary_txt(summary)  # every section copes with missing parts


def test_counts_cover_only_the_period(config, store, events):
    events.add(
        [
            make("data/a.txt"),
            make("data/a.txt", when=NOW - timedelta(days=2)),
            make("data/b.txt", event_type=EventType.FILE_CREATED),
            make("data/c.txt", event_type=EventType.FILE_DELETED, severity=Severity.MEDIUM),
            alert("data/run.ps1", rules=("executable-changed",)),
            make("data/old.txt", when=NOW - timedelta(days=30)),  # before the period
            make("data/new.txt", when=NOW + timedelta(hours=1)),  # after it
        ]
    )
    found = summarize(config, store)["events"]
    assert found["total"] == 5
    assert found["alerts"] == 1
    assert found["by_severity"] == {
        "CRITICAL": 0, "HIGH": 1, "MEDIUM": 1, "LOW": 0, "INFO": 3
    }
    assert found["files"] == {"created": 1, "modified": 2, "deleted": 1}
    assert found["by_type"] == {"FILE_CREATED": 1, "FILE_MODIFIED": 3, "FILE_DELETED": 1}
    assert found["rules"] == {"executable-changed": 1}
    assert found["most_frequent_paths"][0] == {"path": "data/a.txt", "events": 2}
    assert [row["day"] for row in found["by_day"]] == ["2026-06-13", "2026-06-14"]
    assert sum(sum(v for k, v in row.items() if k != "day") for row in found["by_day"]) == 5
    assert [event["path"] for event in found["alert_list"]] == ["data/run.ps1"]


def test_monitoring_errors_are_listed(config, store, events):
    events.add(
        [
            make(None, event_type=EventType.MONITORING_INTERRUPTED, detail="queue full"),
            make("data/locked.txt", event_type=EventType.SCAN_ERROR, detail="denied"),
        ]
    )
    errors = summarize(config, store)["events"]["monitoring_errors"]
    assert errors["MONITORING_INTERRUPTED"]["count"] == 1
    assert errors["SCAN_ERROR"]["events"][0]["detail"] == "denied"
    assert errors["BASELINE_TAMPERED"] == {"count": 0, "events": []}


def test_long_lists_are_cut_but_counted(config, store, events):
    events.add([alert(f"data/{n}.txt") for n in range(MAX_LISTED + 5)])
    summary = summarize(config, store)
    assert summary["events"]["alerts"] == MAX_LISTED + 5
    assert len(summary["events"]["alert_list"]) == MAX_LISTED
    assert "... and 5 more alert(s)" in render_summary_txt(summary)


def test_verification_section(config, store, run, data):
    run("baseline")
    (data / "a.txt").write_bytes(b"changed")
    (data / "new.txt").write_bytes(b"new")
    run("verify")
    summary = build_summary(config, store, Period.last_days(1), generated_at=GENERATED)
    verification = summary["verification"]
    assert verification["in_period"] and verification["uses_current_baseline"]
    assert verification["baseline_authenticated"] is True
    assert verification["differences"] == 2
    assert verification["files_checked"] == 3
    assert {f["category"] for f in verification["findings"]} == {"MODIFIED", "NEW"}
    assert summary["baseline"] | {"created_at": None} == {
        "state": "Authentic, version 1",
        "level": "good",
        "problem": "",
        "version": 1,
        "created_at": None,
        "reason": "",
        "files": 2,
    }
    assert "The latest verification found 2 difference(s)" in " ".join(findings(summary))


def test_no_secret_or_file_content_is_included(config, store, run, data, key_directory):
    (data / "secret.txt").write_bytes(b"TOP-SECRET-CONTENT")
    run("baseline")
    (data / "secret.txt").write_bytes(b"OTHER-SECRET-CONTENT")
    run("verify")
    with EventStore(config.database_directory / DATABASE_FILENAME) as database:
        database.add(
            [make(f"{key_directory}/trust-x.json", event_type=EventType.SCAN_ERROR,
                  detail=f"cannot read {key_directory}",
                  when=datetime.now(UTC) - timedelta(minutes=1))]
        )
    summary = build_summary(config, store, Period.last_days(1))
    for text in (render_summary_json(summary), render_summary_txt(summary)):
        assert "SECRET-CONTENT" not in text
        assert str(key_directory) not in text
        assert json.dumps(str(key_directory))[1:-1] not in text
        assert "<key directory>" in text
        key = (key_directory / store.path.name).read_text(encoding="utf-8")
        for value in json.loads(key).values():
            if isinstance(value, str) and len(value) >= 32:
                assert value not in text


def test_hostile_names_cannot_forge_lines(config, store, events):
    events.add([alert(FORGED), make(FORGED)])
    text = render_summary_txt(summarize(config, store))
    assert "\n[INFO] Nothing needs attention." not in text
    assert "\\n[INFO]" in text and "\\u202e" in text
    assert json.loads(render_summary_json(summarize(config, store)))["events"]["alerts"] == 1


# Reproducibility


def test_same_inputs_give_the_same_summary(config, store, events, run):
    run("baseline")
    events.add([alert(f"data/{n}.txt", rules=("mass-change",)) for n in range(20)])
    events.add([make("data/z.txt", event_type=EventType.FILE_DELETED)])
    first = summarize(config, store)
    second = summarize(config, store)
    assert render_summary_json(first) == render_summary_json(second)
    assert render_summary_txt(first) == render_summary_txt(second)
    assert first["generated_at"] == GENERATED


def test_json_and_txt_agree(config, store, events):
    events.add([alert("data/a.ps1", rules=("executable-changed",)), make("data/b.txt")])
    summary = summarize(config, store)
    parsed = json.loads(render_summary_json(summary))
    text = render_summary_txt(summary)
    assert parsed == summary
    for item in parsed["recommendations"]:
        assert f"[{item['priority']}] {item['finding']}" in text
    assert f"Events:           {parsed['events']['total']}, of which 1 alert(s)" in text


def test_period_must_be_in_order(config, store):
    with pytest.raises(ValueError, match="ends before"):
        build_summary(config, store, Period(NOW, NOW - timedelta(days=1)))


def test_last_days():
    period = Period.last_days(30, now=NOW.replace(microsecond=5))
    assert period == Period(NOW - timedelta(days=30), NOW)


# Recommendations


def test_recommendations_follow_the_facts(config, store, events):
    events.add(
        [
            alert("data/a.locked", rules=("mass-rename",), severity=Severity.CRITICAL),
            alert("data/b.txt", rules=("time-not-updated",)),
            make("data/c.txt", rules=("change-reverted",), severity=Severity.MEDIUM),
            make(None, event_type=EventType.BASELINE_TAMPERED, severity=Severity.CRITICAL),
        ]
    )
    summary = summarize(config, store)
    priorities = [item["priority"] for item in summary["recommendations"]]
    assert priorities[:2] == ["CRITICAL", "CRITICAL"]
    text = " ".join(findings(summary))
    assert "same new extension (1 time(s))" in text
    assert "baseline was found tampered 1 time(s)" in text
    assert "kept their old modification time (1 event(s))" in text
    assert "changed and then changed back (1 sequence(s))" in text
    assert "Nothing needs attention" not in text


def test_unsigned_baseline_is_recommended_to_be_signed(config, store):
    path = config.baseline_directory / BASELINE_FILENAME
    save_baseline(create_baseline(scan(config)), path)  # as FIMS 1.x did
    summary = summarize(config, store)
    assert summary["baseline"]["level"] == "warning"
    assert "The baseline is not signed." in findings(summary)


def test_tampered_baseline_comes_first(config, store, run):
    run("baseline")
    path = config.baseline_directory / BASELINE_FILENAME
    path.write_bytes(path.read_bytes().replace(b'"data/a.txt"', b'"data/A.txt"'))
    summary = summarize(config, store)
    assert summary["baseline"]["level"] == "critical"
    assert summary["recommendations"][0]["priority"] == "CRITICAL"
    assert summary["recommendations"][0]["finding"].startswith("The baseline is ")


def test_damaged_database_is_reported(config, store, run):
    run("baseline")
    config.database_directory.mkdir(parents=True, exist_ok=True)
    (config.database_directory / DATABASE_FILENAME).write_bytes(b"not a database" * 100)
    summary = summarize(config, store)
    assert summary["events"]["available"] is False
    assert summary["recommendations"][0]["priority"] == "HIGH"
    assert "events are missing" in summary["recommendations"][0]["finding"]
    assert "Not available: " in render_summary_txt(summary)


def test_nothing_to_do():
    summary = {
        "baseline": {"level": "good", "state": "Signed"},
        "monitoring": {"state": "Running", "directory_problems": {}},
        "verification": {
            "available": True, "uses_current_baseline": True, "in_period": True,
            "differences": 0,
        },
        "events": {"available": True, "rules": {}, "monitoring_errors": {}},
    }
    assert recommend(summary) == [
        {"priority": "INFO", "finding": "Nothing needs attention.", "action": "No action needed."}
    ]


# Database queries


def test_rules_and_paths_are_counted(events):
    events.add(
        [
            make("data/a.txt", rules=("x", "y")),
            make("data/a.txt", rules=("x",)),
            make("data/b.txt"),
            make(None, event_type=EventType.MONITORING_RESTORED),
        ]
    )
    assert events.count_rules() == {"x": 2, "y": 1}
    assert events.count_paths(limit=1) == [("data/a.txt", 2)]
    assert events.count_paths(EventFilter(text="b.txt")) == [("data/b.txt", 1)]


def test_damaged_rules_are_an_error(events):
    events.add([make()])
    events._connection.execute("UPDATE events SET rules = '{'")
    with pytest.raises(DatabaseError, match="damaged"):
        events.count_rules()


# Command and dashboard


def test_summary_command(run, config, capsys, data):
    run("baseline")
    (data / "a.txt").write_bytes(b"changed")
    run("verify")
    capsys.readouterr()
    for report_format in ("txt", "json"):
        assert run("report", "--summary", "--format", report_format, "--days", "1") == EXIT_OK
    output = capsys.readouterr().out
    assert "[MEDIUM] The latest verification found 1 difference(s)" in output
    names = sorted(p.name for p in config.report_directory.glob("summary-*"))
    assert [name.rsplit(".", 1)[1] for name in names] in (["txt", "json"], ["json", "txt"])
    saved = json.loads(
        next(config.report_directory.glob("summary-*.json")).read_text(encoding="utf-8")
    )
    assert saved["verification"]["differences"] == 1


def test_summary_command_period(run, config, capsys):
    assert run(
        "report", "--summary", "--since", "2026-01-01", "--until", "2026-01-31"
    ) == EXIT_OK
    saved = next(config.report_directory.glob("summary-*.txt")).read_text(encoding="utf-8")
    assert "Period:           2026-01-01T00:00:00+00:00 to 2026-01-31T23:59:59+00:00" in saved
    assert run("report", "--summary", "--since", "2026-02-01", "--until", "2026-01-01") \
        == EXIT_FAILURE
    assert run("report", "--since", "2026-01-01") == EXIT_FAILURE
    assert "need --summary" in capsys.readouterr().err


def test_saving_never_overwrites(tmp_path, monkeypatch, config, store):
    summary = summarize(config, store)
    frozen = datetime(2026, 1, 1, tzinfo=UTC)

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return frozen

    monkeypatch.setattr("src.reporting.summary.datetime", Frozen)
    save_summary(summary, tmp_path, "txt")
    with pytest.raises(FileExistsError):
        save_summary(summary, tmp_path, "txt")
    with pytest.raises(ValueError, match="unknown"):
        save_summary(summary, tmp_path, "html")


def test_dashboard_creates_summaries(config, config_path, tmp_path, store, monkeypatch):
    from src.dashboard.app import create_app
    from src.storage.logger_config import close_logger, configure_logger
    from src.security.password import PasswordStore

    monkeypatch.setattr("src.security.password._METHOD", "scrypt:1024:8:1")
    PasswordStore(store).save("correct horse battery")
    logger = configure_logger(config.log_directory)
    app = create_app(config, config_path, tmp_path, store, logger)
    app.testing = True
    client = app.test_client()

    def token():
        return re.search(r'name="form_token" value="([^"]+)"', client.get("/reports").text)[1]

    try:
        login = re.search(r'name="form_token" value="([^"]+)"', client.get("/login").text)[1]
        client.post("/login", data={"password": "correct horse battery", "form_token": login})
        response = client.post("/summaries", data={"form_token": token(), "days": "30",
                                                   "format": "txt"})
        assert response.status_code == 303
        for days, report_format in (("31", "txt"), ("7", "html"), ("", "")):
            response = client.post("/summaries", data={
                "form_token": token(), "days": days, "format": report_format})
            assert response.status_code == 400
        assert client.post("/summaries", data={"days": "7", "format": "txt"}).status_code == 400
        page = client.get("/reports").text
        names = re.findall(r'href="/reports/(summary-[^"?]+)"', page)
        assert len(names) == 1 and "Security summary" in page
        shown = client.get(f"/reports/{names[0]}")
        assert shown.mimetype == "text/plain"
        assert shown.text.startswith("FIMS Security Summary")
        assert client.get("/reports/summary-20260101T000000000000Z.html").status_code == 404
    finally:
        close_logger(logger)
