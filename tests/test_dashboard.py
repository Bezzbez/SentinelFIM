"""Tests for src/dashboard: access, pages, settings and the server."""

import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path

import pytest

from src.cli.commands import EXIT_FAILURE, EXIT_OK, main
from src.core.events import (
    EventSource,
    EventType,
    ProcessingResult,
    SecurityEvent,
    Verification,
)
from src.core.severity import Severity
from src.dashboard.app import create_app
from src.dashboard.auth import Attempt, PasswordChecker, Sessions
from src.dashboard.views import PAGE_SIZE, format_time, split_period
from src.realtime.status import MonitorLock
from src.security.key_manager import TrustStore
from src.security.password import PasswordStore
from src.storage.database import DATABASE_FILENAME, EventFilter, EventStore
from src.storage.logger_config import close_logger, configure_logger

PASSWORD = "correct horse battery"
PAGES = ("/", "/alerts", "/files", "/events", "/reports", "/settings")
SRC = Path(__file__).parent.parent / "src"


@pytest.fixture
def config_path(config, tmp_path):
    return tmp_path / "config.json"


@pytest.fixture
def store(config, config_path, tmp_path):
    return TrustStore.for_project(config, config_path, tmp_path)


@pytest.fixture(autouse=True)
def fast_hashing(monkeypatch):
    """Use a weak hash in most tests; test_password_is_stored_safely checks the real one."""
    monkeypatch.setattr("src.security.password._METHOD", "scrypt:1024:8:1")


@pytest.fixture
def app(config, config_path, tmp_path, store):
    PasswordStore(store).save(PASSWORD)
    logger = configure_logger(config.log_directory)
    app = create_app(config, config_path, tmp_path, store, logger)
    app.testing = True
    yield app
    close_logger(logger)


@pytest.fixture
def visitor(app):
    """A browser that is not logged in."""
    return app.test_client()


@pytest.fixture
def client(app):
    client = app.test_client()
    assert log_in(client).status_code == 303
    return client


@pytest.fixture
def run(config_path, tmp_path):
    def run_command(*arguments):
        return main(["--config", str(config_path), *arguments], tmp_path)

    return run_command


@pytest.fixture
def database(config):
    with EventStore(config.database_directory / DATABASE_FILENAME) as database:
        yield database


def form_token(client, page="/login"):
    return re.search(r'name="form_token" value="([^"]+)"', client.get(page).text)[1]


def log_in(client, password=PASSWORD):
    return client.post(
        "/login", data={"password": password, "form_token": form_token(client)}
    )


def post(client, page, **data):
    return client.post(page, data={"form_token": form_token(client, "/reports"), **data})


def make(path="data/a.txt", **values):
    values = {
        "event_type": EventType.FILE_MODIFIED,
        "source": EventSource.REALTIME,
        "verification": Verification.VERIFIED_CHANGE,
        **values,
    }
    return SecurityEvent(path=path, **values)


def wait_for_verification(app):
    deadline = time.monotonic() + 20
    while app.extensions["fims"].verification.running:
        assert time.monotonic() < deadline
        time.sleep(0.02)


# Access


def test_every_page_needs_a_login(app, visitor):
    """Checks all routes, so that a new page cannot be forgotten."""
    checked = 0
    for rule in app.url_map.iter_rules():
        if rule.endpoint in ("static", "pages.login"):
            continue
        address = rule.rule.replace("<uuid:event_id>", "0" * 8 + "-0000-0000-0000-" + "0" * 12)
        address = address.replace("<name>", "report-20260101T000000000000Z.txt")
        assert "<" not in address
        if "GET" in rule.methods:
            response = visitor.get(address)
            assert response.status_code == 303 and response.location == "/login", address
        if "POST" in rule.methods:
            token = form_token(visitor)
            response = visitor.post(address, data={"form_token": token})
            assert response.status_code == 303 and response.location == "/login", address
        checked += 1
    assert checked >= 10


def test_login_and_logout(client, visitor):
    for page in PAGES:
        assert client.get(page).status_code == 200, page
    assert client.get("/login").location == "/"
    copy = client.get_cookie("fims_session").value
    assert post(client, "/logout").status_code == 303
    assert client.get("/").status_code == 303
    # A copied cookie is useless as well, because the server forgot the session.
    visitor.set_cookie("fims_session", copy)
    assert visitor.get("/").status_code == 303


def test_cookie_is_protected(client):
    cookie = log_in(client.application.test_client()).headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie


def test_cookie_changes_at_login(visitor):
    visitor.get("/login")
    with visitor.session_transaction() as session:
        before = dict(session)
    log_in(visitor)
    with visitor.session_transaction() as session:
        assert "id" in session and session.get("form") != before["form"]


@pytest.mark.parametrize("page", ["/verify", "/reports", "/settings", "/logout"])
def test_forms_of_other_sites_are_refused(client, page, config_path):
    before = config_path.read_bytes()
    for token in ({}, {"form_token": ""}, {"form_token": "é" * 43}):
        assert client.post(page, data=token).status_code == 400
    assert client.get("/").status_code == 200  # still logged in
    assert config_path.read_bytes() == before


def test_actions_cannot_be_started_by_a_link(client):
    for page in ("/verify", "/logout"):
        assert client.get(page).status_code == 405


def test_other_host_names_are_refused(visitor):
    for page in ("/", "/login", "/static/app.js", "/missing"):
        response = visitor.get(page, headers={"Host": "attacker.example"})
        assert response.status_code == 400 and "attacker" not in response.text
    assert visitor.get("/login", headers={"Host": "localhost:8765"}).status_code == 200


def test_headers(client):
    for page in (*PAGES, "/missing"):
        headers = client.get(page).headers
        policy = headers["Content-Security-Policy"]
        assert "default-src 'none'" in policy and "unsafe" not in policy
        assert headers["X-Frame-Options"] == "DENY"
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["Cache-Control"] == "no-store"


def test_large_request_is_refused(client):
    assert client.post("/reports", data={"x": "a" * 70_000}).status_code == 413


def test_repeated_wrong_passwords(visitor, run, capsys, config):
    for _ in range(4):
        assert "password is wrong" in log_in(visitor, "guess").text
    assert "Too many" in log_in(visitor, "guess").text
    # Now not even the right password is accepted.
    response = log_in(visitor)
    assert response.status_code == 403 and "Too many" in response.text
    run("events", "--type", "LOGIN_BLOCKED")
    assert "HIGH LOGIN_BLOCKED" in capsys.readouterr().out
    log = (config.log_directory / "fims.log").read_text(encoding="utf-8")
    assert log.count("dashboard_login_failed") == 6
    assert "guess" not in log and PASSWORD not in log


def test_delay_grows_and_ends(store):
    now = [0.0]
    PasswordStore(store).save(PASSWORD)
    checker = PasswordChecker(PasswordStore(store), lambda: now[0])
    assert [checker.check("x") for _ in range(4)] == [Attempt.WRONG] * 4
    delays = []
    for _ in range(8):
        assert checker.check("x") is Attempt.WRONG_AND_NOW_BLOCKED
        delays.append(checker.seconds_left)
        now[0] += checker.seconds_left - 0.5
        assert checker.check(PASSWORD) is Attempt.BLOCKED
        now[0] += 1
    assert delays == [30, 60, 120, 240, 480, 900, 900, 900]
    assert checker.check(PASSWORD) is Attempt.ACCEPTED
    assert checker.check("x") is Attempt.WRONG


def test_sessions_end(store):
    now = [0.0]
    passwords = PasswordStore(store)
    passwords.save(PASSWORD)
    sessions = Sessions(passwords, 100, lambda: now[0])

    first = sessions.start()
    now[0] = 90
    assert sessions.is_valid(first)
    now[0] = 180
    assert sessions.is_valid(first, active=False)  # a refresh does not extend it
    now[0] = 191
    assert not sessions.is_valid(first)

    second = sessions.start()
    for _ in range(400):
        now[0] += 90
        sessions.is_valid(second)
    assert not sessions.is_valid(second)  # the total length is limited too

    third = sessions.start()
    passwords.save("another password")
    assert not sessions.is_valid(third)
    for wrong in (None, "", 5, "unknown"):
        assert not sessions.is_valid(wrong)


def test_number_of_sessions_is_limited(store):
    now = [0.0]
    sessions = Sessions(PasswordStore(store), 1000, lambda: now[0])
    started = []
    for _ in range(25):
        now[0] += 1
        started.append(sessions.start())
    assert [sessions.is_valid(s) for s in started] == [False] * 5 + [True] * 20


def test_refresh_without_a_session_is_not_redirected(visitor):
    assert visitor.get("/", headers={"X-Refresh": "1"}).status_code == 401


# Password


def test_password_is_stored_safely(store, monkeypatch):
    monkeypatch.undo()  # the real strength
    monkeypatch.setenv("FIMS_KEY_DIRECTORY", str(store.directory))
    passwords = PasswordStore(store)
    assert passwords.load() is None
    passwords.save(PASSWORD)
    content = passwords.path.read_text(encoding="utf-8")
    assert PASSWORD not in content
    assert json.loads(content)["hash"].startswith("scrypt:32768:8:1$")
    assert passwords.path.parent == store.directory


@pytest.mark.parametrize("content", ["", "{}", "[]", '{"format_version": 2}'])
def test_damaged_password_file_lets_nobody_in(app, visitor, store, content):
    token = form_token(visitor)
    PasswordStore(store).path.write_text(content, encoding="utf-8")
    response = visitor.post("/login", data={"password": "", "form_token": token})
    assert response.status_code == 503
    assert str(store.directory) not in response.text


def test_password_command(run, monkeypatch, store, capsys):
    answers = iter(["short", "short", PASSWORD, "different", PASSWORD, PASSWORD])
    monkeypatch.setattr("getpass.getpass", lambda prompt: next(answers))
    assert run("password") == EXIT_FAILURE
    assert run("password") == EXIT_FAILURE
    assert not PasswordStore(store).exists()
    assert run("password") == EXIT_OK
    assert PasswordStore(store).exists()
    captured = capsys.readouterr()
    assert PASSWORD not in captured.out + captured.err


def test_dashboard_needs_a_password(run, capsys):
    assert run("dashboard") == EXIT_FAILURE
    assert "set a password first" in capsys.readouterr().err


# Pages


def test_empty_project(client):
    page = client.get("/").text
    assert "Not running" in page and "Missing" in page and "None yet" in page
    assert "No events in the last 7 days" in page
    assert "Never" in client.get("/files").text
    assert "No reports were created" in client.get("/reports").text


def test_overview_numbers(client, run, data, config):
    run("baseline")
    (data / "a.txt").write_bytes(b"changed")
    (data / "sub" / "b.txt").unlink()
    for name in ("new1", "new2", "tool.exe"):
        (data / name).write_bytes(b"x")
    run("verify")
    for period in ("24h", "7d", "30d", "90d"):
        page = client.get("/", query_string={"period": period}).text
        numbers = re.findall(r"<h2>([^<]+)</h2>\s*<p class=\"value\">([\d,]+)</p>", page)
        assert dict(numbers) == {
            "Security events": "6",  # with the approval of the baseline
            "Critical events": "0",
            "New files": "3",
            "Modified files": "1",
            "Deleted files": "1",
        }
        chart = json.loads(re.search(r'id="chart-data">(.*?)</script>', page)[1])
        assert sum(chart["lower"]) == 5 and sum(chart["high"]) == 1
        assert sum(chart["typeCounts"]) == 6
    assert "Authentic, version 1" in page and "5 differences" in page
    assert client.get("/?period=x").status_code == 400


def test_period_covers_whole_days_and_hours():
    now = datetime(2026, 3, 1, 14, 30, 5, tzinfo=UTC)
    start, hours = split_period("24h", now)
    assert start == datetime(2026, 2, 28, 15, tzinfo=UTC)
    assert (hours[0], hours[-1], len(hours)) == ("2026-02-28T15", "2026-03-01T14", 24)
    start, days = split_period("7d", now)
    assert start == datetime(2026, 2, 23, tzinfo=UTC)
    assert (days[0], days[-1], len(days)) == ("2026-02-23", "2026-03-01", 7)


HOSTILE = "data/<img src=x onerror=alert(1)>'\"\u202egnp\n{{ 7*7 }}.txt"


class Elements(HTMLParser):
    """Collects the elements and their attributes."""

    def __init__(self, text):
        super().__init__()
        self.found = []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.found.append((tag, dict(attrs)))


def test_hostile_names_are_only_text(client, database):
    event = make(
        HOSTILE,
        detail="<script>alert(1)</script>",
        severity=Severity.CRITICAL,
        result=ProcessingResult.ALERT,
        related_events=("<script>",),
        rules=("custom:<b>",),
    )
    database.add([event])
    for page in ("/", "/alerts", "/events", f"/events/{event.event_id}"):
        text = client.get(page).text
        assert "&lt;img src=x" in text, page
        assert "\u202e" not in text and "\\u202e" in text
        assert "{{ 7*7 }}" in text
        assert "alert(1)</script>" not in text
        assert not any("onerror" in attributes for _, attributes in Elements(text).found)


def test_hostile_filters_are_only_text(client, database):
    database.add([make(result=ProcessingResult.ALERT)] + [make(f"data/{n}") for n in range(60)])
    text = client.get("/events", query_string={"search": '"><script>x'}).text
    assert "<script>x" not in text
    # url_for would give these names a special meaning.
    hostile = {"_scheme": "javascript", "_external": "1", "_anchor": "x", "endpoint": "y"}
    for page in ("/alerts", "/events"):
        elements = Elements(client.get(page, query_string=hostile).text).found
        links = [attributes["href"] for tag, attributes in elements if tag == "a"]
        assert links and all(link.startswith(("/", "#")) for link in links)


def test_no_inline_code(client, run):
    """The content security policy would block it, so the page would not work."""
    run("baseline")
    run("verify")
    for page in PAGES:
        for tag, attributes in Elements(client.get(page).text).found:
            assert "style" not in attributes and not any(a.startswith("on") for a in attributes)
            if tag == "script":
                assert "src" in attributes or attributes["type"] == "application/json"


def test_event_filters_sorting_and_pages(client, database):
    database.add(
        make(f"data/{n:03}", severity=list(Severity)[n % 5], result=ProcessingResult.ALERT)
        for n in range(PAGE_SIZE + 10)
    )

    def paths(query):
        response = client.get(f"/alerts?{query}")
        assert response.status_code == 200
        return re.findall(r'<td class="path">data/(\d+)</td>', response.text)

    assert len(paths("")) == PAGE_SIZE
    assert len(paths("page=2")) == 10
    assert paths("page=99") == []
    assert paths("sort=path&order=asc")[:2] == ["000", "001"]
    assert len(paths("severity=CRITICAL")) == 12
    assert paths("search=data/059") == ["059"]  # "059" alone can occur in a random event ID
    assert paths("until=2020-01-01") == []
    assert paths("since=&until=&severity=&type=&search=") == paths("")
    for wrong in ("sort=id;drop", "order=x", "page=0", "page=x", "severity=x", "since=x", "type=x"):
        assert client.get(f"/alerts?{wrong}").status_code == 400, wrong


def test_alerts_and_events_differ(client, database):
    database.add([make("data/alert", result=ProcessingResult.ALERT), make("data/normal")])
    assert "data/normal" not in client.get("/alerts").text
    assert "data/normal" in client.get("/events").text


def test_event_page(client, database):
    first, second, other = make(), make(), make("data/a.txt.other")
    database.add([first, second, other])
    text = client.get(f"/events/{first.event_id}").text
    assert second.event_id in text
    assert other.event_id not in text
    assert client.get("/events/" + "0" * 8 + "-0000-0000-0000-" + "0" * 12).status_code == 404
    assert client.get("/events/x").status_code == 404


def test_verification(app, client, run, data):
    run("baseline")
    before = (data / "a.txt").stat()
    (data / "a.txt").write_bytes(b"changed")
    assert "Not verified" in client.get("/files").text
    assert post(client, "/verify").status_code == 303
    wait_for_verification(app)
    page = client.get("/files").text
    assert "Verification finished: 1 difference(s), 1 file(s) unchanged" in page
    assert re.findall(r'class="path">(data/[^<]+)', page) == ["data/a.txt", "data/sub/b.txt"]
    (data / "a.txt").write_bytes(b"alpha")
    os.utime(data / "a.txt", ns=(before.st_atime_ns, before.st_mtime_ns))
    (data / "sub" / "b.txt").write_bytes(b"changed")
    run("verify")
    page = client.get("/files").text  # what needs attention comes first
    assert re.findall(r'class="path">(data/[^<]+)', page) == ["data/sub/b.txt", "data/a.txt"]
    assert client.get("/files?state=DELETED").text.count('class="path">data/') == 0
    assert client.get("/files?state=MODIFIED").text.count('class="path">data/') == 1
    assert client.get("/files?search=B.TXT").text.count('class="path">data/') == 1
    assert client.get("/files?state=x").status_code == 400
    assert ">File modified</a>" in client.get("/events").text
    # After a new approval, the old result says nothing about the files any more.
    run("baseline", "--overwrite")
    page = client.get("/files").text
    assert "It used another baseline" in page and "Modified" not in page


def test_only_one_verification_at_a_time(app, client, run, monkeypatch):
    run("baseline")
    app.extensions["fims"].verification.running = True
    post(client, "/verify")
    page = client.get("/files").text
    assert "already running" in page and "data-refresh" in page


def test_tampered_baseline(app, client, run, config):
    run("baseline")
    assert "Authentic" in client.get("/").text
    path = config.baseline_directory / "baseline.json"
    before = path.stat()
    path.write_bytes(path.read_bytes().replace(b'"size": 5', b'"size": 6'))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))  # the time gives nothing away
    assert "Tampered" in client.get("/").text
    post(client, "/verify")
    wait_for_verification(app)
    assert "Verification failed" in client.get("/files").text
    assert "Baseline tampered" in client.get("/alerts").text


def test_forged_verification(client, run, config):
    run("baseline")
    run("verify")
    path = config.report_directory / "latest_verification.json"
    path.write_text(path.read_text(encoding="utf-8").replace("UNCHANGED", "MODIFIED"), "utf-8")
    assert "Not trusted" in client.get("/").text
    post(client, "/reports", format="txt")
    assert "cannot trust" in client.get("/reports").text
    assert not list(config.report_directory.glob("report-*"))


def test_monitor_state(client, config):
    assert "Not running" in client.get("/").text
    with MonitorLock(config.log_directory):
        assert "Running" in client.get("/").text


def test_problems_are_explained(client, config, config_path):
    (config.log_directory / DATABASE_FILENAME).write_bytes(b"damaged" * 1000)
    for page in ("/", "/events"):
        response = client.get(page)
        assert response.status_code == 503 and "event database" in response.text
    assert client.get("/files").status_code == 200
    config_path.write_text("{", encoding="utf-8")
    for page in PAGES:
        assert client.get(page).status_code == 503


# Reports


def test_reports(client, run, config):
    run("baseline")
    run("verify")
    for report_format in ("txt", "json"):
        assert post(client, "/reports", format=report_format).status_code == 303
    assert post(client, "/reports", format="html").status_code == 400
    names = re.findall(r'href="/reports/(report-[^"?]+)"', client.get("/reports").text)
    assert len(names) == 2
    shown = client.get(f"/reports/{names[0]}")
    assert shown.mimetype == "text/plain"
    assert shown.data == (config.report_directory / names[0]).read_bytes()
    downloaded = client.get(f"/reports/{names[0]}?download=1")
    assert "attachment" in downloaded.headers["Content-Disposition"]


@pytest.mark.parametrize(
    "name",
    [
        "latest_verification.json",
        "..%2Fconfig.json",
        "..%5Cconfig.json",
        "%2e%2e%2fconfig.json",
        "C:%5CWindows%5Cwin.ini",
        "report-20260101T000000000000Z.txt%00",
        "report-20260101T000000000000Z.txt:stream",
        "report-20260101T000000000000Z.html",
    ],
)
def test_other_files_cannot_be_read(client, run, name):
    run("baseline")
    run("verify")
    response = client.get(f"/reports/{name}")
    assert response.status_code == 404


def test_link_in_the_report_directory_is_ignored(client, config, config_path):
    config.report_directory.mkdir()
    link = config.report_directory / "report-20260101T000000000000Z.txt"
    try:
        link.symlink_to(config_path)
    except OSError:
        pytest.skip("this account may not create links")
    assert client.get(f"/reports/{link.name}").status_code == 404


def test_report_name_with_an_impossible_date_is_ignored(client, run, config):
    run("baseline")
    run("verify")
    assert post(client, "/reports", format="txt").status_code == 303
    stray = config.report_directory / "report-20261399T000000000000Z.json"
    stray.write_text("{}", encoding="utf-8")
    page = client.get("/reports")
    assert page.status_code == 200
    assert stray.name not in page.text
    assert len(re.findall(r'href="/reports/(report-[^"?]+)"', page.text)) == 1
    assert client.get(f"/reports/{stray.name}").status_code == 404


# Settings


@pytest.fixture
def save(client):
    """Submit the settings form with some fields changed."""

    def submit(**changes):
        elements = Elements(client.get("/settings").text).found
        page = client.get("/settings").text
        data = {
            a["name"]: a.get("value", "") for t, a in elements if t == "input" and "name" in a
        }
        for name, text in re.findall(r'<textarea name="(\w+)"[^>]*>(.*?)</textarea>', page, re.S):
            data[name] = text
        data["alert_severity"] = re.search(r'value="(\w+)" selected', page)[1]
        data["password"] = PASSWORD
        return client.post("/settings", data=data | changes)

    return submit


def test_settings_are_saved_and_recorded(save, client, settings, config_path, run, capsys):
    response = save(
        **{"alert_severity": "MEDIUM", "monitoring.debounce_seconds": "2.5"},
        exclude_patterns="*.tmp\r\n\r\n*.bak\r\n",
    )
    assert response.status_code == 303
    saved = json.loads(config_path.read_text(encoding="utf-8"))
    assert saved == settings | {
        "exclude_patterns": ["*.tmp", "*.bak"],
        "monitoring": {"debounce_seconds": 2.5},
        "detection": {"alert_severity": "MEDIUM"},
    }
    page = client.get("/settings").text
    assert "Settings saved" in page and "approve a new" in page
    capsys.readouterr()
    run("events", "--type", "CONFIGURATION_CHANGED")
    output = capsys.readouterr().out
    assert "exclude_patterns: added *.bak" in output
    assert "alert_severity: from HIGH to MEDIUM" in output


def test_unchanged_settings_are_not_written(save, client, config_path):
    before = config_path.read_bytes()
    assert save().status_code == 303
    assert config_path.read_bytes() == before
    assert "Nothing was changed" in client.get("/settings").text


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"password": "wrong"}, "password is wrong"),
        ({"password": ""}, "password is wrong"),
        ({"version": "0" * 64}, "changed by someone else"),
        ({"alert_severity": "NONE"}, "unknown alert severity"),
        ({"logging.backups": "many"}, "enter a number"),
        ({"logging.backups": "1.5"}, "whole number"),
        ({"logging.backups": "9" * 5000}, "enter a number"),
        ({"logging.max_megabytes": "nan"}, "must be a number"),
        ({"detection.window_seconds": "-1"}, "detection.window_seconds"),
        ({"monitored_directories": ""}, "must not be empty"),
        ({"exclude_patterns": "a/b"}, "takes names, not paths"),
        ({"monitored_directories": "data\nother"}, "allowed_roots"),
        ({"monitored_directories": "C:\\Windows"}, "allowed_roots"),
        ({"monitored_directories": "//server/share"}, "allowed_roots"),
        ({"monitored_directories": "data/../.."}, "allowed_roots"),
    ],
)
def test_unacceptable_settings(save, config_path, tmp_path, changes, message):
    (tmp_path / "other").mkdir()
    before = config_path.read_bytes()
    response = save(**changes)
    assert response.status_code == 400
    assert message in response.text
    assert PASSWORD not in response.text
    assert config_path.read_bytes() == before


def test_network_path_is_not_even_looked_at(save, settings, write_config, tmp_path, monkeypatch):
    settings["dashboard"] = {"allowed_roots": ["."]}
    write_config()
    touched = []
    original = Path.resolve
    monkeypatch.setattr(
        Path, "resolve", lambda self, *a, **k: (touched.append(str(self)), original(self))[1]
    )
    assert save(monitored_directories="data\n//server/share").status_code == 400
    assert touched and not any("server" in path for path in touched)


def test_allowed_roots(save, settings, write_config, tmp_path, key_directory):
    settings["dashboard"] = {"allowed_roots": ["roots", str(key_directory)]}
    write_config()
    (tmp_path / "roots" / "inside").mkdir(parents=True)
    key_directory.mkdir(exist_ok=True)
    assert "not an existing" in save(monitored_directories="data\nroots/missing").text
    assert "allowed_roots" in save(monitored_directories="data\nroots/../reports").text
    # Watching the keys would show them in events, and lock them on Windows.
    assert "key directory" in save(monitored_directories=f"data\n{key_directory}").text
    assert save(monitored_directories="data\nroots/inside").status_code == 303
    saved = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))
    assert saved["monitored_directories"] == ["data", "roots/inside"]
    assert saved["dashboard"] == settings["dashboard"]


@pytest.mark.skipif(sys.platform != "win32", reason="uses a Windows directory junction")
def test_link_out_of_the_allowed_root(save, settings, write_config, tmp_path):
    settings["dashboard"] = {"allowed_roots": ["roots"]}
    write_config()
    (tmp_path / "roots").mkdir()
    (tmp_path / "secret").mkdir()
    link = tmp_path / "roots" / "link"
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(tmp_path / "secret")],
        check=True,
        capture_output=True,
    )
    assert "leads outside" in save(monitored_directories="data\nroots/link").text


def test_added_directory_means_verification_stops(save, app, client, run, settings, write_config):
    """An exclusion added in the browser cannot silently hide a file."""
    run("baseline")
    save(exclude_patterns="*.tmp\n*.txt")
    post(client, "/verify")
    wait_for_verification(app)
    assert "Verification failed" in client.get("/files").text


def test_settings_do_not_show_the_key_directory(client, key_directory):
    for page in PAGES:
        assert str(key_directory) not in client.get(page).text


# Statistics, times and static files


def test_counts_agree_with_the_events(database):
    hours = (("01", 10), ("01", 11), ("02", 11))
    moments = [f"2026-01-{day}T{hour}:00:00+00:00" for day, hour in hours]
    database.add(make(timestamp=moment, severity=Severity.HIGH) for moment in moments)
    database.add([make("data/b", timestamp=moments[0])])
    database.add([make("data/c", timestamp=moments[0], event_type=EventType.FILE_CREATED)])
    summary = database.summarize()
    assert summary.by_severity == {Severity.HIGH: 3, Severity.INFO: 2}
    assert summary.by_type == {"FILE_MODIFIED": 4, "FILE_CREATED": 1}
    assert summary.files == {"FILE_MODIFIED": 2, "FILE_CREATED": 1}
    assert summary.by_time == {
        ("2026-01-01", Severity.INFO): 2,
        ("2026-01-01", Severity.HIGH): 2,
        ("2026-01-02", Severity.HIGH): 1,
    }
    since = EventFilter(since=datetime(2026, 1, 1, 11, tzinfo=UTC))
    late = database.summarize(since, hourly=True)
    assert late.by_time == {(f"2026-01-0{day}T11", Severity.HIGH): 1 for day in (1, 2)}
    assert late.files == {"FILE_MODIFIED": 1}


def test_counting_does_not_read_the_whole_table(database):
    """With a million events, the wrong plan took seconds instead of milliseconds."""
    connection = database._connection
    for query in (
        "SELECT substr(timestamp, 1, 10) AS m, severity, event_type, COUNT(*) FROM events "
        "WHERE timestamp >= '2026' GROUP BY m, +severity, +event_type",
        "SELECT event_type, COUNT(DISTINCT path) FROM events WHERE timestamp >= '2026' "
        "AND event_type IN ('FILE_CREATED') GROUP BY event_type",
        "SELECT COUNT(*) FROM events WHERE result = 'ALERT'",
        "SELECT * FROM events WHERE result = 'ALERT' ORDER BY id DESC LIMIT 50",
    ):
        plan = " ".join(row[-1] for row in connection.execute(f"EXPLAIN QUERY PLAN {query}"))
        assert "INDEX" in plan and "TEMP B-TREE FOR ORDER BY" not in plan, plan


def test_times():
    assert format_time("2026-01-01T02:00:00+02:00") == "2026-01-01 00:00:00"
    for wrong in ("", None, "x", "0001-01-01T00:00:00+14:00"):
        assert format_time(wrong) == "unknown"


def test_refreshed_parts_do_not_contain_the_chart_data():
    """app.js moves those parts into the page, and then still needs the data."""
    overview = (SRC / "dashboard/templates/overview.html").read_text(encoding="utf-8")
    script = (SRC / "dashboard/static/app.js").read_text(encoding="utf-8")
    assert 'id="chart-data"' in overview and '"chart-data"' in script


def test_everything_is_local():
    """The dashboard must work without internet, and tell nobody that it is used."""
    for path in (SRC / "dashboard").rglob("*"):
        if path.suffix in (".html", ".css") or path.name == "app.js":
            assert not re.search(r"(https?:)?//[a-z]", path.read_text(encoding="utf-8")), path


def test_other_commands_do_not_load_the_packages():
    loaded = "[m for m in ('flask', 'waitress', 'watchdog') if m in sys.modules]"
    code = f"import sys, src.main; print({loaded})"
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=SRC.parent, capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == "[]"


# The real server


def test_server(config_path, store, tmp_path, monkeypatch):
    """Start it as a user would, and stop it."""
    monkeypatch.setattr("src.security.password._METHOD", "scrypt:32768:8:1")
    PasswordStore(store).save(PASSWORD)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    # main() takes the project folder as a parameter only when called from Python.
    code = (
        "import sys, pathlib; from src.cli.commands import main; "
        "sys.exit(main(sys.argv[2:], pathlib.Path(sys.argv[1])))"
    )
    windows = sys.platform == "win32"
    process = subprocess.Popen(
        [sys.executable, "-c", code, str(tmp_path), "--config", str(config_path)]
        + ["dashboard", "--port", str(port)],
        cwd=SRC.parent,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0,
    )
    try:
        assert f"http://127.0.0.1:{port}/" in process.stdout.readline()
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10) as response:
            assert response.url.endswith("/login")
            assert response.headers["Server"] is None
        with pytest.raises(urllib.error.HTTPError) as caught:
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/login", headers={"Host": "attacker.example"}
            )
            urllib.request.urlopen(request, timeout=10)
        assert caught.value.code == 400
        # No other program can share the port to receive passwords.
        with socket.socket() as thief:
            thief.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with pytest.raises(OSError):
                thief.bind(("127.0.0.1", port))
    finally:
        if windows:
            import signal

            process.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            process.terminate()
        output, _ = process.communicate(timeout=20)
    assert "Dashboard stopped" in output
    assert process.returncode == EXIT_OK


def test_port_in_use(run, store, capsys):
    PasswordStore(store).save(PASSWORD)
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))
        other.listen()
        assert run("dashboard", "--port", str(other.getsockname()[1])) == EXIT_FAILURE
    assert "cannot use port" in capsys.readouterr().err


def test_unexpected_error_reveals_nothing(app, client, monkeypatch):
    app.testing = False
    app.logger.setLevel(logging.CRITICAL)

    def fail(*args):
        raise RuntimeError("secret detail")

    monkeypatch.setattr("src.dashboard.views.split_period", fail)
    response = client.get("/")
    assert response.status_code == 500
    assert "secret detail" not in response.text


# The overall state on the overview


def test_posture():
    from src.dashboard.views import posture
    from src.reporting.verification import BaselineState, MonitorState

    running = MonitorState("good", "Running")
    authentic = BaselineState("good", "Authentic, version 1", "")
    clean = type("Latest", (), {"findings": []})()
    quiet = {level: 0 for level in Severity}

    good = posture(running, authentic, clean, "", quiet, "7 days")
    assert good.level == "good" and good.title == "No problems found"

    with_differences = type("Latest", (), {"findings": [1, 2]})()
    review = posture(MonitorState("warning", "Not running"), authentic, with_differences, "",
                     {**quiet, Severity.HIGH: 1}, "7 days")
    assert review.level == "warning"
    assert review.reasons == (
        "Monitor: not running", "2 differences to review", "1 high event in the last 7 days"
    )

    tampered_baseline = BaselineState("critical", "Tampered", "x")
    tampered = posture(running, tampered_baseline, None, "", quiet, "7 days")
    assert tampered.level == "critical" and tampered.title == "Attention needed"
    assert tampered.reasons == (
        "Baseline: tampered", "No verification against the current baseline"
    )
    assert posture(running, authentic, None, "forged", quiet, "24 hours").level == "critical"
    critical = posture(running, authentic, clean, "", {**quiet, Severity.CRITICAL: 3}, "7 days")
    assert critical.reasons == ("3 critical events in the last 7 days",)


def test_severity_mix():
    from src.dashboard.views import severity_mix

    mix = severity_mix({Severity.CRITICAL: 1, Severity.HIGH: 1, Severity.MEDIUM: 0,
                        Severity.LOW: 1, Severity.INFO: 1})
    assert [(part["key"], part["count"], part["percent"]) for part in mix] == [
        ("critical", 1, 25.0), ("high", 1, 25.0), ("medium", 0, 0.0), ("low", 2, 50.0)
    ]
    assert all(part["percent"] == 0 for part in severity_mix(dict.fromkeys(Severity, 0)))


def test_overview_sections(client, run, data, database):
    run("baseline")
    (data / "tool.ps1").write_bytes(b"x")
    run("verify")
    database.add([make("data/a.txt"), make("data/a.txt"), make("data/b.txt")])
    page = client.get("/").text
    assert "Review recommended" in page and "1 difference to review" in page
    assert "Severity mix" in page and 'class="fill-high"' in page
    paths = re.findall(r'class="bar-label">([^<]+)</a>', page)
    assert paths[0] == "data/a.txt"
    assert "Latest alerts" in page and "data/tool.ps1" in page
