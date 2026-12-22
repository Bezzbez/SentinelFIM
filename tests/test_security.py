"""End-to-end security tests that cross several modules.

Most security tests are next to the code they test; docs/TESTING.md lists them all.
These follow data from a real file, or a typed password, through every command and
file that FIMS writes.
"""

import re
import sqlite3

import pytest

from src.cli.commands import EXIT_FINDINGS, EXIT_OK, main
from src.dashboard.app import create_app
from src.security.key_manager import TrustStore
from src.security.password import PasswordStore
from src.storage.database import DATABASE_FILENAME
from src.storage.logger_config import close_logger, configure_logger

PASSWORD = "correct horse battery"
WRONG_PASSWORD = "Wrong-Password-4c1d9e"
CONTENT = b"FILE-CONTENT-7f3a2b"
# Names that Windows and POSIX both allow, aimed at SQL, templates, formats and terminals.
HOSTILE_NAMES = (
    "x'); DROP TABLE events;--.txt",
    "{{ 7+7 }}.txt",
    "%s%n%x.txt",
    "\u202etxt.exe",
    "a\u200bb.txt",
)


@pytest.fixture(autouse=True)
def fast_hashing(monkeypatch):
    monkeypatch.setattr("src.security.password._METHOD", "scrypt:1024:8:1")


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
def client(config, config_path, tmp_path, store):
    PasswordStore(store).save(PASSWORD)
    logger = configure_logger(config.log_directory)
    app = create_app(config, config_path, tmp_path, store, logger)
    app.testing = True
    yield app.test_client()
    close_logger(logger)


def token(client, page):
    return re.search(r'name="form_token" value="([^"]+)"', client.get(page).text)[1]


def log_in(client, password):
    return client.post("/login", data={"password": password, "form_token": token(client, "/login")})


def written_files(*directories):
    for directory in directories:
        for path in directory.rglob("*"):
            if path.is_file():
                yield path, path.read_bytes()


def test_passwords_are_never_written(client, run, tmp_path, key_directory, capsys):
    for _ in range(7):  # enough to be locked out, which is recorded as an event
        log_in(client, WRONG_PASSWORD)
    client.application.extensions["fims"].passwords._blocked_until = None  # end the lockout
    assert log_in(client, PASSWORD).status_code == 303
    run("events")
    captured = capsys.readouterr()
    for password in (PASSWORD, WRONG_PASSWORD):
        assert password not in captured.out + captured.err
        for encoded in (password.encode(), password.encode("utf-16-le")):
            for path, content in written_files(tmp_path, key_directory):
                assert encoded not in content, path
    assert run("events", "--type", "LOGIN_BLOCKED") == EXIT_OK
    assert "LOGIN_BLOCKED" in capsys.readouterr().out


def test_file_content_never_leaves_the_file(run, data, tmp_path, key_directory, capsys):
    (data / "secret.txt").write_bytes(CONTENT)
    run("baseline")
    (data / "secret.txt").write_bytes(CONTENT + b"-changed")
    (data / "new.txt").write_bytes(CONTENT + b"-new")
    assert run("verify") == EXIT_FINDINGS
    run("report", "--format", "json")
    run("report", "--summary")
    run("events")
    captured = capsys.readouterr()
    assert CONTENT not in (captured.out + captured.err).encode()
    for path, content in written_files(tmp_path, key_directory):
        if data not in path.parents:
            assert CONTENT not in content, path


def test_hostile_file_names_stay_text_everywhere(run, client, data, config, capsys):
    run("baseline")
    for name in HOSTILE_NAMES:
        try:
            (data / name).write_bytes(b"x")
        except OSError:
            pytest.skip(f"this file system refuses {name!r}")
    assert run("verify") == EXIT_FINDINGS
    run("report", "--summary")
    output = capsys.readouterr().out

    database = config.database_directory / DATABASE_FILENAME
    with sqlite3.connect(database) as connection:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
        stored = {row[0] for row in connection.execute("SELECT path FROM events")}
    connection.close()
    assert "events" in tables
    assert {f"data/{name}" for name in HOSTILE_NAMES} <= stored

    assert run("events", "--search", "DROP TABLE") == EXIT_OK
    found = capsys.readouterr().out
    assert "DROP TABLE events" in found and "{{ 7+7 }}" not in found
    assert "\u202e" not in output + found and "\\u202e" in output

    assert log_in(client, PASSWORD).status_code == 303
    for page in ("/events", "/files", "/alerts"):
        text = client.get(page).text
        assert "\u202e" not in text, page
    events = client.get("/events").text
    assert "{{ 7+7 }}.txt" in events and ">14<" not in events
    assert "DROP TABLE events;--.txt" in events.replace("&#39;", "'")
    summary = next(config.report_directory.glob("summary-*.txt")).read_text(encoding="utf-8")
    assert "\u202e" not in summary and "\\u202etxt.exe" in summary
