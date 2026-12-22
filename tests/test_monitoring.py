"""Integration tests: the monitor with real notifications from the system."""

import json
import os
import signal
import subprocess
import sys
import threading
import time
from contextlib import nullcontext
from pathlib import Path

import pytest

from src.cli.commands import EXIT_FAILURE, EXIT_FINDINGS, EXIT_OK, main
from src.core.baseline import create_baseline, save_baseline
from src.core.scanner import scan
from src.realtime.service import MonitorService
from src.realtime.status import (
    STATUS_FILENAME,
    MonitorLock,
    StatusError,
    is_locked,
    read_status,
    write_status,
)
from src.security.key_manager import TrustStore
from src.security.trusted_baseline import approve, fingerprint, load_trusted
from src.storage.database import DATABASE_FILENAME, EventStore

TIMEOUT = 20
PROJECT = Path(__file__).parent.parent


def wait_for(condition):
    deadline = time.monotonic() + TIMEOUT
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.05)


class RunningMonitor:
    def __init__(self, config, baseline=None, reload_baseline=None):
        self.events = []
        self.failure = None
        self.stop_event = threading.Event()
        self.ready = threading.Event()
        baseline = baseline or create_baseline(scan(config))
        self.service = MonitorService(config, baseline, self.events.append, reload_baseline)
        self.thread = threading.Thread(target=self._run)

    def _run(self):
        try:
            self.service.run(self.stop_event, self.ready.set)
        except BaseException as exc:
            self.failure = exc

    def start(self):
        self.thread.start()
        wait_for(lambda: self.ready.is_set() or self.failure)
        return self

    def stop(self):
        self.stop_event.set()
        self.thread.join(TIMEOUT)
        assert not self.thread.is_alive()
        assert self.failure is None

    def seen(self, event_type, path=None):
        return any(e.event_type == event_type and e.path == path for e in self.events)

    def wait(self, event_type, path=None):
        wait_for(lambda: self.seen(event_type, path))


@pytest.fixture
def fast(settings):
    settings["monitoring"] = {"debounce_seconds": 0.2, "reconcile_interval_seconds": 3600}


@pytest.fixture
def monitor(fast, config):
    running = RunningMonitor(config).start()
    yield running
    running.stop()


def test_real_changes_are_reported(monitor, data):
    (data / "a.txt").write_bytes(b"changed")
    monitor.wait("FILE_MODIFIED", "data/a.txt")
    (data / "new.txt").write_bytes(b"x")
    monitor.wait("FILE_CREATED", "data/new.txt")
    (data / "new.txt").rename(data / "sub" / "moved.txt")
    wait_for(lambda: any(e.path == "data/sub/moved.txt" for e in monitor.events))
    (data / "sub" / "b.txt").unlink()
    monitor.wait("FILE_DELETED", "data/sub/b.txt")


def test_rename_is_reported_as_a_move(monitor, data):
    (data / "a.txt").rename(data / "z.txt")
    monitor.wait("FILE_MOVED", "data/z.txt")
    assert not monitor.seen("FILE_DELETED", "data/a.txt")


def test_hashing_does_not_cause_more_events(monitor, data):
    (data / "a.txt").write_bytes(b"changed")
    monitor.wait("FILE_MODIFIED", "data/a.txt")
    time.sleep(3)
    assert [e.event_type for e in monitor.events] == ["FILE_MODIFIED"]


def test_burst_is_complete(monitor, data):
    expected = {f"data/burst/{number}" for number in range(500)}
    (data / "burst").mkdir()
    for path in expected:
        (data.parent / path).write_bytes(b"x")
    wait_for(lambda: expected <= {e.path for e in monitor.events})
    created = [e.path for e in monitor.events if e.event_type == "FILE_CREATED"]
    assert len(created) == len(set(created)) == 500


def test_overflow_is_reported_and_recovered(settings, fast, write_config, data):
    settings["monitoring"]["max_pending_paths"] = 100
    monitor = RunningMonitor(write_config()).start()
    try:
        expected = {f"data/{number}" for number in range(400)}
        for path in expected:
            (data.parent / path).write_bytes(b"x")
        wait_for(lambda: expected <= {e.path for e in monitor.events})
        monitor.wait("MONITORING_RESTORED")
        assert monitor.seen("MONITORING_INTERRUPTED")
    finally:
        monitor.stop()


def test_periodic_scan_works_without_notifications(settings, write_config, data, monkeypatch):
    settings["monitoring"] = {"reconcile_interval_seconds": 5}
    monkeypatch.setattr("src.realtime.watcher._Handler.on_any_event", lambda *args: None)
    monitor = RunningMonitor(write_config()).start()
    try:
        (data / "a.txt").write_bytes(b"changed")
        monitor.wait("FILE_MODIFIED", "data/a.txt")
        assert monitor.events[0].source == "RECONCILIATION"
    finally:
        monitor.stop()


def test_replaced_directory_is_noticed_and_watched_again(monitor, data, tmp_path):
    data.rename(tmp_path / "moved")
    monitor.wait("MONITORING_INTERRUPTED", "data")
    monitor.wait("FILE_DELETED", "data/a.txt")
    data.mkdir()
    monitor.wait("MONITORING_RESTORED", "data")
    (data / "after.txt").write_bytes(b"x")
    monitor.wait("FILE_CREATED", "data/after.txt")


def test_status_follows_the_monitor(monitor, config):
    assert read_status(config.log_directory)["state"] == "RUNNING"
    monitor.stop()
    status = read_status(config.log_directory)
    assert status["state"] == "STOPPED"
    assert status["last_reconciliation"]


@pytest.mark.parametrize(
    ("stopped_by", "raised"),
    [(RuntimeError("monitoring failed"), RuntimeError), (KeyboardInterrupt(), OSError)],
)
def test_failure_to_record_the_stop_hides_no_error(fast, config, monkeypatch, stopped_by, raised):
    service = MonitorService(config, create_baseline(scan(config)), lambda event: None)
    write = service._try_write_status

    def write_status_except_stopped(state):
        if state == "STOPPED":
            raise OSError("disk full")
        write(state)

    def loop(stop):
        raise stopped_by

    monkeypatch.setattr(service, "_try_write_status", write_status_except_stopped)
    monkeypatch.setattr(service, "_loop", loop)
    # An error that ended monitoring is reported, not the status; after Ctrl-C, the
    # status failure is the only problem, so it is reported.
    with pytest.raises(raised):
        service.run(threading.Event())
    assert read_status(config.log_directory)["state"] == "RUNNING"


def test_crash_is_reported_at_the_next_start(fast, config):
    values = {
        "started_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:00+00:00",
        "last_reconciliation": None,
        "directories": {},
        "pending_paths": 0,
        "events": {},
        "differs_from_baseline": 0,
    }
    write_status(config.log_directory, state="RUNNING", **values)
    monitor = RunningMonitor(config).start()
    monitor.stop()
    assert [e.event_type for e in monitor.events] == [
        "MONITORING_INTERRUPTED",
        "MONITORING_RESTORED",
    ]
    assert "2026-01-01" in monitor.events[0].detail


def test_only_one_monitor_can_hold_the_lock(tmp_path):
    assert not is_locked(tmp_path)
    with MonitorLock(tmp_path):
        assert is_locked(tmp_path)
        with pytest.raises(StatusError, match="already running"):
            MonitorLock(tmp_path).__enter__()
    assert not is_locked(tmp_path)


@pytest.mark.parametrize("content", ["{", "[]", "{}", '{"format_version": 2}'])
def test_malformed_status_is_rejected(config, tmp_path, content, capsys):
    config.log_directory.mkdir()
    (config.log_directory / STATUS_FILENAME).write_text(content, encoding="utf-8")
    with pytest.raises(StatusError):
        read_status(config.log_directory)
    assert main(["--config", str(tmp_path / "config.json"), "status"], tmp_path) == EXIT_FAILURE
    assert "invalid status" in capsys.readouterr().err


def test_status_without_a_monitor(config, tmp_path, capsys):
    assert main(["--config", str(tmp_path / "config.json"), "status"], tmp_path) == EXIT_FINDINGS
    assert "not running" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("running", "code", "message"),
    [(True, EXIT_OK, "running"), (False, EXIT_FINDINGS, "stopped unexpectedly")],
)
def test_status_output(config, tmp_path, capsys, running, code, message):
    write_status(
        config.log_directory,
        state="RUNNING",
        started_at="2026-01-01T00:00:00+00:00",
        updated_at="2026-01-02T00:00:00+00:00",
        last_reconciliation=None,
        directories={"data": None, "other\nMonitor: fine": "gone"},
        pending_paths=0,
        events={"FILE_CREATED": 3},
        differs_from_baseline=7,
    )
    with MonitorLock(config.log_directory) if running else nullcontext():
        assert main(["--config", str(tmp_path / "config.json"), "status"], tmp_path) == code
    output = capsys.readouterr().out
    assert message in output.splitlines()[0]
    assert "7 path(s)" in output
    assert "FILE_CREATED: 3" in output
    assert ("data: watched" in output) is running
    assert not any(line.startswith("Monitor: fine") for line in output.splitlines())


def test_monitor_needs_a_baseline(config, tmp_path, capsys):
    assert main(["--config", str(tmp_path / "config.json"), "monitor"], tmp_path) == EXIT_FAILURE
    assert "no baseline found" in capsys.readouterr().err


def test_monitor_without_watchdog_explains_what_to_install(config, tmp_path, capsys, monkeypatch):
    monkeypatch.delitem(sys.modules, "src.realtime.service", raising=False)
    monkeypatch.delitem(sys.modules, "src.realtime.watcher", raising=False)
    monkeypatch.setitem(sys.modules, "watchdog", None)
    monkeypatch.setitem(sys.modules, "watchdog.events", None)
    assert main(["--config", str(tmp_path / "config.json"), "monitor"], tmp_path) == EXIT_FAILURE
    assert "requirements.txt" in capsys.readouterr().err


def test_command_stops_cleanly_and_logs(settings, fast, write_config, data, tmp_path):
    # Absolute directories, because the command resolves relative ones elsewhere.
    settings["monitored_directories"] = [str(data)]
    for key in ("baseline_directory", "report_directory", "log_directory"):
        settings[key] = str(tmp_path / settings[key])
    config = write_config()
    save_baseline(create_baseline(scan(config)), config.baseline_directory / "baseline.json")
    windows = sys.platform == "win32"
    process = subprocess.Popen(
        [sys.executable, "-m", "src.main", "--config", str(tmp_path / "config.json"), "monitor"],
        cwd=PROJECT,
        stdout=subprocess.PIPE,
        text=True,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0,
    )
    try:
        assert "Monitoring" in process.stdout.readline()
        (data / "a.txt").write_bytes(b"changed")
        assert "FILE_MODIFIED" in process.stdout.readline()
        process.send_signal(signal.CTRL_BREAK_EVENT if windows else signal.SIGTERM)
        output, _ = process.communicate(timeout=TIMEOUT)
    finally:
        process.kill()
        process.wait()
    assert process.returncode == EXIT_FINDINGS
    assert "stopped after 1 event" in output
    assert read_status(config.log_directory)["state"] == "STOPPED"
    lines = (config.log_directory / "fims.log").read_text(encoding="utf-8").splitlines()
    logged = [json.loads(line) for line in lines]
    assert [e["event"] for e in logged] == [
        "monitoring_started",
        "security_event",
        "monitoring_stopped",
    ]
    assert logged[1]["event_type"] == "FILE_MODIFIED"
    with EventStore(config.database_directory / DATABASE_FILENAME) as store:
        (stored,) = store.find()
    assert stored.event_id == logged[1]["event_id"]


@pytest.fixture
def trusted(settings, write_config, data, tmp_path):
    """A running monitor that checks its authenticated baseline."""
    settings["monitoring"] = {"debounce_seconds": 0.2, "reconcile_interval_seconds": 3600}
    config = write_config()
    path = config.baseline_directory / "baseline.json"
    store = TrustStore.for_project(config, tmp_path / "config.json", tmp_path)
    baseline = approve(create_baseline(scan(config)), path, store, expected=None)
    monitor = RunningMonitor(config, baseline, lambda: load_trusted(path, store)).start()
    monitor.path, monitor.store, monitor.config = path, store, config
    yield monitor
    monitor.stop()


def test_violation_is_confirmed_by_an_authenticated_baseline(trusted, data):
    (data / "a.txt").write_bytes(b"changed")
    trusted.wait("FILE_MODIFIED", "data/a.txt")
    assert trusted.events[0].verification == "CONFIRMED_VIOLATION"
    trusted.events.clear()
    (data / "a.txt").write_bytes(b"alpha")  # the content that was approved
    trusted.wait("FILE_MODIFIED", "data/a.txt")
    assert trusted.events[0].verification == "VERIFIED_CHANGE"


def test_tampering_with_the_baseline_is_noticed_while_monitoring(trusted, data):
    original = trusted.path.read_bytes()
    trusted.path.write_bytes(original.replace(b"data/a.txt", b"data/x.txt"))
    trusted.wait("BASELINE_TAMPERED")
    (data / "a.txt").write_bytes(b"changed")  # still compared with the original baseline
    trusted.wait("FILE_MODIFIED", "data/a.txt")
    trusted.path.unlink()
    trusted.wait("BASELINE_VERIFICATION_FAILED")
    trusted.path.write_bytes(original)
    trusted.wait("BASELINE_UPDATED")


def test_newly_approved_baseline_is_adopted(trusted, data):
    (data / "a.txt").write_bytes(b"changed")
    trusted.wait("FILE_MODIFIED", "data/a.txt")
    baseline = create_baseline(scan(trusted.config))
    approve(baseline, trusted.path, trusted.store, expected=fingerprint(trusted.path))
    trusted.wait("BASELINE_UPDATED")
    assert not trusted.seen("BASELINE_TAMPERED")
    assert trusted.service._processor.differs_from_baseline == 0


def test_repeated_approvals_never_look_like_tampering(trusted):
    baseline = create_baseline(scan(trusted.config))
    for _ in range(30):
        approve(baseline, trusted.path, trusted.store, expected=fingerprint(trusted.path))
        time.sleep(0.1)
    wait_for(lambda: trusted.service._loaded.version == 31)
    assert {e.event_type for e in trusted.events} == {"BASELINE_UPDATED"}


def test_simulated_ransomware_is_critical(trusted, data):
    files = [data / f"document{number}.txt" for number in range(15)]
    for file in files:
        file.write_bytes(b"text")
    wait_for(lambda: all(trusted.seen("FILE_CREATED", f"data/{f.name}") for f in files))
    for file in files:
        file.write_bytes(b"encrypted")
        file.rename(file.with_name(f"{file.name}.locked"))
    wait_for(lambda: any("mass-rename" in e.rules for e in trusted.events))
    (alert,) = [e for e in trusted.events if "mass-rename" in e.rules]
    assert alert.severity == "CRITICAL"


def test_hidden_modification_is_an_alert(trusted, data):
    file = data / "a.txt"
    info = file.stat()
    file.write_bytes(b"ALPHA")
    os.utime(file, ns=(info.st_atime_ns, info.st_mtime_ns))
    trusted.wait("FILE_MODIFIED", "data/a.txt")
    (found,) = [e for e in trusted.events if e.path == "data/a.txt"]
    assert "time-not-updated" in found.rules
    assert (found.severity, found.result) == ("HIGH", "ALERT")


def test_copying_a_folder_is_not_an_alert(trusted, data):
    for number in range(80):
        (data / f"{number}.txt").write_bytes(b"x")
    wait_for(lambda: sum(e.event_type == "FILE_CREATED" for e in trusted.events) == 80)
    assert {e.result for e in trusted.events} == {"RECORDED"}
