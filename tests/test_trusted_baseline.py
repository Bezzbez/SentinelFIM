"""Attacks on the baseline, its history and the stored verification."""

import hashlib
import hmac
import json
import os
import shutil
import stat
import sys
import threading

import pytest

from src.cli import commands as main_module
from src.cli.commands import EXIT_FAILURE, EXIT_FINDINGS, EXIT_OK, main
from src.core.authentication import (
    BASELINE,
    VERIFICATION,
    AuthenticationError,
    SigningKey,
    authenticate,
    sign,
)
from src.core.baseline import BaselineError, create_baseline, save_baseline
from src.core.scanner import scan
from src.reporting.reporter import LATEST_FILENAME
from src.security import key_manager, trusted_baseline
from src.security.key_manager import TrustError, TrustStore, generate_key
from src.security.trusted_baseline import (
    BaselineTamperedError,
    BaselineUnverifiableError,
    approve,
    fingerprint,
    load_trusted,
)


@pytest.fixture
def run(config, tmp_path):
    def run_command(*arguments):
        return main(["--config", str(tmp_path / "config.json"), *arguments], tmp_path)

    return run_command


@pytest.fixture
def path(config):
    return config.baseline_directory / "baseline.json"


@pytest.fixture
def store(config, tmp_path):
    return TrustStore.for_project(config, tmp_path / "config.json", tmp_path)


@pytest.fixture
def last_event(config):
    def read():
        lines = (config.log_directory / "fims.log").read_text(encoding="utf-8").splitlines()
        events = [json.loads(line) for line in lines]
        return [e for e in events if e["event"] == "security_event"][-1]["event_type"]

    return read


def edit(path, change):
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document)
    path.write_text(json.dumps(document), encoding="utf-8")


# Authentication


def test_tag_matches_an_independent_computation():
    key = SigningKey("id", "2026-01-01T00:00:00+00:00", b"k" * 32)
    message = b'FIMS baseline\n{"a":"\\u00e9","b":1}'
    expected = hmac.digest(b"k" * 32, message, hashlib.sha256).hex()
    assert sign({"b": 1, "a": "é"}, key, BASELINE)["authentication"]["tag"] == expected


def test_only_the_right_key_and_purpose_are_accepted():
    key = generate_key()
    document = sign({"a": 1}, key, BASELINE)
    assert authenticate(document, key, BASELINE) == {"a": 1}
    same_id = SigningKey(key.key_id, key.created_at, b"x" * 32)
    attempts = ((key, VERIFICATION), (same_id, BASELINE), (generate_key(), BASELINE))
    for wrong_key, purpose in attempts:
        with pytest.raises(AuthenticationError):
            authenticate(document, wrong_key, purpose)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("tag", None),
        ("tag", ""),
        ("tag", "é" * 64),
        ("algorithm", "none"),
        ("key_id", []),
        ("extra", 1),
    ],
)
def test_malformed_authentication_is_rejected(name, value):
    key = generate_key()
    document = sign({"a": 1}, key, BASELINE)
    document["authentication"][name] = value
    with pytest.raises(AuthenticationError):
        authenticate(document, key, BASELINE)


def test_comparison_takes_constant_time(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "src.core.authentication.hmac.compare_digest", lambda a, b: calls.append(1) or True
    )
    key = generate_key()
    authenticate(sign({}, key, BASELINE), key, BASELINE)
    assert calls == [1]


# Attacks on the baseline


def test_forged_baseline_is_detected(run, data, path, last_event, capsys):
    run("baseline")
    (data / "a.txt").write_bytes(b"EVIL!")
    info = (data / "a.txt").stat()

    def forge(document):
        document["files"]["data/a.txt"].update(
            sha256=hashlib.sha256(b"EVIL!").hexdigest(), mtime_ns=info.st_mtime_ns
        )

    edit(path, forge)
    assert run("verify") == EXIT_FAILURE
    assert "changed or damaged" in capsys.readouterr().err
    assert last_event() == "BASELINE_TAMPERED"


@pytest.mark.parametrize("field", ["version", "created_at", "reason", "scope", "files"])
def test_every_field_is_authenticated(run, path, store, field):
    run("baseline")
    edit(path, lambda document: document.update({field: None}))
    with pytest.raises(BaselineTamperedError):
        load_trusted(path, store)


def test_layout_does_not_matter(run, path, store):
    run("baseline")
    edit(path, lambda document: None)  # written again, without indentation
    assert load_trusted(path, store).authenticated


def test_old_authentic_baseline_is_refused(run, data, path, last_event, capsys):
    run("baseline")
    old = path.read_bytes()
    (data / "a.txt").write_bytes(b"patched")
    run("baseline", "--overwrite")
    path.write_bytes(old)
    assert run("verify") == EXIT_FAILURE
    assert "old baseline was put back" in capsys.readouterr().err
    assert last_event() == "BASELINE_TAMPERED"


def test_removing_the_authentication_is_refused(run, config, path, last_event):
    run("baseline")
    save_baseline(create_baseline(scan(config)), path, overwrite=True)  # valid format 1
    assert run("verify") == EXIT_FAILURE
    assert last_event() == "BASELINE_TAMPERED"


def test_deleting_the_baseline_is_noticed(run, path, last_event):
    run("baseline")
    path.unlink()
    assert run("verify") == EXIT_FAILURE
    assert last_event() == "BASELINE_VERIFICATION_FAILED"
    assert run("baseline") == EXIT_FAILURE  # creating a new one would hide it
    assert run("baseline", "--replace-untrusted") == EXIT_OK
    assert run("verify") == EXIT_OK


def test_configuration_cannot_point_to_another_baseline(
    run, config, settings, write_config, tmp_path, last_event
):
    run("baseline")
    settings["baseline_directory"] = "elsewhere"
    forged = write_config()
    save_baseline(create_baseline(scan(forged)), tmp_path / "elsewhere" / "baseline.json")
    assert run("verify") == EXIT_FAILURE
    assert last_event() == "BASELINE_TAMPERED"
    assert run("baseline", "--overwrite") == EXIT_FAILURE


def test_baseline_of_another_project_is_refused(run, path, store):
    run("baseline")
    foreign = generate_key()
    baseline = load_trusted(path, store)
    save_baseline(baseline, path, overwrite=True, key=foreign)
    with pytest.raises(BaselineTamperedError, match="unknown key"):
        load_trusted(path, store)


def test_damaged_baseline(run, path, last_event):
    run("baseline")
    path.write_bytes(path.read_bytes()[:100])
    assert run("verify") == EXIT_FAILURE
    assert last_event() == "BASELINE_VERIFICATION_FAILED"


def test_lost_key_is_explained(run, key_directory, capsys):
    run("baseline")
    shutil.rmtree(key_directory)
    assert run("verify") == EXIT_FAILURE
    assert "no key for baseline" in capsys.readouterr().err


def test_untrusted_baseline_is_only_replaced_explicitly(run, path, config, capsys):
    run("baseline")
    edit(path, lambda document: document.update(reason="forged"))
    forged = path.read_bytes()
    assert run("baseline", "--overwrite") == EXIT_FAILURE
    assert "--replace-untrusted" in capsys.readouterr().err
    assert path.read_bytes() == forged
    assert run("baseline", "--replace-untrusted") == EXIT_OK
    (evidence,) = (config.baseline_directory / "history").glob("baseline-unverified-*")
    assert evidence.read_bytes() == forged


# Baselines from FIMS 1.x


def test_unsigned_baseline_still_works_with_a_warning(run, config, path, capsys):
    save_baseline(create_baseline(scan(config)), path)
    assert run("verify") == EXIT_OK
    captured = capsys.readouterr()
    assert "not authenticated" in captured.err
    assert "NOT AUTHENTICATED" in captured.out

    assert run("baseline", "--overwrite") == EXIT_OK
    capsys.readouterr()
    assert run("verify") == EXIT_OK
    captured = capsys.readouterr()
    assert "version 1, authenticated" in captured.out
    assert captured.err == ""


# Approval


def test_accepted_changes_are_shown(run, data, settings, write_config, capsys):
    run("baseline")
    (data / "a.txt").write_bytes(b"changed")
    settings["exclude_patterns"].append("b.*")
    write_config()
    assert run("baseline", "--overwrite") == EXIT_OK
    output = capsys.readouterr().out
    assert "[MODIFIED] data/a.txt" in output
    assert "[DELETED] data/sub/b.txt" in output
    assert "+ exclude_patterns: b.*" in output


@pytest.mark.parametrize(
    ("answer", "code"), [("y", EXIT_OK), ("", EXIT_FAILURE), (EOFError(), EXIT_FAILURE)]
)
def test_confirmation(run, data, path, monkeypatch, answer, code):
    run("baseline")
    before = path.read_bytes()
    (data / "a.txt").write_bytes(b"changed")

    def reply(prompt):
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", reply)
    assert run("baseline", "--overwrite") == code
    assert (path.read_bytes() == before) is (code == EXIT_FAILURE)
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("asked despite --yes"))
    assert run("baseline", "--overwrite", "--yes") == EXIT_OK


def test_baseline_changed_during_the_review_is_not_replaced(run, path, monkeypatch, capsys):
    run("baseline")
    real_scan = main_module.scan

    def scan_while_someone_writes(config):
        path.write_bytes(path.read_bytes() + b" ")
        return real_scan(config)

    monkeypatch.setattr(main_module, "scan", scan_while_someone_writes)
    assert run("baseline", "--overwrite") == EXIT_FAILURE
    assert "changed in the meantime" in capsys.readouterr().err


def test_only_one_of_two_simultaneous_creations_succeeds(config, path, store):
    baseline = create_baseline(scan(config))
    results = []

    def create():
        try:
            results.append(approve(baseline, path, store, expected=None).version)
        except BaselineError:
            results.append("refused")

    threads = [threading.Thread(target=create) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results, key=str) == [1, "refused", "refused", "refused"]
    assert load_trusted(path, store).version == 1


@pytest.mark.parametrize("step", ["save_baseline", "last_record"])
def test_interrupted_approval_leaves_a_valid_baseline(run, config, path, store, monkeypatch, step):
    run("baseline")
    baseline = create_baseline(scan(config))
    if step == "save_baseline":

        def fail(*args, **kwargs):
            raise KeyboardInterrupt

        monkeypatch.setattr(trusted_baseline, "save_baseline", fail)
        expected_version = 1
    else:
        real_save = store.save

        def fail_at_the_end(record):
            if record.pending is None:
                raise KeyboardInterrupt
            real_save(record)

        monkeypatch.setattr(store, "save", fail_at_the_end)
        expected_version = 2
    with pytest.raises(KeyboardInterrupt):
        approve(baseline, path, store, expected=fingerprint(path))
    monkeypatch.undo()
    monkeypatch.setenv(key_manager.DIRECTORY_VARIABLE, str(store.directory))

    assert load_trusted(path, store).version == expected_version
    assert approve(baseline, path, store, expected=fingerprint(path)).version == 3


# History and key rotation


def test_history(run, data, path, config, capsys):
    run("baseline", "--reason", "first")
    (data / "a.txt").write_bytes(b"changed")
    run("baseline", "--overwrite", "--reason", "patch\nbaseline-v000009.json: authentic")
    run("baseline", "--overwrite")
    capsys.readouterr()
    assert run("history") == EXIT_OK
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("baseline-v000001.json: authentic")
    assert lines[0].endswith("reason: first")

    history = config.baseline_directory / "history"
    edit(history / "baseline-v000001.json", lambda document: document.update(reason="x"))
    (history / "baseline-v000002.json").unlink()
    assert run("history") == EXIT_FINDINGS
    output = capsys.readouterr().out
    assert "v000001.json: PROBLEM" in output
    assert "v000002.json: PROBLEM: missing" in output


def test_archived_versions_cannot_be_swapped(run, config, capsys):
    for _ in range(3):
        run("baseline", "--overwrite")
    history = config.baseline_directory / "history"
    shutil.copy(history / "baseline-v000001.json", history / "baseline-v000002.json")
    assert run("history") == EXIT_FINDINGS
    assert "does not match the version" in capsys.readouterr().out


def test_key_rotation(run, path, store, capsys):
    run("baseline")
    old_key = store.load().current_key
    old = json.loads(path.read_text(encoding="utf-8"))
    assert run("key", "rotate") == EXIT_OK
    record = store.load()
    assert record.current_key.secret != old_key.secret
    assert run("verify") == EXIT_OK
    assert run("history") == EXIT_OK  # the old key still checks the old baseline

    # Someone who has the old key cannot sign the current version with it.
    old.pop("authentication")
    old["version"] = record.current.version
    path.write_text(json.dumps(sign(old, old_key, BASELINE)), encoding="utf-8")
    assert run("verify") == EXIT_FAILURE


def test_rotation_needs_a_trusted_baseline(run, config, path, capsys):
    save_baseline(create_baseline(scan(config)), path)
    assert run("key", "rotate") == EXIT_FAILURE
    run("baseline", "--overwrite")
    edit(path, lambda document: document.update(reason="forged"))
    assert run("key", "rotate") == EXIT_FAILURE


# The stored verification


def test_forged_verification_is_not_reported(run, data, config, capsys):
    run("baseline")
    (data / "a.txt").write_bytes(b"EVIL")
    run("verify")
    assert run("report") == EXIT_OK
    latest = config.report_directory / LATEST_FILENAME
    edit(latest, lambda document: document["results"][0].update(category="UNCHANGED"))
    assert run("report") == EXIT_FAILURE
    assert "run verify again" in capsys.readouterr().err
    edit(latest, lambda document: document.pop("authentication"))
    assert run("report") == EXIT_FAILURE


# The key directory


def test_secret_never_appears_in_output_or_project_files(run, store, tmp_path, capsys):
    run("baseline")
    run("verify")
    run("report")
    run("key", "rotate")
    run("key", "show")
    run("history")
    captured = capsys.readouterr()
    keys = store.load().keys.values()
    assert len(keys) == 2
    for key in keys:
        secret = key.secret.hex()
        assert secret not in captured.out + captured.err + repr(key)
        for file in tmp_path.rglob("*"):
            assert file.is_dir() or secret.encode() not in file.read_bytes()


@pytest.mark.parametrize("name", ["", "data/keys", "baselines", "logs/keys"])
def test_key_directory_inside_the_project_is_refused(run, tmp_path, monkeypatch, capsys, name):
    monkeypatch.setenv(key_manager.DIRECTORY_VARIABLE, str(tmp_path / name))
    assert run("baseline") == EXIT_FAILURE
    assert "outside the project" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("location", "value"),
    [
        (("format_version",), 2),
        (("project",), "other"),
        (("keys",), []),
        (("current",), {"version": 0, "key_id": "x"}),
        (("current", "key_id"), "unknown"),
        (("current", "version"), True),
        (("pending",), 1),
    ],
)
def test_malformed_trust_record(run, store, location, value):
    run("baseline")

    def damage(document):
        for name in location[:-1]:
            document = document[name]
        document[location[-1]] = value

    edit(store.path, damage)
    with pytest.raises(TrustError):
        store.load()
    assert run("verify") == EXIT_FAILURE
    assert run("baseline", "--overwrite") == EXIT_FAILURE


def test_error_about_a_malformed_key_does_not_show_it(run, store, capsys):
    run("baseline")
    edit(store.path, lambda d: [k.update(secret="secret-value") for k in d["keys"].values()])
    assert run("verify") == EXIT_FAILURE
    assert "secret-value" not in capsys.readouterr().err


def test_unreadable_record_does_not_count_as_absent(run, path, store, monkeypatch):
    run("baseline")

    def deny(path):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(key_manager, "read_json", deny)
    with pytest.raises(BaselineUnverifiableError):
        load_trusted(path, store)


def test_record_that_cannot_be_examined_does_not_count_as_absent(run, path, store, monkeypatch):
    run("baseline")
    real_lstat = type(store.path).lstat

    def deny(self):
        if self == store.path:
            raise PermissionError(13, "Permission denied")
        return real_lstat(self)

    monkeypatch.setattr(type(store.path), "lstat", deny)
    with pytest.raises(BaselineUnverifiableError):
        load_trusted(path, store)


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows refuses the replacement")
def test_file_read_briefly_by_another_program_is_still_replaced(run, path):
    run("baseline")
    stream = open(path, "rb")  # as an antivirus would
    timer = threading.Timer(0.3, stream.close)
    timer.start()
    assert run("baseline", "--overwrite") == EXIT_OK
    timer.join()


def test_reading_while_approving_never_fails(config, path, store):
    baseline = create_baseline(scan(config))
    approve(baseline, path, store, expected=None)
    done = threading.Event()
    failures = []

    def read():
        while not done.is_set():
            try:
                load_trusted(path, store)
                store.read()
            except Exception as exc:
                failures.append(exc)

    threads = [threading.Thread(target=read) for _ in range(3)]
    for thread in threads:
        thread.start()
    try:
        for _ in range(50):
            approve(baseline, path, store, expected=fingerprint(path))
    finally:
        done.set()
        for thread in threads:
            thread.join()
    assert failures == []


def test_default_directory_is_private_to_the_account(monkeypatch, tmp_path):
    monkeypatch.delenv(key_manager.DIRECTORY_VARIABLE)
    variable = "LOCALAPPDATA" if sys.platform == "win32" else "XDG_DATA_HOME"
    monkeypatch.setenv(variable, str(tmp_path))
    assert key_manager.default_directory().parent == tmp_path


@pytest.mark.skipif(sys.platform != "win32", reason="Windows access lists")
def test_key_directory_access_list(run, key_directory):
    import subprocess

    run("baseline")
    for path in (key_directory, *key_directory.iterdir()):
        output = subprocess.run(["icacls", str(path)], capture_output=True, text=True).stdout
        entries = [line for line in output.replace(str(path), "").splitlines() if ":(" in line]
        assert len(entries) == 3  # the system, administrators and the owner


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_key_directory_permissions(run, store):
    run("baseline")
    assert stat.S_IMODE(store.directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    os.chmod(store.path, 0o644)
    with pytest.raises(TrustError, match="other accounts"):
        store.load()
