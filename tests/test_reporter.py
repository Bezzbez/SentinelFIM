"""Tests for src/reporting/reporter.py and src/storage/logger_config.py."""

import json
from dataclasses import replace

import pytest

from src.core.models import Category, FileResult, VerificationResult
from src.reporting.reporter import (
    LATEST_FILENAME,
    ResultError,
    load_latest,
    render_json,
    render_txt,
    save_latest,
    save_report,
)
from src.storage.logger_config import LOG_FILENAME, close_logger, configure_logger, log_verification

FORGED_NAME = "data/x\n[UNCHANGED] data/\u202efake\udcff"


@pytest.fixture
def result():
    return VerificationResult(
        verified_at="2026-01-02T00:00:00+00:00",
        baseline_created_at="2026-01-01T00:00:00+00:00",
        results=(
            FileResult("data/a.txt", Category.UNCHANGED, "a" * 64, "a" * 64),
            FileResult("data/b.txt", Category.MODIFIED, "b" * 64, "c" * 64),
            FileResult(FORGED_NAME, Category.NEW, None, "d" * 64),
            FileResult("data/e.txt", Category.ERROR, "e" * 64, None, "Permission denied"),
        ),
        skipped_links=("data/link",),
    )


def test_json_report(result):
    report = json.loads(render_json(result))
    assert report["summary"]["UNCHANGED"] == 1
    assert [f["category"] for f in report["findings"]] == ["MODIFIED", "NEW", "ERROR"]
    assert all(f["recommended_action"] for f in report["findings"])
    assert report["findings"][1]["path"] == FORGED_NAME
    assert report["skipped_links"] == ["data/link"]


def test_txt_report(result):
    text = render_txt(result)
    assert "[MODIFIED] data/b.txt" in text
    assert "Permission denied" in text
    assert "data/link" in text
    assert "data/a.txt" not in text


def test_file_name_cannot_forge_txt_lines(result):
    text = render_txt(result)
    assert not any(line.startswith("[UNCHANGED]") for line in text.splitlines())
    assert "\u202e" not in text


@pytest.mark.parametrize("category", [c for c in Category if c is not Category.UNCHANGED])
def test_every_finding_has_a_recommended_action(category):
    result = VerificationResult("now", "before", (FileResult("data/x", category),))
    assert json.loads(render_json(result))["findings"][0]["recommended_action"]


@pytest.mark.parametrize(("report_format", "render"), [("json", render_json), ("txt", render_txt)])
def test_save_report(result, tmp_path, report_format, render):
    path = save_report(result, tmp_path / "reports", report_format)
    assert path.suffix == f".{report_format}"
    assert path.read_text(encoding="utf-8") == render(result)


def test_rejects_unknown_format(result, tmp_path):
    with pytest.raises(ValueError, match="format"):
        save_report(result, tmp_path, "../x")


def test_latest_verification_round_trip(result, tmp_path):
    save_latest(result, tmp_path)
    assert load_latest(tmp_path) == result


def test_missing_latest_verification(tmp_path):
    with pytest.raises(ResultError, match="run verify first"):
        load_latest(tmp_path)


@pytest.mark.parametrize(
    ("location", "value"),
    [
        (("format_version",), 2),
        (("extra",), 1),
        (("verified_at",), "now"),
        (("baseline_created_at",), None),
        (("results",), {}),
        (("results", 0), "x"),
        (("results", 0, "path"), 1),
        (("results", 0, "detail"), None),
        (("results", 0, "category"), "FINE"),
        (("results", 0, "category"), []),
        (("results", 0, "current_sha256"), "abc"),
        (("skipped_links",), "x"),
    ],
)
def test_rejects_malformed_latest_verification(result, tmp_path, location, value):
    save_latest(result, tmp_path)
    path = tmp_path / LATEST_FILENAME
    document = json.loads(path.read_text(encoding="utf-8"))
    target = document
    for key in location[:-1]:
        target = target[key]
    target[location[-1]] = value
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ResultError, match="invalid"):
        load_latest(tmp_path)


def test_log_has_one_json_object_per_event(result, tmp_path):
    configure_logger(tmp_path)
    logger = configure_logger(tmp_path)  # a second call must not duplicate events
    try:
        log_verification(logger, result)
        lines = (tmp_path / LOG_FILENAME).read_text(encoding="utf-8").splitlines()
    finally:
        close_logger(logger)
    events = [json.loads(line) for line in lines]
    assert [e["event"] for e in events] == ["finding"] * 3 + ["verification_completed"]
    assert [e["level"] for e in events[:3]] == ["WARNING", "WARNING", "ERROR"]
    assert events[1]["path"] == FORGED_NAME
    required = {"timestamp", "path", "category", "baseline_sha256", "current_sha256", "status"}
    assert required <= events[0].keys()


def test_excluded_items_are_listed(result):
    result = replace(result, excluded=("data/x.tmp",))
    assert "data/x.tmp" in render_txt(result)
    assert json.loads(render_json(result))["excluded"] == ["data/x.tmp"]


def test_loads_a_verification_written_by_fims_1(result, tmp_path):
    save_latest(result, tmp_path)
    path = tmp_path / LATEST_FILENAME
    document = json.loads(path.read_text(encoding="utf-8"))
    del document["excluded"]
    path.write_text(json.dumps(document), encoding="utf-8")
    assert load_latest(tmp_path) == result
