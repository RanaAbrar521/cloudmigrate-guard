"""Behavior across ingestion, rule matching, CLI thresholds and exports."""

import csv
import html
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy

import pytest

from cloudmigrate_guard.api import analyze, scan_path
from cloudmigrate_guard.cli import main
from cloudmigrate_guard.contracts import LoadResult
from cloudmigrate_guard.loader import load_bytes
from cloudmigrate_guard.reporting import render


def raw_event(name="StopLogging", **overrides):
    event = {
        "eventID": "example-event-01",
        "eventTime": "2026-12-20T14:00:00Z",
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": name,
        "awsRegion": "us-east-1",
        "recipientAccountId": "111122223333",
        "userIdentity": {
            "type": "IAMUser",
            "accountId": "111122223333",
            "arn": "arn:aws:iam::111122223333:user/analyst",
            "userName": "analyst",
        },
        "requestParameters": {"name": "example-trail"},
        "sourceIPAddress": "192.0.2.10",
        "readOnly": False,
    }
    event.update(overrides)
    return event


def sample_report():
    current = load_bytes(json.dumps({"Records": [raw_event()]}).encode(), "events.json")
    return analyze(current, enable_anomaly=False)


def invoke(args):
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(args)
    return code, stdout.getvalue(), stderr.getvalue()


def test_evidence_has_no_raw_request_secrets():
    event = raw_event(requestParameters={"name": "example-trail", "password": "not-for-export"})
    report = analyze(load_bytes(json.dumps(event).encode()), enable_anomaly=False)
    exported = render(report, "json")
    assert "not-for-export" not in exported
    assert report["findings"][0]["rule_id"] == "CMG-001"
    assert report["findings"][0]["event_ids"][0] == report["evidence"][0]["event_id"]


def test_failed_changes_are_not_completed_changes():
    report = analyze(
        load_bytes(json.dumps(raw_event(errorCode="AccessDenied")).encode()), enable_anomaly=False
    )
    assert report["summary"]["findings_total"] == 0


def test_empty_scan_cannot_be_reported_clean():
    with pytest.raises(ValueError, match="No valid"):
        analyze(LoadResult())


def test_incomplete_baseline_disables_model():
    report = analyze(load_bytes(json.dumps(raw_event()).encode()), LoadResult(invalid_records=1))
    assert not report["complete"]
    assert report["anomaly"]["status"] == "disabled"
    assert "incomplete" in report["anomaly"]["reason"]


def test_json_report_round_trip_and_csv_status():
    report = sample_report()
    parsed = json.loads(render(report, "json"))
    assert parsed["display_filter"]["findings_shown"] == 1
    rows = list(csv.DictReader(io.StringIO(render(report, "csv"))))
    assert rows[0]["row_type"] == "summary"
    assert rows[0]["input_complete"] == "true"
    assert rows[1]["rule_id"] == "CMG-001"


def test_exports_neutralize_formulas_and_control_sequences():
    report = deepcopy(sample_report())
    report["findings"][0]["identity"] = '=HYPERLINK("bad")'
    report["findings"][0]["reason"] = "\x1b[31m<script>alert(1)</script>| x"
    rows = list(csv.DictReader(io.StringIO(render(report, "csv"))))
    assert rows[1]["identity"].startswith("'=")
    assert "\x1b" not in render(report, "text")
    assert "<script>" not in render(report, "markdown")
    assert "&#124;" in render(report, "markdown")


def test_markdown_export_keeps_untrusted_image_and_link_markup_literal():
    image = "![pixel](https://example.invalid/pixel)"
    link = "[open](https://example.invalid/review)"
    event = raw_event(eventID=image, requestParameters={"name": "\\" + link})
    report = analyze(load_bytes(json.dumps(event).encode()), enable_anomaly=False)
    assert report["input"]["events_used"] == 1
    exported = render(report, "markdown")
    assert image not in exported
    assert link not in exported
    assert "&#33;&#91;pixel&#93;&#40;" in exported
    assert "&#92;" in exported
    assert image in html.unescape(exported)
    assert link in html.unescape(exported)


def test_invalid_format_is_rejected():
    with pytest.raises(ValueError, match="Unsupported"):
        render(sample_report(), "xml")


def test_cli_json_threshold_and_default_success(tmp_path):
    source = tmp_path / "events.json"
    source.write_text(json.dumps(raw_event()))
    code, stdout, _ = invoke(["scan", str(source), "--format", "json", "--no-anomaly"])
    assert code == 0
    assert json.loads(stdout)["summary"]["findings_total"] == 1
    assert invoke(["scan", str(source), "--fail-on", "high", "--no-anomaly"])[0] == 1


def test_cli_filter_cannot_hide_failure_threshold(tmp_path):
    source = tmp_path / "events.json"
    source.write_text(
        json.dumps(
            raw_event(
                "CreateAccessKey",
                eventSource="iam.amazonaws.com",
                requestParameters={"userName": "test"},
            )
        )
    )
    code, stdout, _ = invoke(
        [
            "scan",
            str(source),
            "--min-severity",
            "critical",
            "--fail-on",
            "low",
            "--no-anomaly",
            "--format",
            "json",
        ]
    )
    report = json.loads(stdout)
    assert code == 1
    assert report["summary"]["findings_total"] > 0
    assert report["display_filter"]["minimum_severity"] == "critical"


def test_cli_invalid_input_returns_two(tmp_path):
    source = tmp_path / "events.json"
    source.write_text('{"Records": [')
    code, stdout, stderr = invoke(["scan", str(source)])
    assert code == 2
    assert not stdout
    assert "No valid" in stderr


def test_cli_partial_report_is_incomplete(tmp_path):
    source = tmp_path / "events.jsonl"
    source.write_text(json.dumps(raw_event()) + "\n{broken\n")
    code, stdout, _ = invoke(["scan", str(source), "--format", "json", "--no-anomaly"])
    assert code == 2
    assert json.loads(stdout)["complete"] is False


def test_cli_protects_input_and_existing_output(tmp_path):
    source = tmp_path / "events.json"
    source.write_text(json.dumps(raw_event()))
    original = source.read_bytes()
    assert invoke(["scan", str(source), "--out", str(source)])[0] == 2
    assert source.read_bytes() == original
    output = tmp_path / "report.json"
    output.write_text("preserve")
    assert invoke(["scan", str(source), "--out", str(output)])[0] == 2
    assert output.read_text() == "preserve"


def test_cli_creates_report_outside_input_directory(tmp_path):
    folder = tmp_path / "input"
    folder.mkdir()
    (folder / "event.json").write_text(json.dumps(raw_event()))
    assert invoke(["scan", str(folder), "--out", str(folder / "report.json")])[0] == 2
    output = tmp_path / "report.json"
    assert (
        invoke(["scan", str(folder), "--out", str(output), "--format", "json", "--no-anomaly"])[0]
        == 0
    )
    assert json.loads(output.read_text())["complete"] is True


def test_rules_command_is_json_and_readable():
    code, stdout, _ = invoke(["rules", "--format", "json"])
    assert code == 0
    assert len(json.loads(stdout)) == 34
    code, stdout, _ = invoke(["rules"])
    assert code == 0
    assert "CMG-001" in stdout


def test_scan_path_missing_source(tmp_path):
    with pytest.raises((ValueError, OSError)):
        scan_path(tmp_path / "absent.json")


def test_cli_symlink_loop_with_output_is_a_controlled_error(tmp_path):
    source = tmp_path / "loop.json"
    try:
        source.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks are unavailable on this host")
    output = tmp_path / "report.json"
    code, stdout, stderr = invoke(["scan", str(source), "--out", str(output)])
    assert code == 2
    assert not stdout
    assert stderr.startswith("cloudmigrate-guard:")
    assert not output.exists()
