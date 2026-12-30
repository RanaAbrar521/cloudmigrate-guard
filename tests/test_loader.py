"""Loader behavior across export formats, account boundaries and broken input."""

from __future__ import annotations

import copy
import gzip
import json
from pathlib import Path

import pytest

from cloudmigrate_guard import loader
from cloudmigrate_guard.loader import load_bytes, load_events, merge_load_results

ACCOUNT = "111122223333"
OTHER = "444455556666"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/service-role/Migration"


def raw(identifier: str = "event-1", **changes: object) -> dict:
    record = {
        "eventID": identifier,
        "eventTime": "2026-03-09T10:00:00Z",
        "eventSource": "ec2.amazonaws.com",
        "eventName": "DescribeInstances",
        "awsRegion": "us-east-1",
        "recipientAccountId": ACCOUNT,
        "sourceIPAddress": "192.0.2.10",
        "readOnly": True,
        "userIdentity": {
            "type": "IAMUser",
            "accountId": ACCOUNT,
            "principalId": "AIDAEXAMPLE",
            "arn": f"arn:aws:iam::{ACCOUNT}:user/example",
            "userName": "example",
        },
        "requestParameters": {},
        "responseElements": None,
    }
    record.update(changes)
    return record


def encoded(value: object) -> bytes:
    return json.dumps(value).encode("utf-8")


def assumed_role(identifier: str = "event-1") -> dict:
    record = raw(identifier)
    record["userIdentity"] = {
        "type": "AssumedRole",
        "accountId": ACCOUNT,
        "principalId": "AROAEXAMPLE:session-one",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/Migration/session-one",
        "sessionContext": {
            "sessionIssuer": {"arn": ROLE, "accountId": ACCOUNT, "userName": "Migration"},
            "attributes": {"mfaAuthenticated": "false"},
        },
    }
    return record


@pytest.mark.parametrize(
    "document",
    [
        raw(),
        [raw()],
        {"Records": [raw()]},
        {"Events": [{"CloudTrailEvent": json.dumps(raw())}]},
    ],
)
def test_supported_json_envelopes(document: object) -> None:
    result = load_bytes(encoded(document))
    assert result.stats()["complete"]
    assert result.records_seen == 1
    assert len(result.events) == 1
    assert result.events[0].event_id == f"{ACCOUNT}:event-1"
    assert result.events[0].response == {}


def test_jsonlines_gzip_and_bom_inputs() -> None:
    lines = encoded(raw("event-1")) + b"\n\n" + encoded(raw("event-2")) + b"\n"
    for data, name in (
        (lines, "events.jsonl"),
        (lines, "upload.json"),
        (gzip.compress(lines), "events.jsonl.gz"),
        (gzip.compress(lines), "upload.json"),
        (b"\xef\xbb\xbf" + lines, "events.ndjson"),
    ):
        result = load_bytes(data, name)
        assert len(result.events) == 2
        assert result.stats()["complete"]


def test_utc_normalization_and_sorting() -> None:
    result = load_bytes(
        encoded(
            [
                raw("later", eventTime="2026-03-09T11:00:00Z"),
                raw("earlier", eventTime="2026-03-09T03:00:00-07:00"),
            ]
        )
    )
    assert [event.event_id for event in result.events] == [f"{ACCOUNT}:earlier", f"{ACCOUNT}:later"]
    assert result.events[0].timestamp.hour == 10
    assert result.events[0].timestamp.utcoffset().total_seconds() == 0


def test_account_qualified_ids_do_not_merge_accounts() -> None:
    first, second = raw(), raw()
    second["recipientAccountId"] = OTHER
    second["userIdentity"]["accountId"] = OTHER
    second["userIdentity"]["arn"] = f"arn:aws:iam::{OTHER}:user/example"
    result = load_bytes(encoded([first, second]))
    assert result.duplicates == 0
    assert {event.event_id for event in result.events} == {f"{ACCOUNT}:event-1", f"{OTHER}:event-1"}
    assert len({event.identity for event in result.events}) == 2


def test_duplicate_ids_and_conflicts_are_distinguished() -> None:
    result = load_bytes(encoded([raw(), raw(), raw(eventName="StopInstances")]))
    assert len(result.events) == 1
    assert (result.duplicates, result.invalid_records, result.records_seen) == (1, 1, 3)
    assert not result.stats()["complete"]
    assert "conflicts" in result.issues[0]


def test_semantically_equal_timestamp_and_bool_deduplicate() -> None:
    result = load_bytes(
        encoded([raw(), raw(eventTime="2026-03-09T03:00:00-07:00", readOnly="true")])
    )
    assert len(result.events) == 1
    assert result.duplicates == 1


def test_missing_ids_are_stable_across_key_order_and_timestamp_offset() -> None:
    first = raw()
    del first["eventID"]
    second = dict(reversed(list(first.items())))
    second["eventTime"] = "2026-03-09T03:00:00-07:00"
    result = load_bytes(encoded([first, second]))
    assert len(result.events) == 1
    assert result.duplicates == 1
    assert result.events[0].event_id.startswith(f"{ACCOUNT}:synthetic-")


def test_missing_ids_preserve_distinct_role_sessions() -> None:
    first = assumed_role()
    del first["eventID"]
    second = copy.deepcopy(first)
    second["userIdentity"]["principalId"] = "AROAEXAMPLE:session-two"
    second["userIdentity"]["arn"] = f"arn:aws:sts::{ACCOUNT}:assumed-role/Migration/session-two"
    result = load_bytes(encoded([first, second]))
    assert len(result.events) == 2
    assert {event.identity for event in result.events} == {ROLE}


def test_within_account_session_issuer_collapses_role_sessions() -> None:
    first, second = assumed_role("first"), assumed_role("second")
    second["userIdentity"]["arn"] = f"arn:aws:sts::{ACCOUNT}:assumed-role/Migration/session-two"
    result = load_bytes(encoded([first, second]))
    assert {event.identity for event in result.events} == {ROLE}
    assert result.events[0].user_name == "Migration"
    assert result.events[0].mfa_authenticated is False


def test_cross_account_issuer_is_not_trusted_as_local_role() -> None:
    record = assumed_role()
    record["userIdentity"]["sessionContext"]["sessionIssuer"]["arn"] = (
        f"arn:aws:iam::{OTHER}:role/Migration"
    )
    result = load_bytes(encoded(record))
    assert len(result.events) == 1
    assert result.events[0].identity != ROLE
    assert result.events[0].identity == record["userIdentity"]["arn"]


def test_conflicting_caller_account_cannot_gain_migration_identity() -> None:
    record = assumed_role()
    record["userIdentity"]["accountId"] = OTHER
    result = load_bytes(encoded(record))
    assert len(result.events) == 1
    assert result.events[0].identity != ROLE


def test_cross_account_session_arn_cannot_gain_migration_identity() -> None:
    record = assumed_role()
    record["userIdentity"]["arn"] = f"arn:aws:sts::{OTHER}:assumed-role/Migration/session-one"
    result = load_bytes(encoded(record))
    assert len(result.events) == 1
    assert result.events[0].identity != ROLE


def test_iam_user_with_conflicting_caller_is_not_renamed_as_recipient_user() -> None:
    record = raw()
    record["userIdentity"]["accountId"] = OTHER
    result = load_bytes(encoded(record))
    assert len(result.events) == 1
    assert result.events[0].identity != record["userIdentity"]["arn"]
    assert OTHER in result.events[0].identity


def test_root_caller_is_not_replaced_by_recipient_root() -> None:
    record = raw()
    record["userIdentity"] = {
        "type": "Root",
        "accountId": OTHER,
        "arn": f"arn:aws:iam::{OTHER}:root",
    }
    result = load_bytes(encoded(record))
    assert len(result.events) == 1
    assert result.events[0].identity != f"arn:aws:iam::{ACCOUNT}:root"
    assert OTHER in result.events[0].identity
    assert result.events[0].identity.startswith(ACCOUNT + "/Root/")


def test_root_with_own_account_evidence_is_canonical() -> None:
    record = raw()
    record["userIdentity"] = {"type": "Root", "accountId": ACCOUNT, "principalId": ACCOUNT}
    result = load_bytes(encoded(record))
    assert result.events[0].identity == f"arn:aws:iam::{ACCOUNT}:root"
    assert result.events[0].user_name == "root"


def test_root_without_caller_account_evidence_is_not_invented() -> None:
    record = raw()
    record["userIdentity"] = {"type": "Root"}
    result = load_bytes(encoded(record))
    assert result.events[0].identity != f"arn:aws:iam::{ACCOUNT}:root"


def test_missing_accounts_are_scoped_to_stable_principal() -> None:
    first, second = raw("first"), raw("second")
    for record in (first, second):
        del record["recipientAccountId"]
        del record["userIdentity"]["accountId"]
        del record["userIdentity"]["arn"]
    second["userIdentity"]["principalId"] = "AIDAOTHER"
    result = load_bytes(encoded([first, second]))
    assert len(result.events) == 2
    assert all(event.account_id.startswith("unknown-") for event in result.events)
    assert len({event.account_id for event in result.events}) == 2
    assert len({event.identity for event in result.events}) == 2


@pytest.mark.parametrize(
    "value,expected", [(True, True), (False, False), ("true", True), ("false", False), (None, None)]
)
def test_session_mfa_is_an_explicit_boolean(value: object, expected: bool | None) -> None:
    record = assumed_role()
    record["userIdentity"]["sessionContext"]["attributes"]["mfaAuthenticated"] = value
    result = load_bytes(encoded(record))
    assert result.events[0].mfa_authenticated is expected


@pytest.mark.parametrize(
    "value,expected", [("Yes", True), ("No", False), (True, True), (False, False)]
)
def test_console_mfa_tokens_are_normalized(value: object, expected: bool) -> None:
    record = raw(additionalEventData={"MFAUsed": value})
    assert load_bytes(encoded(record)).events[0].mfa_authenticated is expected


def test_mfa_conflict_or_truthy_unknown_is_rejected() -> None:
    record = assumed_role()
    record["additionalEventData"] = {"MFAUsed": "Yes"}
    assert load_bytes(encoded(record)).invalid_records == 1
    for value in (1, "False", "yes", {}, []):
        record = assumed_role()
        record["userIdentity"]["sessionContext"]["attributes"]["mfaAuthenticated"] = value
        assert load_bytes(encoded(record)).invalid_records == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"eventTime": "2026-03-09T10:00:00"},
        {"eventTime": "2026-13-09T10:00:00Z"},
        {"eventTime": "0001-01-01T00:00:00+14:00"},
        {"eventTime": 1},
        {"eventSource": []},
        {"eventName": ""},
        {"awsRegion": None},
        {"recipientAccountId": 111122223333},
        {"userIdentity": None},
        {"requestParameters": []},
        {"responseElements": "value"},
        {"additionalEventData": ["value"]},
        {"readOnly": 1},
        {"eventID": ""},
        {"eventName": "name\nforged-heading"},
    ],
)
def test_invalid_records_are_counted_and_not_reported_clean(changes: dict) -> None:
    result = load_bytes(encoded([raw("valid"), raw(**changes)]))
    assert len(result.events) == 1
    assert result.invalid_records == 1
    assert not result.stats()["complete"]


@pytest.mark.parametrize(
    "payload,name",
    [
        (b"", "upload.json"),
        (b"[]", "upload.json"),
        (b'{"Records":[]}', "upload.json"),
        (b"\n\n", "events.jsonl"),
        (b"{}", "upload.json"),
        (b'{"Records":{}}', "upload.json"),
        (b'{"Events":3}', "upload.json"),
        (b'{"Records":[],"Events":[]}', "upload.json"),
        (b"null", "upload.json"),
        (b"\xff", "upload.json"),
        (b"not-gzip", "upload.json.gz"),
    ],
)
def test_empty_or_malformed_files_never_produce_clean_scan(payload: bytes, name: str) -> None:
    result = load_bytes(payload, name)
    assert not result.events
    assert not result.stats()["complete"]
    assert result.issues


@pytest.mark.parametrize(
    "suffix",
    [
        ',"ignored":NaN}',
        ',"ignored":Infinity}',
        ',"ignored":1e999}',
        ',"eventName":"overridden"}',
        ',"ignored":"\\ud800"}',
    ],
)
def test_duplicate_keys_nonfinite_and_invalid_unicode_are_rejected(suffix: str) -> None:
    payload = json.dumps(raw())[:-1] + suffix
    result = load_bytes(payload.encode())
    assert not result.events
    assert not result.stats()["complete"]


def test_jsonl_preserves_valid_rows_around_bad_and_large_integer_records() -> None:
    line = json.dumps(raw())[:-1] + ',"ignored":' + "9" * 5000 + "}"
    payload = (
        encoded(raw("first")) + b"\n" + line.encode() + b"\nnot-valid\n" + encoded(raw("last"))
    )
    result = load_bytes(payload, "events.jsonl")
    assert len(result.events) == 2
    assert result.invalid_records == 2
    assert result.records_seen == 4


def test_aws_lookup_invalid_entries_keep_valid_entries() -> None:
    result = load_bytes(
        encoded(
            {
                "Events": [
                    {"CloudTrailEvent": json.dumps(raw())},
                    {"CloudTrailEvent": "{bad"},
                    {},
                    {"CloudTrailEvent": {}},
                    {"CloudTrailEvent": "[]"},
                ]
            }
        )
    )
    assert len(result.events) == 1
    assert result.invalid_records == 4


def test_nested_structure_limit_is_rejected() -> None:
    payload = "[" * 100 + "0" + "]" * 100
    result = load_bytes(payload.encode())
    assert not result.stats()["complete"]


def test_gzip_corrupt_body_and_truncated_stream_are_reported() -> None:
    corrupt = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x07" + b"bad-deflate"
    for data in (corrupt, gzip.compress(encoded(raw()))[:-6]):
        result = load_bytes(data)
        assert not result.stats()["complete"]
        assert any("gzip" in issue for issue in result.issues)


def test_decoded_size_limit_stops_compressed_bomb(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loader, "MAX_FILE_BYTES", 512)
    result = load_bytes(gzip.compress(b" " * 1024))
    assert not result.stats()["complete"]
    assert any("decoded" in issue for issue in result.issues)
    result = load_bytes(b" " * 513)
    assert any("encoded" in issue for issue in result.issues)


def test_record_limit_includes_duplicates_and_invalid_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loader, "MAX_EVENTS", 2)
    result = load_bytes(encoded([raw(), raw(), raw("third")]))
    assert len(result.events) == 1
    assert result.records_seen == 2
    assert result.duplicates == 1
    assert not result.stats()["complete"]


def test_decoded_byte_totals_and_scan_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = encoded(raw("one")), encoded(raw("two"))
    (tmp_path / "a.json").write_bytes(first)
    (tmp_path / "b.json.gz").write_bytes(gzip.compress(second))
    full = load_events(tmp_path)
    assert full.decoded_bytes == len(first) + len(second)
    monkeypatch.setattr(loader, "MAX_TOTAL_BYTES", len(first) + 10)
    limited = load_events(tmp_path)
    assert len(limited.events) == 1
    assert limited.decoded_bytes == loader.MAX_TOTAL_BYTES + 1
    assert not limited.stats()["complete"]
    assert any("total decoded" in issue for issue in limited.issues)


def test_directory_traversal_is_sorted_recursive_and_no_symlinks(tmp_path: Path) -> None:
    (tmp_path / "nested").mkdir()
    (tmp_path / "a.json").write_bytes(encoded(raw("conflict")))
    (tmp_path / "nested" / "b.json").write_bytes(
        encoded(raw("conflict", eventName="StopInstances"))
    )
    (tmp_path / "nested" / "c.json.gz").write_bytes(gzip.compress(encoded(raw("second"))))
    (tmp_path / "readme.txt").write_text("not a log")
    (tmp_path / "file-link.json").symlink_to(tmp_path / "a.json")
    (tmp_path / "directory-link").symlink_to(tmp_path / "nested", target_is_directory=True)
    result = load_events(tmp_path)
    assert len(result.events) == 2
    assert result.files_read == 3
    assert result.invalid_records == 1
    assert result.skipped_files == 2
    assert [event for event in result.events if event.event_id.endswith(":conflict")][
        0
    ].event_name == "DescribeInstances"


def test_explicit_symlink_parent_is_rejected(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / "event.json").write_bytes(encoded(raw()))
    (tmp_path / "link").symlink_to(real, target_is_directory=True)
    result = load_events(tmp_path / "link" / "event.json")
    assert not result.events
    assert result.skipped_files == 1


def test_empty_missing_and_unrelated_directory_are_incomplete(tmp_path: Path) -> None:
    assert not load_events(tmp_path).stats()["complete"]
    assert not load_events(tmp_path / "missing.json").stats()["complete"]
    (tmp_path / "notes.txt").write_text("unrelated")
    assert not load_events(tmp_path).stats()["complete"]


def test_file_limit_is_visible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loader, "MAX_FILES", 1)
    (tmp_path / "a.json").write_bytes(encoded(raw("one")))
    (tmp_path / "b.json").write_bytes(encoded(raw("two")))
    result = load_events(tmp_path)
    assert len(result.events) == 1
    assert not result.stats()["complete"]


def test_merge_uploads_deduplicates_and_reports_conflicting_later_record() -> None:
    results = [
        load_bytes(encoded(raw())),
        load_bytes(encoded(raw())),
        load_bytes(encoded(raw(eventName="StopInstances"))),
    ]
    merged = merge_load_results(results)
    assert merged.files_read == 3
    assert merged.records_seen == 3
    assert len(merged.events) == 1
    assert (merged.duplicates, merged.invalid_records) == (1, 1)
    assert not merged.stats()["complete"]


def test_merge_limit_and_empty_merge_are_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    first = load_bytes(encoded(raw("first")))
    second = load_bytes(encoded(raw("second")))
    monkeypatch.setattr(loader, "MAX_EVENTS", 1)
    merged = merge_load_results([first, second])
    assert len(merged.events) == 1
    assert not merged.stats()["complete"]
    assert not merge_load_results([]).stats()["complete"]


def test_merge_decoded_budget_stops_consuming_generator(monkeypatch: pytest.MonkeyPatch) -> None:
    first = load_bytes(encoded(raw("first")))
    second = load_bytes(encoded(raw("second")))
    consumed = []

    def uploaded_results():
        for index, result in enumerate((first, second, first)):
            consumed.append(index)
            yield result

    monkeypatch.setattr(loader, "MAX_TOTAL_BYTES", first.decoded_bytes + 1)
    merged = merge_load_results(uploaded_results())
    assert consumed == [0, 1]
    assert len(merged.events) == 1
    assert merged.decoded_bytes == first.decoded_bytes + second.decoded_bytes
    assert not merged.stats()["complete"]


def test_minimal_event_and_diagnostics_do_not_echo_raw_secrets() -> None:
    record = raw()
    record["private-extra"] = "do-not-retain"
    record["requestParameters"] = {"exampleSecret": "do-not-display"}
    good = load_bytes(encoded(record))
    assert "private-extra" not in vars(good.events[0])
    assert "do-not-display" not in json.dumps(good.events[0].evidence())
    bad = load_bytes(b'{"private-secret":"do-not-echo",invalid}', "\x1b[31mprivate.json")
    assert "do-not-echo" not in " ".join(bad.issues)
    assert "\x1b" not in " ".join(bad.issues)


def test_issue_samples_are_bounded() -> None:
    result = load_bytes(b"not-valid\n" * 80, "events.jsonl")
    assert result.invalid_records == 80
    assert len(result.issues) == loader.MAX_ISSUES
