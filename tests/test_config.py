"""Configuration regressions for file and dashboard entry points."""

from datetime import datetime, timezone
from pathlib import Path

import pytest

from cloudmigrate_guard.config import (
    MAX_CONFIG_BYTES,
    config_from_mapping,
    config_from_yaml,
    load_config,
    role_arn_account,
)
from cloudmigrate_guard.contracts import Config


def test_default_config_file_matches_dataclass() -> None:
    assert load_config() == Config()
    assert (
        load_config(Path(__file__).parents[1] / "src/cloudmigrate_guard/default_config.yaml")
        == Config()
    )
    assert config_from_yaml("") == Config()
    assert config_from_yaml("# comment\n") == Config()


def test_valid_mapping_is_normalized_and_not_mutated() -> None:
    source = {
        "trusted_account_ids": ["111122223333"],
        "migration_role_arns": ["arn:aws:iam::111122223333:role/service-role/Migration"],
        "expected_regions": ["us-east-1", "us-gov-west-1"],
        "migration_start": "2026-03-09T03:00:00-07:00",
        "migration_end": "2026-03-10T10:00:00Z",
        "anomaly_contamination": 0.2,
    }
    config = config_from_mapping(source)
    assert config.trusted_account_ids == frozenset({"111122223333"})
    assert config.migration_start == datetime(2026, 3, 9, 10, tzinfo=timezone.utc)
    assert source["migration_start"] == "2026-03-09T03:00:00-07:00"


def test_yaml_timestamp_values_work_with_and_without_quotes() -> None:
    config = config_from_yaml(
        "migration_start: 2026-03-09T00:00:00Z\nmigration_end: '2026-03-10T00:00:00Z'"
    )
    assert config.migration_start is not None
    assert config.migration_start.tzinfo == timezone.utc


@pytest.mark.parametrize(
    "mapping",
    [
        None,
        [],
        {"unsupported": 10},
        {1: 2},
        {"trusted_account_ids": "111122223333"},
        {"trusted_account_ids": [111122223333]},
        {"trusted_account_ids": ["123"]},
        {"trusted_account_ids": ["111122223333", "111122223333"]},
        {"trusted_account_ids": [" 111122223333"]},
        {"migration_role_arns": ["Migration"]},
        {"migration_role_arns": ["arn:aws:sts::111122223333:assumed-role/Migration/session"]},
        {"migration_role_arns": ["arn:aws:iam::111122223333:role/"]},
        {"expected_regions": ["US-EAST-1"]},
        {"expected_regions": ["us\neast-1"]},
        {"expected_regions": ["\ud800"]},
        {"failed_login_threshold": True},
        {"failed_login_threshold": 1},
        {"failed_login_window_minutes": 0},
        {"api_burst_window_minutes": 1441},
        {"api_burst_threshold": 1.5},
        {"anomaly_contamination": float("nan")},
        {"anomaly_contamination": float("inf")},
        {"anomaly_contamination": True},
        {"anomaly_contamination": 0},
        {"anomaly_contamination": 0.6},
        {"anomaly_min_baseline_windows": 1},
        {"anomaly_random_state": -1},
        {"anomaly_random_state": 2**32},
        {"migration_start": "2026-03-09T00:00:00Z"},
        {"migration_start": "2026-03-09T00:00:00", "migration_end": "2026-03-10T00:00:00Z"},
        {"migration_start": "2026-03-09T00:00:00Z", "migration_end": "2026-03-09T00:00:00Z"},
        {"migration_start": "2026-03-10T00:00:00Z", "migration_end": "2026-03-09T00:00:00Z"},
        {"migration_start": "0001-01-01T00:00:00+14:00", "migration_end": "2026-03-09T00:00:00Z"},
    ],
)
def test_invalid_configuration_is_rejected(mapping: object) -> None:
    with pytest.raises(ValueError):
        config_from_mapping(mapping)


@pytest.mark.parametrize(
    "text",
    [
        "failed_login_threshold: 5\nfailed_login_threshold: 20",
        "null",
        "[]",
        "trusted_account_ids: [",
        "!!python/object:object {}",
        "trusted_account_ids: &accounts [111122223333]\nexpected_regions: *accounts",
        "<<: {failed_login_threshold: 10}",
        "migration_start: 2026-03-09\nmigration_end: 2026-03-10",
    ],
)
def test_ambiguous_or_unsafe_yaml_is_rejected(text: str) -> None:
    with pytest.raises(ValueError):
        config_from_yaml(text)


def test_config_diagnostics_do_not_echo_source_values() -> None:
    with pytest.raises(ValueError) as caught:
        config_from_yaml("private-token-value: [ malformed")
    assert "private-token-value" not in str(caught.value)
    with pytest.raises(ValueError) as caught:
        config_from_mapping({"private-token-value": 12})
    assert "private-token-value" not in str(caught.value)


def test_config_limits_utf8_and_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        config_from_yaml(" " * (MAX_CONFIG_BYTES + 1))
    with pytest.raises(ValueError):
        load_config(tmp_path / "missing.yml")
    file = tmp_path / "bad.yml"
    file.write_bytes(b"\xff")
    with pytest.raises(ValueError):
        load_config(file)
    file.write_bytes(b" " * (MAX_CONFIG_BYTES + 1))
    with pytest.raises(ValueError):
        load_config(file)


def test_role_arn_account_rejects_prefix_matches_and_session_arns() -> None:
    assert role_arn_account("arn:aws:iam::111122223333:role/path/Migration") == "111122223333"
    assert role_arn_account("arn:aws-us-gov:iam::111122223333:role/Migration") == "111122223333"
    assert role_arn_account("arn:aws:iam::111122223333:role/Migration\n") is None
    assert role_arn_account("arn:aws:sts::111122223333:assumed-role/Migration/session") is None
