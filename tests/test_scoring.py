"""Scoring counterexamples: repetition, migration context and anomaly floors."""

from datetime import datetime, timedelta, timezone

import pytest

from cloudmigrate_guard.config import config_from_mapping
from cloudmigrate_guard.contracts import Config, Finding
from cloudmigrate_guard.scoring import score_identities

NOW = datetime(2026, 3, 9, tzinfo=timezone.utc)
ROLE = "arn:aws:iam::111122223333:role/Migration"


def finding(
    severity: str = "medium",
    *,
    rule: str = "CMG-001",
    kind: str = "rule",
    identity: str = ROLE,
    at: datetime = NOW,
    identifier: str = "finding-1",
) -> Finding:
    return Finding(
        identifier,
        rule,
        "Example check",
        severity,
        identity,
        at,
        ("111122223333:event-1",),
        "Observed example activity.",
        "Review the evidence.",
        kind=kind,
    )


def migration_config() -> Config:
    return config_from_mapping(
        {
            "migration_role_arns": [ROLE],
            "trusted_account_ids": ["111122223333"],
            "migration_start": "2026-03-09T00:00:00Z",
            "migration_end": "2026-03-10T00:00:00Z",
        }
    )


def test_no_findings_produce_no_identities() -> None:
    assert score_identities([], Config()) == []


def test_repeated_rule_has_one_maximum_contribution() -> None:
    items = [finding(identifier=f"f-{i}") for i in range(100)]
    row = score_identities(items, Config())[0]
    assert row["score"] == 25
    assert row["finding_count"] == 100
    assert row["rule_count"] == 1
    assert "Repeated" in row["reasons"][-1]


def test_same_rule_keeps_strongest_severity_regardless_of_order() -> None:
    items = [finding("low"), finding("critical", identifier="f-2")]
    first = score_identities(items, Config())
    assert first[0]["score"] == 80
    assert first == score_identities(list(reversed(items)), Config())


def test_multiple_rules_sum_but_total_is_capped() -> None:
    row = score_identities([finding("critical", rule=f"CMG-{i}") for i in range(3)], Config())[0]
    assert (row["score"], row["severity"]) == (100, "critical")


@pytest.mark.parametrize("severity", ["high", "critical"])
def test_serious_rules_keep_full_weight_during_migration(severity: str) -> None:
    row = score_identities([finding(severity)], migration_config())[0]
    assert row["score"] == {"high": 50, "critical": 80}[severity]
    assert row["severity"] == severity
    assert row["migration_discounted_findings"] == 0


def test_low_medium_discount_requires_exact_role_and_inclusive_window() -> None:
    config = migration_config()
    assert score_identities([finding("medium")], config)[0]["score"] == 13
    assert score_identities([finding("low", at=NOW + timedelta(days=1))], config)[0]["score"] == 5
    assert (
        score_identities([finding("medium", at=NOW - timedelta(seconds=1))], config)[0]["score"]
        == 25
    )
    assert (
        score_identities([finding("medium", at=NOW + timedelta(days=1, seconds=1))], config)[0][
            "score"
        ]
        == 25
    )
    assert score_identities([finding("medium", identity=ROLE + "Extra")], config)[0]["score"] == 25


def test_account_trust_or_role_without_window_does_not_discount() -> None:
    account = Config(trusted_account_ids=frozenset({"111122223333"}))
    role = Config(migration_role_arns=frozenset({ROLE}))
    assert score_identities([finding()], account)[0]["score"] == 25
    assert score_identities([finding()], role)[0]["score"] == 25


def test_repeat_outside_migration_restores_full_rule_contribution() -> None:
    items = [
        finding(identifier="inside"),
        finding(at=NOW + timedelta(days=2), identifier="outside"),
    ]
    row = score_identities(items, migration_config())[0]
    assert row["score"] == 25
    assert row["migration_discounted_findings"] == 1


def test_anomalies_alone_cannot_be_high_even_if_upstream_labels_one_critical() -> None:
    row = score_identities(
        [finding("critical", kind="anomaly", rule=f"ANOM-{i}") for i in range(5)], Config()
    )[0]
    assert row["score"] == 49
    assert row["severity"] == "medium"
    assert row["rule_count"] == 0


def test_anomalies_cannot_reduce_a_serious_rule() -> None:
    row = score_identities(
        [finding("high"), finding("medium", rule="ANOM-001", kind="anomaly")], Config()
    )[0]
    assert row["score"] >= 50
    assert row["severity"] in ("high", "critical")


def test_scores_are_sorted_and_cross_account_identities_stay_separate() -> None:
    other = "arn:aws:iam::444455556666:role/Migration"
    rows = score_identities([finding("medium"), finding("high", identity=other)], Config())
    assert [row["identity"] for row in rows] == [other, ROLE]
    assert len(rows) == 2


@pytest.mark.parametrize(
    "item",
    [
        finding("unsupported"),
        finding(kind="custom"),
        finding(identity=""),
        finding(at=datetime(2026, 3, 9)),
    ],
)
def test_malformed_finding_is_not_silently_downgraded(item: Finding) -> None:
    with pytest.raises(ValueError):
        score_identities([item], Config())
