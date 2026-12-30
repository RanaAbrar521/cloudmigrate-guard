"""Behavioral scoring tests, including strict separation of baseline data."""

from __future__ import annotations

import builtins
import importlib.util
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from cloudmigrate_guard.anomaly import aggregate_windows, detect_anomalies
from cloudmigrate_guard.contracts import Config, Event

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
MODEL_AVAILABLE = importlib.util.find_spec("sklearn") is not None


def event(
    index: int, timestamp: datetime, identity: str = "role/example", **values: object
) -> Event:
    return Event(
        event_id=f"example-{index}",
        timestamp=timestamp,
        event_source="ec2.amazonaws.com",
        event_name="DescribeInstances",
        region="us-east-1",
        account_id="111122223333",
        identity=identity,
        source_ip="192.0.2.1",
        read_only=True,
        **values,
    )


def baseline() -> list[Event]:
    rows = []
    for hour in range(48):
        for offset in range(2 + hour % 15):
            row = event(hour * 100 + offset, START + timedelta(hours=hour, minutes=offset))
            rows.append(
                replace(
                    row,
                    event_name=("DescribeInstances", "DescribeVolumes", "DescribeSnapshots")[
                        offset % 3
                    ],
                    read_only=offset % 4 != 0,
                    error_code="AccessDenied" if hour % 11 == 0 and offset == 2 else None,
                    source_ip=f"192.0.2.{1 + offset % (1 + hour % 3)}",
                    region="us-west-2" if hour % 7 == 0 and offset % 2 else "us-east-1",
                )
            )
    return rows


def current(outlier: bool = False) -> list[Event]:
    amount = 160 if outlier else 10
    rows = []
    for offset in range(amount):
        row = event(10000 + offset, START + timedelta(days=7, seconds=offset * 10))
        rows.append(
            replace(
                row,
                event_name=(
                    f"DescribeExample{offset % 20}"
                    if outlier
                    else ("DescribeInstances", "DescribeVolumes", "DescribeSnapshots")[offset % 3]
                ),
                source_ip=f"198.51.100.{offset % 25 + 1}" if outlier else "192.0.2.1",
                region=("us-east-1", "us-west-2", "eu-west-1")[offset % 3]
                if outlier
                else "us-east-1",
                read_only=offset % 4 == 0 if outlier else offset % 4 != 0,
                error_code="AccessDenied" if outlier and offset % 2 == 0 else None,
            )
        )
    return rows


class AggregationTests(unittest.TestCase):
    def test_features_distinguish_unknown_readonly_and_failures(self):
        rows = [event(1, START), event(2, START + timedelta(minutes=1))]
        rows[1] = replace(
            rows[1],
            read_only=None,
            error_code="AccessDenied",
            source_ip="192.0.2.2",
            region="us-west-2",
        )
        window = aggregate_windows(rows)[0]
        self.assertEqual(window.features, (2.0, 1.0, 0.5, 0.0, 2.0, 2.0, 0.5))

    def test_grouping_uses_account_identity_and_utc_hour(self):
        rows = [event(1, START), event(2, START, identity="role/other")]
        rows += [replace(event(3, START), account_id="999900001111")]
        rows += [event(4, START + timedelta(hours=1))]
        rows += [event(5, START.astimezone(timezone(timedelta(hours=3))))]
        windows = aggregate_windows(rows)
        self.assertEqual(len(windows), 4)
        self.assertEqual(sum(len(window.event_ids) for window in windows), 5)
        self.assertEqual(windows[0].features[0], 2)

    def test_idle_hours_are_not_filled(self):
        rows = [event(1, START), event(2, START + timedelta(days=5))]
        self.assertEqual(len(aggregate_windows(rows)), 2)

    def test_empty_ip_and_region_are_not_counted_as_distinct_values(self):
        row = replace(event(1, START), source_ip="", region="")
        self.assertEqual(aggregate_windows([row])[0].features[4:6], (0.0, 0.0))


class BaselineGuardTests(unittest.TestCase):
    def test_no_current_events_has_explicit_status(self):
        findings, info = detect_anomalies([], baseline(), Config())
        self.assertEqual(findings, [])
        self.assertEqual(info["status"], "skipped_no_current_events")
        self.assertFalse(info["enabled"])

    def test_no_baseline_does_not_train_on_current_data(self):
        findings, info = detect_anomalies(current(True), [], Config())
        self.assertEqual(findings, [])
        self.assertEqual(info["status"], "skipped_no_baseline")
        self.assertEqual(info["trained_windows"], 0)

    def test_too_few_identity_hours_reports_required_count(self):
        findings, info = detect_anomalies(current(), [event(1, START)], Config())
        self.assertEqual(findings, [])
        self.assertEqual(info["status"], "skipped_insufficient_baseline")
        self.assertEqual(info["baseline_windows_available"], 1)
        self.assertEqual(info["trained_windows"], 0)

    def test_overlap_and_future_baseline_are_refused(self):
        for timestamp in (START + timedelta(days=7), START + timedelta(days=8)):
            with self.subTest(timestamp=timestamp):
                findings, info = detect_anomalies(
                    current(), baseline() + [event(999, timestamp)], Config()
                )
                self.assertEqual(findings, [])
                self.assertEqual(info["status"], "skipped_overlapping_periods")
                self.assertEqual(info["trained_windows"], 0)

    def test_earlier_timestamp_in_same_hour_is_still_refused(self):
        early = event(1, START + timedelta(minutes=1))
        later = event(2, START + timedelta(minutes=59))
        _, info = detect_anomalies([later], [early], Config())
        self.assertEqual(info["status"], "skipped_overlapping_periods")

    def test_naive_timestamps_are_rejected(self):
        bad = replace(current()[0], timestamp=datetime(2026, 1, 8))
        _, info = detect_anomalies([bad], baseline(), Config())
        self.assertEqual(info["status"], "skipped_invalid_timestamps")

    def test_invalid_model_configuration_is_reported(self):
        options = [
            replace(Config(), anomaly_contamination=float("nan")),
            replace(Config(), anomaly_contamination=0),
            replace(Config(), anomaly_contamination=0.6),
            replace(Config(), anomaly_contamination=True),
            replace(Config(), anomaly_min_baseline_windows=True),
            replace(Config(), anomaly_min_baseline_windows=1),
            replace(Config(), anomaly_random_state=-1),
        ]
        for config in options:
            with self.subTest(config=config):
                _, info = detect_anomalies(current(), baseline(), config)
                self.assertEqual(info["status"], "skipped_invalid_config")

    def test_identical_training_vectors_do_not_claim_a_useful_model(self):
        history = [event(hour, START + timedelta(hours=hour)) for hour in range(40)]
        _, info = detect_anomalies(current(True), history, Config())
        self.assertEqual(info["status"], "skipped_no_variation")
        self.assertEqual(info["trained_windows"], 0)

    def test_missing_optional_dependency_has_explicit_status(self):
        real_import = builtins.__import__

        def import_without_model(name, *args, **kwargs):
            if name == "sklearn.ensemble":
                raise ImportError("dependency deliberately unavailable in test")
            return real_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=import_without_model):
            findings, info = detect_anomalies(current(), baseline(), Config())
        self.assertEqual(findings, [])
        self.assertEqual(info["status"], "dependency_unavailable")


@unittest.skipUnless(MODEL_AVAILABLE, "optional model extra is not installed")
class IsolationModelTests(unittest.TestCase):
    def test_real_model_flags_deliberate_outlier_at_medium_only(self):
        rows = current(True)
        findings, info = detect_anomalies(rows, baseline(), Config())
        self.assertEqual(info["status"], "enabled")
        self.assertEqual(info["trained_windows"], 48)
        self.assertEqual(info["scored_windows"], 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].kind, "anomaly")
        self.assertEqual(set(findings[0].event_ids), {row.event_id for row in rows})
        self.assertIn("not proof or probability", findings[0].reason)
        self.assertIn("baseline median", findings[0].reason)
        self.assertLess(info["window_scores"][0]["decision_score"], 0)

    def test_repeated_model_runs_are_deterministic_under_input_reordering(self):
        findings, info = detect_anomalies(current(True), baseline(), Config())
        other, other_info = detect_anomalies(
            list(reversed(current(True))), list(reversed(baseline())), Config()
        )
        self.assertEqual([item.as_dict() for item in findings], [item.as_dict() for item in other])
        self.assertEqual(info["window_scores"], other_info["window_scores"])

    def test_adding_current_outliers_does_not_change_existing_window_score(self):
        ordinary = current()
        _, original = detect_anomalies(ordinary, baseline(), Config())
        later = [
            replace(row, timestamp=row.timestamp + timedelta(hours=1)) for row in current(True)
        ]
        _, expanded = detect_anomalies(ordinary + later, baseline(), Config())
        self.assertEqual(original["window_scores"][0], expanded["window_scores"][0])
        self.assertEqual(original["baseline_medians"], expanded["baseline_medians"])
        self.assertEqual(expanded["trained_windows"], 48)


if __name__ == "__main__":
    unittest.main()
