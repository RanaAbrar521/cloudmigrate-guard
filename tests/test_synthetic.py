"""Synthetic fixture reproducibility and non-overwrite behavior."""

import ipaddress
import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from cloudmigrate_guard.synthetic import (
    ACCOUNT_ID,
    MIGRATION_ROLE,
    PARTNER_ACCOUNT_ID,
    build_sample,
    sample_text_files,
    write_sample,
)


class SyntheticFixtureTests(unittest.TestCase):
    def test_repeated_generation_is_identical(self):
        self.assertEqual(build_sample(), build_sample())
        self.assertEqual(sample_text_files(), sample_text_files())

    def test_ids_are_unique_across_history_and_current(self):
        data = build_sample()
        rows = data["history"] + data["current"]
        self.assertEqual(len(rows), len({row["eventID"] for row in rows}))

    def test_baseline_is_strictly_earlier_than_current(self):
        data = build_sample()

        def timestamp(row):
            return datetime.fromisoformat(row["eventTime"].replace("Z", "+00:00"))

        self.assertLess(max(map(timestamp, data["history"])), min(map(timestamp, data["current"])))
        windows = {
            (row["userIdentity"]["sessionContext"]["sessionIssuer"]["arn"], row["eventTime"][:13])
            for row in data["history"]
        }
        self.assertEqual(len(windows), 72)

    def test_scenarios_reference_current_events_once(self):
        data = build_sample()
        labeled = [event_id for case in data["labels"] for event_id in case["event_ids"]]
        self.assertEqual(len(labeled), len(set(labeled)))
        self.assertEqual(set(labeled), {row["eventID"] for row in data["current"]})
        self.assertEqual(len(data["labels"]), 8)

    def test_fixture_uses_only_example_accounts_and_documentation_ips(self):
        networks = [
            ipaddress.ip_network(network)
            for network in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
        ]
        data = build_sample()
        for row in data["history"] + data["current"]:
            address = ipaddress.ip_address(row["sourceIPAddress"])
            self.assertTrue(any(address in network for network in networks))
            self.assertEqual(row["recipientAccountId"], ACCOUNT_ID)
            self.assertIn("synthetic-fixture", row["userAgent"])
        self.assertEqual(data["settings"]["trusted_account_ids"], [PARTNER_ACCOUNT_ID])

    def test_migration_role_and_window_are_explicit(self):
        settings = build_sample()["settings"]
        self.assertEqual(settings["migration_role_arns"], [MIGRATION_ROLE])
        self.assertLess(settings["migration_start"], settings["migration_end"])

    def test_write_sample_is_idempotent_for_unchanged_generated_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "sample"
            first = write_sample(root)
            self.assertTrue(first["synthetic_only"])
            self.assertEqual(first["history_records"], 600)
            self.assertEqual(first["current_records"], 76)
            self.assertEqual(write_sample(root), first)
            self.assertEqual(json.loads((root / "manifest.json").read_text()), first)

    def test_modified_sample_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "sample"
            write_sample(root)
            target = root / "settings.yaml"
            target.write_text("keep this configuration\n")
            with self.assertRaisesRegex(ValueError, "modified sample"):
                write_sample(root)
            self.assertEqual(target.read_text(), "keep this configuration\n")

    def test_unknown_files_are_not_touched(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / "private-notes.txt"
            target.write_text("keep")
            with self.assertRaisesRegex(ValueError, "Unrecognized"):
                write_sample(root)
            self.assertEqual(target.read_text(), "keep")
            self.assertFalse((root / "manifest.json").exists())

    def test_symlink_output_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / "target"
            target.mkdir()
            alias = root / "alias"
            alias.symlink_to(target, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlink"):
                write_sample(alias)
            self.assertEqual(list(target.iterdir()), [])

    def test_nested_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "current").symlink_to(root, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlink"):
                write_sample(root)


if __name__ == "__main__":
    unittest.main()
