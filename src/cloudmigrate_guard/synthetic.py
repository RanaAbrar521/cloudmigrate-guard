"""Deterministic, clearly labeled synthetic CloudTrail fixtures.

All records are fabricated locally. No AWS calls or external downloads occur.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid5

ACCOUNT_ID = "111122223333"
PARTNER_ACCOUNT_ID = "999900001111"
MIGRATION_ROLE = f"arn:aws:iam::{ACCOUNT_ID}:role/DatabaseMigration"
WORKER_ROLE = f"arn:aws:iam::{ACCOUNT_ID}:role/ReportWorker"
SAMPLE_VERSION = "cloudmigrate-guard-synthetic-v1"
CURRENT_START = datetime(2026, 12, 8, 9, tzinfo=timezone.utc)
HISTORY_START = datetime(2026, 12, 1, 0, tzinfo=timezone.utc)


def _time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _identity(arn: str, root: bool = False) -> dict[str, Any]:
    if root:
        return {
            "type": "Root",
            "principalId": ACCOUNT_ID,
            "arn": f"arn:aws:iam::{ACCOUNT_ID}:root",
            "accountId": ACCOUNT_ID,
            "sessionContext": {"attributes": {"mfaAuthenticated": "true"}},
        }
    role_name = arn.rsplit("/", 1)[-1]
    return {
        "type": "AssumedRole",
        "principalId": f"EXAMPLEROLE:{role_name}-demo-session",
        "arn": f"arn:aws:sts::{ACCOUNT_ID}:assumed-role/{role_name}/demo-session",
        "accountId": ACCOUNT_ID,
        "sessionContext": {
            "attributes": {"mfaAuthenticated": "true"},
            "sessionIssuer": {
                "type": "Role",
                "principalId": "EXAMPLEROLE",
                "arn": arn,
                "accountId": ACCOUNT_ID,
                "userName": role_name,
            },
        },
    }


def _record(
    label: str,
    index: int,
    timestamp: datetime,
    event_name: str,
    event_source: str,
    role: str = WORKER_ROLE,
    request: dict[str, Any] | None = None,
    read_only: bool = True,
    source_ip: str = "192.0.2.10",
    region: str = "us-east-1",
    error_code: str | None = None,
    root: bool = False,
) -> dict[str, Any]:
    value = {
        "eventVersion": "1.09",
        "eventID": str(uuid5(NAMESPACE_URL, f"{SAMPLE_VERSION}/{label}/{index}")),
        "eventTime": _time(timestamp),
        "eventSource": event_source,
        "eventName": event_name,
        "awsRegion": region,
        "sourceIPAddress": source_ip,
        "userAgent": "cloudmigrate-guard/synthetic-fixture",
        "userIdentity": _identity(role, root=root),
        "recipientAccountId": ACCOUNT_ID,
        "requestParameters": request or {},
        "responseElements": None,
        "readOnly": read_only,
        "eventType": "AwsApiCall",
    }
    if error_code:
        value["errorCode"] = error_code
        value["errorMessage"] = "Synthetic denied request for testing; no AWS call occurred."
    return value


def build_sample() -> dict[str, Any]:
    """Return raw history/current records, settings, and explicit smoke-check labels."""
    history: list[dict[str, Any]] = []
    names = (
        ("DescribeInstances", "ec2.amazonaws.com", True),
        ("GetObject", "s3.amazonaws.com", True),
        ("CopyObject", "s3.amazonaws.com", False),
        ("ListObjectsV2", "s3.amazonaws.com", True),
    )
    for hour_index in range(36):
        for role_index, role in enumerate((MIGRATION_ROLE, WORKER_ROLE)):
            count = 1 + (hour_index * 7 + role_index * 3) % 16
            for call_index in range(count):
                name, source, read_only = names[call_index % len(names)]
                history.append(
                    _record(
                        label=f"history/{hour_index}/{role_index}",
                        index=call_index,
                        timestamp=HISTORY_START
                        + timedelta(hours=hour_index, minutes=call_index * 3),
                        event_name=name,
                        event_source=source,
                        role=role,
                        read_only=read_only,
                        source_ip=f"192.0.2.{10 + role_index * 5 + call_index % (1 + hour_index % 3)}",
                        region="us-west-2"
                        if hour_index % 7 == 0 and call_index % 2
                        else "us-east-1",
                        error_code="AccessDenied"
                        if hour_index % 9 == 0 and call_index == 3
                        else None,
                    )
                )

    current: list[dict[str, Any]] = []
    labels: list[dict[str, Any]] = []

    def add_case(
        case_id: str,
        records: list[dict[str, Any]],
        expected_rules: list[str],
        description: str,
        expected_anomaly: bool | None = None,
    ) -> None:
        current.extend(records)
        labels.append(
            {
                "case_id": case_id,
                "account_id": ACCOUNT_ID,
                "description": description,
                "event_ids": [record["eventID"] for record in records],
                "expected_rule_ids": expected_rules,
                "expected_anomaly": expected_anomaly,
            }
        )

    migration = []
    for index in range(10):
        name, source, read_only = names[index % len(names)]
        migration.append(
            _record(
                "expected-migration",
                index,
                CURRENT_START + timedelta(minutes=index * 4),
                name,
                source,
                role=MIGRATION_ROLE,
                read_only=read_only,
            )
        )
    add_case(
        "expected_migration",
        migration,
        [],
        "Read and copy operations by the named migration role inside the configured window.",
        expected_anomaly=False,
    )

    add_case(
        "logging_stopped",
        [
            _record(
                "logging-stopped",
                0,
                CURRENT_START + timedelta(hours=1, minutes=5),
                "StopLogging",
                "cloudtrail.amazonaws.com",
                role=f"arn:aws:iam::{ACCOUNT_ID}:role/ServiceSync",
                request={"name": "example-migration-trail"},
                read_only=False,
            )
        ],
        ["CMG-001"],
        "A successful audit-logging change requiring review.",
    )

    add_case(
        "root_activity",
        [
            _record(
                "root-activity",
                0,
                CURRENT_START + timedelta(hours=2, minutes=5),
                "DescribeInstances",
                "ec2.amazonaws.com",
                root=True,
            )
        ],
        ["CMG-008"],
        "A successful read request by the example account's root identity.",
    )

    add_case(
        "public_bucket_acl",
        [
            _record(
                "public-bucket-acl",
                0,
                CURRENT_START + timedelta(hours=3, minutes=5),
                "PutBucketAcl",
                "s3.amazonaws.com",
                role=f"arn:aws:iam::{ACCOUNT_ID}:role/StorageAdmin",
                request={"bucketName": "example-migration-staging", "x-amz-acl": "public-read"},
                read_only=False,
            )
        ],
        ["CMG-019"],
        "A public canned ACL requested on a synthetic bucket.",
    )

    add_case(
        "public_ssh_ingress",
        [
            _record(
                "public-ssh-ingress",
                0,
                CURRENT_START + timedelta(hours=4, minutes=5),
                "AuthorizeSecurityGroupIngress",
                "ec2.amazonaws.com",
                role=f"arn:aws:iam::{ACCOUNT_ID}:role/NetworkAdmin",
                request={
                    "groupId": "sg-example000000001",
                    "ipPermissions": {
                        "items": [
                            {
                                "ipProtocol": "tcp",
                                "fromPort": 22,
                                "toPort": 22,
                                "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]},
                            }
                        ]
                    },
                },
                read_only=False,
            )
        ],
        ["CMG-022"],
        "A synthetic request exposing TCP port 22 to all IPv4 addresses.",
    )

    add_case(
        "denied_logging_change",
        [
            _record(
                "denied-logging",
                0,
                CURRENT_START + timedelta(hours=5, minutes=5),
                "StopLogging",
                "cloudtrail.amazonaws.com",
                role=MIGRATION_ROLE,
                request={"name": "example-migration-trail"},
                read_only=False,
                error_code="AccessDenied",
            )
        ],
        [],
        "A failed change must not be reported as a completed logging change.",
    )

    benign = [
        _record(
            "benign-read",
            0,
            CURRENT_START + timedelta(hours=6, minutes=5),
            "DescribeInstances",
            "ec2.amazonaws.com",
            role=MIGRATION_ROLE,
        )
    ]
    add_case(
        "benign_read", benign, [], "An ordinary successful read request.", expected_anomaly=False
    )

    outlier_calls = (
        ("DescribeInstances", "ec2.amazonaws.com"),
        ("DescribeVolumes", "ec2.amazonaws.com"),
        ("DescribeSnapshots", "ec2.amazonaws.com"),
        ("ListBuckets", "s3.amazonaws.com"),
        ("ListObjectsV2", "s3.amazonaws.com"),
        ("GetBucketLocation", "s3.amazonaws.com"),
        ("GetObject", "s3.amazonaws.com"),
        ("HeadObject", "s3.amazonaws.com"),
    )
    outlier = []
    regions = ("us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1")
    for index in range(60):
        name, source = outlier_calls[index % len(outlier_calls)]
        outlier.append(
            _record(
                "behavioral-outlier",
                index,
                CURRENT_START + timedelta(hours=7, seconds=index * 50),
                name,
                source,
                role=WORKER_ROLE,
                source_ip=f"198.51.100.{1 + index % 12}",
                region=regions[index % len(regions)],
            )
        )
    add_case(
        "behavioral_outlier",
        outlier,
        [],
        "A deliberately unusual read-only hour below the deterministic API-burst threshold.",
        expected_anomaly=True,
    )

    settings = {
        "trusted_account_ids": [PARTNER_ACCOUNT_ID],
        "migration_role_arns": [MIGRATION_ROLE],
        "expected_regions": list(regions),
        "migration_start": "2026-12-08T08:00:00Z",
        "migration_end": "2026-12-08T18:00:00Z",
        "failed_login_threshold": 5,
        "failed_login_window_minutes": 15,
        "api_burst_threshold": 100,
        "api_burst_window_minutes": 10,
        "anomaly_contamination": 0.05,
        "anomaly_min_baseline_windows": 30,
        "anomaly_random_state": 42,
    }
    return {"history": history, "current": current, "settings": settings, "labels": labels}


def sample_text_files() -> dict[str, str]:
    """Build only the known, small text artifacts used by the demo."""
    bundle = build_sample()

    def as_json(value: Any) -> str:
        return json.dumps(value, indent=2, ensure_ascii=True) + "\n"

    import yaml

    summary = {
        "fixture_version": SAMPLE_VERSION,
        "synthetic_only": True,
        "history_records": len(bundle["history"]),
        "current_records": len(bundle["current"]),
        "labeled_scenarios": len(bundle["labels"]),
        "origin": "Locally fabricated examples. No AWS calls or external downloads.",
    }
    return {
        "history/cloudtrail-history.json": as_json({"Records": bundle["history"]}),
        "current/cloudtrail-current.json": as_json({"Records": bundle["current"]}),
        "settings.yaml": yaml.safe_dump(bundle["settings"], sort_keys=False),
        "labels.json": as_json(
            {
                "fixture_version": SAMPLE_VERSION,
                "synthetic_only": True,
                "scenarios": bundle["labels"],
            }
        ),
        "manifest.json": as_json(summary),
        "README.md": (
            "# Synthetic CloudTrail demonstration\n\n"
            "Every event in this directory is fabricated. Account numbers, ARNs, resources, "
            "timestamps, and documentation IP addresses are examples; no AWS requests occurred.\n\n"
            "- `history/` contains 72 earlier identity-hour activity windows.\n"
            "- `current/` contains ordinary reads, expected migration work, successful risky changes, "
            "one denied change, and a deliberate behavioral outlier.\n"
            "- `settings.yaml` defines an exact migration role, a time window, and example trusted accounts.\n"
            "- `labels.json` records scenario expectations for a functional smoke check.\n"
            "- `manifest.json` records the fixture version and event counts.\n\n"
            "Generate the same files with `python scripts/generate_sample.py`. "
            "Run `python scripts/evaluate.py` to measure the labeled smoke checks. "
            "These examples were designed with the rules in mind. They are not a blind test, "
            "a public attack corpus, or a measurement of production detection quality.\n"
        ),
    }


def write_sample(output: str | Path) -> dict[str, Any]:
    """Create a new fixture directory, or verify identical existing generated files.

    Modified files are never overwritten. Generate into a new directory when
    comparing revisions of the fixture generator.
    """
    root = Path(output)
    files = sample_text_files()
    if root.is_symlink():
        raise ValueError("Sample output cannot be a symlink.")
    if root.exists() and not root.is_dir():
        raise ValueError("Sample output must be a directory.")
    if root.exists():
        allowed = {Path(name) for name in files}
        for path in root.rglob("*"):
            if path.is_symlink():
                raise ValueError("Sample output cannot contain symlinks.")
            if path.is_file() and path.relative_to(root) not in allowed:
                raise ValueError(f"Unrecognized file in sample output: {path.relative_to(root)}")
        for name, content in files.items():
            path = root / name
            if path.exists() and (
                not path.is_file() or path.read_text(encoding="utf-8") != content
            ):
                raise ValueError(f"Refusing to overwrite a modified sample file: {name}")
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            with path.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(content)
    return json.loads(files["manifest.json"])
