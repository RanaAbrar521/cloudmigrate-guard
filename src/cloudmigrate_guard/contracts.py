"""Shared, explicit types for offline analysis. No network operations live here."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_POINTS = {"info": 0, "low": 10, "medium": 25, "high": 50, "critical": 80}


def iso_time(value: datetime) -> str:
    """Serialize a timezone-aware instant in UTC."""
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: datetime
    event_source: str
    event_name: str
    region: str
    account_id: str
    identity: str
    identity_type: str = "Unknown"
    user_name: str = ""
    source_ip: str = ""
    read_only: bool | None = None
    error_code: str | None = None
    request: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    additional: dict[str, Any] = field(default_factory=dict)
    mfa_authenticated: bool | None = None

    def evidence(self) -> dict[str, Any]:
        """Return a minimal evidence record without raw request secrets."""
        return {
            "event_id": self.event_id,
            "timestamp": iso_time(self.timestamp),
            "event_source": self.event_source,
            "event_name": self.event_name,
            "region": self.region,
            "account_id": self.account_id,
            "identity": self.identity,
            "source_ip": self.source_ip,
            "error_code": self.error_code,
        }


@dataclass(frozen=True)
class Finding:
    finding_id: str
    rule_id: str
    title: str
    severity: str
    identity: str
    timestamp: datetime
    event_ids: tuple[str, ...]
    reason: str
    recommendation: str
    techniques: tuple[str, ...] = ()
    kind: str = "rule"

    def as_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "identity": self.identity,
            "timestamp": iso_time(self.timestamp),
            "event_ids": list(self.event_ids),
            "reason": self.reason,
            "recommendation": self.recommendation,
            "techniques": list(self.techniques),
            "kind": self.kind,
        }


@dataclass(frozen=True)
class Config:
    trusted_account_ids: frozenset[str] = frozenset()
    migration_role_arns: frozenset[str] = frozenset()
    expected_regions: frozenset[str] = frozenset()
    migration_start: datetime | None = None
    migration_end: datetime | None = None
    failed_login_threshold: int = 5
    failed_login_window_minutes: int = 15
    api_burst_threshold: int = 100
    api_burst_window_minutes: int = 10
    anomaly_contamination: float = 0.05
    anomaly_min_baseline_windows: int = 30
    anomaly_random_state: int = 42


@dataclass
class LoadResult:
    events: list[Event] = field(default_factory=list)
    files_read: int = 0
    records_seen: int = 0
    duplicates: int = 0
    invalid_records: int = 0
    skipped_files: int = 0
    decoded_bytes: int = 0
    issues: list[str] = field(default_factory=list)

    def stats(self) -> dict[str, Any]:
        return {
            "files_read": self.files_read,
            "records_seen": self.records_seen,
            "events_used": len(self.events),
            "duplicates": self.duplicates,
            "invalid_records": self.invalid_records,
            "skipped_files": self.skipped_files,
            "decoded_bytes": self.decoded_bytes,
            "complete": not (self.invalid_records or self.skipped_files),
            "issues": self.issues,
        }
