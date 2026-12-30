"""Optional baseline-only behavioral anomaly scoring for offline CloudTrail events.

An isolation score describes unusual observed activity. It is not a probability
of attack, and this module never assigns a severity above medium.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from statistics import median
from typing import Any

from .contracts import Config, Event, Finding, iso_time

FEATURE_NAMES = (
    "event_count",
    "distinct_api_calls",
    "error_fraction",
    "write_fraction",
    "distinct_source_ips",
    "distinct_regions",
    "unknown_read_only_fraction",
)


@dataclass(frozen=True)
class ActivityWindow:
    """One account/identity's events within an observed UTC clock hour."""

    account_id: str
    identity: str
    hour: datetime
    event_ids: tuple[str, ...]
    features: tuple[float, ...]


def _hour(value: datetime) -> datetime:
    return value.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)


def aggregate_windows(events: list[Event]) -> list[ActivityWindow]:
    """Aggregate only observed active hours, without synthesizing idle hours."""
    grouped: dict[tuple[str, str, datetime], list[Event]] = {}
    for event in events:
        key = (event.account_id, event.identity, _hour(event.timestamp))
        grouped.setdefault(key, []).append(event)
    result = []
    for (account_id, identity, hour), rows in sorted(grouped.items()):
        rows.sort(key=lambda row: (row.timestamp, row.event_id))
        count = len(rows)
        features = (
            float(count),
            float(len({(row.event_source, row.event_name) for row in rows})),
            sum(bool(row.error_code) for row in rows) / count,
            sum(row.read_only is False for row in rows) / count,
            float(len({row.source_ip for row in rows if row.source_ip})),
            float(len({row.region for row in rows if row.region})),
            sum(row.read_only is None for row in rows) / count,
        )
        result.append(
            ActivityWindow(
                account_id, identity, hour, tuple(row.event_id for row in rows), features
            )
        )
    return result


def _metadata(status: str, reason: str, **values: Any) -> dict[str, Any]:
    return {
        "status": status,
        "enabled": status == "enabled",
        "reason": reason,
        "model": "IsolationForest",
        "trained_windows": 0,
        "scored_windows": 0,
        "flagged_windows": 0,
        "feature_names": list(FEATURE_NAMES),
        "score_semantics": "Negative decision scores are unusual under this fitted baseline; they are not attack probabilities.",
        **values,
    }


def _validate_config(config: Config) -> bool:
    contamination = config.anomaly_contamination
    return (
        isinstance(contamination, (int, float))
        and not isinstance(contamination, bool)
        and math.isfinite(contamination)
        and 0 < contamination <= 0.5
        and type(config.anomaly_min_baseline_windows) is int
        and config.anomaly_min_baseline_windows >= 2
        and type(config.anomaly_random_state) is int
        and 0 <= config.anomaly_random_state <= 2**32 - 1
    )


def _event_times_valid(events: list[Event]) -> bool:
    return all(
        event.timestamp.tzinfo is not None and event.timestamp.utcoffset() is not None
        for event in events
    )


def _explanation(window: ActivityWindow, references: tuple[float, ...], score: float) -> str:
    names = {
        "event_count": "API events",
        "distinct_api_calls": "distinct API names",
        "error_fraction": "failed-call fraction",
        "write_fraction": "explicit write-call fraction",
        "distinct_source_ips": "source addresses",
        "distinct_regions": "regions",
        "unknown_read_only_fraction": "unknown read-only fraction",
    }
    changes = []
    for name, observed, reference in zip(FEATURE_NAMES, window.features, references):
        if observed == reference:
            continue
        # Ranking is explanatory only. It is not a separate detector or a risk probability.
        relative_change = abs(observed - reference) / max(1.0, abs(reference))
        changes.append((relative_change, name, observed, reference))
    changes.sort(key=lambda item: (-item[0], item[1]))
    descriptions = []
    for _, name, observed, reference in changes[:4]:
        if name.endswith("fraction"):
            descriptions.append(
                f"{names[name]} {observed:.1%} versus baseline median {reference:.1%}"
            )
        else:
            descriptions.append(f"{observed:g} {names[name]} versus baseline median {reference:g}")
    detail = (
        "; ".join(descriptions) or "the joint feature combination differs from the fitted baseline"
    )
    return (
        f"During the UTC hour starting {iso_time(window.hour)}, observed {detail}. "
        f"IsolationForest decision score {score:.6f}; reference medians pool all baseline identities. "
        "This indicates unusual activity in the supplied logs, not proof or probability of an attack."
    )


def detect_anomalies(
    events: list[Event], baseline: list[Event], config: Config
) -> tuple[list[Finding], dict[str, Any]]:
    """Fit only prior baseline hours, then score current hours at medium severity.

    Event timestamps and UTC hour buckets must be strictly separated. This
    prevents a partial hour from appearing in both training and scored data.
    Dependencies are imported only after prerequisites pass.
    """
    if not _validate_config(config):
        return [], _metadata(
            "skipped_invalid_config",
            "Anomaly settings must specify a finite contamination in (0, 0.5], at least two baseline windows, and a valid integer random seed.",
        )
    if not events:
        return [], _metadata("skipped_no_current_events", "No current events were supplied.")
    if not baseline:
        return [], _metadata(
            "skipped_no_baseline",
            "No earlier baseline events were supplied; rule detection remains available.",
        )
    if not _event_times_valid(events + baseline):
        return [], _metadata(
            "skipped_invalid_timestamps", "Every event requires a timezone-aware timestamp."
        )

    current_start = min(event.timestamp for event in events)
    baseline_start = min(event.timestamp for event in baseline)
    baseline_end = max(event.timestamp for event in baseline)
    periods = {
        "baseline_start": iso_time(baseline_start),
        "baseline_end": iso_time(baseline_end),
        "current_start": iso_time(current_start),
    }
    if baseline_end >= current_start or _hour(baseline_end) >= _hour(current_start):
        return [], _metadata(
            "skipped_overlapping_periods",
            "Baseline events and their UTC hour buckets must end strictly before the earliest current hour. No model was trained.",
            **periods,
        )

    baseline_windows = aggregate_windows(baseline)
    current_windows = aggregate_windows(events)
    provenance = {
        **periods,
        "baseline_windows_available": len(baseline_windows),
        "current_windows_available": len(current_windows),
        "contamination": float(config.anomaly_contamination),
        "random_state": config.anomaly_random_state,
        "baseline_scope": "Observed account/identity/hour windows, pooled across supplied identities; idle hours are not filled.",
    }
    if len(baseline_windows) < config.anomaly_min_baseline_windows:
        return [], _metadata(
            "skipped_insufficient_baseline",
            f"Need at least {config.anomaly_min_baseline_windows} prior identity-hour windows; received {len(baseline_windows)}.",
            **provenance,
        )
    if len({window.features for window in baseline_windows}) < 2:
        return [], _metadata(
            "skipped_no_variation",
            "All baseline feature vectors are identical; a useful isolation model cannot be fitted.",
            **provenance,
        )

    try:
        from sklearn.ensemble import IsolationForest
    except ImportError:
        return [], _metadata(
            "dependency_unavailable",
            "Optional scikit-learn dependency is unavailable. Install the model extra to enable anomaly scoring.",
            **provenance,
        )

    train = [window.features for window in baseline_windows]
    current = [window.features for window in current_windows]
    model = IsolationForest(
        n_estimators=200,
        max_samples=min(256, len(train)),
        contamination=float(config.anomaly_contamination),
        random_state=config.anomaly_random_state,
        n_jobs=1,
    )
    model.fit(train)
    scores = model.decision_function(current)
    references = tuple(median(row[index] for row in train) for index in range(len(FEATURE_NAMES)))
    findings = []
    window_scores = []
    for window, score in zip(current_windows, scores):
        score = float(score)
        window_scores.append(
            {
                "account_id": window.account_id,
                "identity": window.identity,
                "hour": iso_time(window.hour),
                "decision_score": round(score, 8),
                "unusual": score < 0,
                "observed": dict(zip(FEATURE_NAMES, window.features)),
            }
        )
        if score >= 0:
            continue
        material = f"{window.account_id}|{window.identity}|{iso_time(window.hour)}|{'|'.join(window.event_ids)}"
        identifier = hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
        findings.append(
            Finding(
                finding_id=f"ANOM-001-{identifier}",
                rule_id="ANOM-001",
                title="Unusual identity activity compared with earlier logs",
                severity="medium",
                identity=window.identity,
                timestamp=window.hour,
                event_ids=window.event_ids,
                reason=_explanation(window, references, score),
                recommendation="Compare the listed events with approved migration work, identity ownership, and change records. Review the baseline's representativeness before escalation.",
                kind="anomaly",
            )
        )
    return findings, _metadata(
        "enabled",
        "Trained only on earlier baseline hours and scored current hours separately. Anomaly findings are capped at medium severity.",
        **provenance,
        trained_windows=len(train),
        scored_windows=len(current),
        flagged_windows=len(findings),
        baseline_medians=dict(zip(FEATURE_NAMES, references)),
        window_scores=window_scores,
    )
