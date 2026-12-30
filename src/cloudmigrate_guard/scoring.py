"""Inspectable identity scores with bounded repetition and migration context."""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime
from typing import Any

from .contracts import SEVERITIES, SEVERITY_POINTS, Config, Finding

_RANK = {severity: index for index, severity in enumerate(SEVERITIES)}
_ANOMALY_CAP = 49


def _in_migration_window(finding: Finding, config: Config) -> bool:
    return (
        finding.identity in config.migration_role_arns
        and config.migration_start is not None
        and config.migration_end is not None
        and config.migration_start <= finding.timestamp <= config.migration_end
    )


def _severity(score: int) -> str:
    for name in ("critical", "high", "medium"):
        if score >= SEVERITY_POINTS[name]:
            return name
    return "low" if score else "info"


def _check_finding(finding: Finding) -> None:
    if finding.severity not in SEVERITIES:
        raise ValueError("a finding has an unsupported severity")
    if finding.kind not in ("rule", "anomaly"):
        raise ValueError("a finding has an unsupported kind")
    for field in ("identity", "rule_id", "finding_id"):
        value = getattr(finding, field)
        if not isinstance(value, str) or not value:
            raise ValueError(f"a finding requires a nonempty {field}")
    if not isinstance(finding.timestamp, datetime) or finding.timestamp.utcoffset() is None:
        raise ValueError("a finding timestamp must be timezone-aware")


def score_identities(findings: list[Finding], config: Config) -> list[dict[str, Any]]:
    """Score identities, using at most one maximum contribution per rule and kind.

    Scores are heuristic points, not probabilities. Repetition is reflected in
    finding counts, while one repeated rule cannot inflate a score indefinitely.
    Anomaly contributions together are capped at 49. A high/critical rule always
    preserves at least its severity's point floor.
    """
    groups: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        _check_finding(finding)
        groups[finding.identity].append(finding)
    rows: list[dict[str, Any]] = []
    for identity, items in groups.items():
        contributions: dict[tuple[str, str], float] = {}
        representatives: dict[tuple[str, str], Finding] = {}
        discounted = 0
        rule_floor = 0
        for finding in sorted(items, key=lambda item: (item.timestamp, item.finding_id)):
            points = float(SEVERITY_POINTS[finding.severity])
            if finding.kind == "rule":
                rule_floor = max(
                    rule_floor,
                    SEVERITY_POINTS[finding.severity]
                    if finding.severity in ("high", "critical")
                    else 0,
                )
            if finding.severity in ("low", "medium") and _in_migration_window(finding, config):
                points /= 2
                discounted += 1
            key = (finding.kind, finding.rule_id)
            if key not in contributions or points > contributions[key]:
                contributions[key] = points
                representatives[key] = finding
        rule_points = sum(points for (kind, _), points in contributions.items() if kind == "rule")
        anomaly_raw = sum(
            points for (kind, _), points in contributions.items() if kind == "anomaly"
        )
        anomaly_points = min(float(_ANOMALY_CAP), anomaly_raw)
        score = min(100, max(rule_floor, math.ceil(rule_points + anomaly_points)))
        reasons: list[str] = []
        ordered = sorted(contributions, key=lambda key: (-contributions[key], key))
        for key in ordered:
            finding = representatives[key]
            points = contributions[key]
            reason = f"{finding.rule_id}: {finding.title} ({points:g} points; {finding.severity}). {finding.reason}"
            if points < SEVERITY_POINTS[finding.severity]:
                reason += (
                    " Half weight for an explicitly configured migration role inside its window."
                )
            reasons.append(reason)
        if anomaly_raw > _ANOMALY_CAP:
            reasons.append("Combined anomaly contribution capped at 49 points.")
        if len(items) > len(contributions):
            reasons.append(
                "Repeated findings from the same rule and kind contribute only their maximum weight."
            )
        rows.append(
            {
                "identity": identity,
                "score": score,
                "severity": _severity(score),
                "reasons": reasons,
                "finding_count": len(items),
                "rule_count": sum(kind == "rule" for kind, _ in contributions),
                "anomaly_count": sum(finding.kind == "anomaly" for finding in items),
                "migration_discounted_findings": discounted,
            }
        )
    return sorted(rows, key=lambda row: (-row["score"], -_RANK[row["severity"]], row["identity"]))
