"""Compose ingestion, detections and scoring without making cloud API calls."""

from collections import Counter
from pathlib import Path
from typing import Any

from . import __version__
from .anomaly import detect_anomalies
from .config import load_config
from .contracts import SEVERITIES, Config, LoadResult, iso_time
from .loader import load_events
from .rules import detect_rules, list_rules
from .scoring import score_identities


def analyze(
    current: LoadResult,
    baseline: LoadResult | None = None,
    config: Config | None = None,
    *,
    enable_anomaly: bool = True,
) -> dict[str, Any]:
    """Analyze validated records and retain explicit input-quality information."""
    if not current.events:
        detail = "; ".join(current.issues[:3])
        raise ValueError(
            "No valid CloudTrail events were found." + (" " + detail if detail else "")
        )
    config = config or Config()
    findings = detect_rules(current.events, config)
    if not enable_anomaly:
        model = {"status": "disabled", "reason": "Disabled by the operator."}
    elif baseline is not None and not baseline.stats()["complete"]:
        model = {"status": "disabled", "reason": "Baseline input is incomplete; model not fitted."}
    else:
        unusual, model = detect_anomalies(
            current.events, baseline.events if baseline else [], config
        )
        findings.extend(unusual)
    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.timestamp, f.finding_id))
    counts = Counter(f.severity for f in findings)
    evidence_ids = {eid for finding in findings for eid in finding.event_ids}
    evidence = [event.evidence() for event in current.events if event.event_id in evidence_ids]
    evidence.sort(key=lambda e: (e["timestamp"], e["event_id"]))
    return {
        "schema_version": "1.0",
        "tool": {"name": "cloudmigrate-guard", "version": __version__},
        "input": current.stats(),
        "baseline_input": baseline.stats() if baseline is not None else None,
        "complete": current.stats()["complete"]
        and (baseline is None or baseline.stats()["complete"]),
        "period": {
            "start": iso_time(min(e.timestamp for e in current.events)),
            "end": iso_time(max(e.timestamp for e in current.events)),
        },
        "rule_count": len(list_rules()),
        "anomaly": model,
        "summary": {
            "findings_total": len(findings),
            "findings_by_severity": {level: counts[level] for level in reversed(SEVERITIES)},
            "identities_analyzed": len({e.identity for e in current.events}),
            "identities_with_findings": len({f.identity for f in findings}),
        },
        "identities": score_identities(findings, config),
        "findings": [f.as_dict() for f in findings],
        "evidence": evidence,
        "limitations": [
            "A finding is a triage signal, not proof of compromise or a verified current resource state.",
            "Scores are analyst-selected priorities, not probabilities of an attack.",
            "Only supplied log events are reviewed. Missing event coverage and unlogged activity remain unknown.",
            "Raw request and response payloads are excluded from exported evidence; identities and source IPs remain sensitive.",
        ],
    }


def scan_path(
    path: str | Path,
    *,
    baseline: str | Path | None = None,
    config_path: str | Path | None = None,
    enable_anomaly: bool = True,
) -> dict[str, Any]:
    """Public convenience API for local files and directories."""
    return analyze(
        load_events(path),
        load_events(baseline) if baseline is not None else None,
        load_config(config_path),
        enable_anomaly=enable_anomaly,
    )
