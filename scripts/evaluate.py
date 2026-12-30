"""Measure labeled synthetic smoke checks. No external data or AWS calls are used."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
from collections import Counter
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from cloudmigrate_guard import __version__  # noqa: E402 - support a source checkout
from cloudmigrate_guard.anomaly import detect_anomalies  # noqa: E402
from cloudmigrate_guard.config import load_config  # noqa: E402
from cloudmigrate_guard.contracts import SEVERITIES  # noqa: E402
from cloudmigrate_guard.loader import load_events  # noqa: E402
from cloudmigrate_guard.rules import detect_rules  # noqa: E402


def evaluate(sample_directory: Path) -> dict[str, Any]:
    """Return measured outcomes and explicit assertions for the checked-in fixture."""
    current = load_events(sample_directory / "current")
    history = load_events(sample_directory / "history")
    config = load_config(sample_directory / "settings.yaml")
    labels = json.loads((sample_directory / "labels.json").read_text(encoding="utf-8"))
    if labels.get("synthetic_only") is not True or not isinstance(labels.get("scenarios"), list):
        raise ValueError(
            "Evaluation requires the labeled synthetic fixture, not organizational logs."
        )
    if not current.events or not history.events:
        raise ValueError("Synthetic current and historical input must both contain valid events.")

    rules = detect_rules(current.events, config)
    anomalies, model = detect_anomalies(current.events, history.events, config)
    cases = []
    for case in labels["scenarios"]:
        # Loader evidence IDs include the recipient account to avoid cross-account collisions.
        ids = {f"{case['account_id']}:{event_id}" for event_id in case["event_ids"]}
        actual_rules = sorted(
            {finding.rule_id for finding in rules if ids.intersection(finding.event_ids)}
        )
        observed_anomalies = [
            finding for finding in anomalies if ids.intersection(finding.event_ids)
        ]
        expected_rules = sorted(case["expected_rule_ids"])
        cases.append(
            {
                "case_id": case["case_id"],
                "description": case["description"],
                "event_ids": sorted(ids),
                "expected_rule_ids": expected_rules,
                "observed_rule_ids": actual_rules,
                "rule_check_passed": actual_rules == expected_rules,
                "expected_anomaly": case.get("expected_anomaly"),
                "anomaly_observed": bool(observed_anomalies),
                "anomaly_finding_ids": sorted(finding.finding_id for finding in observed_anomalies),
            }
        )

    raw_labeled_ids = [event_id for case in cases for event_id in case["event_ids"]]
    current_ids = {event.event_id for event in current.events}
    anomaly_expectations = [case for case in cases if case["expected_anomaly"] is not None]
    overlap_findings, overlap_info = detect_anomalies(current.events, current.events, config)
    no_baseline_findings, no_baseline_info = detect_anomalies(current.events, [], config)

    checks = [
        {"check": "current_input_complete", "passed": current.stats()["complete"]},
        {"check": "history_input_complete", "passed": history.stats()["complete"]},
        {
            "check": "every_current_event_labeled_once",
            "passed": len(raw_labeled_ids) == len(set(raw_labeled_ids))
            and set(raw_labeled_ids) == current_ids,
        },
        {
            "check": "all_scenario_rule_expectations_match",
            "passed": all(case["rule_check_passed"] for case in cases),
        },
        {"check": "real_isolation_forest_enabled", "passed": model["status"] == "enabled"},
        {
            "check": "declared_anomaly_expectations_match",
            "passed": bool(anomaly_expectations)
            and all(
                case["expected_anomaly"] == case["anomaly_observed"]
                for case in anomaly_expectations
            ),
        },
        {
            "check": "anomaly_severity_at_most_medium",
            "passed": all(
                SEVERITIES.index(finding.severity) <= SEVERITIES.index("medium")
                for finding in anomalies
            ),
        },
        {
            "check": "overlapping_training_data_refused",
            "passed": not overlap_findings
            and overlap_info["status"] == "skipped_overlapping_periods"
            and overlap_info["trained_windows"] == 0,
        },
        {
            "check": "missing_baseline_explicitly_disabled",
            "passed": not no_baseline_findings
            and no_baseline_info["status"] == "skipped_no_baseline"
            and no_baseline_info["trained_windows"] == 0,
        },
    ]

    package_versions = {}
    for name in ("scikit-learn", "numpy", "PyYAML"):
        try:
            package_versions[name] = version(name)
        except PackageNotFoundError:
            package_versions[name] = "not installed"
    fixture_hashes = {}
    for relative in (
        "current/cloudtrail-current.json",
        "history/cloudtrail-history.json",
        "settings.yaml",
        "labels.json",
    ):
        fixture_hashes[relative] = hashlib.sha256(
            (sample_directory / relative).read_bytes()
        ).hexdigest()
    positive = [case for case in cases if case["expected_rule_ids"]]
    negative = [case for case in cases if not case["expected_rule_ids"]]
    return {
        "schema_version": "1.0",
        "evaluation_type": "synthetic_functional_smoke_check",
        "synthetic_only": True,
        "fixture_version": labels["fixture_version"],
        "tool_version": __version__,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.system(),
            "packages": package_versions,
        },
        "fixture_sha256": fixture_hashes,
        "all_checks_passed": all(check["passed"] for check in checks),
        "checks": checks,
        "summary": {
            "current_events": len(current.events),
            "history_events": len(history.events),
            "labeled_scenarios": len(cases),
            "rule_positive_scenarios": len(positive),
            "rule_positive_scenarios_matched": sum(case["rule_check_passed"] for case in positive),
            "rule_negative_scenarios": len(negative),
            "rule_negative_scenarios_clear": sum(case["rule_check_passed"] for case in negative),
            "rule_findings": len(rules),
            "anomaly_findings": len(anomalies),
            "rule_findings_by_severity": dict(
                sorted(Counter(finding.severity for finding in rules).items())
            ),
        },
        "scenarios": cases,
        "anomaly_model": model,
        "rule_evidence": [finding.as_dict() for finding in rules],
        "anomaly_evidence": [finding.as_dict() for finding in anomalies],
        "limitations": [
            "All records and scenario labels were deliberately designed for this tool; this is not blind or independent validation.",
            "The counts measure synthetic smoke checks, not real attack recall, real-world false-positive rates, or coverage of all 34 rules.",
            "Unlabeled anomaly flags are reported as observations; the synthetic history is not a representative enterprise baseline.",
            "IsolationForest ignores features constant in its training data and may miss unusual values beyond its observed range.",
            "Anomaly results can vary across dependency versions; exact package versions and fixture hashes are included.",
        ],
    }


def markdown_report(report: dict[str, Any]) -> str:
    """Render the measured record with interpretation and reproduction commands."""
    summary = report["summary"]
    model = report["anomaly_model"]
    lines = [
        "# Synthetic evaluation",
        "",
        "This report was generated by `scripts/evaluate.py` from fabricated local CloudTrail records. "
        "It is a functional smoke check, not a benchmark on real attacks or normal organizational traffic.",
        "",
        f"Overall checks passed: {str(report['all_checks_passed']).lower()}.",
        "",
        "## Measured fixture outcomes",
        "",
        "| Measure | Observed |",
        "| --- | ---: |",
        f"| Current events | {summary['current_events']} |",
        f"| Historical events | {summary['history_events']} |",
        f"| Historical identity-hour windows used for training | {model.get('trained_windows', 0)} |",
        f"| Labeled scenarios | {summary['labeled_scenarios']} |",
        f"| Positive rule scenarios matched exactly | {summary['rule_positive_scenarios_matched']} / {summary['rule_positive_scenarios']} |",
        f"| Negative rule scenarios without rule findings | {summary['rule_negative_scenarios_clear']} / {summary['rule_negative_scenarios']} |",
        f"| Rule findings | {summary['rule_findings']} |",
        f"| Anomaly findings | {summary['anomaly_findings']} |",
        "",
        "## Scenario evidence",
        "",
        "| Scenario | Expected rule IDs | Observed rule IDs | Rule check | Anomaly observed |",
        "| --- | --- | --- | --- | --- |",
    ]
    for case in report["scenarios"]:
        expected = ", ".join(case["expected_rule_ids"]) or "None"
        observed = ", ".join(case["observed_rule_ids"]) or "None"
        lines.append(
            f"| {case['case_id']} | {expected} | {observed} | {'Pass' if case['rule_check_passed'] else 'Fail'} | {'Yes' if case['anomaly_observed'] else 'No'} |"
        )
    lines += [
        "",
        "Only the deliberate behavioral-outlier scenario has a positive anomaly expectation. "
        "Other anomaly flags remain visible above rather than being described as successful detections. "
        "The complete event IDs, findings, scores, and fixture hashes are in [evaluation.json](evaluation.json).",
        "",
        "## Evidence assertions",
        "",
        "| Check | Result |",
        "| --- | --- |",
    ]
    for check in report["checks"]:
        lines.append(f"| {check['check']} | {'Pass' if check['passed'] else 'Fail'} |")
    lines += [
        "",
        "## Reproduce",
        "",
        "Install the project's model dependencies, then run from the repository root:",
        "",
        "```bash",
        "python scripts/generate_sample.py",
        "python scripts/evaluate.py",
        "```",
        "",
        "The evaluator prints JSON and returns 0 when every declared smoke-check assertion passes, "
        "1 when an assertion fails, or 2 for an input or invocation error. "
        "To save a fresh result without overwriting existing files:",
        "",
        "```bash",
        "python scripts/evaluate.py --out /tmp/cmg-evaluation.json --markdown /tmp/cmg-evaluation.md",
        "```",
        "",
        "Use new output filenames for repeat runs. No network connection, cloud credentials, attack execution, "
        "or external corpus download is required.",
        "",
        "## Model and split",
        "",
        f"The model status was `{model['status']}`. It fitted {model.get('trained_windows', 0)} observed "
        f"identity-hour windows from earlier history and scored {model.get('scored_windows', 0)} current windows. "
        "It aggregates event count, distinct API names, error fraction, explicit write fraction, source-address count, "
        "region count, and unknown read-only fraction. Missing idle hours are not synthesized.",
        "",
        "Baseline timestamps and UTC hour buckets must be strictly earlier than the first current hour. "
        "Overlapping data is refused before fitting. No current records set the model's threshold or baseline medians. "
        "Findings are capped at medium severity, and isolation scores are not probabilities of attack.",
        "",
        "## Limits",
        "",
    ]
    lines += ["- " + item for item in report["limitations"]]
    lines += [
        "",
        "No historical corpus measurements from earlier documentation are asserted by this implementation. "
        "Broader evaluation would need independently selected logs, a representative benign baseline, "
        "and explicit coverage and labeling criteria.",
        "",
        "## Recorded environment",
        "",
        f"Python {report['environment']['python']} on {report['environment']['platform']}; "
        f"cloudmigrate-guard {report['tool_version']}.",
        "",
    ]
    for name, value in report["environment"]["packages"].items():
        lines.append(f"- {name}: {value}")
    lines += [
        "",
        "## Technical references",
        "",
        "- scikit-learn [IsolationForest API](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html): fitted decision scores and contamination threshold behavior.",
        "- AWS [CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html): the raw event fields used by the fabricated fixtures.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", type=Path, default=PROJECT_ROOT / "data" / "sample")
    parser.add_argument("--out", type=Path, help="Optional new JSON report filename.")
    parser.add_argument("--markdown", type=Path, help="Optional new Markdown report filename.")
    args = parser.parse_args()
    try:
        destinations = [path for path in (args.out, args.markdown) if path is not None]
        if len({path.resolve() for path in destinations}) != len(destinations):
            raise ValueError("JSON and Markdown output must have different filenames.")
        for path in destinations:
            if path.resolve().is_relative_to(args.sample.resolve()):
                raise ValueError("Keep evaluation output outside the synthetic input directory.")
            if path.exists() or path.is_symlink():
                raise ValueError(f"Output already exists: {path}")
        report = evaluate(args.sample)
        encoded = json.dumps(report, indent=2, allow_nan=False) + "\n"
        if args.out is not None:
            with args.out.open("x", encoding="utf-8") as stream:
                stream.write(encoded)
        else:
            sys.stdout.write(encoded)
        if args.markdown is not None:
            with args.markdown.open("x", encoding="utf-8") as stream:
                stream.write(markdown_report(report))
        return 0 if report["all_checks_passed"] else 1
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"evaluation error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
