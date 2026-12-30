"""Deterministic text, JSON, Markdown, HTML and spreadsheet-safe CSV reports."""

import csv
import html
import io
import json
import re
from typing import Any

from .contracts import SEVERITIES
from .html_report import render_html


def selected_findings(report: dict[str, Any], minimum: str = "info") -> list[dict[str, Any]]:
    floor = SEVERITIES.index(minimum)
    return [f for f in report["findings"] if SEVERITIES.index(f["severity"]) >= floor]


def _safe_text(value: Any) -> str:
    """Make untrusted log strings inert in terminal output."""
    text = str(value)
    return "".join(c if c.isprintable() else " " for c in text)


def _md(value: Any) -> str:
    # HTML escaping alone does not stop Markdown links or remote images.
    # Entities remain literal text when parsed, even beside a hostile backslash.
    markdown_punctuation = "\\`*_{}[]()#+-.!|"
    return "".join(
        f"&#{ord(char)};" if char in markdown_punctuation else html.escape(char)
        for char in _safe_text(value)
    )


def _csv(value: Any) -> str:
    text = str(value)
    if re.match(r"^[\s]*[=+@-]", text) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def render(report: dict[str, Any], format: str = "text", minimum: str = "info") -> str:
    """Filter display only; identity scores and summary retain all detections."""
    findings = selected_findings(report, minimum)
    if format == "html":
        return render_html(report, findings, minimum)
    if format == "json":
        result = dict(report)
        result["findings"] = findings
        result["display_filter"] = {"minimum_severity": minimum, "findings_shown": len(findings)}
        return json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    if format == "csv":
        out = io.StringIO(newline="")
        fields = [
            "row_type",
            "input_complete",
            "severity",
            "rule_id",
            "identity",
            "timestamp",
            "title",
            "reason",
            "recommendation",
            "event_ids",
            "techniques",
        ]
        writer = csv.DictWriter(out, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerow(
            {
                "row_type": "summary",
                "input_complete": str(report["complete"]).lower(),
                "title": "Scan summary",
                "reason": f"Events: {report['input']['events_used']}; total findings: {report['summary']['findings_total']}; displayed findings: {len(findings)}. Scores and failure thresholds use all findings.",
            }
        )
        for finding in findings:
            row = {key: finding.get(key, "") for key in fields}
            row.update(
                row_type="finding",
                input_complete=str(report["complete"]).lower(),
                event_ids=";".join(finding["event_ids"]),
                techniques=";".join(finding["techniques"]),
            )
            writer.writerow({key: _csv(value) for key, value in row.items()})
        return out.getvalue()
    if format not in {"text", "markdown"}:
        raise ValueError(f"Unsupported report format: {format}")
    clean = _md if format == "markdown" else _safe_text
    heading = "# CloudMigrate Guard report" if format == "markdown" else "CloudMigrate Guard report"
    lines = [
        heading,
        "",
        f"Input complete: {report['complete']}",
        f"Events used: {report['input']['events_used']} | Duplicates: {report['input']['duplicates']} | Invalid: {report['input']['invalid_records']} | Skipped files: {report['input']['skipped_files']}",
        f"Period: {report['period']['start']} to {report['period']['end']}",
        f"Anomaly model: {clean(report['anomaly'].get('status', 'unknown'))} | {clean(report['anomaly'].get('reason', ''))}",
        f"Findings: {report['summary']['findings_total']} total; {len(findings)} shown at {minimum} or above",
        "",
        "Identity priorities (all findings)",
    ]
    for identity in report["identities"]:
        lines.append(
            f"- {identity['score']}/100 {clean(identity['severity'])}: {clean(identity['identity'])}"
        )
    if not report["identities"]:
        lines.append("- No configured rule or model findings. This does not establish safety.")
    lines.extend(["", "Findings"])
    for finding in findings:
        lines.extend(
            [
                f"- [{clean(finding['severity'])}] {clean(finding['rule_id'])}: {clean(finding['title'])}",
                f"  Identity: {clean(finding['identity'])}",
                f"  Reason: {clean(finding['reason'])}",
                f"  Review: {clean(finding['recommendation'])}",
                f"  Events: {clean(', '.join(finding['event_ids']))}",
            ]
        )
    if not findings:
        lines.append("- No findings match the display filter.")
    for source in (report["input"], report.get("baseline_input")):
        if source and source.get("issues"):
            lines.extend(["", "Input issues"] + ["- " + clean(issue) for issue in source["issues"]])
    lines.extend(["", "Limits"] + ["- " + clean(limit) for limit in report["limitations"]])
    return "\n".join(lines) + "\n"
