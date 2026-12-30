"""Self-contained HTML investigation reports with inert, escaped log content.

Reports use only local styles and generated internal anchors. Supplied strings
are rendered as text; they never become URLs, CSS, scripts or HTML attributes.
"""

from html import escape
from typing import Any

from .contracts import SEVERITIES

_STYLE = """
:root {
  color-scheme: light;
  --ink: #142c3b; --muted: #425c6d; --line: #d5e1e8;
  --paper: #ffffff; --wash: #f4f7fa; --accent: #006a70;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--wash); color: var(--ink);
  font: 16px/1.6 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}
a { color: #005e82; text-underline-offset: .18em; }
a:focus-visible { outline: 3px solid #b25b00; outline-offset: 4px; }
.skip-link { position: absolute; left: -10000px; }
.skip-link:focus { position: static; display: block; padding: 1rem; }
.page { width: min(1120px, calc(100% - 2.5rem)); margin: 0 auto; }
header { background: var(--paper); border-top: 6px solid var(--accent); }
.masthead { padding: 2.4rem 0 1.8rem; }
.eyebrow { color: var(--accent); font-size: .8rem; font-weight: 700; letter-spacing: .12em; text-transform: uppercase; }
h1, h2, h3, p { margin: 0 0 .7rem; }
h1 { font-size: clamp(2rem, 5vw, 3rem); line-height: 1.15; letter-spacing: -.035em; }
h2 { font-size: 1.45rem; line-height: 1.25; letter-spacing: -.02em; }
h3 { font-size: 1.06rem; line-height: 1.45; }
nav { display: flex; flex-wrap: wrap; gap: .6rem 1.4rem; margin-top: 1.4rem; font-size: .94rem; }
main { padding: 1.7rem 0 2.5rem; }
section { margin: 0 0 2rem; scroll-margin-top: 1rem; }
.muted, .note { color: var(--muted); }
.note { font-size: .94rem; }
.status { padding: 1rem 1.2rem; border: 1px solid #a4c5bc; border-left: 5px solid #24715a; background: #f0faf5; border-radius: 7px; margin-bottom: 1.4rem; }
.status.warning { border-color: #d8b08c; border-left-color: #9c4800; background: #fff7ed; }
.status p:last-child, .card p:last-child { margin-bottom: 0; }
.metrics { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 1rem; margin: 1.2rem 0; }
.metric, .card { background: var(--paper); border: 1px solid var(--line); border-radius: 10px; }
.metric { padding: 1.1rem 1.2rem; }
.metric-label { color: var(--muted); font-size: .9rem; }
.metric-value { display: block; font-size: 2rem; font-weight: 700; line-height: 1.3; }
.severity-counts { display: flex; flex-wrap: wrap; gap: .6rem; margin: 1rem 0; }
.badge { display: inline-block; padding: .16rem .6rem; border-radius: 4px; background: #e8eef3; color: #263f51; font-size: .8rem; font-weight: 700; }
.badge.critical { background: #f8dfe7; color: #852442; }
.badge.high { background: #ffeadc; color: #8b370e; }
.badge.medium { background: #fff2c7; color: #745100; }
.badge.low { background: #e0f0f8; color: #175b7d; }
.badge.info { background: #e7eef4; color: #334f63; }
.card { padding: 1.2rem 1.3rem; margin: 1rem 0; overflow-wrap: anywhere; }
.finding-heading { display: flex; align-items: flex-start; gap: .7rem; flex-wrap: wrap; margin-bottom: .4rem; }
.finding-heading .badge { flex-shrink: 0; }
.finding-heading h3 { flex: 1 1 260px; margin: 0; }
.table-wrap { overflow-x: auto; background: var(--paper); border: 1px solid var(--line); border-radius: 8px; margin: 1rem 0; }
table { border-collapse: collapse; width: 100%; font-size: .93rem; }
caption { text-align: left; padding: .8rem 1rem; color: var(--muted); font-size: .88rem; }
th, td { text-align: left; vertical-align: top; padding: .7rem 1rem; border-top: 1px solid var(--line); overflow-wrap: anywhere; }
th { background: #edf3f7; font-weight: 600; }
th[scope="row"] { background: var(--paper); }
.identity-table th:first-child { width: 40%; }
.identity-table ul { padding-left: 1.2rem; }
dl { display: grid; grid-template-columns: minmax(120px, 170px) minmax(0, 1fr); gap: .4rem 1rem; margin: .8rem 0; }
dt { color: var(--muted); font-weight: 600; }
dd { margin: 0; overflow-wrap: anywhere; white-space: pre-wrap; }
ul { padding-left: 1.4rem; margin: .5rem 0; }
li + li { margin-top: .3rem; }
.literal { white-space: pre-wrap; overflow-wrap: anywhere; }
.evidence-links { padding-left: 1.3rem; }
footer { border-top: 1px solid var(--line); padding: 1.5rem 0 2rem; color: var(--muted); font-size: .9rem; }
@media (max-width: 700px) {
  .page { width: min(100% - 1.5rem, 1120px); }
  .metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .65rem; }
  .metric { padding: .8rem; }
  .metric-value { font-size: 1.6rem; }
  .card { padding: 1rem; }
  dl { grid-template-columns: 1fr; gap: .1rem; }
  dd { margin-bottom: .55rem; }
}
@media print {
  @page { margin: 16mm; }
  body { background: #fff; font-size: 10pt; }
  .page { width: 100%; }
  header { border-top-width: 3px; }
  .masthead { padding: .7rem 0; }
  main { padding-top: 1rem; }
  nav, .skip-link { display: none; }
  h1 { font-size: 25pt; }
  h2 { font-size: 17pt; break-after: avoid; }
  h3, dt { break-after: avoid; }
  .metric-value { font-size: 18pt; }
  .table-wrap { overflow: visible; }
  .metric, .status, tr { break-inside: avoid; }
  .card { border-radius: 0; }
  a { color: inherit; }
  th, td { padding: .45rem .6rem; }
}
"""

_EVIDENCE_FIELDS = (
    ("event_id", "Event ID"),
    ("timestamp", "Timestamp (UTC)"),
    ("event_source", "Event source"),
    ("event_name", "Event name"),
    ("region", "Region"),
    ("account_id", "Account ID"),
    ("identity", "Identity"),
    ("source_ip", "Source IP"),
    ("error_code", "Error code"),
)


def _text(value: Any) -> str:
    """Escape data only for HTML text nodes, preserving readable whitespace."""
    if value is None or value == "":
        return "Not recorded"
    # Inert HTML alone does not prevent visual tricks using terminal controls.
    clean = "".join(char if char.isprintable() or char in "\n\t" else " " for char in str(value))
    return escape(clean, quote=True)


def _badge(severity: Any) -> str:
    # Only a known literal from this tuple can become a class name.
    style = severity if severity in SEVERITIES else "info"
    return f'<span class="badge {style}">{_text(severity)}</span>'


def _list(items: list[Any]) -> str:
    return "<ul>" + "".join(f'<li class="literal">{_text(item)}</li>' for item in items) + "</ul>"


def _input_quality(report: dict[str, Any]) -> str:
    rows = []
    issues = []
    for label, key in (("Current logs", "input"), ("Earlier baseline", "baseline_input")):
        source = report.get(key)
        if source is None:
            continue
        status = "Complete" if source.get("complete") is True else "Incomplete"
        fields = ("files_read", "events_used", "duplicates", "invalid_records", "skipped_files")
        rows.append(
            f'<tr><th scope="row">{label}</th><td>{status}</td>'
            + "".join(f"<td>{_text(source.get(field))}</td>" for field in fields)
            + "</tr>"
        )
        if source.get("issues"):
            issues.append(f"<h3>{label}: input issues</h3>" + _list(source["issues"]))
    baseline_note = (
        "<p>No earlier baseline was supplied.</p>" if report.get("baseline_input") is None else ""
    )
    return (
        '<section id="input-quality"><h2>Input quality</h2>'
        '<p class="note">Completeness describes the supplied files. It does not establish '
        "that every cloud operation was logged or exported.</p>"
        '<div class="table-wrap"><table><caption>Current and baseline input</caption>'
        '<thead><tr><th scope="col">Source</th><th scope="col">Status</th>'
        '<th scope="col">Files read</th><th scope="col">Events used</th>'
        '<th scope="col">Duplicates</th><th scope="col">Invalid records</th>'
        '<th scope="col">Skipped files</th></tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table></div>"
        + baseline_note
        + "".join(issues)
        + "</section>"
    )


def _identities(report: dict[str, Any]) -> str:
    heading = (
        '<section id="identity-priorities"><h2>Identity priorities</h2>'
        '<p class="note">Scores use all findings, including findings hidden by the display '
        "filter. They are review priorities, not probabilities of an attack.</p>"
    )
    if not report["identities"]:
        return heading + "<p>No identities have configured rule or model findings.</p></section>"
    rows = []
    for item in report["identities"]:
        reasons = _list(item.get("reasons", [])) if item.get("reasons") else ""
        rows.append(
            '<tr><th scope="row">'
            + _text(item["identity"])
            + "</th><td>"
            + _text(item["score"])
            + "/100<br>"
            + _badge(item["severity"])
            + "</td><td>"
            + _text(item.get("finding_count"))
            + "</td><td>"
            + reasons
            + "</td></tr>"
        )
    return (
        heading
        + '<div class="table-wrap"><table class="identity-table">'
        '<caption>Priorities and contributing reasons from the complete finding set</caption>'
        '<thead><tr><th scope="col">Identity</th><th scope="col">Priority</th>'
        '<th scope="col">Findings</th><th scope="col">Why this priority</th>'
        "</tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></div></section>"
    )


def _finding_cards(
    report: dict[str, Any],
    findings: list[dict[str, Any]],
    minimum: str,
    evidence_anchors: dict[str, int],
) -> str:
    parts = [
        '<section id="findings"><h2>Findings</h2>',
        f'<p class="note">Showing {len(findings)} of '
        f'{_text(report["summary"]["findings_total"])} findings at '
        f"{_text(minimum)} severity or above. The display filter does not change "
        "summary counts, identity scores or CLI failure thresholds.</p>",
    ]
    if not findings:
        message = (
            "No findings match the display filter."
            if report["summary"]["findings_total"]
            else "No configured rule or model findings. This does not establish safety."
        )
        parts.append(f'<p class="card">{message}</p>')
    for index, finding in enumerate(findings, 1):
        parts.extend(
            [
                f'<article class="card" id="finding-{index}">',
                '<div class="finding-heading">'
                + _badge(finding["severity"])
                + f'<h3>{index}. {_text(finding["title"])}</h3></div>',
                "<dl>",
                f'<dt>Rule</dt><dd>{_text(finding["rule_id"])}</dd>',
                f'<dt>Finding ID</dt><dd>{_text(finding["finding_id"])}</dd>',
                f'<dt>Identity</dt><dd>{_text(finding["identity"])}</dd>',
                f'<dt>Timestamp (UTC)</dt><dd>{_text(finding["timestamp"])}</dd>',
                f'<dt>Detection kind</dt><dd>{_text(finding.get("kind", "rule"))}</dd>',
                "</dl>",
                '<h3>Observed evidence</h3><p class="literal">'
                + _text(finding["reason"])
                + "</p>",
                '<h3>Recommended review</h3><p class="literal">'
                + _text(finding["recommendation"])
                + "</p>",
            ]
        )
        if finding.get("techniques"):
            parts.append(
                '<p class="note">ATT&amp;CK references: '
                + ", ".join(_text(technique) for technique in finding["techniques"])
                + "</p>"
            )
        parts.append('<h3>Linked events</h3><ul class="evidence-links">')
        for event_id in finding["event_ids"]:
            target = evidence_anchors.get(event_id)
            if target is None:
                parts.append(
                    f"<li>{_text(event_id)}: evidence record not present in this report.</li>"
                )
            else:
                parts.append(f'<li><a href="#event-{target}">{_text(event_id)}</a></li>')
        if not finding["event_ids"]:
            parts.append("<li>No event IDs were supplied for this finding.</li>")
        parts.append("</ul></article>")
    parts.append("</section>")
    return "\n".join(parts)


def _evidence(evidence: list[dict[str, Any]]) -> str:
    parts = [
        '<section id="evidence"><h2>Linked event evidence</h2>',
        '<p class="note">Only evidence linked to displayed findings is included below. '
        "Raw request and response bodies are excluded. Identity names, account IDs and "
        "source IPs are still present; handle this report as sensitive operational data.</p>",
    ]
    if not evidence:
        parts.append("<p>No linked event evidence is available for the displayed findings.</p>")
    for index, event in enumerate(evidence, 1):
        parts.extend(
            [
                f'<article class="card" id="event-{index}"><h3>Event {index}</h3><dl>',
                *(
                    f"<dt>{label}</dt><dd>{_text(event.get(field))}</dd>"
                    for field, label in _EVIDENCE_FIELDS
                ),
                "</dl></article>",
            ]
        )
    parts.append("</section>")
    return "\n".join(parts)


def render_html(
    report: dict[str, Any], findings: list[dict[str, Any]], minimum: str = "info"
) -> str:
    """Render a validated scan report and its display-filtered finding list.

    ``report`` is the output of ``api.analyze``. Summary counts and identity
    priorities remain unfiltered. Evidence is restricted to the supplied finding
    list, and all values are escaped without mutating the report.
    """
    selected_ids = {event_id for finding in findings for event_id in finding["event_ids"]}
    evidence = [event for event in report["evidence"] if event["event_id"] in selected_ids]
    evidence_anchors = {event["event_id"]: index for index, event in enumerate(evidence, 1)}
    summary = report["summary"]
    counts = summary["findings_by_severity"]
    complete = report["complete"] is True
    status = "Input complete" if complete else "Incomplete input"
    status_class = "status" if complete else "status warning"
    status_note = (
        "All supplied records were processed without reported invalid records or skipped files."
        if complete
        else "Some input could not be reviewed. Inspect current and baseline input issues before "
        "using the findings. A partial report does not establish safety."
    )
    metrics = (
        ("Events reviewed", report["input"]["events_used"]),
        ("Identities analyzed", summary["identities_analyzed"]),
        ("Total findings", summary["findings_total"]),
        ("High / critical findings", counts.get("high", 0) + counts.get("critical", 0)),
    )
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "script-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">",
        '<meta name="referrer" content="no-referrer">',
        "<title>CloudMigrate Guard investigation report</title>",
        "<style>" + _STYLE + "</style></head><body>",
        '<a class="skip-link" href="#main">Skip to investigation report</a>',
        '<header><div class="page masthead"><p class="eyebrow">CloudMigrate Guard</p>',
        "<h1>Investigation report</h1>",
        '<p class="muted">Offline CloudTrail review. Observed activity, explainable priorities '
        "and evidence for your next review step.</p>",
        '<nav aria-label="Report sections"><a href="#summary">Summary</a>'
        '<a href="#input-quality">Input quality</a>'
        '<a href="#identity-priorities">Identity priorities</a>'
        '<a href="#findings">Findings</a><a href="#evidence">Evidence</a>'
        '<a href="#limits">Limits</a></nav></div></header>',
        '<main id="main" class="page">',
        '<section id="summary"><h2>Review summary</h2>',
        f'<div class="{status_class}"><h3>{status}</h3><p>{status_note}</p></div>',
        '<p class="literal">Review period (UTC): '
        + _text(report["period"]["start"])
        + " to "
        + _text(report["period"]["end"])
        + "</p>",
        '<div class="metrics">',
        *(
            f'<div class="metric"><span class="metric-label">{label}</span>'
            f'<span class="metric-value">{_text(value)}</span></div>'
            for label, value in metrics
        ),
        '</div><p class="note">Counts below include all findings, before the display filter.</p>',
        '<div class="severity-counts">',
        *(
            f'<span class="badge {severity}">{severity}: {_text(counts.get(severity, 0))}</span>'
            for severity in reversed(SEVERITIES)
        ),
        "</div>",
        '<div class="card"><h3>Behavioral analysis</h3><dl><dt>Status</dt><dd>'
        + _text(report["anomaly"].get("status", "unknown"))
        + "</dd><dt>Explanation</dt><dd>"
        + _text(report["anomaly"].get("reason", "No model explanation supplied."))
        + "</dd></dl></div></section>",
        _input_quality(report),
        _identities(report),
        _finding_cards(report, findings, minimum, evidence_anchors),
        _evidence(evidence),
        '<section id="limits"><h2>Limits and interpretation</h2>',
        _list(report["limitations"]),
        "</section></main>",
        '<footer><div class="page"><p>CloudMigrate Guard '
        + _text(report["tool"]["version"])
        + " | Report schema "
        + _text(report["schema_version"])
        + "</p><p>This standalone report needs no network connection. "
        "Use browser search to find an identity or event ID, and browser print to save a PDF."
        "</p></div></footer></body></html>\n",
    ]
    return "\n".join(parts)
