"""Local Streamlit interface. Start with streamlit run app/dashboard.py."""

from pathlib import Path

import pandas as pd
import streamlit as st

from cloudmigrate_guard.api import analyze
from cloudmigrate_guard.config import config_from_yaml, load_config
from cloudmigrate_guard.contracts import SEVERITIES
from cloudmigrate_guard.loader import load_bytes, load_events, merge_load_results
from cloudmigrate_guard.reporting import render
from cloudmigrate_guard.rules import list_rules

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "data" / "sample"

st.set_page_config(page_title="CloudMigrate Guard", page_icon="☁", layout="wide")
st.markdown(
    """
<style>
.block-container { max-width: 1400px; padding-top: 2rem; }
[data-testid="stMetric"] { background: #f0f6f8; border: 1px solid #d7e5e8; border-radius: 12px; padding: 16px; }
[data-testid="stMetricLabel"] { color: #365568; }
[data-testid="stMetricValue"] { color: #153747; }
h1, h2, h3 { letter-spacing: -0.025em; }
</style>
""",
    unsafe_allow_html=True,
)

st.title("CloudMigrate Guard")
st.caption("Offline CloudTrail review · Migration context · Explainable evidence")

with st.sidebar:
    st.header("Review workspace")
    source = st.radio("Log source", ["Synthetic demo", "Upload CloudTrail logs"])
    st.caption("Run this application locally. Uploads are processed by the machine hosting it.")
    current_uploads = []
    baseline_uploads = []
    configuration = "{}"
    if source == "Upload CloudTrail logs":
        current_uploads = st.file_uploader(
            "Current CloudTrail logs",
            type=["json", "jsonl", "ndjson", "gz"],
            accept_multiple_files=True,
        )
        baseline_uploads = st.file_uploader(
            "Earlier baseline logs (optional)",
            type=["json", "jsonl", "ndjson", "gz"],
            accept_multiple_files=True,
        )
        with st.expander("Migration configuration"):
            configuration = st.text_area(
                "Configuration YAML",
                "{}",
                height=180,
                help="Use keys from src/cloudmigrate_guard/default_config.yaml. Exact role ARNs and a bounded migration window are required for score adjustments.",
            )
    enable_model = st.checkbox("Include behavioral analysis", value=True)
    minimum = st.selectbox("Minimum finding severity", list(reversed(SEVERITIES)), index=4)
    st.divider()
    st.caption(
        "Read-only analysis. No AWS credentials, cloud connections, blocking, or automatic remediation."
    )

if source == "Synthetic demo":
    st.info(
        "Synthetic demonstration: all identities, events and scenarios below are generated examples."
    )
elif not current_uploads:
    st.info("Upload CloudTrail JSON, JSONL, JSON.GZ or AWS lookup-events exports to begin.")
    st.stop()

try:
    if source == "Synthetic demo":
        current = load_events(SAMPLE / "current")
        baseline = load_events(SAMPLE / "history") if enable_model else None
        config = load_config(SAMPLE / "settings.yaml")
    else:
        if len(current_uploads) + len(baseline_uploads) > 100:
            raise ValueError(
                "Use at most 100 uploaded files per review. Use the CLI for larger batches."
            )
        if sum(upload.size for upload in current_uploads + baseline_uploads) > 100 * 1024 * 1024:
            raise ValueError(
                "Combined uploads must not exceed 100 MiB. Use the CLI for larger batches."
            )
        current = merge_load_results(
            load_bytes(upload.getvalue(), upload.name) for upload in current_uploads
        )
        baseline = (
            merge_load_results(
                load_bytes(upload.getvalue(), upload.name) for upload in baseline_uploads
            )
            if baseline_uploads
            else None
        )
        config = config_from_yaml(configuration)
    report = analyze(current, baseline, config, enable_anomaly=enable_model)
except (ValueError, OSError) as exc:
    st.error(str(exc))
    st.stop()

if not report["complete"]:
    st.error(
        "This review has incomplete input. Inspect the input issues before interpreting the findings."
    )

columns = st.columns(4)
columns[0].metric("Events reviewed", f"{report['input']['events_used']:,}")
columns[1].metric("Identities", report["summary"]["identities_analyzed"])
columns[2].metric("Findings", report["summary"]["findings_total"])
columns[3].metric(
    "High / critical",
    sum(report["summary"]["findings_by_severity"][level] for level in ("high", "critical")),
)
st.caption(
    f"Review period: {report['period']['start']} to {report['period']['end']} · Rules: {report['rule_count']}"
)

overview, findings_tab, evidence_tab, rules_tab = st.tabs(
    ["Overview", "Findings", "Evidence & input", "Detection rules"]
)

with overview:
    st.subheader("Identity priorities")
    st.caption(
        "Scores use all findings, regardless of the sidebar display filter. Scores are triage priorities, not attack probabilities."
    )
    if report["identities"]:
        identity_frame = pd.DataFrame(report["identities"])
        available = [
            column
            for column in [
                "identity",
                "score",
                "severity",
                "finding_count",
                "migration_discounted_findings",
            ]
            if column in identity_frame
        ]
        st.dataframe(identity_frame[available], hide_index=True, width="stretch")
    else:
        st.success(
            "No configured detection fired. Unlogged activity and missing event coverage remain unknown."
        )
    st.subheader("Finding timeline")
    if report["findings"]:
        timeline = pd.DataFrame(report["findings"])
        timeline["hour"] = pd.to_datetime(timeline["timestamp"], utc=True).dt.floor("h")
        counts = timeline.groupby(["hour", "severity"]).size().unstack(fill_value=0)
        st.bar_chart(counts, width="stretch")
    else:
        st.caption("No findings to plot.")
    st.subheader("Behavioral analysis")
    st.write(report["anomaly"].get("reason", ""))
    with st.expander("Model status and baseline details"):
        st.json(report["anomaly"])

with findings_tab:
    matches = [
        finding
        for finding in report["findings"]
        if SEVERITIES.index(finding["severity"]) >= SEVERITIES.index(minimum)
    ]
    identities = sorted({finding["identity"] for finding in matches})
    selected_identity = st.selectbox("Identity filter", ["All identities"] + identities)
    if selected_identity != "All identities":
        matches = [finding for finding in matches if finding["identity"] == selected_identity]
    st.caption(
        f"Showing {len(matches)} of {report['summary']['findings_total']} findings. Downloads apply the severity filter and include all identities."
    )
    if matches:
        st.dataframe(
            pd.DataFrame(matches)[["severity", "rule_id", "title", "identity", "timestamp"]],
            hide_index=True,
            width="stretch",
        )
        selected = st.selectbox(
            "Inspect a finding",
            range(len(matches)),
            format_func=lambda i: (
                f"{matches[i]['rule_id']} · {matches[i]['title']} · {matches[i]['identity']}"
            ),
        )
        finding = matches[selected]
        st.subheader(finding["title"])
        st.text(finding["reason"])
        st.write("Recommended review")
        st.text(finding["recommendation"])
        if finding["techniques"]:
            st.caption("ATT&CK references: " + ", ".join(finding["techniques"]))
        linked = [
            event for event in report["evidence"] if event["event_id"] in finding["event_ids"]
        ]
        st.dataframe(pd.DataFrame(linked), hide_index=True, width="stretch")
    else:
        st.info("No findings match the selected filters.")
    st.subheader("Export review")
    for column, format, mime in zip(
        st.columns(4),
        ["json", "csv", "markdown", "html"],
        ["application/json", "text/csv", "text/markdown", "text/html"],
        strict=True,
    ):
        suffix = "md" if format == "markdown" else format
        column.download_button(
            f"Download {format.upper()}",
            render(report, format, minimum),
            file_name=f"cloudmigrate-report.{suffix}",
            mime=mime,
        )

with evidence_tab:
    st.subheader("Input quality")
    st.json({"current": report["input"], "baseline": report["baseline_input"]})
    st.subheader("Linked event evidence")
    st.caption(
        "Minimal evidence only. Raw request and response bodies are excluded; account IDs, identities and source IP addresses remain in reports."
    )
    if report["evidence"]:
        st.dataframe(pd.DataFrame(report["evidence"]), hide_index=True, width="stretch")
    for limit in report["limitations"]:
        st.write("• " + limit)

with rules_tab:
    st.subheader("Bundled detection catalogue")
    st.caption(
        "Rules describe logged actions and conditions. They do not establish current resource state or prove malicious intent."
    )
    st.dataframe(pd.DataFrame(list_rules()), hide_index=True, width="stretch")
