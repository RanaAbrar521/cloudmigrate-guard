"""Exercise offline HTML exports with real findings and hostile evidence strings."""

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from html.parser import HTMLParser

from cloudmigrate_guard.api import analyze
from cloudmigrate_guard.cli import main
from cloudmigrate_guard.loader import load_bytes
from cloudmigrate_guard.reporting import render


class Element:
    def __init__(self, tag, attrs):
        self.tag = tag
        self.attrs = dict(attrs)
        self.children = []

    @property
    def text(self):
        return " ".join(
            child.text if isinstance(child, Element) else child for child in self.children
        )


class Document(HTMLParser):
    """Inspect document semantics without depending on CSS or whitespace."""

    VOID = {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }

    def __init__(self, source):
        super().__init__(convert_charrefs=True)
        self.root = Element("document", [])
        self.stack = [self.root]
        self.elements = []
        self.feed(source)
        self.close()

    def handle_starttag(self, tag, attrs):
        element = Element(tag, attrs)
        self.stack[-1].children.append(element)
        self.elements.append(element)
        if tag not in self.VOID:
            self.stack.append(element)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in self.VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index].tag == tag:
                del self.stack[index:]
                return

    def handle_data(self, data):
        self.stack[-1].children.append(data)

    def section(self, identifier):
        matches = [item for item in self.elements if item.attrs.get("id") == identifier]
        assert len(matches) == 1, f"Expected one section with id {identifier!r}"
        return matches[0]


def raw_event(name="StopLogging", event_id="audit-evidence-001", user="audit-actor", **extra):
    event = {
        "eventID": event_id,
        "eventTime": "2026-12-20T14:00:00Z",
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": name,
        "awsRegion": "us-east-1",
        "recipientAccountId": "111122223333",
        "userIdentity": {
            "type": "IAMUser",
            "accountId": "111122223333",
            "arn": f"arn:aws:iam::111122223333:user/{user}",
            "userName": user,
        },
        "requestParameters": {"name": "example-trail"},
        "sourceIPAddress": "192.0.2.10",
        "readOnly": False,
    }
    event.update(extra)
    return event


def analyze_records(*records, baseline=None):
    current = load_bytes(json.dumps({"Records": list(records)}).encode(), "current.json")
    return analyze(current, baseline, enable_anomaly=False)


def two_findings():
    return analyze_records(
        raw_event(),
        raw_event(
            "CreateAccessKey",
            "key-evidence-002",
            "key-actor",
            eventSource="iam.amazonaws.com",
            requestParameters={"userName": "key-actor"},
        ),
    )


def invoke(arguments):
    output, errors = io.StringIO(), io.StringIO()
    with redirect_stdout(output), redirect_stderr(errors):
        code = main(arguments)
    return code, output.getvalue(), errors.getvalue()


def assert_inert_document(document):
    forbidden_tags = {"script", "img", "iframe", "object", "embed", "link", "base", "form"}
    for element in document.elements:
        assert element.tag not in forbidden_tags
        for name, value in element.attrs.items():
            assert not name.startswith("on"), (element.tag, name)
            assert name not in {"src", "srcset", "action", "formaction"}
            if name == "href":
                assert value.startswith("#"), value
        if element.tag == "style":
            assert "@import" not in element.text.lower()
            assert "url(" not in element.text.lower()


def test_html_report_contains_findings_priorities_and_linked_evidence():
    report = two_findings()
    output = render(report, "html")
    document = Document(output)
    assert output.lower().startswith("<!doctype html>")
    assert next(item for item in document.elements if item.tag == "html").attrs["lang"] == "en"
    for identifier in (
        "summary",
        "input-quality",
        "identity-priorities",
        "findings",
        "evidence",
        "limits",
    ):
        assert document.section(identifier).text.strip()
    for finding in report["findings"]:
        for key in ("title", "rule_id", "identity", "timestamp", "reason", "recommendation"):
            assert finding[key] in document.section("findings").text
    for evidence in report["evidence"]:
        for key in ("event_id", "event_name", "event_source", "source_ip", "region", "account_id"):
            assert evidence[key] in document.section("evidence").text
    for identity in report["identities"]:
        assert identity["identity"] in document.section("identity-priorities").text
    for limit in report["limitations"]:
        assert limit in document.section("limits").text
    assert report["period"]["start"] in document.root.text
    assert report["anomaly"]["reason"] in document.root.text

    identifiers = [item.attrs["id"] for item in document.elements if "id" in item.attrs]
    assert len(identifiers) == len(set(identifiers))
    evidence_links = [
        item.attrs["href"][1:]
        for item in document.elements
        if item.attrs.get("href", "").startswith("#event-")
    ]
    assert len(set(evidence_links)) == len(report["evidence"])
    assert all(target in identifiers for target in evidence_links)


def test_html_is_standalone_with_restrictive_policy_and_print_styling():
    document = Document(render(two_findings(), "html"))
    assert_inert_document(document)
    meta = [item.attrs for item in document.elements if item.tag == "meta"]
    policy = next(
        item["content"]
        for item in meta
        if item.get("http-equiv", "").lower() == "content-security-policy"
    )
    for directive in (
        "default-src 'none'",
        "script-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
    ):
        assert directive in policy
    assert any(
        item.get("name") == "referrer" and item.get("content") == "no-referrer" for item in meta
    )
    assert any(item.get("name") == "viewport" for item in meta)
    assert "@media print" in " ".join(
        item.text for item in document.elements if item.tag == "style"
    )


def test_html_escapes_hostile_fields_and_never_promotes_log_values_to_attributes():
    report = two_findings()
    attack = (
        '<script>alert("x")</script><img src="https://example.invalid/pixel" onerror="alert(1)">'
    )
    report["tool"]["version"] = attack
    report["period"]["start"] = attack
    report["period"]["end"] = attack
    report["anomaly"] = {"status": attack, "reason": attack}
    report["input"]["issues"] = [attack]
    report["limitations"].append(attack)
    for identity in report["identities"]:
        identity["identity"] = attack
        identity["reasons"] = [attack]
    for finding in report["findings"]:
        for key in (
            "finding_id",
            "rule_id",
            "title",
            "identity",
            "timestamp",
            "reason",
            "recommendation",
            "kind",
        ):
            finding[key] = attack
        finding["event_ids"] = [attack]
        finding["techniques"] = [attack]
    report["evidence"] = [{key: attack for key in report["evidence"][0]}]

    output = render(report, "html")
    document = Document(output)
    assert_inert_document(document)
    assert attack not in output
    for identifier in ("input-quality", "identity-priorities", "findings", "evidence", "limits"):
        assert attack in document.section(identifier).text
    for element in document.elements:
        assert all(attack not in str(value) for value in element.attrs.values())
    assert "&lt;script&gt;" in output


def test_html_exports_only_minimal_evidence_and_omits_request_response_data():
    report = analyze_records(
        raw_event(
            requestParameters={"name": "demo", "password": "private-request-marker"},
            responseElements={"credentials": "private-response-marker"},
        )
    )
    # Defend the renderer's allowlist as well as the normal API boundary.
    report["evidence"][0]["request"] = {"password": "extra-request-marker"}
    report["evidence"][0]["response"] = {"token": "extra-response-marker"}
    report["evidence"][0]["additional"] = {"secret": "extra-additional-marker"}
    output = render(report, "html")
    for marker in (
        "private-request-marker",
        "private-response-marker",
        "extra-request-marker",
        "extra-response-marker",
        "extra-additional-marker",
    ):
        assert marker not in output


def test_severity_filter_preserves_all_scores_and_summary_but_filters_evidence():
    report = two_findings()
    full = Document(render(report, "html"))
    filtered = Document(render(report, "html", "critical"))
    assert filtered.section("summary").text == full.section("summary").text
    assert filtered.section("identity-priorities").text == full.section("identity-priorities").text
    for identity in report["identities"]:
        assert identity["identity"] in filtered.section("identity-priorities").text
        assert str(identity["score"]) in filtered.section("identity-priorities").text
    critical, medium = report["findings"]
    assert critical["title"] in filtered.section("findings").text
    assert medium["title"] not in filtered.section("findings").text
    assert critical["event_ids"][0] in filtered.section("evidence").text
    assert medium["event_ids"][0] not in filtered.section("evidence").text
    assert "critical" in filtered.section("findings").text.lower()
    assert report["summary"]["findings_total"] == 2


def test_missing_evidence_is_explicit_and_does_not_create_broken_links():
    report = analyze_records(raw_event())
    report["evidence"] = []
    document = Document(render(report, "html"))
    assert "evidence record not present" in document.section("findings").text
    assert report["findings"][0]["event_ids"][0] in document.section("findings").text
    assert not any(item.attrs.get("href", "").startswith("#event-") for item in document.elements)


def test_html_reports_current_and_baseline_input_issues():
    current = load_bytes(json.dumps(raw_event()).encode() + b"\n{broken\n", "current.jsonl")
    baseline = load_bytes(
        json.dumps(raw_event(eventTime="2026-12-01T12:00:00Z")).encode() + b"\n{broken\n",
        "baseline.jsonl",
    )
    report = analyze(current, baseline)
    document = Document(render(report, "html"))
    assert not report["complete"]
    assert "incomplete input" in document.root.text.lower()
    for source in (report["input"], report["baseline_input"]):
        for issue in source["issues"]:
            assert issue in document.section("input-quality").text
    assert report["anomaly"]["reason"] in document.root.text


def test_no_findings_and_hidden_findings_have_distinct_explanations():
    no_findings = analyze_records(raw_event(errorCode="AccessDenied"))
    hidden = analyze_records(
        raw_event(
            "CreateAccessKey",
            eventSource="iam.amazonaws.com",
            requestParameters={"userName": "audit-actor"},
        )
    )
    empty_doc = Document(render(no_findings, "html"))
    hidden_doc = Document(render(hidden, "html", "critical"))
    assert (
        "No configured rule or model findings. This does not establish safety."
        in empty_doc.root.text
    )
    assert "No findings match the display filter." in hidden_doc.section("findings").text
    assert "audit-actor" in hidden_doc.section("identity-priorities").text
    assert hidden["findings"][0]["event_ids"][0] not in hidden_doc.section("evidence").text
    assert not any(item.attrs.get("href", "").startswith("#event-") for item in hidden_doc.elements)


def test_unicode_round_trip_determinism_and_input_is_not_mutated():
    report = analyze_records(raw_event())
    report["findings"][0]["reason"] = "Review note: مائیگریشن 東京 café"
    before = deepcopy(report)
    first = render(report, "html")
    assert first == render(report, "html")
    assert report == before
    assert "مائیگریشن 東京 café" in Document(first).section("findings").text
    assert Document(first).section("input-quality").text


def test_cli_writes_html_and_does_not_overwrite_existing_output(tmp_path):
    source = tmp_path / "events.json"
    source.write_text(json.dumps(raw_event()), encoding="utf-8")
    output = tmp_path / "report.html"
    args = ["scan", str(source), "--format", "html", "--out", str(output), "--no-anomaly"]
    code, stdout, stderr = invoke(args)
    assert code == 0
    assert not stdout
    assert "Report written" in stderr
    original = output.read_text(encoding="utf-8")
    assert Document(original).section("findings").text
    assert invoke(args)[0] == 2
    assert output.read_text(encoding="utf-8") == original


def test_cli_html_filter_cannot_suppress_a_failure_threshold(tmp_path):
    source = tmp_path / "events.json"
    source.write_text(
        json.dumps(
            raw_event(
                "CreateAccessKey",
                eventSource="iam.amazonaws.com",
                requestParameters={"userName": "audit-actor"},
            )
        ),
        encoding="utf-8",
    )
    code, output, _ = invoke(
        [
            "scan",
            str(source),
            "--format",
            "html",
            "--no-anomaly",
            "--min-severity",
            "critical",
            "--fail-on",
            "medium",
        ]
    )
    assert code == 1
    assert "No findings match the display filter." in Document(output).section("findings").text


def test_cli_html_incomplete_input_overrides_finding_threshold(tmp_path):
    source = tmp_path / "events.jsonl"
    source.write_text(json.dumps(raw_event()) + "\n{broken\n", encoding="utf-8")
    code, output, errors = invoke(
        ["scan", str(source), "--format", "html", "--no-anomaly", "--fail-on", "high"]
    )
    assert code == 2
    assert "incomplete input" in Document(output).root.text.lower()
    assert "Input was incomplete" in errors
