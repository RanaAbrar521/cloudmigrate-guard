# HTML investigation reports

CloudMigrate Guard can export a complete review as one HTML file. Open it in a
browser to inspect the summary, identity priorities, findings, recommended next
steps, and linked event evidence. The file does not need a running dashboard or
Internet connection.

## Try the synthetic example

Download [sample-report.html](sample-report.html) using GitHub's **Download raw
file** control, then open the downloaded file in a browser. GitHub's file view
shows the HTML source rather than running it.

The example uses the repository's fabricated CloudTrail records. Its identities,
account IDs, source addresses and scenarios are demonstrations, not a real
incident or evidence of production detection accuracy. The source records and
their provenance are described in [data/sample](../data/sample/README.md).

Generate your own copy from those same inputs after following the installation
steps in the [README](../README.md):

```bash
python -m cloudmigrate_guard scan data/sample/current \
  --baseline data/sample/history --config data/sample/settings.yaml \
  --format html --out report.html
```

The command creates a new file. Choose a different output name if it already
exists, and keep report files outside the input and baseline directories.

## Review your own saved logs

```bash
python -m cloudmigrate_guard scan /path/to/cloudtrail-logs \
  --format html --min-severity high --fail-on high \
  --out migration-review.html
```

In the local dashboard, choose a minimum finding severity, then open the
**Findings** tab and select **Download HTML**. As with the other download formats,
the export uses the severity filter and includes all identities. The dashboard's
identity selector controls the screen only.

The exported report includes:

| Section | What it tells the reviewer |
| --- | --- |
| Summary | Review period, events used, overall finding counts, severity totals and input completeness |
| Identity priorities | Scores and contributing reasons calculated from all findings |
| Findings | Rule, severity, identity, timestamp, explanation and recommended review |
| Linked evidence | Minimal event records referenced by the displayed findings |
| Input quality | Current and baseline counts and parsing issues, plus model status |
| Limits | The boundaries of the analysis and what the findings establish |

Use the report's internal links to move between sections and evidence. Browser
search (`Ctrl+F` or `Command+F`) can find an identity, event ID or rule. The browser's
print command uses the report's print styling and can save a PDF.

## Filtering and exit codes

`--min-severity` changes which finding details and linked evidence appear. It does
not recalculate overall counts, identity scores or contributing reasons. A report
with no findings at the selected severity says that the filter has no matches;
that does not imply the original scan had no findings.

`--fail-on` always checks all findings. HTML output follows the same CLI exit codes
as other formats:

| Code | Meaning |
| --- | --- |
| `0` | Complete input review with no configured threshold met |
| `1` | At least one finding meets the configured threshold |
| `2` | Incomplete or unusable input, configuration problem, or output error |

When some input can be analyzed, an incomplete report is still written and clearly
marked. Input problems take precedence over a finding threshold. A completely
unusable input produces an error instead of a report that appears clean.

## Handling exported reports

The HTML exporter uses a fixed set of evidence fields and excludes raw request
and response payloads. Identity names, account IDs, source IP addresses, and input
issue messages remain in the file. Issue messages can contain local file paths.
Treat an export according to the same access and sharing rules as the reviewed
logs. A severity filter is not a redaction feature.

Log-derived strings are rendered as text, not active markup or clickable external
links. The report contains no JavaScript, remote images, fonts or stylesheets.
Its embedded Content Security Policy blocks scripts and external resource loads;
the only allowed styling is the report's inline CSS. This is additional protection
alongside HTML escaping, not a substitute for escaping.

Implementation references:

- [Python HTML escaping](https://docs.python.org/3/library/html.html#html.escape)
- [MDN Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy)

## Reproducibility

For the same report data and display filter, the renderer produces the same HTML.
It adds no current timestamp, external dependencies or random identifiers.
The sample report was generated with version 1.2.0 using the sample logs and the
earlier baseline. Rule and anomaly behavior is unchanged by this reporting feature.

The automated checks exercise malicious-looking log strings, internal evidence
links, filtering, incomplete current and baseline data, empty result sets and CLI
file protection. Run them with:

```bash
python -m pytest tests/test_html_report.py --no-cov
```
