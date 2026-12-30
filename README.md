# CloudMigrate Guard

Offline AWS CloudTrail triage for teams reviewing a cloud migration.

[![CI](https://github.com/RanaAbrar521/cloudmigrate-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/RanaAbrar521/cloudmigrate-guard/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-blue)](pyproject.toml)
[![MIT license](https://img.shields.io/badge/License-MIT-green)](LICENSE)

CloudMigrate Guard turns saved CloudTrail events into a reviewable set of findings: what happened, which identity was involved, the evidence to inspect, and a suggested next step. It reads local files and makes no AWS API calls.

Version 1.2.0 adds standalone HTML investigation reports. Export a review from the CLI or dashboard, open it locally in a browser, and inspect findings with their linked evidence. See the [HTML report guide](docs/html-reports.md) and [synthetic example](docs/sample-report.html).

Version 1.1.0 was the first complete, reproducible implementation in this repository. The earlier upload contained packaging and a project description but no application source. [Historical notes](docs/legacy-readme.md) are preserved; their old benchmark claims are not results of this implementation.

## What you can use

| Capability | Implementation |
| --- | --- |
| CloudTrail ingestion | JSON `Records`, individual records, arrays, JSONL, gzip, and AWS CLI `lookup-events` exports |
| Explainable detection | 34 bundled rules for audit changes, identity changes, public sharing, risky network changes, and activity bursts |
| Migration context | Explicit trusted accounts, exact role ARNs, expected regions, and a bounded migration window |
| Behavioral review | Optional Isolation Forest over identity-hour aggregates, fitted only on an earlier baseline |
| Identity priorities | Scores from 0 to 100, with contributing reasons and capped repeated-rule weight |
| Analyst interface | Local Streamlit dashboard with timeline, filters, linked evidence, and downloads |
| Investigation reports | Standalone HTML with review summaries, identity priorities, findings, linked evidence, and input-quality details |
| Automation | CLI with text, JSON, CSV, Markdown and HTML output, display filters, and failure thresholds |

Findings describe observed log events. They are review prompts, not proof of compromise or confirmation of a resource's current state. A scan with no findings does not establish that an account is secure.

## Run the dashboard

Python 3.12 or newer is required. The pinned requirements include the dashboard and anomaly model.

### macOS and Linux

```bash
git clone https://github.com/RanaAbrar521/cloudmigrate-guard.git
cd cloudmigrate-guard
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt .
.venv/bin/python -m streamlit run app/dashboard.py
```

### Windows PowerShell

```powershell
git clone https://github.com/RanaAbrar521/cloudmigrate-guard.git
cd cloudmigrate-guard
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt .
.venv\Scripts\python -m streamlit run app/dashboard.py
```

Open <http://localhost:8501>. The default view uses deterministic synthetic data. Choose **Upload CloudTrail logs** to analyze your own saved files. An optional baseline should describe earlier activity; overlapping time periods are rejected by the model.

The dashboard is a local application. Uploaded logs are processed by the machine running Streamlit. Keep the default loopback binding for private logs. Streamlit usage telemetry is disabled in the repository configuration.

## Run a scan

On Windows, replace `.venv/bin/python` with `.venv\Scripts\python`.

```bash
# Analyze the synthetic migration with its historical baseline.
.venv/bin/python -m cloudmigrate_guard scan data/sample/current \
  --baseline data/sample/history --config data/sample/settings.yaml

# Create an evidence report. Existing output files are protected.
.venv/bin/python -m cloudmigrate_guard scan data/sample/current \
  --baseline data/sample/history --config data/sample/settings.yaml \
  --format json --out report.json

# Review your own logs and return a nonzero status for high findings.
.venv/bin/python -m cloudmigrate_guard scan /path/to/cloudtrail-logs \
  --format csv --out report.csv --fail-on high

# Open a self-contained investigation report in your browser.
.venv/bin/python -m cloudmigrate_guard scan data/sample/current \
  --baseline data/sample/history --config data/sample/settings.yaml \
  --format html --out report.html

# List the detection catalogue.
.venv/bin/python -m cloudmigrate_guard rules
```

The installed `cloudmigrate-guard` command exposes the same interface. A lightweight rules-only install is also available with `python -m pip install .`; add `.[model]` for behavioral analysis.

| Exit code | Meaning |
| --- | --- |
| 0 | Complete input review; no configured failure threshold was met |
| 1 | At least one finding met `--fail-on` |
| 2 | Invalid configuration, unusable or incomplete input, or an output error |

`--min-severity` filters the displayed findings. It does not change identity scores or hide findings from `--fail-on`. Input errors take precedence over finding thresholds. CSV begins with a summary row that records input completeness; later rows contain findings.

HTML reports include a summary, severity totals, identity priorities, recommendations and linked event evidence. The report opens without a running server or Internet connection. Use browser search to find an identity or rule, and the browser's print command to save a PDF. HTML downloads from the dashboard use the selected minimum severity and include all identities. See [export behavior and sharing considerations](docs/html-reports.md).

## Configure migration context

Copy [default_config.yaml](src/cloudmigrate_guard/default_config.yaml) and pass it with `--config`. See [input and configuration details](docs/input-format.md).

- Trust only the account IDs that have an approved role in the migration.
- Use complete IAM role ARNs to avoid matching similarly named roles in other accounts.
- Provide both the start and end of a migration window before expecting contextual score adjustments.
- High and critical findings retain their full weight. Lower priorities can be adjusted only for configured roles within the explicit window.
- Unknown YAML keys and malformed settings are rejected.

Risk scores are an explicit prioritization policy, not model probabilities. Behavioral findings alone cannot produce a high or critical priority.

## Evidence and validation

- [Detection catalogue and conditions](docs/rules.md)
- [Architecture and scoring boundaries](docs/architecture.md)
- [Synthetic evaluation and limitations](docs/evaluation.md)
- [Generated sample report](docs/sample-report.md)
- [Standalone HTML report and usage guide](docs/html-reports.md)
- [GitHub Actions runs](https://github.com/RanaAbrar521/cloudmigrate-guard/actions)

The included data uses made-up identities, example account IDs and documentation IP ranges. Synthetic checks exercise expected behavior and known failure cases. They do not establish real-world accuracy, incident coverage, or false-positive rates.

```bash
.venv/bin/python -m pip install -r requirements-dev.txt -e .
.venv/bin/python -m ruff check .
.venv/bin/python -m pytest
.venv/bin/python scripts/evaluate.py
.venv/bin/python -m build
```

CI runs the test suite on Python 3.12, 3.13 and 3.14, exercises the documented commands, builds distribution packages, and checks the Docker image.

## Docker

```bash
docker build -t cloudmigrate-guard .
docker run --rm -p 127.0.0.1:8501:8501 cloudmigrate-guard
```

The container runs as an unprivileged user. The loopback port mapping keeps the dashboard local to your computer. No AWS credentials are needed.

## Boundaries

- Saved AWS events only; no live collection, blocking, or remediation.
- CloudTrail data events must be captured separately where needed. Event history exports do not represent every operation in an account.
- Policy conditions, effective IAM permissions, organization guardrails, and current resource state require separate investigation.
- Anomaly detection is sensitive to the representativeness of the supplied baseline. It can miss attacks and flag legitimate migration work.
- Reports omit raw request and response bodies, but identity names, account IDs and source IPs still require careful handling.
- Input limits, duplicate handling, unsupported files, and parsing issues are surfaced in the report.
- No production validation or independent external benchmark is claimed for this release.

## Project map

| Path | Purpose |
| --- | --- |
| `src/cloudmigrate_guard/` | Loader, configuration, rules, anomaly model, scoring, reports and CLI |
| `src/cloudmigrate_guard/rulepacks/` | Bundled detection metadata |
| `app/dashboard.py` | Local analyst interface |
| `data/sample/` | Synthetic current events, earlier baseline and labels |
| `tests/` | Positive cases, counterexamples, input edges and end-to-end checks |
| `scripts/` | Sample generation and reproducible synthetic evaluation |
| `docs/` | Design, catalogue, evaluation and preserved historical notes |

## Author and contribution

Muhammad Ibrar · IT infrastructure and cybersecurity research

[GitHub](https://github.com/RanaAbrar521) · [Google Scholar](https://scholar.google.com/citations?user=0T4rB38AAAAJ) · [ORCID](https://orcid.org/0009-0001-4236-0069)

This independent project relates to the author's interest in threat detection during cloud migration. It does not reuse or claim the results of the earlier thesis. The implementation was developed with AI assistance and automated review and testing; see the tests and commit history for reproducible evidence.

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and the [MIT license](LICENSE). This project is not affiliated with or endorsed by AWS or MITRE.

