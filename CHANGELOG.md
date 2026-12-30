# Changelog

## 1.2.0 - 2026-12-30

- Added standalone HTML investigation reports through `scan --format html` and the dashboard's HTML download.
- Added review summaries, severity counts, identity priorities, finding recommendations, and internal links to minimal event evidence.
- Kept input completeness, current and baseline issues, model status and full-report scores visible when filtering findings.
- Added responsive and print-friendly styling with no JavaScript, remote assets or extra runtime dependencies.
- Escaped data from logs and included a restrictive Content Security Policy in exported HTML.
- Added regression tests for unsafe markup, evidence filtering, incomplete input, deterministic output and CLI exit behavior, plus an HTML export command in CI.
- Added an HTML export guide and a generated report from the repository's synthetic sample logs.

## 1.1.0 - 2026-12-29

First complete, reproducible implementation published in this repository.

- Implemented bounded CloudTrail ingestion, schema checks, stable evidence identifiers, duplicate handling and explicit input-quality reporting.
- Added 34 documented detection rules with positive and negative tests.
- Added optional Isolation Forest analysis using strictly earlier identity-hour baseline windows.
- Added migration configuration, bounded identity priorities and explanations.
- Added a CLI with JSON, CSV, Markdown and text reports, failure thresholds and protected output files.
- Added a local Streamlit dashboard with synthetic demo, uploads, filters and evidence downloads.
- Added reproducible synthetic examples and an executable evaluation.
- Added CI, packaging, container validation, contributor guidance and security notes.
- Replaced unsupported historical release claims with an accurate current README.

## Historical snapshot - 2026-12-22

The original upload contained packaging and documentation without the described application source or evaluation artifacts. Its [README](docs/legacy-readme.md) and [changelog](docs/legacy-changelog.md) are preserved as historical material. Their claimed features and benchmark numbers were not verified and are not carried forward as release evidence.

