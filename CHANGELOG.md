# Changelog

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

