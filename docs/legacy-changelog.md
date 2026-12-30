# Historical changelog

This document preserves the original snapshot's unverified release description. See the root CHANGELOG.md for the implemented release.

---

# Changelog

This project follows [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-22

First release.

### Added

- Reader for CloudTrail `.json` and `.json.gz` files, folders, `lookup-events` output and JSON
  lines, with a report of bad records, duplicates and skipped files.
- 34 detection rules in YAML, mapped to MITRE ATT&CK Enterprise 20.1.
- Isolation Forest that finds unusual hours for each identity.
- Risk score from 0 to 100 for each identity, with reasons in plain English.
- `cloudmigrate-guard` command with `scan`, `rules` and `demo`, and text, CSV and JSON reports.
- Streamlit dashboard with a timeline, identity scores, finding details and downloads.
- Generator for a made-up migration with eight labelled attack stories.
- Evaluation on two public attack data sets, with a published list of attack events.
