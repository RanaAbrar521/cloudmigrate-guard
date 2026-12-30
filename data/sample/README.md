# Synthetic CloudTrail demonstration

Every event in this directory is fabricated. Account numbers, ARNs, resources, timestamps, and documentation IP addresses are examples; no AWS requests occurred.

- `history/` contains 72 earlier identity-hour activity windows.
- `current/` contains ordinary reads, expected migration work, successful risky changes, one denied change, and a deliberate behavioral outlier.
- `settings.yaml` defines an exact migration role, a time window, and example trusted accounts.
- `labels.json` records scenario expectations for a functional smoke check.
- `manifest.json` records the fixture version and event counts.

Generate the same files with `python scripts/generate_sample.py`. Run `python scripts/evaluate.py` to measure the labeled smoke checks. These examples were designed with the rules in mind. They are not a blind test, a public attack corpus, or a measurement of production detection quality.
