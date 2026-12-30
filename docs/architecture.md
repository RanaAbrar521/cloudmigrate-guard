# Architecture and design boundaries

CloudMigrate Guard is an offline pipeline. Inputs stay on the machine running the command or dashboard. The engine does not need AWS credentials and contains no cloud collection or remediation client.

```mermaid
flowchart TD
    A["Saved CloudTrail events"] --> B["Bounded loader and validation"]
    B --> C["Documented detection rules"]
    B --> D["Identity-hour aggregates"]
    E["Earlier baseline"] --> D
    D --> F["Isolation Forest"]
    C --> G["Findings and identity priorities"]
    F --> G
    G --> H["CLI reports and local dashboard"]
```

## Input and identity model

The loader normalizes native CloudTrail records and AWS lookup wrappers into typed events. It sorts input deterministically, limits decoded input sizes, rejects malformed shapes, and reports invalid records or skipped files. Account-qualified event IDs link each finding to a minimal evidence record.

IAM role sessions aggregate only when the issuer ARN is valid for the relevant account. Ambiguous identity information does not silently gain trusted migration-role status. See [input-format.md](input-format.md) for precise normalization and limits.

Raw request fields are available to the in-memory rules engine, but they are not included in the exported evidence. Reports expose only the fields needed to identify the event and explain the signal.

## Rules and context

The YAML catalogue holds rule metadata, explanatory text and ATT&CK references. Python predicates implement the schema-aware conditions. This keeps conditions explicit and testable instead of accepting executable expressions from configuration.

The matcher checks the event source as well as the API name. A failed API action cannot become a finding claiming a successful resource change. Some signals deliberately describe review-worthy activity such as creating an access key; they do not label that activity malicious.

Trusted-account exclusions apply only where the rule evaluates explicit account principals. A statement with an unresolved condition, a missing parameter, or a resource policy whose effective state cannot be established must be investigated separately.

## Priorities

Identity scores use explicit severity weights and cap repeated occurrences of the same rule. Anomaly findings alone remain below the high threshold. Configured migration roles can receive a lower weight for low or medium findings only inside an explicitly bounded migration window. High and critical findings retain full weight.

The report includes the reasons contributing to each identity's priority. These are analyst-selected weights and are not attack probabilities or a calibrated risk model.

## Behavioral model

The optional Isolation Forest consumes identity-hour behavior aggregates. The model is fitted on historical windows only and scores the current period separately. Temporal overlap, inadequate baseline size and insufficient variation produce an explicit skipped status rather than a fabricated score.

The baseline should reflect comparable, authorized activity. Using a baseline collected from a compromised environment or from an unrelated workload can distort the result. No model files are loaded from pickle or other user-provided executable serialization.

## Output contract

The JSON report has a versioned schema, current and baseline input-quality sections, a time range, model status, summary counts, identity priorities, findings, and linked evidence.

Display filters apply to findings only. Summary counts and identity scores use all findings, and CLI failure thresholds are evaluated before display filtering. Incomplete input yields exit code 2 even if findings were detected.

CSV cells that could be interpreted as spreadsheet formulas are prefixed with an apostrophe. Terminal and Markdown renderers neutralize control characters and raw HTML. Output files are created exclusively, and paths inside the input directory are rejected.

## Deployment boundary

The default Streamlit service listens on loopback. It has no application-level authentication for shared hosting. If it is deployed elsewhere, the host needs access control, TLS, retention controls and an appropriate data-handling policy before accepting real logs.

The provided container runs as an unprivileged user. Docker's publish command binds the host port to loopback. CI builds the image and verifies the installed CLI.
