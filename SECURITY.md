# Security and data handling

This is a defensive analysis prototype for local CloudTrail review. It does not prevent an incident, establish compliance, or replace AWS security controls.

## Input and output

- Treat log files as untrusted input. Parsing, schema, decoded-size and record limits are part of the loader.
- Reports omit raw request/response payloads. Account IDs, identity ARNs, source IP addresses and event identifiers remain in reports and should be handled as sensitive operational data.
- Keep real logs, generated operational reports and credentials out of Git.
- The application never loads a user-provided serialized ML model and never requests AWS credentials.
- Files are read for analysis; the CLI only creates the report path explicitly requested by the operator. Existing files and report destinations inside the input tree are protected.

## Dashboard

Run the default loopback service on a trusted computer. The dashboard has no built-in login for shared deployment. Uploaded data is processed by the host running Streamlit; local processing should not be claimed if it is hosted remotely.

Do not expose it to the internet with real logs unless you have configured appropriate authentication, TLS, network restrictions and data retention. CORS and XSRF protection are enabled. Usage telemetry is disabled.

## Reporting a vulnerability

For sensitive details, use GitHub private vulnerability reporting if available or arrange a private channel with the maintainer before disclosing them. Public issues should contain only a minimal synthetic reproduction. Never post credentials or production logs.

Supported code is the current 1.1.x implementation. Historical snapshot documents describe an earlier incomplete upload and are not a supported implementation.
