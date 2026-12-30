# Input formats, identity boundaries and review configuration

CloudMigrate Guard reads saved files. It does not contact AWS or discover credentials.
Use authorized exports and retain the originals separately from generated reports.

## Accepted files

| Input | Shape |
| --- | --- |
| CloudTrail export | An object with a `Records` array of raw events |
| Raw event array | A JSON array of raw CloudTrail event objects |
| One event | A raw CloudTrail JSON object |
| AWS `lookup-events` export | An object with an `Events` array; each entry contains a JSON string in `CloudTrailEvent` |
| JSON Lines | One raw event per nonblank line, using `.jsonl` or `.ndjson` |
| Gzip | A gzip version of any accepted input; `.gz` or gzip magic bytes trigger decompression |

JSON Lines are also recognized in a `.json` upload when it consists of consecutive
JSON documents. Use the `.jsonl` suffix for a line-oriented file that may contain
invalid lines. An envelope or array is not a raw event inside JSON Lines.

A directory scan visits subdirectories and files in sorted name order and selects
`.json`, `.jsonl`, `.ndjson` and `.gz` files, case-insensitively. An explicitly
supplied file may have any extension. Unrelated extensions in a directory are
ignored. A directory with no usable log files is reported incomplete.

Symlink files, directories and explicit paths with a symlink component are skipped.
Non-regular files are also skipped. A final-file no-follow guard is used on systems
that support it. These checks are for ordinary local directory trees, not a sandbox
against a process concurrently replacing parent directories. Keep input in a
location the reviewer controls during the scan.

## Required and optional event fields

Here is a complete minimal example with synthetic identifiers:

```json
{
  "eventID": "example-event-001",
  "eventTime": "2026-03-09T10:00:00Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "DescribeInstances",
  "awsRegion": "us-east-1",
  "recipientAccountId": "111122223333",
  "sourceIPAddress": "192.0.2.10",
  "readOnly": true,
  "userIdentity": {
    "type": "IAMUser",
    "accountId": "111122223333",
    "principalId": "AIDAEXAMPLE",
    "arn": "arn:aws:iam::111122223333:user/example",
    "userName": "example"
  },
  "requestParameters": {},
  "responseElements": null
}
```

Required fields are `eventTime`, `eventSource`, `eventName`, `awsRegion`, and an
object-valued `userIdentity` with a nonempty `type`. Most identity types also need
an ARN, principal ID, username or `invokedBy` value to identify the actor. Root
events are handled explicitly. Wrong field types and missing required values are
record errors, rather than empty strings that could silently avoid detection.

Timestamps require seconds and an explicit timezone. Valid examples include
`2026-03-09T10:00:00Z` and `2026-03-09T03:00:00-07:00`. Values are normalized to UTC.
Records sort by UTC time, account scope and qualified event ID before analysis.

`recipientAccountId`, `userIdentity.accountId` and an observed session issuer
account must be 12-digit strings when supplied. Account numbers are not JSON
numbers. The recipient account defines the event's analysis scope when available;
the caller's `accountId` is the fallback.

`sourceIPAddress` can be an IP address or an AWS service label such as `AWS Internal`.
It is not resolved or assumed to be a public address. `errorCode` is retained so
detectors can distinguish failed and successful operations. Error message text is
not copied into the normalized event.

`requestParameters`, `responseElements` and `additionalEventData` accept objects
or null. Null becomes an empty object. These three dictionaries are retained in
memory because rules need their fields. Other raw top-level metadata is discarded
after normalization. The `Event.evidence()` method excludes these raw dictionaries
and returns selected event identifiers and metadata. Raw requests can contain
sensitive values, so do not serialize internal `Event` objects indiscriminately.

## Account and identity isolation

An assumed-role session is grouped under its IAM `sessionIssuer.arn` only when:

1. The ARN is a well-formed IAM role ARN.
2. Its account agrees with the event's analysis account.
3. A supplied issuer account and caller account agree with that account.
4. A valid supplied session ARN does not identify a different account.

This groups sessions of the same observed role while preventing a mismatched
issuer from acquiring an explicitly trusted migration identity. If the conditions
do not hold, a valid within-account session ARN is retained or an account-qualified
fallback label is used. A fallback label percent-encodes its components to avoid
delimiter ambiguity.

IAM user and federated-user ARNs are retained only within the same account scope.
Root ARNs are synthesized only from consistent caller-account evidence. A root
caller acting in another recipient account remains labeled with both the recipient
context and caller information; it is not renamed as the recipient account's root.

If neither account field was collected, `account_id` becomes an `unknown-` namespace
derived from stable principal metadata. If an ARN or principal ID is also absent,
the namespace is isolated by record content. This prevents every accountless
`root` or `example` user from becoming a single identity. It is not evidence of an
actual AWS account, and accountless events cannot obtain a migration-role discount.

## Event IDs and deduplication

Every normalized `event_id` is account-qualified:

```text
111122223333:example-event-001
```

The suffix after the first colon is the original `eventID`. This lets report
evidence identify two accounts independently even if their exports reuse an ID.

An absent or null ID is replaced by `synthetic-` plus a deterministic content
identifier. It uses the canonical raw record with sorted keys, normalized UTC
time and account scope. The construction distinguishes separate role sessions
and is used for record identity only. It does not authenticate the log.

Repeated qualified IDs with matching normalized content are counted as duplicates.
A later record with the same qualified ID but different normalized content is
rejected and counted as invalid; the first accepted record remains, and the scan
is incomplete. Sorted traversal makes this choice reproducible for a stable file
tree. Upload merges use upload order for the same decision.

Without stable source IDs, two genuinely separate records with identical content
can collapse. Retain CloudTrail's original event IDs whenever they are available.

## Explicit boolean handling

`readOnly` and session `mfaAuthenticated` accept JSON booleans or the exact strings
`"true"` and `"false"`. `additionalEventData.MFAUsed` accepts JSON booleans or the
CloudTrail console forms `"Yes"` and `"No"`. Missing or null values remain unknown.
Numbers, containers and unrelated strings are rejected. The string `"false"` is
never interpreted by Python truthiness.

If both MFA sources provide known values and disagree, the record is rejected and
the scan is marked incomplete. The loader does not guess which source is correct.

## Resource limits and incomplete scans

| Limit | Default |
| --- | ---: |
| Encoded bytes in one file | 50 MiB |
| Decoded bytes in one file | 50 MiB |
| Decoded bytes across a scan or upload merge | 250 MiB |
| Candidate records across a file/directory scan, including invalid rows and duplicates | 200,000 |
| Accepted events in a merged upload result | 200,000 |
| Files attempted per directory scan | 10,000 |
| JSON nesting depth | 64 |
| Diagnostic samples retained | 50 |

These are module constants, not YAML options. A limit violation is visible as
incomplete input. Gzip is decompressed incrementally, with at most one decoded
byte past the active limit before stopping. Upload merges stop consuming the
input generator after the decoded-byte budget is exceeded. The incoming result
that crosses that budget is counted as read but its events are not merged.

`LoadResult` exposes `files_read`, `records_seen`, `decoded_bytes`, `duplicates`,
`invalid_records`, `skipped_files`, `issues`, and the accepted `events`.

- `files_read` counts supplied file payloads that reached the loader, including
  those rejected during decode or parsing. Unreadable filesystem entries are skipped.
- `records_seen` counts candidate records considered, including invalid records and
  duplicates. A malformed entire JSON container may have no countable records.
- `decoded_bytes` records uncompressed input bytes observed before parsing,
  including malformed input and a budget-crossing incoming upload result.
- `invalid_records` counts rejected records or events omitted by the merged event cap.
- `skipped_files` includes unusable files, skipped directory/symlink entries and
  files or input groups partly omitted because of a limit.
- `issues` contains bounded diagnostic samples. It does not reproduce raw record values.

`stats()["complete"]` is false when records or input were rejected. An empty file,
empty `Records` array, missing path or empty directory is not reported as a clean
scan. If every candidate record is invalid, the scan is also incomplete.

JSON must be UTF-8; an initial UTF-8 byte-order mark is accepted. Duplicate object
keys, non-finite numbers, invalid Unicode, excessive nesting and corrupted gzip
are rejected. JSON Lines can retain valid rows around malformed rows while recording
the omissions. A malformed JSON document or envelope is rejected as a file.

## Configuration

Use `load_config(path)` for a YAML file, `config_from_yaml(text)` for an uploaded
configuration, or `config_from_mapping(mapping)` for a parsed mapping. All return
the shared `Config` dataclass. `load_config(None)` and blank/comment-only YAML use
the defaults. Errors raise `ValueError` with a diagnostic that omits raw values.

Start from [default_config.yaml](../src/cloudmigrate_guard/default_config.yaml).
Supported settings are:

| Setting | Accepted value |
| --- | --- |
| `trusted_account_ids` | List of unique 12-digit strings |
| `migration_role_arns` | List of unique complete IAM role ARNs |
| `expected_regions` | List of unique lowercase AWS-style region identifiers |
| `migration_start`, `migration_end` | Both null or both timezone-aware timestamps, with start before end |
| `failed_login_threshold`, `api_burst_threshold` | Integers 2–200,000 |
| `failed_login_window_minutes`, `api_burst_window_minutes` | Integers 1–1,440 |
| `anomaly_contamination` | Finite numeric value greater than 0 and at most 0.5 |
| `anomaly_min_baseline_windows` | Integer 2–200,000 |
| `anomaly_random_state` | Integer 0–4,294,967,295 |

The lists are limited to 1,000 entries each. YAML is limited to 64 KiB and uses a
SafeLoader with duplicate-key checks. Unknown keys, aliases, merge keys, wrong
types and invalid ranges are rejected. Booleans do not qualify as integers.

Example migration context:

```yaml
trusted_account_ids:
  - "444455556666"
migration_role_arns:
  - "arn:aws:iam::111122223333:role/Migration"
migration_start: "2026-03-09T00:00:00Z"
migration_end: "2026-03-12T00:00:00Z"
expected_regions:
  - "us-east-1"
```

## Score interpretation

Identity scores are heuristic review points, not attack probabilities. Base points
are info 0, low 10, medium 25, high 50 and critical 80. Each rule/kind pair contributes
at most its highest observed weight for that identity. Repeated events remain in
finding counts but cannot multiply one rule's contribution without bound.

Low/medium findings receive half weight only when the identity exactly matches a
configured migration role ARN and the finding timestamp is inside the inclusive
migration window. Listing an account as trusted is not enough. High and critical
rule findings always keep full weight, even during a migration.

Anomaly contributions together are capped at 49 points. Anomalies alone therefore
cannot produce a high or critical score. Combined independent rule findings can
raise the total. The sum is rounded upward once and capped at 100, with a floor
preserving the highest high/critical rule. Score labels are info at 0, low at
1–24, medium at 25–49, high at 50–79 and critical at 80–100.

Every scored row includes the identity, score, severity, reasons, finding count,
distinct rule count, anomaly finding count and number of findings given migration
context. Reasons identify each contributing rule and explain discounting or caps.
