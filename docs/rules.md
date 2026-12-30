# Detection rules

CloudMigrate Guard evaluates 34 rules against saved CloudTrail records. Each finding links to the normalized event IDs that produced it and explains the observed evidence. A match is a request for review. It does not establish malicious intent, effective permissions, network reachability or the final state of an asynchronous operation.

The [YAML catalogue](../src/cloudmigrate_guard/rulepacks/cloudtrail.yaml) contains stable IDs, severities, recommendations and primary source references for every rule. [The Python matcher](../src/cloudmigrate_guard/rules.py) contains the detection logic. YAML contains metadata only; it cannot supply executable conditions. The loader rejects unsupported YAML tags, duplicate keys, unexpected fields, unknown IDs and invalid references.

## Inspect the catalogue

After installing the project as described in the [README](../README.md):

```bash
cloudmigrate-guard rules
python -m cloudmigrate_guard rules --format json
```

Python callers can use `list_rules()` for a detached list of metadata dictionaries and `detect_rules(events, config)` for `Finding` objects. Events must use the normalized `Event` contract. Use the project's loader for raw CloudTrail files.

## Matching and evidence

Rules match both `eventSource` and `eventName`. Only root activity, unexpected-region writes and API volume use the documented cross-service matching. API names from a different service do not trigger mutation rules.

Mutation and successful-activity rules reject records with `errorCode`, explicit dry-run requests or an explicit false API return. An explicit `readOnly: true` also prevents a mutation finding. Console sign-in success requires `responseElements.ConsoleLogin` to equal `Success`; missing result fields do not count as successful sign-ins. The failed-login rule intentionally consumes explicit `Failure` records, including authentication errors.

Required request fields must be present with the expected type. An omitted boolean differs from `false`; the string `"false"` does not count as a boolean. Recognized lower-camel-case CloudTrail fields and documented SDK aliases are accepted. Conflicting aliases are treated as unknown. Unsupported or incomplete payloads can therefore produce no finding. A clean report is not a configuration attestation.

Events are ordered by timestamp before correlation. Exact duplicate event IDs within an account count once; conflicting duplicates are rejected. Findings preserve normalized event IDs from the loader. The rule engine does not include password, secret-key or command contents in its finding text.

## Catalogue

Severity is a fixed review priority assigned by this project. It is not a measured probability or an assertion that a security incident occurred. The table abbreviates API families only for readability; the YAML lists every exact API name.

| ID | Severity | Signal | Required evidence or important limit |
| --- | --- | --- | --- |
| CMG-001 | critical | Trail logging stopped | `StopLogging` with a named trail. Other trails and event history are not assessed. |
| CMG-002 | critical | Trail deleted | `DeleteTrail` with a named trail. Existing delivered files are not assessed. |
| CMG-003 | high | Trail coverage or validation disabled | `UpdateTrail` explicitly sets multi-region logging, global-service events or log-file validation to false. No prior value is inferred. |
| CMG-004 | high | Config recorder stopped | `StopConfigurationRecorder` with the recorder name. |
| CMG-005 | high | Config recorder deleted | `DeleteConfigurationRecorder` with the recorder name. |
| CMG-006 | critical | GuardDuty detector disabled or deleted | `UpdateDetector` with `enable: false`, or `DeleteDetector`; both require a detector ID. |
| CMG-007 | high | Security Hub disabled | Successful recorded `DisableSecurityHub` API activity in the event's account and region. |
| CMG-008 | high | Root activity | CloudTrail identifies the actor as `Root` on an AWS event without an API error. Read-only activity is included. Console sign-in must explicitly succeed. |
| CMG-009 | high | Direct console sign-in without MFA | Successful `ConsoleLogin` by an IAM user or root with explicit `MFAUsed: No` or the boolean `false` form supported by the loader. Federated identities and absent MFA fields do not match. |
| CMG-010 | medium | IAM access key created | `CreateAccessKey` with a target user. If the user field is absent, a known IAM-user caller may identify the target. |
| CMG-011 | high | Console login profile changed | `CreateLoginProfile` or `UpdateLoginProfile` with a user name. Password contents are not inspected. |
| CMG-012 | high | MFA device removed | `DeactivateMFADevice` with a user and serial number, or `DeleteVirtualMFADevice` with a serial number. This does not prove all MFA was removed. |
| CMG-013 | critical | AdministratorAccess attached | User, role or group attachment of the exact AWS managed `AdministratorAccess` policy ARN. Customer policies with a similar name do not match. |
| CMG-014 | critical | Wildcard inline permission statement | User, role or group inline policy contains unconditional `Allow`, `Action: *` and `Resource: *`. Effective permissions are not calculated. |
| CMG-015 | high | Managed-policy default version changed | `CreatePolicyVersion` explicitly sets the version as default, or `SetDefaultPolicyVersion` identifies a version. This does not establish broader permissions. |
| CMG-016 | high | Public or external role trust | `UpdateAssumeRolePolicy` permits role assumption by an unconditional wildcard AWS principal or references an untrusted external account. External-principal conditions are reported as unevaluated. |
| CMG-017 | high | Permissions boundary removed | `DeleteUserPermissionsBoundary` or `DeleteRolePermissionsBoundary` with the corresponding target name. |
| CMG-018 | medium | Password-policy review threshold | Explicitly disables a complexity flag or sets minimum length to 6–11 characters. Twelve characters is a local review threshold, not a claim about a universal standard. |
| CMG-019 | high | Broad S3 ACL grant | `PutBucketAcl` uses a public/authenticated canned ACL or a recognized grant to `AllUsers` or `AuthenticatedUsers`. Other S3 controls may still prevent access. |
| CMG-020 | high | Public-principal bucket policy | `PutBucketPolicy` contains an unconditional public-principal `Allow` statement with an S3 action and resource. Denies and effective access are not calculated. |
| CMG-021 | high | S3 public-access block removed or relaxed | Recorded bucket/account public-access-block deletion, or an explicit false setting. The exact CloudTrail event names differ from the public API names; see below. |
| CMG-022 | high | World-source administrative ingress | `AuthorizeSecurityGroupIngress` permits TCP 22/3389, UDP 3389 or all protocols from IPv4/IPv6 `/0`. Routing and endpoint reachability are not evaluated. |
| CMG-023 | critical | EBS snapshot sharing added | `ModifySnapshotAttribute` adds create-volume permission for the `all` group or an untrusted external account. Removal-only changes do not match. |
| CMG-024 | critical | Database snapshot sharing added | DB or DB-cluster snapshot modification adds `restore` permission for `all` or an untrusted external account. Copying or restoration is not inferred. |
| CMG-025 | critical | KMS key disabled | `DisableKey` with a key identifier. Review the current key state and dependent services. |
| CMG-026 | critical | KMS key deletion scheduled | `ScheduleKeyDeletion` with a key identifier and an absent/default or valid 7–30 day window. Scheduled deletion is not completed deletion. |
| CMG-027 | high | Log group deleted | `DeleteLogGroup` with the log group name. Separately exported copies are not assessed. |
| CMG-028 | high | Flow logs deleted | `DeleteFlowLogs` with flow-log IDs. IDs in a reported per-resource failure are excluded; an unknown failure shape suppresses the finding. |
| CMG-029 | medium | Short log retention | `PutRetentionPolicy` explicitly sets 1, 3 or 5 days, below this project's seven-day review threshold. Prior retention is unknown. |
| CMG-030 | high | Remote script submitted through SSM | `SendCommand` names `AWS-RunShellScript`, `AWS-RunPowerShellScript` or `AWS-RunRemoteScript` and supplies targets. Reported failed/cancelled/timed-out commands do not match. Submission is not successful execution. |
| CMG-031 | medium | Stack operation acknowledges IAM changes | `CreateStack` or `UpdateStack` names a stack and acknowledges `CAPABILITY_IAM` or `CAPABILITY_NAMED_IAM`. No template analysis or completion inference is performed. |
| CMG-032 | medium | Failed console sign-in burst | Explicit failures for the same account, identity and source within a configurable inclusive window. Default: 5 failures in 15 minutes. |
| CMG-033 | medium | Write outside expected regions | Successful, explicitly non-read-only API activity outside configured `expected_regions`. Known global-service sources are excluded. Empty configuration disables this rule. |
| CMG-034 | medium | API volume threshold crossing | API events without reported errors for one account and identity within a configurable inclusive window. Sign-in events are excluded. Default: 100 events in 10 minutes. |

## Parameter details

### Sharing and trusted accounts

`trusted_account_ids` applies to destination accounts in role-trust and snapshot-sharing rules. The comparison uses the event's resource/recipient account, not the actor's home account. Same-account and explicitly trusted external-account shares do not produce those external-sharing findings. A public principal or `all` sharing permission is still reported. Trust configuration does not suppress root use, logging changes, API errors, public grants or unrelated rules.

Account identifiers must be complete 12-digit strings. The role-trust matcher recognizes AWS-account principals and IAM root/user/role ARNs in the standard AWS partitions. It does not implement the complete IAM policy language. Service principals, organization conditions, permission boundaries, service-control policies and explicit denies need separate review.

Policy documents may be supplied as a JSON object, a JSON string or a URL-encoded JSON string. String parsing rejects duplicate keys and non-JSON constants. Inline wildcard and public bucket-policy rules require an absent or empty `Condition`; conditional public policies can therefore be missed. External-account role trust is a review signal even when conditions exist, and its finding explicitly states that the conditions are not evaluated.

### S3 CloudTrail names and shapes

CloudTrail records public-access-block changes as `PutBucketPublicAccessBlock`, `DeleteBucketPublicAccessBlock`, `PutAccountPublicAccessBlock` and `DeleteAccountPublicAccessBlock`. These are the names used by CMG-021. It does not substitute the public API name `PutPublicAccessBlock`. AWS documents this distinction in its [S3 CloudTrail event list](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html).

CMG-019 accepts the XML-derived `AccessControlPolicy.AccessControlList.Grant` shape in AWS's [PutBucketAcl CloudTrail example](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-understanding-s3-entries.html), documented SDK grant arrays and canned-ACL fields. An ACL grant alone does not establish public access when Block Public Access or Object Ownership restrictions also apply.

### Correlation windows

CMG-032 and CMG-034 include events exactly on the window boundary. Events one second beyond the window fall out. The engine reports a threshold crossing once for a continuously over-threshold episode; another finding can appear after the active window falls below threshold and crosses again. It does not emit one alert for every subsequent event.

These windows use event time, not file order or ingestion time. They reset for each scan, so evidence split across separate scans is not joined. API volume includes both read and write activity. Batch jobs can legitimately exceed its threshold. CMG-033 compares with configured regions; it does not learn whether a region has ever been used.

Configuration supports thresholds from 2 to 200,000 and windows from 1 to 1,440 minutes. These limits are validation bounds, not recommended operating settings. Select settings appropriate to the evidence window and expected workload.

## ATT&CK context and provenance

The catalogue's technique names and links were checked against official MITRE ATT&CK pages on 2026-12-29. Mappings describe possible investigative context. They do not establish attacker behavior, provide complete ATT&CK coverage or imply MITRE endorsement. Rules without a defensible mapping deliberately use an empty technique list.

| Technique | Context used in this project |
| --- | --- |
| [T1685: Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) | Security service or recorder changes requiring review. |
| [T1685.002: Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/) | Cloud logging changes. This uses the current identifier rather than the older T1562.008 reference. |
| [T1098.001: Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/) | IAM key or console credential creation/change. |
| [T1098.003: Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/) | Permission and role-trust changes. |
| [T1078.004: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) | Root account activity or direct console sign-in without MFA. These may be authorized. |
| [T1537: Transfer Data to Cloud Account](https://attack.mitre.org/techniques/T1537/) | Snapshot-sharing changes that warrant investigation; no transfer is inferred. |
| [T1651: Cloud Administration Command](https://attack.mitre.org/techniques/T1651/) | SSM script submission. |
| [T1110.001: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | Repeated explicit sign-in failures; mistakes and stale credentials are alternative explanations. |

Request-shape decisions use primary AWS sources linked per rule in the YAML. Particularly important references include [console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html), [security-group ingress](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html), [EBS snapshot attributes](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifySnapshotAttribute.html), [RDS snapshot attributes](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBSnapshotAttribute.html), [SSM SendCommand](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_SendCommand.html) and [CloudFormation CreateStack](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateStack.html).

## Validation and limitations

[The rule tests](../tests/test_rules.py) cover a positive case, a shape-specific benign counterexample and source filtering for every rule. They also cover API errors, dry runs, read-only contradictions, partial flow-log failures, unknown sign-in results, public/trusted-account distinctions, policy parsing, IPv4/IPv6 ingress, window boundaries, deduplication and catalogue validation. Fixtures are synthetic and tests establish those explicit contracts, not production recall or precision.

Run the focused checks with:

```bash
python -m pytest tests/test_rules.py -q --no-cov
```

The rules inspect supplied event records offline. They do not query AWS, perform remediation, reconstruct omitted request fields, authenticate log origin or validate current resource state. CloudTrail delivery gaps, missing data-event selection, truncated records, unsupported request representations and activity outside the input window can all leave relevant behavior unobserved. Read the [evaluation notes](evaluation.md) for the scope of the separate synthetic smoke exercise.
