"""Synthetic evidence tests, not detection-rate benchmarks."""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import pytest
import yaml

from cloudmigrate_guard.contracts import Config, Event
from cloudmigrate_guard.rules import RulepackError, detect_rules, list_rules, load_rulepack

ACCOUNT = "111122223333"
EXTERNAL = "444455556666"
BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def event(source="ec2", name="DescribeInstances", request=None, *, number=0, **changes):
    value = Event(
        event_id=f"{ACCOUNT}:event-{number}",
        timestamp=BASE + timedelta(seconds=number),
        event_source=source + ".amazonaws.com",
        event_name=name,
        region="us-east-1",
        account_id=ACCOUNT,
        identity=f"arn:aws:iam::{ACCOUNT}:user/alex",
        identity_type="IAMUser",
        user_name="alex",
        source_ip="192.0.2.10",
        request={} if request is None else request,
    )
    return replace(value, **changes)


def wildcard_policy():
    return {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def trust_policy(account=EXTERNAL):
    return {
        "Statement": {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        }
    }


def bucket_policy():
    return {
        "Statement": {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::demo/*",
            "Principal": "*",
        }
    }


def ingress(cidr="0.0.0.0/0", protocol="tcp", start=22, end=22):
    return {
        "groupId": "sg-demo",
        "ipPermissions": {
            "items": [
                {
                    "ipProtocol": protocol,
                    "fromPort": start,
                    "toPort": end,
                    "ipRanges": {"items": [{"cidrIp": cidr}]},
                }
            ]
        },
    }


def snapshot(account=EXTERNAL):
    return {
        "snapshotId": "snap-demo",
        "attributeType": "CREATE_VOLUME_PERMISSION",
        "createVolumePermission": {"add": {"items": [{"userId": account}]}},
    }


def cases():
    singles = {
        1: event("cloudtrail", "StopLogging", {"name": "main-trail"}),
        2: event("cloudtrail", "DeleteTrail", {"name": "main-trail"}),
        3: event("cloudtrail", "UpdateTrail", {"name": "main-trail", "isMultiRegionTrail": False}),
        4: event("config", "StopConfigurationRecorder", {"configurationRecorderName": "default"}),
        5: event("config", "DeleteConfigurationRecorder", {"configurationRecorderName": "default"}),
        6: event("guardduty", "UpdateDetector", {"detectorId": "detector-demo", "enable": False}),
        7: event("securityhub", "DisableSecurityHub"),
        8: event(identity_type="Root", identity=f"arn:aws:iam::{ACCOUNT}:root", read_only=True),
        9: event(
            "signin",
            "ConsoleLogin",
            response={"ConsoleLogin": "Success"},
            additional={"MFAUsed": "No"},
        ),
        10: event("iam", "CreateAccessKey", {"userName": "service"}),
        11: event("iam", "UpdateLoginProfile", {"userName": "service"}),
        12: event(
            "iam",
            "DeactivateMFADevice",
            {"userName": "service", "serialNumber": f"arn:aws:iam::{ACCOUNT}:mfa/service"},
        ),
        13: event(
            "iam",
            "AttachRolePolicy",
            {"roleName": "migration", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        ),
        14: event(
            "iam",
            "PutRolePolicy",
            {
                "roleName": "migration",
                "policyName": "inline-demo",
                "policyDocument": wildcard_policy(),
            },
        ),
        15: event(
            "iam",
            "SetDefaultPolicyVersion",
            {"policyArn": f"arn:aws:iam::{ACCOUNT}:policy/demo", "versionId": "v2"},
        ),
        16: event(
            "iam",
            "UpdateAssumeRolePolicy",
            {"roleName": "migration", "policyDocument": trust_policy()},
        ),
        17: event("iam", "DeleteRolePermissionsBoundary", {"roleName": "migration"}),
        18: event("iam", "UpdateAccountPasswordPolicy", {"minimumPasswordLength": 8}),
        19: event("s3", "PutBucketAcl", {"bucketName": "demo", "x-amz-acl": "public-read"}),
        20: event("s3", "PutBucketPolicy", {"bucketName": "demo", "bucketPolicy": bucket_policy()}),
        21: event(
            "s3",
            "PutBucketPublicAccessBlock",
            {"bucketName": "demo", "PublicAccessBlockConfiguration": {"BlockPublicAcls": False}},
        ),
        22: event("ec2", "AuthorizeSecurityGroupIngress", ingress()),
        23: event("ec2", "ModifySnapshotAttribute", snapshot()),
        24: event(
            "rds",
            "ModifyDBSnapshotAttribute",
            {
                "dBSnapshotIdentifier": "db-demo",
                "attributeName": "restore",
                "valuesToAdd": [EXTERNAL],
            },
        ),
        25: event("kms", "DisableKey", {"keyId": "key-demo"}),
        26: event("kms", "ScheduleKeyDeletion", {"keyId": "key-demo", "pendingWindowInDays": 7}),
        27: event("logs", "DeleteLogGroup", {"logGroupName": "/demo/application"}),
        28: event("ec2", "DeleteFlowLogs", {"flowLogIds": ["fl-one", "fl-two"]}),
        29: event(
            "logs",
            "PutRetentionPolicy",
            {"logGroupName": "/demo/application", "retentionInDays": 3},
        ),
        30: event(
            "ssm", "SendCommand", {"documentName": "AWS-RunShellScript", "instanceIds": ["i-demo"]}
        ),
        31: event(
            "cloudformation",
            "CreateStack",
            {"stackName": "demo", "capabilities": ["CAPABILITY_IAM"]},
        ),
        33: event(
            "ec2",
            "CreateTags",
            {"resourcesSet": {"items": [{"resourceId": "i-demo"}]}},
            read_only=False,
            region="eu-west-1",
        ),
    }
    result = {f"CMG-{number:03d}": ([item], Config()) for number, item in singles.items()}
    result["CMG-032"] = (
        [
            event(
                "signin",
                "ConsoleLogin",
                number=i,
                response={"ConsoleLogin": "Failure"},
                error_code="FailedAuthentication",
            )
            for i in range(5)
        ],
        Config(),
    )
    result["CMG-033"] = ([singles[33]], Config(expected_regions=frozenset({"us-east-1"})))
    result["CMG-034"] = (
        [event(number=i, read_only=True) for i in range(3)],
        Config(api_burst_threshold=3),
    )
    return result


CASES = cases()


def selected(identifier, events, config=Config()):
    return [finding for finding in detect_rules(events, config) if finding.rule_id == identifier]


@pytest.mark.parametrize("identifier", sorted(CASES))
def test_every_rule_has_a_positive_case_with_traceable_evidence(identifier):
    events, config = CASES[identifier]
    findings = selected(identifier, events, config)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.event_ids == tuple(item.event_id for item in events)
    assert finding.reason and finding.recommendation
    assert finding.identity == events[-1].identity
    assert finding.timestamp == events[-1].timestamp


@pytest.mark.parametrize("identifier", sorted(set(CASES) - {"CMG-032"}))
def test_no_completed_change_or_success_behavior_for_api_errors(identifier):
    events, config = CASES[identifier]
    assert (
        selected(identifier, [replace(item, error_code="AccessDenied") for item in events], config)
        == []
    )


@pytest.mark.parametrize("identifier", sorted(CASES))
def test_wrong_event_source_does_not_match(identifier):
    events, config = CASES[identifier]
    source = (
        "signin.amazonaws.com" if identifier in {"CMG-033", "CMG-034"} else "other.amazonaws.com"
    )
    if identifier == "CMG-008":
        source = "not-an-aws-service.example"
    assert (
        selected(identifier, [replace(item, event_source=source) for item in events], config) == []
    )


def benign(identifier, events, config):
    first = events[0]
    request = copy.deepcopy(first.request)
    changes = {}
    if identifier in {
        "CMG-001",
        "CMG-002",
        "CMG-004",
        "CMG-005",
        "CMG-011",
        "CMG-017",
        "CMG-025",
        "CMG-027",
    }:
        request = {}
    elif identifier == "CMG-003":
        request["isMultiRegionTrail"] = True
    elif identifier == "CMG-006":
        request["enable"] = True
    elif identifier == "CMG-007":
        changes["event_name"] = "EnableSecurityHub"
    elif identifier == "CMG-008":
        changes["identity_type"] = "AssumedRole"
    elif identifier == "CMG-009":
        changes["additional"] = {"MFAUsed": "Yes"}
    elif identifier == "CMG-010":
        request = {}
        changes["identity_type"] = "AssumedRole"
    elif identifier == "CMG-012":
        request.pop("serialNumber")
    elif identifier == "CMG-013":
        request["policyArn"] = "arn:aws:iam::aws:policy/ReadOnlyAccess"
    elif identifier == "CMG-014":
        request["policyDocument"]["Statement"][0]["Condition"] = {
            "StringEquals": {"aws:PrincipalAccount": ACCOUNT}
        }
    elif identifier == "CMG-015":
        changes["event_name"] = "CreatePolicyVersion"
        request = {"policyArn": request["policyArn"], "setAsDefault": False}
    elif identifier == "CMG-016":
        request["policyDocument"] = trust_policy(ACCOUNT)
    elif identifier == "CMG-018":
        request = {"minimumPasswordLength": 16, "requireSymbols": True}
    elif identifier == "CMG-019":
        request["x-amz-acl"] = "private"
    elif identifier == "CMG-020":
        request["bucketPolicy"]["Statement"]["Effect"] = "Deny"
    elif identifier == "CMG-021":
        request["PublicAccessBlockConfiguration"] = {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    elif identifier == "CMG-022":
        request = ingress(cidr="10.0.0.0/8")
    elif identifier == "CMG-023":
        request["createVolumePermission"] = {"remove": {"items": [{"userId": EXTERNAL}]}}
    elif identifier == "CMG-024":
        request["valuesToRemove"] = request.pop("valuesToAdd")
    elif identifier == "CMG-026":
        request["pendingWindowInDays"] = 6
    elif identifier == "CMG-028":
        changes["response"] = {
            "unsuccessful": [{"resourceId": value} for value in request["flowLogIds"]]
        }
    elif identifier == "CMG-029":
        request["retentionInDays"] = 30
    elif identifier == "CMG-030":
        request["documentName"] = "AWS-UpdateSSMAgent"
    elif identifier == "CMG-031":
        request["capabilities"] = ["CAPABILITY_AUTO_EXPAND"]
    elif identifier in {"CMG-032", "CMG-034"}:
        return events[:-1], config
    elif identifier == "CMG-033":
        return events, replace(config, expected_regions=frozenset({first.region}))
    return [replace(first, request=request, **changes)], config


@pytest.mark.parametrize("identifier", sorted(CASES))
def test_every_rule_has_a_shape_specific_benign_counterexample(identifier):
    events, config = benign(identifier, *CASES[identifier])
    assert selected(identifier, events, config) == []


@pytest.mark.parametrize(
    "identifier", sorted(set(CASES) - {"CMG-008", "CMG-009", "CMG-032", "CMG-034"})
)
def test_contradictory_read_only_flag_does_not_assert_a_change(identifier):
    events, config = CASES[identifier]
    assert selected(identifier, [replace(item, read_only=True) for item in events], config) == []


@pytest.mark.parametrize("status", ["Failure", None, "Unknown"])
def test_unknown_or_failed_console_login_never_matches_root_or_no_mfa(status):
    sample = event(
        "signin",
        "ConsoleLogin",
        identity_type="Root",
        response={} if status is None else {"ConsoleLogin": status},
        additional={"MFAUsed": "No"},
    )
    assert selected("CMG-008", [sample]) == []
    assert selected("CMG-009", [sample]) == []


def test_missing_mfa_data_and_federation_are_not_direct_no_mfa_logins():
    positive = CASES["CMG-009"][0][0]
    for changed in (
        replace(positive, additional={}),
        replace(positive, identity_type="AssumedRole"),
        replace(positive, additional={"MFAUsed": True}),
    ):
        assert selected("CMG-009", [changed]) == []


@pytest.mark.parametrize("mfa_used", ["No", False])
def test_direct_no_mfa_login_accepts_both_explicit_loader_forms(mfa_used):
    sample = replace(CASES["CMG-009"][0][0], additional={"MFAUsed": mfa_used})
    finding = selected("CMG-009", [sample])[0]
    assert "MFA was not used" in finding.reason


@pytest.mark.parametrize("identifier", ["CMG-001", "CMG-022", "CMG-023"])
def test_dry_run_and_false_return_are_not_completed_operations(identifier):
    sample = CASES[identifier][0][0]
    for changed in (
        replace(sample, request={**sample.request, "dryRun": True}),
        replace(sample, response={"return": False}),
    ):
        assert selected(identifier, [changed]) == []


def test_access_key_optional_self_user_and_no_secret_output():
    sample = event(
        "iam", "CreateAccessKey", response={"accessKey": {"secretAccessKey": "DO-NOT-REPORT"}}
    )
    finding = selected("CMG-010", [sample])[0]
    assert '"alex"' in finding.reason
    assert "DO-NOT-REPORT" not in json.dumps(finding.as_dict())


@pytest.mark.parametrize(
    "name,field",
    [
        ("AttachUserPolicy", "userName"),
        ("AttachRolePolicy", "roleName"),
        ("AttachGroupPolicy", "groupName"),
    ],
)
def test_administrator_policy_requires_correct_entity_and_aws_managed_arn(name, field):
    request = {field: "demo", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
    assert len(selected("CMG-013", [event("iam", name, request)])) == 1
    request["policyArn"] = f"arn:aws:iam::{ACCOUNT}:policy/AdministratorAccess"
    assert selected("CMG-013", [event("iam", name, request)]) == []


@pytest.mark.parametrize(
    "name,field",
    [("PutUserPolicy", "userName"), ("PutRolePolicy", "roleName"), ("PutGroupPolicy", "groupName")],
)
@pytest.mark.parametrize("encoding", ["object", "json", "url"])
def test_inline_policy_entities_and_document_encodings(name, field, encoding):
    document = wildcard_policy()
    if encoding == "json":
        document = json.dumps(document)
    if encoding == "url":
        document = quote(json.dumps(document))
    request = {field: "demo", "policyName": "demo", "policyDocument": document}
    assert len(selected("CMG-014", [event("iam", name, request)])) == 1


@pytest.mark.parametrize(
    "document",
    [
        None,
        "not-json",
        "[]",
        '{"Statement":[],"Statement":[]}',
        '{"Statement":NaN}',
        "x" * 131073,
        {"Statement": {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}},
        {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]},
    ],
)
def test_unknown_policy_content_is_not_wildcard_allow(document):
    sample = CASES["CMG-014"][0][0]
    assert (
        selected(
            "CMG-014", [replace(sample, request={**sample.request, "policyDocument": document})]
        )
        == []
    )


def test_policy_default_creation_requires_explicit_true():
    sample = event(
        "iam",
        "CreatePolicyVersion",
        {"policyArn": f"arn:aws:iam::{ACCOUNT}:policy/demo", "setAsDefault": True},
    )
    assert len(selected("CMG-015", [sample])) == 1
    assert (
        selected("CMG-015", [replace(sample, request={**sample.request, "setAsDefault": "true"})])
        == []
    )


@pytest.mark.parametrize("identifier", ["CMG-016", "CMG-023", "CMG-024"])
def test_trusted_account_suppresses_only_relevant_sharing(identifier):
    events, _ = CASES[identifier]
    config = Config(trusted_account_ids=frozenset({EXTERNAL}))
    assert selected(identifier, events, config) == []
    assert selected(identifier, [replace(events[0], account_id="unknown")]) == []


def test_trust_conditions_services_and_public_principals():
    request = {
        "roleName": "demo",
        "policyDocument": {
            "Statement": {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": "*"}
        },
    }
    sample = event("iam", "UpdateAssumeRolePolicy", request)
    assert len(selected("CMG-016", [sample])) == 1
    conditioned = copy.deepcopy(request)
    conditioned["policyDocument"]["Statement"]["Condition"] = {
        "StringEquals": {"aws:PrincipalAccount": ACCOUNT}
    }
    assert selected("CMG-016", [replace(sample, request=conditioned)]) == []
    service = copy.deepcopy(request)
    service["policyDocument"]["Statement"]["Principal"] = {"Service": "lambda.amazonaws.com"}
    assert selected("CMG-016", [replace(sample, request=service)]) == []
    request["policyDocument"] = trust_policy(EXTERNAL)
    request["policyDocument"]["Statement"]["Condition"] = {
        "StringEquals": {"sts:ExternalId": "demo-partner"}
    }
    findings = selected("CMG-016", [replace(sample, request=request)])
    assert len(findings) == 1 and "Conditions may restrict" in findings[0].reason


@pytest.mark.parametrize(
    "name,params,identifier",
    [
        ("DeleteDetector", {"detectorId": "demo"}, "CMG-006"),
        ("CreateLoginProfile", {"userName": "demo"}, "CMG-011"),
        ("DeleteVirtualMFADevice", {"serialNumber": "demo"}, "CMG-012"),
        ("DeleteUserPermissionsBoundary", {"userName": "demo"}, "CMG-017"),
        ("UpdateAccountPasswordPolicy", {"requireNumbers": False}, "CMG-018"),
        (
            "UpdateStack",
            {"stackName": "demo", "capabilities": {"member": ["CAPABILITY_NAMED_IAM"]}},
            "CMG-031",
        ),
    ],
)
def test_alternate_apis_and_explicit_settings(name, params, identifier):
    source = CASES[identifier][0][0].event_source.removesuffix(".amazonaws.com")
    assert len(selected(identifier, [event(source, name, params)])) == 1


@pytest.mark.parametrize("permission", ["READ", "WRITE", "READ_ACP", "WRITE_ACP", "FULL_CONTROL"])
@pytest.mark.parametrize("group", ["AllUsers", "AuthenticatedUsers"])
def test_s3_xml_style_acl_group_grants(permission, group):
    grant = {
        "Grantee": {"xsi:type": "Group", "URI": f"http://acs.amazonaws.com/groups/global/{group}"},
        "Permission": permission,
    }
    request = {"bucketName": "demo", "AccessControlPolicy": {"AccessControlList": {"Grant": grant}}}
    assert len(selected("CMG-019", [event("s3", "PutBucketAcl", request)])) == 1
    grant["Grantee"]["URI"] = "http://acs.amazonaws.com/groups/s3/LogDelivery"
    assert selected("CMG-019", [event("s3", "PutBucketAcl", request)]) == []


def test_s3_sdk_acl_shape_and_malformed_permission():
    grant = {
        "Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
        "Permission": "READ",
    }
    request = {"Bucket": "demo", "AccessControlPolicy": {"Grants": [grant]}}
    assert len(selected("CMG-019", [event("s3", "PutBucketAcl", request)])) == 1
    grant["Permission"] = ["READ"]
    assert selected("CMG-019", [event("s3", "PutBucketAcl", request)]) == []


def test_bucket_policy_restrictions_do_not_assert_public_access():
    for modification in (
        {"Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}},
        {"Condition": {"StringEquals": {"aws:SourceVpce": "vpce-demo"}}},
        {"Action": []},
        {"Resource": None},
    ):
        policy = bucket_policy()
        policy["Statement"].update(modification)
        request = {"bucketName": "demo", "bucketPolicy": policy}
        assert selected("CMG-020", [event("s3", "PutBucketPolicy", request)]) == []


@pytest.mark.parametrize(
    "name,params",
    [
        ("DeleteBucketPublicAccessBlock", {"bucketName": "demo"}),
        ("DeleteAccountPublicAccessBlock", {}),
        (
            "PutAccountPublicAccessBlock",
            {"publicAccessBlockConfiguration": {"restrictPublicBuckets": False}},
        ),
    ],
)
def test_s3_actual_cloudtrail_account_and_bucket_event_names(name, params):
    assert len(selected("CMG-021", [event("s3", name, params)])) == 1
    assert selected("CMG-021", [event("s3", "PutPublicAccessBlock", params)]) == []


def test_public_access_block_requires_boolean_false_and_known_target():
    sample = CASES["CMG-021"][0][0]
    request = {"bucketName": "demo", "PublicAccessBlockConfiguration": {"BlockPublicAcls": "false"}}
    assert selected("CMG-021", [replace(sample, request=request)]) == []
    assert (
        selected("CMG-021", [event("s3", "DeleteAccountPublicAccessBlock", account_id="unknown")])
        == []
    )


@pytest.mark.parametrize(
    "protocol,start,end,expected",
    [
        ("tcp", 1, 1024, True),
        ("6", 3389, 3389, True),
        ("udp", 22, 22, False),
        ("17", 3389, 3389, True),
        ("icmp", -1, -1, False),
        ("-1", None, None, True),
        ("tcp", 443, 443, False),
        ("tcp", 3389, 22, False),
        (True, 22, 22, False),
        ("tcp", "22", "22", False),
    ],
)
def test_security_group_protocol_and_range_semantics(protocol, start, end, expected):
    assert (
        bool(
            selected(
                "CMG-022",
                [
                    event(
                        "ec2",
                        "AuthorizeSecurityGroupIngress",
                        ingress(protocol=protocol, start=start, end=end),
                    )
                ],
            )
        )
        is expected
    )


def test_security_group_ipv6_legacy_form_and_cidr_validation():
    request = {
        "GroupId": "sg-demo",
        "IpPermissions": [
            {
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }
        ],
    }
    assert len(selected("CMG-022", [event("ec2", "AuthorizeSecurityGroupIngress", request)])) == 1
    legacy = {
        "groupName": "demo",
        "ipProtocol": 6,
        "fromPort": 22,
        "toPort": 22,
        "cidrIp": "0.0.0.0/0",
    }
    assert len(selected("CMG-022", [event("ec2", "AuthorizeSecurityGroupIngress", legacy)])) == 1
    for cidr in ("nonsense", "0.0.0.0", "::/0", "0.0.0.0/1"):
        assert (
            selected("CMG-022", [event("ec2", "AuthorizeSecurityGroupIngress", ingress(cidr=cidr))])
            == []
        )


def test_ebs_removals_same_account_public_group_and_legacy_api():
    assert selected("CMG-023", [event("ec2", "ModifySnapshotAttribute", snapshot(ACCOUNT))]) == []
    config = Config(trusted_account_ids=frozenset({EXTERNAL}))
    public = snapshot()
    public["createVolumePermission"]["add"]["items"].append({"group": "all"})
    assert len(selected("CMG-023", [event("ec2", "ModifySnapshotAttribute", public)], config)) == 1
    for change in ({"operationType": "remove"}, {"attributeType": "productCodes"}):
        assert (
            selected("CMG-023", [event("ec2", "ModifySnapshotAttribute", {**public, **change})])
            == []
        )
    legacy = {"SnapshotId": "snap-demo", "OperationType": "add", "UserGroups": ["all"]}
    assert len(selected("CMG-023", [event("ec2", "ModifySnapshotAttribute", legacy)])) == 1


def test_database_cluster_sharing_and_nonrestore_attribute():
    request = {
        "DBClusterSnapshotIdentifier": "cluster-demo",
        "AttributeName": "restore",
        "ValuesToAdd": ["all"],
    }
    sample = event("rds", "ModifyDBClusterSnapshotAttribute", request)
    assert (
        len(selected("CMG-024", [sample], Config(trusted_account_ids=frozenset({EXTERNAL})))) == 1
    )
    assert (
        selected("CMG-024", [replace(sample, request={**request, "AttributeName": "other"})]) == []
    )


def test_key_deletion_default_window_and_invalid_values():
    assert (
        len(selected("CMG-026", [event("kms", "ScheduleKeyDeletion", {"KeyId": "key-demo"})])) == 1
    )
    for invalid in (True, "7", 0, 31):
        assert (
            selected(
                "CMG-026",
                [
                    event(
                        "kms",
                        "ScheduleKeyDeletion",
                        {"keyId": "key-demo", "pendingWindowInDays": invalid},
                    )
                ],
            )
            == []
        )


def test_flow_log_partial_failures_do_not_claim_failed_resource_deleted():
    sample = CASES["CMG-028"][0][0]
    partial = replace(sample, response={"unsuccessful": {"items": [{"resourceId": "fl-one"}]}})
    findings = selected("CMG-028", [partial])
    assert (
        len(findings) == 1 and "fl-two" in findings[0].reason and "fl-one" not in findings[0].reason
    )
    for failed in ({"unexpected": True}, [{"unexpected": True}]):
        assert selected("CMG-028", [replace(sample, response={"unsuccessful": failed})]) == []


def test_remote_script_requires_target_valid_status_and_omits_command_text():
    sample = CASES["CMG-030"][0][0]
    for response in ({"command": {"status": "Failed"}}, {"command": {"status": {}}}):
        assert selected("CMG-030", [replace(sample, response=response)]) == []
    assert (
        selected("CMG-030", [replace(sample, request={"documentName": "AWS-RunShellScript"})]) == []
    )
    request = {
        "DocumentName": "AWS-RunPowerShellScript",
        "Targets": [{"Key": "tag:demo", "Values": ["yes"]}],
        "Parameters": {"commands": ["PRIVATE-CONTENT"]},
    }
    finding = selected("CMG-030", [event("ssm", "SendCommand", request)])[0]
    assert "PRIVATE-CONTENT" not in json.dumps(finding.as_dict())


@pytest.mark.parametrize(
    "identifier,field,window_field",
    [
        ("CMG-032", "failed_login_threshold", "failed_login_window_minutes"),
        ("CMG-034", "api_burst_threshold", "api_burst_window_minutes"),
    ],
)
def test_windows_ordering_deduplication_and_new_episodes(identifier, field, window_field):
    sample = CASES[identifier][0][0]
    config = replace(Config(), **{field: 2, window_field: 1})
    second = replace(sample, event_id=f"{ACCOUNT}:second", timestamp=BASE + timedelta(seconds=60))
    assert len(selected(identifier, [sample, second], config)) == 1
    assert (
        selected(
            identifier, [sample, replace(second, timestamp=BASE + timedelta(seconds=61))], config
        )
        == []
    )
    assert len(selected(identifier, [second, sample, sample], config)) == 1
    continuous = [
        replace(sample, event_id=f"{ACCOUNT}:{i}", timestamp=BASE + timedelta(seconds=i))
        for i in range(10)
    ]
    assert len(selected(identifier, continuous, config)) == 1
    later = [
        replace(
            sample, event_id=f"{ACCOUNT}:later-{i}", timestamp=BASE + timedelta(seconds=200 + i)
        )
        for i in range(2)
    ]
    assert len(selected(identifier, continuous + later, config)) == 2
    assert selected(identifier, [sample, replace(second, account_id=EXTERNAL)], config) == []


def test_login_failures_require_explicit_failure_same_identity_and_source():
    sample = CASES["CMG-032"][0][0]
    config = Config(failed_login_threshold=2)
    second = replace(sample, event_id="second", timestamp=BASE + timedelta(seconds=1))
    for changed in (
        replace(second, source_ip="198.51.100.1"),
        replace(second, identity="different"),
        replace(second, response={}),
        replace(second, response={"ConsoleLogin": "Success"}),
    ):
        assert selected("CMG-032", [sample, changed], config) == []


def test_region_rule_requires_config_known_region_and_explicit_write():
    sample = CASES["CMG-033"][0][0]
    config = CASES["CMG-033"][1]
    assert selected("CMG-033", [sample], Config()) == []
    for changes in (
        {"read_only": None},
        {"read_only": True},
        {"region": "global"},
        {"event_source": "iam.amazonaws.com"},
        {"event_source": "signin.amazonaws.com"},
    ):
        assert selected("CMG-033", [replace(sample, **changes)], config) == []


@pytest.mark.parametrize("region", ["eu-west-1", "eusc-de-east-1", "us-iso-east-1"])
def test_region_rule_uses_config_compatible_region_syntax(region):
    sample = replace(CASES["CMG-033"][0][0], region=region)
    assert (
        len(selected("CMG-033", [sample], Config(expected_regions=frozenset({"us-east-1"})))) == 1
    )


def test_finding_ids_are_structured_stable_and_order_independent():
    values = [CASES["CMG-001"][0][0], replace(CASES["CMG-002"][0][0], event_id="different")]
    assert [f.finding_id for f in detect_rules(values, Config())] == [
        f.finding_id for f in detect_rules(list(reversed(values)), Config())
    ]
    other = replace(values[0], account_id=EXTERNAL)
    assert len({finding.finding_id for finding in detect_rules([values[0], other], Config())}) == 2
    with pytest.raises(ValueError, match="Conflicting duplicate"):
        detect_rules([values[0], replace(values[0], request={"name": "changed"})], Config())


@pytest.mark.parametrize(
    "field,value",
    [
        ("failed_login_threshold", 1),
        ("api_burst_threshold", True),
        ("api_burst_threshold", 200001),
        ("failed_login_window_minutes", 0),
        ("api_burst_window_minutes", 1441),
    ],
)
def test_invalid_window_configuration_is_rejected(field, value):
    with pytest.raises(ValueError):
        detect_rules([], replace(Config(), **{field: value}))


def test_largest_supported_config_does_not_fail_later_in_rules():
    assert detect_rules([], Config(failed_login_threshold=200000, api_burst_threshold=200000)) == []


def test_rule_metadata_is_complete_and_detached_from_cached_catalogue():
    rules = list_rules()
    assert [rule["id"] for rule in rules] == [f"CMG-{i:03d}" for i in range(1, 35)]
    assert all(rule["references"] and rule["recommendation"] for rule in rules)
    rules[0]["title"] = "mutated"
    rules[0]["sources"].clear()
    assert list_rules()[0]["title"] != "mutated" and list_rules()[0]["sources"]


@pytest.mark.parametrize(
    "mutation",
    [
        lambda d: d.update(extra=True),
        lambda d: d.update(schema_version=True),
        lambda d: d.update(reviewed_on=123),
        lambda d: d.update(technique_catalogue=[]),
        lambda d: d["technique_catalogue"].update({"BAD": {"name": "bad", "url": "bad"}}),
        lambda d: d["technique_catalogue"]["T1685"].update(extra=True),
        lambda d: d["technique_catalogue"]["T1685"].update(name=""),
        lambda d: d["technique_catalogue"]["T1685"].update(url="https://example.test/"),
        lambda d: d["rules"].pop(),
        lambda d: d["rules"][0].update(extra=True),
        lambda d: d["rules"][0].update(id="CMG-002"),
        lambda d: d["rules"][0].update(severity="urgent"),
        lambda d: d["rules"][0].update(title=""),
        lambda d: d["rules"][0].update(events=[]),
        lambda d: d["rules"][0].update(sources=["unrelated.example"]),
        lambda d: d["rules"][0].update(events=["execute(code)"]),
        lambda d: d["rules"][0].update(events=["*"]),
        lambda d: d["rules"][0].update(techniques=["T9999"]),
        lambda d: d["rules"][0].update(references=["http://unverified.example"]),
    ],
)
def test_rulepack_rejects_invalid_metadata(tmp_path, mutation):
    document = load_rulepack()
    mutation(document)
    path = tmp_path / "rules.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    with pytest.raises(RulepackError):
        load_rulepack(path)


@pytest.mark.parametrize(
    "raw",
    [
        "key: one\nkey: two\n",
        "!!python/object/apply:builtins.str ['unsupported']",
        "[bad",
        "x" * 262145,
    ],
)
def test_rulepack_rejects_unsafe_duplicate_or_oversized_yaml(tmp_path, raw):
    path = tmp_path / "rules.yaml"
    path.write_text(raw, encoding="utf-8")
    with pytest.raises(RulepackError) as error:
        load_rulepack(path)
    if raw.startswith("!!python"):
        assert isinstance(error.value.__cause__, yaml.constructor.ConstructorError)


def test_packaged_catalogue_uses_dated_primary_references():
    path = Path(__file__).resolve().parents[1] / "src/cloudmigrate_guard/rulepacks/cloudtrail.yaml"
    assert load_rulepack(path)["reviewed_on"] == "2026-12-29"
