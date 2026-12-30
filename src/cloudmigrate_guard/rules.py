"""Local CloudTrail rules: explicit API matches, bounded parsing and traceable evidence.

The bundled YAML is metadata, never executable expressions. Matching records are
review signals, not proof of malicious intent or complete effective permissions.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re
from collections import defaultdict, deque
from datetime import timedelta
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml

from .contracts import SEVERITIES, Config, Event, Finding

RULE_IDS = frozenset(f"CMG-{number:03d}" for number in range(1, 35))
_ACCOUNT = re.compile(r"[0-9]{12}\Z")
_AWS_SOURCE = re.compile(r"[a-z0-9]+(?:[.-][a-z0-9]+)*\.amazonaws\.com(?:\.cn)?\Z")
_PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}
_GLOBAL_SOURCES = {
    "iam.amazonaws.com",
    "organizations.amazonaws.com",
    "route53.amazonaws.com",
    "cloudfront.amazonaws.com",
    "signin.amazonaws.com",
    "sts.amazonaws.com",
    "support.amazonaws.com",
    "account.amazonaws.com",
}


class RulepackError(ValueError):
    """The installed rule catalogue is not the expected safe metadata schema."""


class _UniqueSafeLoader(yaml.SafeLoader):
    """PyYAML's SafeLoader with duplicate mapping keys rejected."""


def _yaml_mapping(loader: _UniqueSafeLoader, node: yaml.MappingNode, deep: bool = False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str) or key in result:
            raise RulepackError("Rule catalogue keys must be unique strings.")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


_UniqueSafeLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _yaml_mapping)


def _strings(value: Any, *, allow_empty: bool = False) -> bool:
    return (
        isinstance(value, list)
        and (allow_empty or bool(value))
        and all(isinstance(item, str) and item.strip() for item in value)
        and len(set(value)) == len(value)
    )


def load_rulepack(path: str | Path | None = None) -> dict[str, Any]:
    """Load and validate safe YAML. Custom paths exist for catalogue maintenance/tests."""
    text = (
        Path(path).read_text(encoding="utf-8")
        if path is not None
        else files("cloudmigrate_guard")
        .joinpath("rulepacks/cloudtrail.yaml")
        .read_text(encoding="utf-8")
    )
    if len(text.encode("utf-8")) > 262144:
        raise RulepackError("Rule catalogue exceeds 256 KiB.")
    try:
        document = yaml.load(text, Loader=_UniqueSafeLoader)
    except (yaml.YAMLError, RecursionError) as exc:
        raise RulepackError("Rule catalogue must be valid safe YAML.") from exc
    if not isinstance(document, dict) or set(document) != {
        "schema_version",
        "reviewed_on",
        "technique_catalogue",
        "rules",
    }:
        raise RulepackError("Unexpected rule catalogue fields.")
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise RulepackError("Unsupported rule catalogue schema.")
    if not isinstance(document["reviewed_on"], str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}", document["reviewed_on"]
    ):
        raise RulepackError("reviewed_on must be an ISO date string.")
    techniques = document["technique_catalogue"]
    if not isinstance(techniques, dict):
        raise RulepackError("technique_catalogue must be a mapping.")
    for identifier, technique in techniques.items():
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", identifier):
            raise RulepackError("Invalid ATT&CK technique identifier.")
        if not isinstance(technique, dict) or set(technique) != {"name", "url"}:
            raise RulepackError("Technique metadata must contain name and url.")
        if not isinstance(technique["name"], str) or not technique["name"].strip():
            raise RulepackError("Technique name must be nonempty.")
        expected = "https://attack.mitre.org/techniques/" + identifier.replace(".", "/") + "/"
        if technique["url"] != expected:
            raise RulepackError("Technique URL must identify the official ATT&CK page.")
    rules = document["rules"]
    if not isinstance(rules, list) or len(rules) != 34:
        raise RulepackError("The bundled catalogue must contain 34 rules.")
    seen = set()
    fields = {
        "id",
        "title",
        "severity",
        "sources",
        "events",
        "description",
        "recommendation",
        "techniques",
        "references",
    }
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != fields:
            raise RulepackError("Unexpected rule fields.")
        if not isinstance(rule["id"], str) or rule["id"] not in RULE_IDS or rule["id"] in seen:
            raise RulepackError("Rule IDs must be unique CMG-001 through CMG-034.")
        seen.add(rule["id"])
        if rule["severity"] not in SEVERITIES:
            raise RulepackError("Invalid rule severity.")
        for name in ("title", "description", "recommendation"):
            if not isinstance(rule[name], str) or not rule[name].strip():
                raise RulepackError(f"Rule {name} must be nonempty text.")
        for name in ("sources", "events", "references"):
            if not _strings(rule[name]):
                raise RulepackError(f"Rule {name} must contain unique strings.")
        if not all(source == "*" or _AWS_SOURCE.fullmatch(source) for source in rule["sources"]):
            raise RulepackError("Rule sources must be AWS event sources.")
        if not all(
            name == "*" or re.fullmatch(r"[A-Za-z][A-Za-z0-9]+", name) for name in rule["events"]
        ):
            raise RulepackError("Rule event names must be explicit API names.")
        if ("*" in rule["sources"] or "*" in rule["events"]) and rule["id"] not in {
            "CMG-008",
            "CMG-033",
            "CMG-034",
        }:
            raise RulepackError("Only the three documented behavioral rules may use wildcard APIs.")
        if not _strings(rule["techniques"], allow_empty=True) or not set(rule["techniques"]) <= set(
            techniques
        ):
            raise RulepackError("Rule techniques must reference reviewed catalogue entries.")
        if not all(
            url.startswith(("https://docs.aws.amazon.com/", "https://attack.mitre.org/"))
            for url in rule["references"]
        ):
            raise RulepackError("Rule references must use primary AWS or MITRE sources.")
    document["rules"] = sorted(rules, key=lambda rule: rule["id"])
    return document


@lru_cache(maxsize=1)
def _catalogue() -> dict[str, Any]:
    return load_rulepack()


def list_rules() -> list[dict[str, Any]]:
    """Return a detached copy of the 34 rule metadata entries."""
    return copy.deepcopy(_catalogue()["rules"])


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _get(mapping: Any, *names: str) -> Any:
    """Accept only documented aliases; contradictory aliases remain unknown."""
    mapping = _mapping(mapping)
    values = [mapping[name] for name in names if name in mapping]
    if not values or any(value != values[0] for value in values[1:]):
        return None
    return values[0]


def _text(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip() or len(value) > 2048:
        return None
    if any(ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF for char in value):
        return None
    return value.strip()


def _label(value: str) -> str:
    return json.dumps(value[:160], ensure_ascii=True)


def _sequence(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        wrapped = _get(value, "items", "member")
        if isinstance(wrapped, list):
            return wrapped
    return []


def _objects(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict) and not ({"items", "member"} & set(value)):
        return [value]
    return [item for item in _sequence(value) if isinstance(item, dict)]


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    document = {}
    for key, value in pairs:
        if key in document:
            raise ValueError("duplicate policy key")
        document[key] = value
    return document


def _invalid_constant(value: str) -> None:
    raise ValueError("non-JSON policy constant")


def _policy(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if not isinstance(value, str) or len(value) > 131072:
        return {}
    for candidate in (value, unquote(value)):
        try:
            result = json.loads(
                candidate, object_pairs_hook=_strict_object, parse_constant=_invalid_constant
            )
            return result if isinstance(result, dict) else {}
        except (ValueError, RecursionError):
            pass
    return {}


def _values(value: Any) -> list[str]:
    values = [value] if isinstance(value, str) else value if isinstance(value, list) else []
    return [item for item in values if _text(item) is not None]


def _unconditional(statement: dict[str, Any]) -> bool:
    return "Condition" not in statement or statement["Condition"] == {}


def _public_principal(principal: Any) -> bool:
    return principal == "*" or "*" in _values(_get(principal, "AWS"))


def _external_account(value: Any, event: Event, config: Config) -> str | None:
    """Classify sharing relative to the resource account, never the actor's trust."""
    if not _ACCOUNT.fullmatch(event.account_id):
        return None
    value = _text(value)
    if value is None:
        return None
    if _ACCOUNT.fullmatch(value):
        account = value
    else:
        match = re.fullmatch(
            r"arn:(?:aws|aws-us-gov|aws-cn):iam::([0-9]{12}):(?:root|user/.+|role/.+)", value
        )
        if not match:
            return None
        account = match.group(1)
    if account == event.account_id or account in config.trusted_account_ids:
        return None
    return account


def _successful(event: Event) -> bool:
    if event.error_code:
        return False
    if _get(event.request, "dryRun", "DryRun") in (True, "true"):
        return False
    if _get(event.response, "return", "Return") is False:
        return False
    if event.event_name == "ConsoleLogin":
        return (
            event.event_source == "signin.amazonaws.com"
            and _get(event.response, "ConsoleLogin") == "Success"
        )
    return True


def _matches(rule: dict[str, Any], event: Event) -> bool:
    if not _AWS_SOURCE.fullmatch(event.event_source):
        return False
    return ("*" in rule["sources"] or event.event_source in rule["sources"]) and (
        "*" in rule["events"] or event.event_name in rule["events"]
    )


def _target(request: dict[str, Any], *names: str) -> str | None:
    return _text(_get(request, *names))


def _world_cidr(value: Any, version: int) -> str | None:
    if not isinstance(value, str) or "/" not in value:
        return None
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    return str(network) if network.version == version and network.prefixlen == 0 else None


def _ingress_detail(request: dict[str, Any]) -> str | None:
    permissions = _objects(_get(request, "ipPermissions", "IpPermissions"))
    if not permissions and _get(request, "cidrIp", "CidrIp") is not None:
        permissions = [request]
    for permission in permissions:
        protocol = _get(permission, "ipProtocol", "IpProtocol")
        if type(protocol) not in (str, int):
            continue
        protocol = str(protocol).lower()
        if protocol == "-1":
            port_text = "all protocols"
        elif protocol in {"tcp", "6", "udp", "17"}:
            start = _get(permission, "fromPort", "FromPort")
            end = _get(permission, "toPort", "ToPort")
            if type(start) is not int or type(end) is not int or not 0 <= start <= end <= 65535:
                continue
            ports = (22, 3389) if protocol in {"tcp", "6"} else (3389,)
            matched_ports = [str(port) for port in ports if start <= port <= end]
            if not matched_ports:
                continue
            port_text = (
                ("TCP" if protocol in {"tcp", "6"} else "UDP")
                + " ports "
                + ", ".join(matched_ports)
            )
        else:
            continue
        cidrs = []
        legacy = _world_cidr(_get(permission, "cidrIp", "CidrIp"), 4)
        if legacy:
            cidrs.append(legacy)
        for ranges, keys, version in (
            (("ipRanges", "IpRanges"), ("cidrIp", "CidrIp"), 4),
            (("ipv6Ranges", "Ipv6Ranges"), ("cidrIpv6", "CidrIpv6"), 6),
        ):
            for entry in _objects(_get(permission, *ranges)):
                cidr = _world_cidr(_get(entry, *keys), version)
                if cidr:
                    cidrs.append(cidr)
        if cidrs:
            return port_text + " from " + ", ".join(sorted(set(cidrs)))
    return None


def _single_reason(identifier: str, event: Event, config: Config) -> str | None:
    request = _mapping(event.request)
    name = event.event_name
    if identifier in {"CMG-001", "CMG-002", "CMG-003"}:
        trail = _target(request, "name", "Name")
        if not trail:
            return None
        if identifier == "CMG-001":
            return f"StopLogging was recorded without an API error for trail {_label(trail)}. That trail may no longer deliver new events; other trails and event history are not assessed."
        if identifier == "CMG-002":
            return f"DeleteTrail was recorded without an API error for {_label(trail)}. Existing delivered log files and other audit sources are not evaluated."
        disabled = [
            field
            for field in (
                "isMultiRegionTrail",
                "includeGlobalServiceEvents",
                "enableLogFileValidation",
            )
            if _get(request, field, field[0].upper() + field[1:]) is False
        ]
        if disabled:
            return f"UpdateTrail for {_label(trail)} explicitly set {', '.join(disabled)} to false. This records the requested configuration, not its previous value or total logging coverage."
    elif identifier in {"CMG-004", "CMG-005"}:
        recorder = _target(request, "configurationRecorderName", "ConfigurationRecorderName")
        if recorder:
            return f"{name} was recorded without an API error for configuration recorder {_label(recorder)}. Resource-change recording by that recorder may be interrupted."
    elif identifier == "CMG-006":
        detector = _target(request, "detectorId", "DetectorId")
        if detector and (name == "DeleteDetector" or _get(request, "enable", "Enable") is False):
            action = "deleted" if name == "DeleteDetector" else "configured with enable=false"
            return f"GuardDuty detector {_label(detector)} was {action} in a recorded API call without an error. Review regional detector status and the authorized change record."
    elif identifier == "CMG-007":
        return "DisableSecurityHub was recorded without an API error. Review Security Hub status in the recorded account and region; this does not establish the state of other regions."
    elif identifier == "CMG-008":
        if event.identity_type == "Root":
            return f"CloudTrail identifies the actor as Root for successful {name} activity. Root use deserves review even when it is authorized; this event alone does not show compromise."
    elif identifier == "CMG-009":
        mfa_used = _get(event.additional, "MFAUsed")
        if event.identity_type in {"IAMUser", "Root"} and (mfa_used == "No" or mfa_used is False):
            return "A direct IAM or root ConsoleLogin reported Success and explicitly reported that MFA was not used. Federated sign-ins and missing MFA fields are not treated as this pattern."
    elif identifier == "CMG-010":
        user = _target(request, "userName", "UserName")
        if (
            user is None
            and "userName" not in request
            and "UserName" not in request
            and event.identity_type == "IAMUser"
        ):
            user = _text(event.user_name)
        if user:
            return f"CreateAccessKey was recorded without an API error for IAM user {_label(user)}. Confirm that the credential creation was approved; key material is excluded from this finding."
    elif identifier == "CMG-011":
        user = _target(request, "userName", "UserName")
        if user:
            return f"{name} was recorded without an API error for IAM user {_label(user)}. The console credential profile was created or updated; password content is not inspected or reported."
    elif identifier == "CMG-012":
        device = _target(request, "serialNumber", "SerialNumber")
        user = _target(request, "userName", "UserName")
        if device and (name == "DeleteVirtualMFADevice" or user):
            return f"{name} was recorded without an API error for MFA device {_label(device)}. This affects one device and does not prove that all MFA protection was removed."
    elif identifier == "CMG-013":
        policy = _target(request, "policyArn", "PolicyArn")
        target_field = {
            "AttachUserPolicy": "userName",
            "AttachRolePolicy": "roleName",
            "AttachGroupPolicy": "groupName",
        }[name]
        target = _target(request, target_field, target_field[0].upper() + target_field[1:])
        if (
            target
            and policy
            and re.fullmatch(
                r"arn:(?:aws|aws-us-gov|aws-cn):iam::aws:policy/AdministratorAccess", policy
            )
        ):
            return f"The AWS managed AdministratorAccess policy was attached to {_label(target)}. Effective permissions still depend on boundaries, organization policies and explicit denies."
    elif identifier == "CMG-014":
        target_field = {
            "PutUserPolicy": "userName",
            "PutRolePolicy": "roleName",
            "PutGroupPolicy": "groupName",
        }[name]
        target = _target(request, target_field, target_field[0].upper() + target_field[1:])
        policy_name = _target(request, "policyName", "PolicyName")
        policy = _policy(_get(request, "policyDocument", "PolicyDocument"))
        if target and policy_name:
            for statement in _objects(policy.get("Statement")):
                if (
                    statement.get("Effect") == "Allow"
                    and _unconditional(statement)
                    and "*" in _values(statement.get("Action"))
                    and "*" in _values(statement.get("Resource"))
                ):
                    return f"Inline policy {_label(policy_name)} for {_label(target)} contains an unconditional Allow statement with Action=* and Resource=*. Other policies, boundaries and deny statements are not evaluated."
    elif identifier == "CMG-015":
        policy = _target(request, "policyArn", "PolicyArn")
        version = _target(request, "versionId", "VersionId")
        if policy and (
            (
                name == "CreatePolicyVersion"
                and _get(request, "setAsDefault", "SetAsDefault") is True
            )
            or (name == "SetDefaultPolicyVersion" and version)
        ):
            return f"{name} selected a new default version for managed policy {_label(policy)}. Review the policy diff; the event alone does not prove that permissions became broader."
    elif identifier == "CMG-016":
        role = _target(request, "roleName", "RoleName")
        policy = _policy(_get(request, "policyDocument", "PolicyDocument"))
        if role:
            for statement in _objects(policy.get("Statement")):
                actions = _values(statement.get("Action"))
                if statement.get("Effect") != "Allow" or not set(actions) & {
                    "sts:AssumeRole",
                    "sts:*",
                    "*",
                }:
                    continue
                principal = statement.get("Principal")
                if _public_principal(principal) and _unconditional(statement):
                    return f"Role {_label(role)} received a trust policy containing an unconditional wildcard AWS principal for role assumption. Effective access is not evaluated."
                accounts = sorted(
                    {
                        account
                        for value in _values(_get(principal, "AWS"))
                        if (account := _external_account(value, event, config))
                    }
                )
                if accounts:
                    return f"Role {_label(role)} trust policy references untrusted external account(s) {', '.join(accounts)}. Conditions may restrict assumption; their effectiveness is not evaluated."
    elif identifier == "CMG-017":
        field = "roleName" if name == "DeleteRolePermissionsBoundary" else "userName"
        target = _target(request, field, field[0].upper() + field[1:])
        if target:
            return f"{name} was recorded without an API error for {_label(target)}. Review the resulting maximum permissions alongside attached policies and organization controls."
    elif identifier == "CMG-018":
        disabled = [
            field
            for field in (
                "requireLowercaseCharacters",
                "requireUppercaseCharacters",
                "requireNumbers",
                "requireSymbols",
            )
            if _get(request, field, field[0].upper() + field[1:]) is False
        ]
        length = _get(request, "minimumPasswordLength", "MinimumPasswordLength")
        short = type(length) is int and 6 <= length < 12
        if disabled or short:
            observations = [f"{field}=false" for field in disabled]
            if short:
                observations.append(f"minimumPasswordLength={length}")
            return f"The recorded password-policy update explicitly requested {', '.join(observations)}. Twelve characters is this project's review threshold; prior policy and federation controls are not known."
    elif identifier == "CMG-019":
        bucket = _target(request, "bucketName", "Bucket")
        if not bucket:
            return None
        canned = _get(request, "x-amz-acl", "ACL")
        if isinstance(canned, str) and canned in {
            "public-read",
            "public-read-write",
            "authenticated-read",
        }:
            return f"Bucket {_label(bucket)} ACL request specified {_label(canned)}. Block Public Access and Object Ownership may still prevent access; this is not proof of exposure."
        policy = _mapping(_get(request, "AccessControlPolicy", "accessControlPolicy"))
        grants = _get(_get(policy, "AccessControlList"), "Grant")
        if grants is None:
            grants = _get(policy, "Grants")
        for grant in _objects(grants):
            grantee = _mapping(_get(grant, "Grantee"))
            uri = _get(grantee, "URI")
            permission = _get(grant, "Permission")
            if (
                isinstance(uri, str)
                and uri in _PUBLIC_GROUPS
                and isinstance(permission, str)
                and permission in {"READ", "WRITE", "READ_ACP", "WRITE_ACP", "FULL_CONTROL"}
                and _get(grantee, "xsi:type", "Type") == "Group"
            ):
                return f"Bucket {_label(bucket)} ACL contains a {permission} grant to the S3 group {_label(uri.rsplit('/', 1)[-1])}. Effective access also depends on other S3 controls."
    elif identifier == "CMG-020":
        bucket = _target(request, "bucketName", "Bucket")
        policy = _policy(_get(request, "bucketPolicy", "policy", "Policy"))
        if bucket:
            for statement in _objects(policy.get("Statement")):
                actions = _values(statement.get("Action"))
                if (
                    statement.get("Effect") == "Allow"
                    and _public_principal(statement.get("Principal"))
                    and _unconditional(statement)
                    and any(action == "*" or action.startswith("s3:") for action in actions)
                    and _values(statement.get("Resource"))
                ):
                    return f"Bucket {_label(bucket)} policy contains an unconditional public-principal Allow statement for S3 actions. Deny statements, organization controls and Block Public Access are not evaluated."
    elif identifier == "CMG-021":
        bucket = _target(request, "bucketName", "Bucket")
        if "Bucket" in name:
            if not bucket:
                return None
            target = "bucket " + _label(bucket)
        elif _ACCOUNT.fullmatch(event.account_id):
            target = "account " + event.account_id
        else:
            return None
        if name.startswith("Delete"):
            return f"{name} was recorded without an API error for {target}. Other account, bucket or organization restrictions may still prevent public access."
        setting = _mapping(
            _get(request, "PublicAccessBlockConfiguration", "publicAccessBlockConfiguration")
        )
        disabled = [
            field
            for field in (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )
            if _get(setting, field, field[0].lower() + field[1:]) is False
        ]
        if disabled:
            return f"Public access block settings {', '.join(disabled)} were explicitly set to false for {target}. This does not by itself establish that any data is public."
    elif identifier == "CMG-022":
        group = _target(request, "groupId", "GroupId") or _target(request, "groupName", "GroupName")
        detail = _ingress_detail(request)
        if group and detail:
            return f"Security group {_label(group)} ingress request includes {detail}. Routing, public addresses and other controls must be checked before inferring network reachability."
    elif identifier == "CMG-023":
        snapshot = _target(request, "snapshotId", "SnapshotId")
        attribute = _get(request, "attribute", "Attribute", "attributeType")
        if (
            not snapshot
            or (
                attribute is not None
                and attribute not in ("createVolumePermission", "CREATE_VOLUME_PERMISSION")
            )
            or _get(request, "operationType", "OperationType") == "remove"
        ):
            return None
        permissions = _mapping(_get(request, "createVolumePermission", "CreateVolumePermission"))
        additions = _objects(_get(permissions, "add", "Add"))
        if not additions and _get(request, "operationType", "OperationType") == "add":
            additions = [
                {"userId": value} for value in _sequence(_get(request, "userIds", "UserIds"))
            ]
            additions += [
                {"group": value} for value in _sequence(_get(request, "userGroups", "UserGroups"))
            ]
        public = any(_get(item, "group", "Group") == "all" for item in additions)
        accounts = sorted(
            {
                account
                for item in additions
                if (account := _external_account(_get(item, "userId", "UserId"), event, config))
            }
        )
        if public or accounts:
            recipient = "the all group" if public else "untrusted account(s) " + ", ".join(accounts)
            return f"Snapshot {_label(snapshot)} create-volume permissions added {recipient}. This records sharing permission, not evidence that anyone copied the snapshot."
    elif identifier == "CMG-024":
        if _get(request, "attributeName", "AttributeName") != "restore":
            return None
        if name == "ModifyDBClusterSnapshotAttribute":
            snapshot = _target(
                request,
                "dBClusterSnapshotIdentifier",
                "dbClusterSnapshotIdentifier",
                "DBClusterSnapshotIdentifier",
            )
        else:
            snapshot = _target(
                request, "dBSnapshotIdentifier", "dbSnapshotIdentifier", "DBSnapshotIdentifier"
            )
        additions = _sequence(_get(request, "valuesToAdd", "ValuesToAdd"))
        public = any(value == "all" for value in additions)
        accounts = sorted(
            {account for value in additions if (account := _external_account(value, event, config))}
        )
        if snapshot and (public or accounts):
            recipient = (
                "all AWS accounts" if public else "untrusted account(s) " + ", ".join(accounts)
            )
            return f"Database snapshot {_label(snapshot)} restore permissions added {recipient}. A sharing change does not prove a subsequent copy or restore occurred."
    elif identifier in {"CMG-025", "CMG-026"}:
        key = _target(request, "keyId", "KeyId")
        if not key:
            return None
        if identifier == "CMG-025":
            return f"DisableKey was recorded without an API error for KMS key {_label(key)}. Dependent services may lose use of that key until it is re-enabled; review current key state."
        days = _get(request, "pendingWindowInDays", "PendingWindowInDays")
        if days is None or (type(days) is int and 7 <= days <= 30):
            return f"ScheduleKeyDeletion was recorded without an API error for KMS key {_label(key)}. This requests future deletion, not proof that deletion has occurred; review the waiting period and dependencies."
    elif identifier == "CMG-027":
        group = _target(request, "logGroupName", "LogGroupName")
        if group:
            return f"DeleteLogGroup was recorded without an API error for {_label(group)}. Logs retained in that group may be lost; separately exported copies are not assessed."
    elif identifier == "CMG-028":
        raw_ids = _sequence(_get(request, "flowLogIds", "FlowLogIds", "flowLogIdSet"))
        identifiers = {
            _text(item) if isinstance(item, str) else _target(item, "flowLogId", "FlowLogId")
            for item in raw_ids
        }
        identifiers.discard(None)
        failed_value = _get(event.response, "unsuccessful", "Unsuccessful")
        if failed_value is not None and not (
            isinstance(failed_value, list)
            or isinstance(_get(failed_value, "items", "member"), list)
        ):
            return None
        failures = _sequence(failed_value)
        for failure in failures:
            resource = _target(failure, "resourceId", "ResourceId")
            if resource is None:
                return None
            identifiers.discard(resource)
        if identifiers:
            displayed = ", ".join(_label(item) for item in sorted(identifiers)[:5])
            return f"DeleteFlowLogs recorded {len(identifiers)} requested flow-log deletion(s) without a reported per-resource failure: {displayed}. Check current collection and separately retained traffic logs."
    elif identifier == "CMG-029":
        group = _target(request, "logGroupName", "LogGroupName")
        days = _get(request, "retentionInDays", "RetentionInDays")
        if group and type(days) is int and days in {1, 3, 5}:
            return f"Log group {_label(group)} retention was set to {days} days, below this project's seven-day review threshold. The previous retention and separate archives are not known."
    elif identifier == "CMG-030":
        document = _target(request, "documentName", "DocumentName")
        instances = _sequence(_get(request, "instanceIds", "InstanceIds"))
        targets = _sequence(_get(request, "targets", "Targets"))
        status = _get(_get(event.response, "command", "Command"), "status", "Status")
        status_unknown = status is not None and not isinstance(status, str)
        if (
            document in {"AWS-RunShellScript", "AWS-RunPowerShellScript", "AWS-RunRemoteScript"}
            and (instances or targets)
            and not status_unknown
            and status not in {"Failed", "Cancelled", "TimedOut", "Cancelling"}
        ):
            return f"SendCommand submitted managed document {_label(document)} to selected managed nodes. Submission does not establish successful execution; command text is excluded from the finding."
    elif identifier == "CMG-031":
        stack = _target(request, "stackName", "StackName")
        capabilities = _sequence(_get(request, "capabilities", "Capabilities"))
        acknowledgments = sorted(
            {
                value
                for value in capabilities
                if isinstance(value, str) and value in {"CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"}
            }
        )
        if stack and acknowledgments:
            return f"{name} for stack {_label(stack)} acknowledged {', '.join(acknowledgments)}. The template may affect IAM resources; this event does not prove stack completion or privilege escalation."
    elif identifier == "CMG-033":
        if (
            config.expected_regions
            and event.region not in config.expected_regions
            and event.read_only is False
            and event.event_source not in _GLOBAL_SOURCES
            and re.fullmatch(r"[a-z]{2,8}(?:-[a-z0-9]+)+-[1-9][0-9]?", event.region)
        ):
            return f"Successful write API {name} occurred in {_label(event.region)}, outside configured expected_regions. This is a configuration-based review signal, not proof that the region is new or unauthorized."
    return None


def _finding(rule: dict[str, Any], events: list[Event], reason: str) -> Finding:
    payload = [rule["id"], [[event.account_id, event.identity, event.event_id] for event in events]]
    identifier = hashlib.sha256(json.dumps(payload, separators=(",", ":")).encode()).hexdigest()[
        :20
    ]
    latest = events[-1]
    return Finding(
        finding_id="cmg-" + identifier,
        rule_id=rule["id"],
        title=rule["title"],
        severity=rule["severity"],
        identity=latest.identity,
        timestamp=latest.timestamp,
        event_ids=tuple(event.event_id for event in events),
        reason=reason,
        recommendation=rule["recommendation"],
        techniques=tuple(rule["techniques"]),
    )


def _ordered_unique(events: list[Event]) -> list[Event]:
    unique: dict[tuple[str, str], Event] = {}
    for event in events:
        key = (event.account_id, event.event_id)
        if key in unique and unique[key] != event:
            raise ValueError("Conflicting duplicate CloudTrail event identifiers.")
        unique[key] = event
    return sorted(
        unique.values(),
        key=lambda event: (event.timestamp, event.account_id, event.identity, event.event_id),
    )


def detect_rules(events: list[Event], config: Config) -> list[Finding]:
    """Evaluate 34 review rules without network access or changes to AWS resources."""
    for field in ("failed_login_threshold", "api_burst_threshold"):
        value = getattr(config, field)
        if type(value) is not int or not 2 <= value <= 200000:
            raise ValueError(f"{field} must be an integer between 2 and 200000.")
    for field in ("failed_login_window_minutes", "api_burst_window_minutes"):
        value = getattr(config, field)
        if type(value) is not int or not 1 <= value <= 1440:
            raise ValueError(f"{field} must be an integer between 1 and 1440.")
    catalogue = _catalogue()["rules"]
    by_id = {rule["id"]: rule for rule in catalogue}
    findings: list[Finding] = []
    failed_windows: dict[tuple[str, str, str], deque[Event]] = defaultdict(deque)
    api_windows: dict[tuple[str, str], deque[Event]] = defaultdict(deque)
    for event in _ordered_unique(events):
        if not _AWS_SOURCE.fullmatch(event.event_source):
            continue
        successful = _successful(event)
        if successful:
            for rule in catalogue:
                if rule["id"] in {"CMG-032", "CMG-034"} or not _matches(rule, event):
                    continue
                if event.read_only is True and rule["id"] not in {"CMG-008", "CMG-009"}:
                    continue
                reason = _single_reason(rule["id"], event, config)
                if reason is not None:
                    findings.append(_finding(rule, [event], reason))
        failed_login = (
            event.event_source == "signin.amazonaws.com"
            and event.event_name == "ConsoleLogin"
            and _get(event.response, "ConsoleLogin") == "Failure"
        )
        if failed_login and _text(event.source_ip) and _text(event.identity):
            key = (event.account_id, event.identity, event.source_ip)
            window = failed_windows[key]
            duration = timedelta(minutes=config.failed_login_window_minutes)
            while window and event.timestamp - window[0].timestamp > duration:
                window.popleft()
            previous = len(window)
            window.append(event)
            if previous < config.failed_login_threshold <= len(window):
                reason = f"{len(window)} ConsoleLogin records explicitly reported Failure for this account identity and source within {config.failed_login_window_minutes} minutes. This can reflect password mistakes, stale credentials or unauthorized guessing; no successful login is inferred."
                findings.append(_finding(by_id["CMG-032"], list(window), reason))
        if successful and event.event_source != "signin.amazonaws.com" and _text(event.identity):
            key = (event.account_id, event.identity)
            window = api_windows[key]
            duration = timedelta(minutes=config.api_burst_window_minutes)
            while window and event.timestamp - window[0].timestamp > duration:
                window.popleft()
            previous = len(window)
            window.append(event)
            if previous < config.api_burst_threshold <= len(window):
                reason = f"{len(window)} API records without reported errors were observed for this account identity within {config.api_burst_window_minutes} minutes. Automation can produce this volume; the threshold is a configured policy, not a learned attack probability."
                findings.append(_finding(by_id["CMG-034"], list(window), reason))
    return sorted(
        findings, key=lambda finding: (finding.timestamp, finding.rule_id, finding.finding_id)
    )
