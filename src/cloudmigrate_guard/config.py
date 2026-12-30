"""Strict, bounded YAML configuration for offline analysis.

``load_config`` reads a file, ``config_from_yaml`` handles dashboard text, and
``config_from_mapping`` validates an already parsed mapping. Invalid input raises
``ValueError`` without reproducing source values in the error message.
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .contracts import Config

MAX_CONFIG_BYTES = 64 * 1024
_ACCOUNT_RE = re.compile(r"[0-9]{12}\Z")
_REGION_RE = re.compile(r"[a-z]{2,8}(?:-[a-z0-9]+)+-[1-9][0-9]?\Z")
_ROLE_RE = re.compile(r"arn:aws(?:-[a-z0-9]+)*:iam::([0-9]{12}):role/(.+)\Z")
_ROLE_NAME_RE = re.compile(r"[A-Za-z0-9+=,.@_-]{1,64}\Z")
_TIME_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)
_INTEGER_RANGES = {
    "failed_login_threshold": (2, 200_000),
    "failed_login_window_minutes": (1, 1440),
    "api_burst_threshold": (2, 200_000),
    "api_burst_window_minutes": (1, 1440),
    "anomaly_min_baseline_windows": (2, 200_000),
    "anomaly_random_state": (0, 2**32 - 1),
}


class _UniqueSafeLoader(yaml.SafeLoader):
    """Safe YAML with duplicate mapping keys rejected, including merge keys."""


def _mapping(loader: _UniqueSafeLoader, node: yaml.MappingNode) -> dict[str, Any]:
    if not isinstance(node, yaml.MappingNode):
        raise ValueError("configuration must contain a mapping")
    # Merge keys introduce hidden overrides; this flat configuration needs none.
    if any(key.tag == "tag:yaml.org,2002:merge" for key, _ in node.value):
        raise ValueError("YAML merge keys are not supported")
    result: dict[str, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if not isinstance(key, str):
            raise ValueError("configuration keys must be strings")
        if key in result:
            raise ValueError("configuration contains a duplicate key")
        result[key] = loader.construct_object(value_node, deep=True)
    return result


_UniqueSafeLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def role_arn_account(value: str) -> str | None:
    """Return a well-formed IAM role ARN's account, otherwise ``None``.

    A role's final name follows IAM's ASCII name alphabet. Its optional path can
    contain printable ASCII characters. A valid ARN alone does not prove ownership.
    """
    if not isinstance(value, str) or len(value) > 2048:
        return None
    match = _ROLE_RE.fullmatch(value)
    if match is None:
        return None
    resource = match[2]
    name = resource.rsplit("/", 1)[-1]
    if not _ROLE_NAME_RE.fullmatch(name):
        return None
    if any(not 33 <= ord(char) <= 126 for char in resource):
        return None
    return match[1]


def _text_set(mapping: dict[str, Any], field: str, maximum: int) -> frozenset[str]:
    values = mapping.get(field, [])
    if not isinstance(values, list):
        raise ValueError(f"{field} must be a list of strings")
    if len(values) > 1000:
        raise ValueError(f"{field} cannot contain more than 1000 entries")
    for value in values:
        if not isinstance(value, str) or not 1 <= len(value) <= maximum:
            raise ValueError(f"{field} contains an invalid string")
        if value != value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError(f"{field} contains whitespace or control characters")
        try:
            value.encode("utf-8")
        except UnicodeError:
            raise ValueError(f"{field} contains invalid Unicode") from None
    if len(set(values)) != len(values):
        raise ValueError(f"{field} contains duplicate entries")
    return frozenset(values)


def _time(value: Any, field: str) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        if _TIME_RE.fullmatch(value) is None:
            raise ValueError(f"{field} requires an ISO 8601 timestamp with seconds and timezone")
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"{field} contains an invalid timestamp") from None
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError(f"{field} requires a timezone-aware timestamp")
    try:
        return value.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError(f"{field} contains an invalid timestamp") from None


def config_from_mapping(mapping: Any) -> Config:
    """Validate supported keys, exact types, ranges and migration window pairing."""
    if not isinstance(mapping, dict):
        raise ValueError("configuration must be a mapping")
    if any(not isinstance(key, str) for key in mapping):
        raise ValueError("configuration keys must be strings")
    if set(mapping) - set(Config.__dataclass_fields__):
        raise ValueError("configuration contains an unsupported key")
    accounts = _text_set(mapping, "trusted_account_ids", 12)
    if any(_ACCOUNT_RE.fullmatch(value) is None for value in accounts):
        raise ValueError("trusted_account_ids must contain 12-digit strings")
    roles = _text_set(mapping, "migration_role_arns", 2048)
    if any(role_arn_account(value) is None for value in roles):
        raise ValueError("migration_role_arns must contain complete IAM role ARNs")
    regions = _text_set(mapping, "expected_regions", 64)
    if any(_REGION_RE.fullmatch(value) is None for value in regions):
        raise ValueError("expected_regions must contain AWS-style region identifiers")
    start = _time(mapping.get("migration_start"), "migration_start")
    end = _time(mapping.get("migration_end"), "migration_end")
    if (start is None) != (end is None):
        raise ValueError("migration_start and migration_end must be supplied together")
    if start is not None and end is not None and start >= end:
        raise ValueError("migration_start must precede migration_end")
    options: dict[str, Any] = {}
    for field, (minimum, maximum) in _INTEGER_RANGES.items():
        if field in mapping:
            value = mapping[field]
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"{field} must be an integer between {minimum} and {maximum}")
            options[field] = value
    if "anomaly_contamination" in mapping:
        value = mapping["anomaly_contamination"]
        if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 0.5:
            raise ValueError(
                "anomaly_contamination must be a finite number greater than 0 and at most 0.5"
            )
        options["anomaly_contamination"] = float(value)
    return Config(
        trusted_account_ids=accounts,
        migration_role_arns=roles,
        expected_regions=regions,
        migration_start=start,
        migration_end=end,
        **options,
    )


def config_from_yaml(text: str) -> Config:
    """Load bounded safe YAML text; blank text selects the default configuration."""
    if not isinstance(text, str):
        raise ValueError("configuration text must be a string")
    try:
        encoded = text.encode("utf-8")
    except UnicodeError:
        raise ValueError("configuration must contain valid Unicode") from None
    if len(encoded) > MAX_CONFIG_BYTES:
        raise ValueError("configuration exceeds the 64 KiB size limit")
    try:
        # The schema is flat; aliases add ambiguity without a useful capability.
        if any(isinstance(token, yaml.tokens.AliasToken) for token in yaml.scan(text)):
            raise ValueError("YAML aliases are not supported")
        parsed = yaml.load(text, Loader=_UniqueSafeLoader)  # noqa: S506
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        location = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise ValueError(f"invalid YAML configuration{location}") from None
    except (RecursionError, OverflowError):
        raise ValueError("configuration structure is too complex") from None
    if parsed is None and not text.strip():
        return Config()
    if parsed is None and all(
        not line.strip() or line.lstrip().startswith("#") for line in text.splitlines()
    ):
        return Config()
    return config_from_mapping(parsed)


def load_config(path: Path | str | None = None) -> Config:
    """Read a UTF-8 YAML file, or return defaults when no path is supplied."""
    if path is None:
        return Config()
    try:
        with Path(path).open("rb") as stream:
            data = stream.read(MAX_CONFIG_BYTES + 1)
        if len(data) > MAX_CONFIG_BYTES:
            raise ValueError("configuration exceeds the 64 KiB size limit")
        text = data.decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("configuration file must be valid UTF-8") from None
    except OSError:
        raise ValueError("configuration file could not be read") from None
    return config_from_yaml(text)
