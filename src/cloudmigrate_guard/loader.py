"""Bounded CloudTrail ingestion with explicit loss, deduplication and identities.

Accepted inputs are CloudTrail ``Records`` exports, raw JSON event arrays or
objects, AWS ``lookup-events`` envelopes, JSONL and gzip versions of those formats.
No network operations, credential access or symlink traversal are performed.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import math
import os
import re
import stat
import zlib
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

from .config import role_arn_account
from .contracts import Event, LoadResult, iso_time

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_TOTAL_BYTES = 250 * 1024 * 1024
MAX_EVENTS = 200_000
MAX_FILES = 10_000
MAX_ISSUES = 50
MAX_JSON_DEPTH = 64
_ACCOUNT_RE = re.compile(r"[0-9]{12}\Z")
_ARN_RE = re.compile(r"arn:(aws(?:-[a-z0-9]+)*):([a-z0-9-]+):([^:]*):([0-9]{12}):(.+)\Z")
_TIME_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)


class _InputError(ValueError):
    """A safe diagnostic describing a record or container, without raw values."""


def _issue(result: LoadResult, name: str, message: str) -> None:
    if len(result.issues) < MAX_ISSUES:
        # Escaped labels prevent control sequences or invalid Unicode in a path.
        label = ascii(str(name)[:160])
        result.issues.append(f"{label}: {message}")


def _canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def _digest(value: Any) -> str:
    # This is only a deterministic content identifier, not authentication.
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _InputError("JSON contains a duplicate object key")
        result[key] = value
    return result


def _constant(_: str) -> None:
    raise _InputError("JSON contains a non-finite number")


def _validate_values(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise _InputError("JSON nesting exceeds the supported depth")
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeError:
            raise _InputError("JSON contains invalid Unicode") from None
    elif isinstance(value, float) and not math.isfinite(value):
        raise _InputError("JSON contains a non-finite number")
    elif isinstance(value, dict):
        for key, item in value.items():
            _validate_values(key, depth + 1)
            _validate_values(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _validate_values(item, depth + 1)


def _json(text: str) -> Any:
    try:
        value = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_constant)
        _validate_values(value)
        return value
    except _InputError:
        raise
    except json.JSONDecodeError:
        raise
    except (ValueError, RecursionError, OverflowError):
        raise _InputError("JSON contains an unsupported numeric value or structure") from None


def _text(value: Any, field: str, *, maximum: int = 2048, optional: bool = False) -> str:
    if optional and value is None:
        return ""
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise _InputError(f"{field} must be a nonempty bounded string")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise _InputError(f"{field} cannot contain control characters")
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise _InputError(f"{field} contains invalid Unicode") from None
    return value.strip()


def _object(value: Any, field: str, *, optional: bool = False) -> dict[str, Any]:
    if optional and value is None:
        return {}
    if not isinstance(value, dict):
        raise _InputError(
            f"{field} must be an object or null" if optional else f"{field} must be an object"
        )
    return value


def _timestamp(value: Any) -> datetime:
    text = _text(value, "eventTime", maximum=64)
    if _TIME_RE.fullmatch(text) is None:
        raise _InputError("eventTime requires an ISO 8601 timestamp with seconds and timezone")
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise _InputError("eventTime contains an invalid timestamp") from None


def _boolean(value: Any, field: str, *, login_mfa: bool = False) -> bool | None:
    if value is None:
        return None
    if type(value) is bool:
        return value
    tokens = {"Yes": True, "No": False} if login_mfa else {"true": True, "false": False}
    if isinstance(value, str) and value in tokens:
        return tokens[value]
    raise _InputError(f"{field} contains an unsupported boolean value")


def _account(record: dict[str, Any], user: dict[str, Any]) -> str:
    for field, value in (
        ("recipientAccountId", record.get("recipientAccountId")),
        ("userIdentity.accountId", user.get("accountId")),
    ):
        if value is not None and (
            not isinstance(value, str) or _ACCOUNT_RE.fullmatch(value) is None
        ):
            raise _InputError(f"{field} must be a 12-digit string")
    known = record.get("recipientAccountId") or user.get("accountId")
    if known:
        return known
    # Without a known account, do not put every 'root' or 'alice' in one group.
    # A supplied ARN/principal can identify a stable namespace; otherwise isolate
    # this record, since a plain username is not globally unique across accounts.
    stable = {
        key: user[key]
        for key in ("arn", "principalId")
        if isinstance(user.get(key), str) and user[key]
    }
    if not stable:
        stable = {"unattributed_record": record}
    return "unknown-" + _digest(stable)[:24]


def _arn(value: str) -> re.Match[str] | None:
    if not value or any(not 33 <= ord(char) <= 126 for char in value):
        return None
    return _ARN_RE.fullmatch(value)


def _identity(user: dict[str, Any], account: str) -> tuple[str, str, str, bool | None]:
    identity_type = _text(user.get("type"), "userIdentity.type", maximum=64)
    principal = _text(user.get("principalId"), "userIdentity.principalId", optional=True)
    raw_arn = _text(user.get("arn"), "userIdentity.arn", optional=True)
    user_name = _text(user.get("userName"), "userIdentity.userName", optional=True)
    invoked_by = _text(user.get("invokedBy"), "userIdentity.invokedBy", optional=True)
    session = _object(user.get("sessionContext"), "userIdentity.sessionContext", optional=True)
    issuer = _object(session.get("sessionIssuer"), "sessionContext.sessionIssuer", optional=True)
    attributes = _object(session.get("attributes"), "sessionContext.attributes", optional=True)
    session_mfa = _boolean(attributes.get("mfaAuthenticated"), "sessionContext.mfaAuthenticated")
    issuer_arn = _text(issuer.get("arn"), "sessionContext.sessionIssuer.arn", optional=True)
    issuer_account = issuer.get("accountId")
    if issuer_account is not None and (
        not isinstance(issuer_account, str) or _ACCOUNT_RE.fullmatch(issuer_account) is None
    ):
        raise _InputError("sessionIssuer.accountId must be a 12-digit string")
    parsed = _arn(raw_arn)
    caller_account = user.get("accountId")
    if (
        identity_type == "AssumedRole"
        and role_arn_account(issuer_arn) == account
        and issuer_account in (None, account)
        and caller_account in (None, account)
        and (parsed is None or parsed[4] == account)
    ):
        issuer_name = _text(issuer.get("userName"), "sessionIssuer.userName", optional=True)
        return issuer_arn, identity_type, user_name or issuer_name, session_mfa
    if (
        parsed is not None
        and parsed[4] == account
        and not parsed[3]
        and caller_account in (None, account)
    ):
        resource, service = parsed[5], parsed[2]
        compatible = (
            (identity_type == "IAMUser" and service == "iam" and resource.startswith("user/"))
            or (
                identity_type == "AssumedRole"
                and service == "sts"
                and resource.startswith("assumed-role/")
            )
            or (
                identity_type == "FederatedUser"
                and service == "sts"
                and resource.startswith("federated-user/")
            )
        )
        if compatible:
            return raw_arn, identity_type, user_name, session_mfa
    if identity_type == "Root":
        arn_account = (
            parsed[4] if parsed is not None and parsed[2] == "iam" and parsed[5] == "root" else None
        )
        root_account = (
            caller_account
            or arn_account
            or (principal if _ACCOUNT_RE.fullmatch(principal) else None)
        )
        consistent = all(value in (None, root_account) for value in (caller_account, arn_account))
        if root_account == account and consistent:
            partition = parsed[1] if parsed is not None and parsed[4] == account else "aws"
            return f"arn:{partition}:iam::{account}:root", identity_type, "root", session_mfa
        actor = raw_arn or (
            f"root-account:{root_account}" if root_account else principal or "unattributed-root"
        )
        return f"{account}/Root/{quote(actor, safe='')}", identity_type, "root", session_mfa
    actor = raw_arn or principal or invoked_by or user_name
    if not actor:
        raise _InputError("userIdentity does not identify an actor")
    if caller_account is not None and caller_account != account:
        actor = f"caller-account:{caller_account}|{actor}"
    # Percent-encoding delimiters prevents distinct tuples sharing a label.
    identity = f"{account}/{quote(identity_type, safe='')}/{quote(actor, safe='')}"
    return identity, identity_type, user_name, session_mfa


def _normalize(record: Any) -> Event:
    record = _object(record, "record")
    moment = _timestamp(record.get("eventTime"))
    source = _text(record.get("eventSource"), "eventSource", maximum=256)
    name = _text(record.get("eventName"), "eventName", maximum=256)
    region = _text(record.get("awsRegion"), "awsRegion", maximum=64)
    user = _object(record.get("userIdentity"), "userIdentity")
    account = _account(record, user)
    identity, identity_type, user_name, session_mfa = _identity(user, account)
    request = _object(record.get("requestParameters"), "requestParameters", optional=True)
    response = _object(record.get("responseElements"), "responseElements", optional=True)
    additional = _object(record.get("additionalEventData"), "additionalEventData", optional=True)
    login_mfa = _boolean(additional.get("MFAUsed"), "additionalEventData.MFAUsed", login_mfa=True)
    if session_mfa is not None and login_mfa is not None and session_mfa != login_mfa:
        raise _InputError("session MFA and additional MFA evidence conflict")
    mfa = session_mfa if session_mfa is not None else login_mfa
    raw_id = record.get("eventID")
    if raw_id is None:
        normalized_record = dict(record)
        normalized_record["eventTime"] = iso_time(moment)
        raw_id = "synthetic-" + _digest({"account_scope": account, "event": normalized_record})
    else:
        raw_id = _text(raw_id, "eventID", maximum=256)
    error = _text(record.get("errorCode"), "errorCode", maximum=256, optional=True) or None
    return Event(
        event_id=f"{account}:{raw_id}",
        timestamp=moment,
        event_source=source,
        event_name=name,
        region=region,
        account_id=account,
        identity=identity,
        identity_type=identity_type,
        user_name=user_name,
        source_ip=_text(
            record.get("sourceIPAddress"), "sourceIPAddress", maximum=256, optional=True
        ),
        read_only=_boolean(record.get("readOnly"), "readOnly"),
        error_code=error,
        request=request,
        response=response,
        additional=additional,
        mfa_authenticated=mfa,
    )


def _event_fingerprint(event: Event) -> str:
    fields = asdict(event)
    fields["timestamp"] = iso_time(event.timestamp)
    return _digest(fields)


def _candidates(document: Any) -> tuple[list[Any], bool]:
    if isinstance(document, list):
        return document, False
    if not isinstance(document, dict):
        raise _InputError("top-level JSON must be a record, record array or supported envelope")
    if "Records" in document and "Events" in document:
        raise _InputError("container cannot contain both Records and Events")
    for field in ("Records", "Events"):
        if field in document:
            if not isinstance(document[field], list):
                raise _InputError(f"{field} must be an array")
            return document[field], field == "Events"
    return [document], False


class _Reader:
    """Accumulate a bounded scan and duplicate state across files."""

    def __init__(self) -> None:
        self.result = LoadResult()
        self.seen: dict[str, str] = {}
        self.exhausted = False
        self.attempted_files = 0

    def reject_file(self, name: str, message: str) -> None:
        self.result.skipped_files += 1
        _issue(self.result, name, message)

    def _record_budget(self, name: str) -> bool:
        if self.result.records_seen >= MAX_EVENTS:
            if not self.exhausted:
                self.reject_file(name, "record limit reached; remaining input was not analyzed")
            self.exhausted = True
            return False
        self.result.records_seen += 1
        return True

    def accept(self, event: Event, name: str) -> None:
        fingerprint = _event_fingerprint(event)
        previous = self.seen.get(event.event_id)
        if previous is not None:
            if previous == fingerprint:
                self.result.duplicates += 1
            else:
                self.result.invalid_records += 1
                _issue(
                    self.result,
                    name,
                    "eventID conflicts with a previously accepted event in the same account; later record rejected",
                )
            return
        self.seen[event.event_id] = fingerprint
        self.result.events.append(event)

    def record(self, raw: Any, name: str, *, lookup: bool = False) -> bool:
        if not self._record_budget(name):
            return False
        try:
            if lookup:
                item = _object(raw, "Events entry")
                serialized = item.get("CloudTrailEvent")
                if not isinstance(serialized, str):
                    raise _InputError("Events entry CloudTrailEvent must be a JSON string")
                raw = _json(serialized)
            self.accept(_normalize(raw), name)
        except (json.JSONDecodeError, _InputError) as exc:
            self.result.invalid_records += 1
            # Safe messages from _InputError only; JSONDecodeError contains raw context.
            message = (
                str(exc)
                if isinstance(exc, _InputError)
                else "embedded CloudTrailEvent contains invalid JSON"
            )
            _issue(self.result, name, message)
        return True

    def _document(self, document: Any, name: str) -> None:
        candidates, lookup = _candidates(document)
        for index, raw in enumerate(candidates, 1):
            if not self.record(raw, f"{name} record {index}", lookup=lookup):
                break

    def _jsonlines(self, text: str, name: str) -> None:
        for line_number, line in enumerate(io.StringIO(text), 1):
            if not line.strip():
                continue
            location = f"{name} line {line_number}"
            try:
                value = _json(line)
            except (json.JSONDecodeError, _InputError) as exc:
                if not self._record_budget(location):
                    break
                self.result.invalid_records += 1
                _issue(
                    self.result,
                    location,
                    str(exc) if isinstance(exc, _InputError) else "invalid JSON line",
                )
                continue
            # JSONL's contract is one raw event per nonblank line, not envelopes.
            if not self.record(value, location):
                break

    def _decoded_chunk(self, size: int) -> None:
        self.result.decoded_bytes += size
        if self.result.decoded_bytes > MAX_TOTAL_BYTES:
            self.exhausted = True
            raise _InputError(
                "total decoded input exceeds the 250 MiB limit; remaining input was not analyzed"
            )

    def _decompress(self, data: bytes) -> bytes:
        output = bytearray()
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                while True:
                    # At most one byte is decoded beyond either budget before
                    # rejecting, including a corrupt stream that fails late.
                    chunk_limit = min(
                        64 * 1024,
                        MAX_FILE_BYTES - len(output) + 1,
                        MAX_TOTAL_BYTES - self.result.decoded_bytes + 1,
                    )
                    chunk = stream.read(max(1, chunk_limit))
                    if not chunk:
                        break
                    self._decoded_chunk(len(chunk))
                    output.extend(chunk)
                    if len(output) > MAX_FILE_BYTES:
                        raise _InputError("decoded file exceeds the 50 MiB limit")
        except (OSError, EOFError, zlib.error):
            raise _InputError("gzip data is corrupt or incomplete") from None
        return bytes(output)

    def payload(self, data: bytes, name: str) -> None:
        self.attempted_files += 1
        if self.attempted_files > MAX_FILES:
            self.reject_file(name, "file limit reached; remaining input was not analyzed")
            self.exhausted = True
            return
        self.result.files_read += 1
        initial_records = self.result.records_seen
        initial_skipped = self.result.skipped_files
        try:
            if not isinstance(data, bytes):
                raise _InputError("input must be bytes")
            if len(data) > MAX_FILE_BYTES:
                raise _InputError("encoded file exceeds the 50 MiB limit")
            compressed = data.startswith(b"\x1f\x8b") or name.lower().endswith(".gz")
            if compressed:
                data = self._decompress(data)
            else:
                self._decoded_chunk(len(data))
            try:
                text = data.decode("utf-8-sig")
            except UnicodeError:
                raise _InputError("file is not valid UTF-8") from None
            extension = name.lower()[:-3] if name.lower().endswith(".gz") else name.lower()
            if extension.endswith((".jsonl", ".ndjson")):
                self._jsonlines(text, name)
            else:
                try:
                    document = _json(text)
                except json.JSONDecodeError as exc:
                    if exc.msg == "Extra data":
                        self._jsonlines(text, name)
                    else:
                        raise _InputError("file contains invalid JSON") from None
                else:
                    self._document(document, name)
        except _InputError as exc:
            self.reject_file(name, str(exc))
        if (
            self.result.records_seen == initial_records
            and self.result.skipped_files == initial_skipped
        ):
            self.reject_file(name, "file contains no event records")

    def finish(self) -> LoadResult:
        if not self.result.events and not (
            self.result.invalid_records or self.result.skipped_files
        ):
            self.reject_file("input", "no event records were available to analyze")
        self.result.events.sort(
            key=lambda event: (event.timestamp, event.account_id, event.event_id)
        )
        return self.result


def load_bytes(data: bytes, name: str = "upload.json") -> LoadResult:
    """Read one bounded upload. Gzip magic bytes are recognized without a suffix."""
    reader = _Reader()
    reader.payload(data, str(name))
    return reader.finish()


def _symlink_component(path: Path) -> bool:
    absolute = path.absolute()
    return any(part.is_symlink() for part in reversed([absolute, *absolute.parents]))


def _file_payload(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError("not a regular file")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            return stream.read(MAX_FILE_BYTES + 1)
    finally:
        if descriptor != -1:
            os.close(descriptor)


def _walk(path: Path, reader: _Reader, *, explicit: bool = False) -> None:
    if reader.exhausted:
        return
    try:
        if path.is_symlink():
            reader.reject_file(str(path), "symlink input was skipped")
            return
        mode = path.stat().st_mode
        if stat.S_ISDIR(mode):
            for child in sorted(path.iterdir(), key=lambda item: item.name):
                _walk(child, reader)
                if reader.exhausted:
                    break
        elif stat.S_ISREG(mode):
            if explicit or path.name.lower().endswith((".json", ".jsonl", ".ndjson", ".gz")):
                reader.payload(_file_payload(path), str(path))
        else:
            reader.reject_file(str(path), "non-regular input was skipped")
    except (OSError, RuntimeError):
        reader.reject_file(str(path), "input could not be read")


def load_events(path: str | Path) -> LoadResult:
    """Read a file or recursively sorted directory, without following symlinks.

    Directories select .json, .jsonl, .ndjson and .gz files. An explicitly supplied
    file can have any extension. Record limits include invalid and duplicate rows.
    """
    reader = _Reader()
    try:
        source = Path(path)
        if _symlink_component(source):
            reader.reject_file(str(source), "path contains a symlink; input was skipped")
        else:
            _walk(source, reader, explicit=True)
    except (OSError, TypeError, ValueError, RuntimeError):
        reader.reject_file("input", "input path could not be inspected")
    return reader.finish()


def merge_load_results(results: Iterable[LoadResult]) -> LoadResult:
    """Merge uploads with cross-file duplicate/conflict checks and an event cap."""
    reader = _Reader()
    omitted = 0
    for result in results:
        reader.result.files_read += result.files_read
        reader.result.decoded_bytes += result.decoded_bytes
        reader.result.records_seen += result.records_seen
        reader.result.duplicates += result.duplicates
        reader.result.invalid_records += result.invalid_records
        reader.result.skipped_files += result.skipped_files
        for issue in result.issues:
            if len(reader.result.issues) < MAX_ISSUES:
                reader.result.issues.append(issue)
        if reader.result.decoded_bytes > MAX_TOTAL_BYTES:
            reader.reject_file(
                "merged uploads",
                "total decoded input exceeds the 250 MiB limit; remaining uploads were not analyzed",
            )
            break
        for event in result.events:
            if len(reader.result.events) >= MAX_EVENTS and event.event_id not in reader.seen:
                omitted += 1
                continue
            reader.accept(event, "merged uploads")
    if omitted:
        reader.result.invalid_records += omitted
        _issue(
            reader.result,
            "merged uploads",
            "event limit reached; additional accepted events were omitted",
        )
    return reader.finish()
