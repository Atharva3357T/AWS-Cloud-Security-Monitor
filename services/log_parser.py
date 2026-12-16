"""CloudTrail log parser supporting Records and LookupEvents JSON formats."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from services.classifier import classify_event


def _parse_timestamp(value: Any) -> tuple[str, datetime | None]:
    """Parse datetime objects, ISO-8601 strings, or Unix timestamps into UTC."""
    if value is None or value == "":
        return "Unknown", None

    if isinstance(value, datetime):
        dt = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), dt

    if isinstance(value, (int, float)):
        try:
            dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), dt
        except (OSError, OverflowError, ValueError):
            return str(value), None

    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return "Unknown", None
        candidate = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        try:
            dt = datetime.fromisoformat(candidate)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), dt
        except ValueError:
            return raw, None

    return str(value), None


def _short_service_name(event_source: str) -> str:
    """Convert 'ec2.amazonaws.com' into a concise service label like 'ec2'."""
    if not event_source or event_source == "unknown.amazonaws.com":
        return "unknown"
    parts = event_source.split(".")
    return parts[0] if parts else event_source


def _extract_actor(user_identity: dict[str, Any], fallback_username: str | None = None) -> tuple[str, str, str]:
    """Extract (actor_name, user_type, invoked_by) from CloudTrail userIdentity."""
    if not isinstance(user_identity, dict):
        user_identity = {}

    user_type = str(user_identity.get("type") or "").strip()
    invoked_by = str(user_identity.get("invokedBy") or "").strip()

    if not user_type:
        user_type = "AWSService" if invoked_by else "Unknown"

    actor = (
        user_identity.get("userName")
        or fallback_username
        or (user_identity.get("sessionContext", {}) or {}).get("sessionIssuer", {}).get("userName")
        or user_identity.get("arn")
        or user_identity.get("principalId")
        or invoked_by
        or ("Root" if user_type == "Root" else "Unknown")
    )
    return str(actor), user_type, invoked_by


def _normalize_read_only(value: Any) -> bool | None:
    """Normalize boolean or string readOnly flags."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return None


def _merge_lookup_event(entry: dict[str, Any], warnings: list[str], index: int) -> dict[str, Any]:
    """Merge a boto3/AWS CLI LookupEvents wrapper with its embedded CloudTrailEvent JSON."""
    embedded_raw = entry.get("CloudTrailEvent")
    merged: dict[str, Any] = {}

    if isinstance(embedded_raw, dict):
        merged = dict(embedded_raw)
    elif isinstance(embedded_raw, str) and embedded_raw.strip():
        try:
            parsed = json.loads(embedded_raw)
            if isinstance(parsed, dict):
                merged = parsed
            else:
                warnings.append(f"LookupEvents item #{index}: CloudTrailEvent was not a JSON object.")
        except json.JSONDecodeError:
            warnings.append(f"LookupEvents item #{index}: malformed CloudTrailEvent JSON; used summary fields.")

    # Fill any missing fields from LookupEvents top-level summary fields.
    if not merged.get("eventID") and entry.get("EventId"):
        merged["eventID"] = entry["EventId"]
    if not merged.get("eventName") and entry.get("EventName"):
        merged["eventName"] = entry["EventName"]
    if not merged.get("eventTime") and entry.get("EventTime"):
        merged["eventTime"] = entry["EventTime"]
    if not merged.get("eventSource") and entry.get("EventSource"):
        merged["eventSource"] = entry["EventSource"]
    if merged.get("readOnly") is None and entry.get("ReadOnly") is not None:
        merged["readOnly"] = entry["ReadOnly"]
    if not merged.get("resources") and entry.get("Resources"):
        merged["resources"] = entry["Resources"]
    if entry.get("Username"):
        merged["_lookupUsername"] = entry["Username"]
    if entry.get("AccessKeyId") and "userIdentity" in merged and isinstance(merged["userIdentity"], dict):
        merged["userIdentity"].setdefault("accessKeyId", entry["AccessKeyId"])
    elif entry.get("AccessKeyId") and "userIdentity" not in merged:
        merged["userIdentity"] = {"accessKeyId": entry["AccessKeyId"], "userName": entry.get("Username")}

    return merged


def normalize_record(raw_record: dict[str, Any], index: int) -> dict[str, Any]:
    """Normalize a single CloudTrail record and run rule-based classification."""
    user_identity = raw_record.get("userIdentity")
    if not isinstance(user_identity, dict):
        user_identity = {}

    actor, user_type, invoked_by = _extract_actor(
        user_identity, raw_record.get("_lookupUsername")
    )

    event_time_iso, dt = _parse_timestamp(raw_record.get("eventTime"))
    event_source = str(raw_record.get("eventSource") or "unknown.amazonaws.com")
    event_name = str(raw_record.get("eventName") or "UnknownEvent")
    aws_region = str(raw_record.get("awsRegion") or "unknown")
    source_ip = str(raw_record.get("sourceIPAddress") or "Unknown")
    read_only = _normalize_read_only(raw_record.get("readOnly"))
    error_code = str(raw_record.get("errorCode") or "")
    error_message = str(raw_record.get("errorMessage") or "")
    event_id = str(raw_record.get("eventID") or f"synthetic-{index}")

    normalized: dict[str, Any] = {
        "eventID": event_id,
        "eventTime": event_time_iso,
        "eventDate": event_time_iso[:10] if dt else "Unknown",
        "eventTimestamp": dt.timestamp() if dt else 0.0,
        "eventName": event_name,
        "eventSource": event_source,
        "service": _short_service_name(event_source),
        "awsRegion": aws_region,
        "sourceIPAddress": source_ip,
        "userAgent": str(raw_record.get("userAgent") or ""),
        "userType": user_type,
        "actor": actor,
        "invokedBy": invoked_by,
        "accountId": str(user_identity.get("accountId") or raw_record.get("recipientAccountId") or ""),
        "readOnly": read_only,
        "eventType": str(raw_record.get("eventType") or ""),
        "errorCode": error_code,
        "errorMessage": error_message,
        "requestParameters": raw_record.get("requestParameters"),
        "responseElements": raw_record.get("responseElements"),
        "additionalEventData": raw_record.get("additionalEventData"),
        "resources": raw_record.get("resources") if isinstance(raw_record.get("resources"), list) else [],
        "rawEvent": {k: v for k, v in raw_record.items() if k != "_lookupUsername"},
    }

    classification = classify_event(normalized)
    normalized.update(classification)
    return normalized


def parse_cloudtrail_payload(payload: Any) -> tuple[list[dict[str, Any]], str, list[str]]:
    """Parse parsed JSON data in Records, LookupEvents, or array format.

    Returns ``(normalized_events, detected_format, warnings)``.
    """
    warnings: list[str] = []
    raw_items: list[Any] = []
    detected_format = "unknown"

    if isinstance(payload, dict):
        if isinstance(payload.get("Records"), list):
            detected_format = "CloudTrail Records"
            raw_items = payload["Records"]
        elif isinstance(payload.get("Events"), list):
            detected_format = "CloudTrail LookupEvents"
            raw_items = payload["Events"]
        elif "eventName" in payload or "EventName" in payload:
            detected_format = "Single CloudTrail Event"
            raw_items = [payload]
        else:
            warnings.append(
                "JSON object does not contain 'Records' or 'Events' arrays; no events loaded."
            )
            return [], detected_format, warnings
    elif isinstance(payload, list):
        detected_format = "CloudTrail Event List"
        raw_items = payload
    else:
        warnings.append("Unexpected top-level JSON type; expected object or array.")
        return [], detected_format, warnings

    events: list[dict[str, Any]] = []
    skipped = 0

    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            skipped += 1
            continue

        if detected_format == "CloudTrail LookupEvents" or (
            "CloudTrailEvent" in item or "EventName" in item or "EventId" in item
        ):
            record_dict = _merge_lookup_event(item, warnings, idx)
        else:
            record_dict = item

        if not record_dict:
            skipped += 1
            continue

        events.append(normalize_record(record_dict, idx))

    if skipped:
        warnings.append(f"Skipped {skipped} malformed or empty log entries.")

    # Sort newest first while keeping deterministic ordering.
    events.sort(key=lambda e: (e["eventTimestamp"], e["eventID"]), reverse=True)
    return events, detected_format, warnings


def load_cloudtrail_file(file_path: Path) -> dict[str, Any]:
    """Load and parse a local CloudTrail JSON file gracefully."""
    loaded_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if not file_path.exists():
        return {
            "events": [],
            "format": "missing",
            "source_path": str(file_path),
            "loaded_at": loaded_at,
            "warnings": [f"Log file not found at '{file_path}'. Place cloudtrail_logs.json in the project root."],
            "file_size_bytes": 0,
        }

    try:
        file_size = file_path.stat().st_size
        raw_text = file_path.read_text(encoding="utf-8-sig").strip()
    except OSError as exc:
        return {
            "events": [],
            "format": "unreadable",
            "source_path": str(file_path),
            "loaded_at": loaded_at,
            "warnings": [f"Unable to read log file: {exc}"],
            "file_size_bytes": 0,
        }

    if not raw_text:
        return {
            "events": [],
            "format": "empty",
            "source_path": str(file_path),
            "loaded_at": loaded_at,
            "warnings": ["Log file is empty."],
            "file_size_bytes": file_size,
        }

    try:
        payload = json.loads(raw_text)
        events, detected_format, warnings = parse_cloudtrail_payload(payload)
    except json.JSONDecodeError as first_err:
        # Attempt NDJSON fallback (one JSON event per line).
        ndjson_records: list[dict[str, Any]] = []
        ndjson_errors = 0
        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    ndjson_records.append(obj)
                else:
                    ndjson_errors += 1
            except json.JSONDecodeError:
                ndjson_errors += 1

        if ndjson_records:
            events, _, warnings = parse_cloudtrail_payload(ndjson_records)
            detected_format = "CloudTrail NDJSON"
            if ndjson_errors:
                warnings.append(f"Ignored {ndjson_errors} malformed NDJSON lines.")
        else:
            return {
                "events": [],
                "format": "invalid_json",
                "source_path": str(file_path),
                "loaded_at": loaded_at,
                "warnings": [f"Invalid JSON in log file: {first_err.msg} (line {first_err.lineno})."],
                "file_size_bytes": file_size,
            }

    return {
        "events": events,
        "format": detected_format,
        "source_path": str(file_path),
        "loaded_at": loaded_at,
        "warnings": warnings,
        "file_size_bytes": file_size,
    }
