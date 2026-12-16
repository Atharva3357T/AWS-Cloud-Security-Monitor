"""Analytics, filtering, aggregation, and CSV export helpers for CloudTrail events."""

from __future__ import annotations

from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import io
from typing import Any

from services.classifier import SEVERITY_ORDER, SEVERITY_RANK

CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def filter_events(events: list[dict[str, Any]], filters: dict[str, str]) -> list[dict[str, Any]]:
    """Filter normalized CloudTrail events using query parameters."""
    search = (filters.get("search") or "").strip().lower()
    severity = (filters.get("severity") or "").strip()
    category = (filters.get("category") or "").strip()
    service = (filters.get("service") or "").strip().lower()
    user_type = (filters.get("user_type") or "").strip()
    read_only_filter = (filters.get("read_only") or "").strip().lower()
    start_date = (filters.get("start_date") or "").strip()
    end_date = (filters.get("end_date") or "").strip()

    filtered: list[dict[str, Any]] = []

    for event in events:
        if severity and severity != "All" and event["severity"] != severity:
            continue
        if category and category != "All" and event["risk_category"] != category:
            continue
        if service and service != "all" and event["service"].lower() != service:
            continue
        if user_type and user_type != "All" and event["userType"] != user_type:
            continue

        if read_only_filter == "read_only" and event["readOnly"] is not True:
            continue
        if read_only_filter == "write" and event["readOnly"] is not False:
            continue

        event_date = event.get("eventDate", "Unknown")
        if start_date and (event_date == "Unknown" or event_date < start_date):
            continue
        if end_date and (event_date == "Unknown" or event_date > end_date):
            continue

        if search:
            haystack = " ".join(
                [
                    event.get("eventName", ""),
                    event.get("eventID", ""),
                    event.get("eventSource", ""),
                    event.get("actor", ""),
                    event.get("userType", ""),
                    event.get("sourceIPAddress", ""),
                    event.get("awsRegion", ""),
                    event.get("errorCode", ""),
                    event.get("risk_category", ""),
                    event.get("risk_reason", ""),
                ]
            ).lower()
            if search not in haystack:
                continue

        filtered.append(event)

    return filtered


def _build_timeline(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Build daily or hourly activity timeline from real event timestamps."""
    dated = [e for e in events if e.get("eventTimestamp", 0.0) > 0]
    if not dated:
        return {"granularity": "day", "labels": [], "total": [], "high_risk": [], "medium_risk": []}

    min_ts = min(e["eventTimestamp"] for e in dated)
    max_ts = max(e["eventTimestamp"] for e in dated)
    span_hours = (max_ts - min_ts) / 3600.0

    use_hourly = span_hours <= 48.0
    buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "high": 0, "medium": 0})

    for event in dated:
        dt = datetime.fromtimestamp(event["eventTimestamp"], tz=timezone.utc)
        key = dt.strftime("%Y-%m-%d %H:00") if use_hourly else dt.strftime("%Y-%m-%d")
        buckets[key]["total"] += 1
        if event["severity"] in {"Critical", "High"}:
            buckets[key]["high"] += 1
        elif event["severity"] == "Medium":
            buckets[key]["medium"] += 1

    sorted_keys = sorted(buckets.keys())
    return {
        "granularity": "hour" if use_hourly else "day",
        "labels": sorted_keys,
        "total": [buckets[k]["total"] for k in sorted_keys],
        "high_risk": [buckets[k]["high"] for k in sorted_keys],
        "medium_risk": [buckets[k]["medium"] for k in sorted_keys],
    }


def compute_summary(
    all_events: list[dict[str, Any]],
    filtered_events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute real KPIs, risk distributions, timeline, and filter metadata."""
    severity_counts = Counter(e["severity"] for e in filtered_events)
    category_counts = Counter(e["risk_category"] for e in filtered_events)
    service_counts = Counter(e["service"] for e in filtered_events)
    user_type_counts = Counter(e["userType"] for e in filtered_events)

    failed_logins = sum(1 for e in filtered_events if e.get("is_failed_login"))
    critical_count = severity_counts.get("Critical", 0)
    high_count = severity_counts.get("High", 0)
    high_risk_total = critical_count + high_count
    root_events = sum(1 for e in filtered_events if e.get("userType") == "Root")
    access_denied = sum(1 for e in filtered_events if e.get("risk_category") == "Access Denied")

    top_services = [
        {"service": name, "count": count}
        for name, count in service_counts.most_common(10)
    ]

    dated_all = [e["eventDate"] for e in all_events if e.get("eventDate") and e["eventDate"] != "Unknown"]
    min_date = min(dated_all) if dated_all else ""
    max_date = max(dated_all) if dated_all else ""

    return {
        "kpis": {
            "total_events": len(filtered_events),
            "unfiltered_total": len(all_events),
            "high_risk_events": high_risk_total,
            "critical_events": critical_count,
            "high_events": high_count,
            "medium_events": severity_counts.get("Medium", 0),
            "failed_logins": failed_logins,
            "active_services": len(service_counts),
            "root_events": root_events,
            "access_denied_events": access_denied,
        },
        "risk_distribution": {
            sev: severity_counts.get(sev, 0) for sev in SEVERITY_ORDER
        },
        "category_distribution": [
            {"category": cat, "count": cnt}
            for cat, cnt in category_counts.most_common()
        ],
        "top_services": top_services,
        "timeline": _build_timeline(filtered_events),
        "filter_options": {
            "severities": list(SEVERITY_ORDER),
            "categories": sorted({e["risk_category"] for e in all_events}),
            "services": [s for s, _ in Counter(e["service"] for e in all_events).most_common()],
            "user_types": sorted({e["userType"] for e in all_events}),
            "date_bounds": {"min": min_date, "max": max_date},
        },
        "user_type_breakdown": [
            {"user_type": ut, "count": cnt}
            for ut, cnt in user_type_counts.most_common()
        ],
    }


def sort_events(
    events: list[dict[str, Any]],
    sort_by: str = "time",
    sort_dir: str = "desc",
) -> list[dict[str, Any]]:
    """Sort filtered events safely by allowed columns."""
    reverse = sort_dir.lower() != "asc"

    if sort_by == "severity":
        return sorted(
            events,
            key=lambda e: (
                SEVERITY_RANK.get(e["severity"], 99),
                -e["eventTimestamp"],
            ),
            reverse=(sort_dir.lower() == "asc"),
        )
    if sort_by == "eventName":
        return sorted(events, key=lambda e: e["eventName"].lower(), reverse=reverse)
    if sort_by == "service":
        return sorted(events, key=lambda e: e["service"].lower(), reverse=reverse)
    if sort_by == "actor":
        return sorted(events, key=lambda e: e["actor"].lower(), reverse=reverse)

    return sorted(
        events,
        key=lambda e: (e["eventTimestamp"], e["eventID"]),
        reverse=reverse,
    )


def _sanitize_csv_cell(value: Any) -> str:
    """Prevent spreadsheet formula injection when exporting CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def serialize_event_row(event: dict[str, Any]) -> dict[str, Any]:
    """Return lightweight event payload for table rows (excluding large raw blob)."""
    return {
        "eventID": event["eventID"],
        "eventTime": event["eventTime"],
        "eventName": event["eventName"],
        "eventSource": event["eventSource"],
        "service": event["service"],
        "awsRegion": event["awsRegion"],
        "sourceIPAddress": event["sourceIPAddress"],
        "userType": event["userType"],
        "actor": event["actor"],
        "readOnly": event["readOnly"],
        "errorCode": event["errorCode"],
        "errorMessage": event["errorMessage"],
        "severity": event["severity"],
        "risk_category": event["risk_category"],
        "risk_reason": event["risk_reason"],
        "triggered_rules": event["triggered_rules"],
    }


def export_events_csv(events: list[dict[str, Any]]) -> str:
    """Generate an RFC-4180 CSV export of filtered CloudTrail events."""
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(
        [
            "Event Time (UTC)",
            "Severity",
            "Risk Category",
            "Triggered Rules",
            "Potential Risk Reason",
            "Event Name",
            "AWS Service",
            "Event Source",
            "User Type",
            "Actor",
            "Read Only",
            "AWS Region",
            "Source IP",
            "Error Code",
            "Event ID",
        ]
    )

    for event in events:
        rules_str = "; ".join(r["rule_id"] for r in event.get("triggered_rules", []))
        writer.writerow(
            [
                _sanitize_csv_cell(event.get("eventTime")),
                _sanitize_csv_cell(event.get("severity")),
                _sanitize_csv_cell(event.get("risk_category")),
                _sanitize_csv_cell(rules_str),
                _sanitize_csv_cell(event.get("risk_reason")),
                _sanitize_csv_cell(event.get("eventName")),
                _sanitize_csv_cell(event.get("service")),
                _sanitize_csv_cell(event.get("eventSource")),
                _sanitize_csv_cell(event.get("userType")),
                _sanitize_csv_cell(event.get("actor")),
                _sanitize_csv_cell(event.get("readOnly")),
                _sanitize_csv_cell(event.get("awsRegion")),
                _sanitize_csv_cell(event.get("sourceIPAddress")),
                _sanitize_csv_cell(event.get("errorCode")),
                _sanitize_csv_cell(event.get("eventID")),
            ]
        )

    return output.getvalue()
