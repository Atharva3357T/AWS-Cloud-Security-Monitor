"""Flask application for the AWS Cloud Security Monitoring Dashboard."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any

from flask import Flask, Response, jsonify, render_template, request

from config import Config, SUPPORTED_AWS_REGIONS
from services.analytics import (
    compute_summary,
    export_events_csv,
    filter_events,
    serialize_event_row,
    sort_events,
)
from services.classifier import get_rule_catalog
from services.log_provider import (
    Boto3CloudTrailProvider,
    CloudTrailProvider,
    LocalJsonCloudTrailProvider,
)

AWS_REGION_PATTERN = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")


def _extract_filter_params() -> dict[str, str]:
    """Extract supported query filter parameters from the incoming request."""
    return {
        "search": request.args.get("search", ""),
        "severity": request.args.get("severity", "All"),
        "category": request.args.get("category", "All"),
        "service": request.args.get("service", "All"),
        "user_type": request.args.get("user_type", "All"),
        "read_only": request.args.get("read_only", "all"),
        "start_date": request.args.get("start_date", ""),
        "end_date": request.args.get("end_date", ""),
    }


def _parse_int_param(name: str, default: int, minimum: int, maximum: int) -> int:
    """Safely parse and clamp an integer query parameter."""
    raw = request.args.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def _resolve_mode(default_mode: str) -> str:
    """Resolve requested data source mode ('offline' or 'live')."""
    raw = (request.args.get("mode") or default_mode or "offline").strip().lower()
    if raw in {"live", "aws", "boto3", "boto3_readonly"}:
        return "live"
    return "offline"


def _resolve_region(default_region: str) -> str:
    """Resolve and validate AWS region parameter safely."""
    raw = (request.args.get("region") or default_region or "ap-south-1").strip().lower()
    if raw in SUPPORTED_AWS_REGIONS or AWS_REGION_PATTERN.match(raw):
        return raw
    return default_region


def create_app(
    log_path: Path | None = None,
    offline_provider: CloudTrailProvider | None = None,
    live_provider: CloudTrailProvider | None = None,
    default_mode: str | None = None,
) -> Flask:
    """Create and configure the Flask dashboard application."""
    app = Flask(__name__)
    app.config.from_object(Config)

    target_path = Path(log_path) if log_path is not None else Config.CLOUDTRAIL_LOG_PATH
    resolved_default_mode = (
        "live"
        if (default_mode or Config.DATA_SOURCE_MODE).lower() in {"live", "boto3", "boto3_readonly"}
        else "offline"
    )

    providers: dict[str, CloudTrailProvider] = {
        "offline": offline_provider or LocalJsonCloudTrailProvider(file_path=target_path),
        "live": live_provider
        or Boto3CloudTrailProvider(
            profile_name=Config.AWS_PROFILE,
            default_region=Config.AWS_REGION,
            lookback_hours=Config.LIVE_LOOKBACK_HOURS,
            max_pages=Config.LIVE_SYNC_MAX_PAGES,
            overlap_seconds=Config.LIVE_OVERLAP_SECONDS,
            min_request_interval_sec=Config.LIVE_MIN_REQUEST_INTERVAL_SEC,
            stale_after_seconds=Config.LIVE_STALE_AFTER_SECONDS,
        ),
    }
    app.extensions["cloudtrail_providers"] = providers

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        """Apply strict local-only security headers so nothing leaks externally."""
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none';"
        )
        return response

    def _get_dataset(force_refresh: bool = False) -> dict[str, Any]:
        mode = _resolve_mode(resolved_default_mode)
        region = _resolve_region(Config.AWS_REGION)
        provider = app.extensions["cloudtrail_providers"][mode]
        return provider.get_dataset(force_refresh=force_refresh, region=region)

    def _build_meta(dataset: dict[str, Any]) -> dict[str, Any]:
        return {
            "mode": dataset.get("mode", "offline"),
            "default_mode": resolved_default_mode,
            "region": dataset.get("region", Config.AWS_REGION),
            "supported_regions": list(SUPPORTED_AWS_REGIONS),
            "aws_profile": Config.AWS_PROFILE,
            "auto_refresh_seconds": Config.LIVE_AUTO_REFRESH_SECONDS,
            "format": dataset["format"],
            "source_file": Path(dataset["source_path"]).name if dataset.get("mode") == "offline" else dataset["source_path"],
            "file_size_bytes": dataset["file_size_bytes"],
            "loaded_at": dataset["loaded_at"],
            "last_successful_sync": dataset.get("last_successful_sync"),
            "last_sync_attempt": dataset.get("last_sync_attempt"),
            "connection_status": dataset.get("connection_status", "offline"),
            "status_message": dataset.get("status_message", ""),
            "is_stale": bool(dataset.get("is_stale", False)),
            "session_expired": bool(dataset.get("session_expired", False)),
            "sync_stats": dataset.get("sync_stats", {}),
            "warnings": dataset["warnings"],
        }

    @app.get("/")
    def index() -> str:
        return render_template(
            "index.html",
            default_mode=resolved_default_mode,
            default_region=Config.AWS_REGION,
            aws_profile=Config.AWS_PROFILE,
            supported_regions=SUPPORTED_AWS_REGIONS,
            auto_refresh_seconds=Config.LIVE_AUTO_REFRESH_SECONDS,
        )

    @app.get("/api/health")
    def health() -> Response:
        dataset = _get_dataset()
        meta = _build_meta(dataset)
        return jsonify(
            {
                "status": "ok",
                "total_events": len(dataset["events"]),
                **meta,
            }
        )

    @app.get("/api/rules")
    def rules() -> Response:
        return jsonify({"rules": get_rule_catalog()})

    @app.get("/api/dashboard")
    def dashboard_data() -> Response:
        dataset = _get_dataset()
        all_events = dataset["events"]
        filters = _extract_filter_params()
        filtered = filter_events(all_events, filters)

        sort_by = request.args.get("sort_by", "time")
        sort_dir = request.args.get("sort_dir", "desc")
        sorted_events = sort_events(filtered, sort_by=sort_by, sort_dir=sort_dir)

        page_size = _parse_int_param(
            "page_size", Config.DEFAULT_PAGE_SIZE, 1, Config.MAX_PAGE_SIZE
        )
        total_filtered = len(sorted_events)
        total_pages = max(1, (total_filtered + page_size - 1) // page_size)
        page = _parse_int_param("page", 1, 1, total_pages)

        start = (page - 1) * page_size
        end = start + page_size
        page_rows = [serialize_event_row(e) for e in sorted_events[start:end]]

        summary = compute_summary(all_events, filtered)

        return jsonify(
            {
                "meta": _build_meta(dataset),
                "summary": summary,
                "pagination": {
                    "page": page,
                    "page_size": page_size,
                    "total_items": total_filtered,
                    "total_pages": total_pages,
                },
                "events": page_rows,
            }
        )

    @app.get("/api/events/<event_id>")
    def event_detail(event_id: str) -> tuple[Response, int] | Response:
        dataset = _get_dataset()
        for event in dataset["events"]:
            if event["eventID"] == event_id:
                return jsonify({"event": event})
        return jsonify({"error": "Event not found"}), 404

    @app.post("/api/refresh")
    def refresh_logs() -> Response:
        dataset = _get_dataset(force_refresh=True)
        meta = _build_meta(dataset)
        return jsonify(
            {
                "status": "refreshed",
                "total_events": len(dataset["events"]),
                **meta,
            }
        )

    @app.get("/api/export.csv")
    def export_csv() -> Response:
        dataset = _get_dataset()
        filters = _extract_filter_params()
        filtered = filter_events(dataset["events"], filters)
        sort_by = request.args.get("sort_by", "time")
        sort_dir = request.args.get("sort_dir", "desc")
        sorted_events = sort_events(filtered, sort_by=sort_by, sort_dir=sort_dir)

        csv_body = export_events_csv(sorted_events)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")
        mode_tag = dataset.get("mode", "offline")
        region_tag = dataset.get("region", "local")
        return Response(
            csv_body,
            mimetype="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": (
                    f'attachment; filename="cloudtrail_{mode_tag}_{region_tag}_{stamp}.csv"'
                )
            },
        )

    return app


app = create_app()


if __name__ == "__main__":
    # Strictly bind to localhost only so raw logs are never exposed on LAN/WAN.
    app.run(host="127.0.0.1", port=Config.PORT, debug=Config.DEBUG)
