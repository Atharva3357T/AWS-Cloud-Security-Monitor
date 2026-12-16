"""Application configuration for the AWS Cloud Security Monitoring Dashboard."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

SUPPORTED_AWS_REGIONS: tuple[str, ...] = (
    "ap-south-1",
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-west-1",
    "eu-west-2",
    "eu-central-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-northeast-1",
)


class Config:
    """Central configuration with safe localhost-only defaults."""

    HOST: str = os.environ.get("DASHBOARD_HOST", "127.0.0.1")
    PORT: int = int(os.environ.get("DASHBOARD_PORT", "5000"))
    DEBUG: bool = os.environ.get("FLASK_DEBUG", "false").lower() == "true"

    # Active local log file path for Offline JSON mode (never committed to Git).
    CLOUDTRAIL_LOG_PATH: Path = Path(
        os.environ.get("CLOUDTRAIL_LOG_PATH", str(BASE_DIR / "cloudtrail_logs.json"))
    )

    # Default mode: "offline" (local JSON) or "live" (read-only CloudTrail LookupEvents).
    DATA_SOURCE_MODE: str = os.environ.get("DATA_SOURCE_MODE", "offline").strip().lower()

    # Live AWS CloudTrail profile & region defaults (uses aws login / temporary credentials).
    AWS_PROFILE: str = os.environ.get("AWS_PROFILE", "security-monitor-app")
    AWS_REGION: str = os.environ.get("AWS_REGION", "ap-south-1")

    # LookupEvents pagination, incremental sync, rate limit (< 2 req/s), and staleness settings.
    LIVE_LOOKBACK_HOURS: int = int(os.environ.get("LIVE_LOOKBACK_HOURS", "168"))
    LIVE_SYNC_MAX_PAGES: int = int(os.environ.get("LIVE_SYNC_MAX_PAGES", "20"))
    LIVE_OVERLAP_SECONDS: int = int(os.environ.get("LIVE_OVERLAP_SECONDS", "60"))
    LIVE_MIN_REQUEST_INTERVAL_SEC: float = max(
        0.55, float(os.environ.get("LIVE_MIN_REQUEST_INTERVAL_SEC", "0.60"))
    )
    LIVE_AUTO_REFRESH_SECONDS: int = int(os.environ.get("LIVE_AUTO_REFRESH_SECONDS", "60"))
    LIVE_STALE_AFTER_SECONDS: int = int(os.environ.get("LIVE_STALE_AFTER_SECONDS", "150"))

    # Pagination defaults for event table queries.
    DEFAULT_PAGE_SIZE: int = 25
    MAX_PAGE_SIZE: int = 200
