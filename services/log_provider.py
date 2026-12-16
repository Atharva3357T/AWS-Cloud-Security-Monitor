"""CloudTrail data providers for Offline JSON and Live AWS LookupEvents."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
import threading
import time
from typing import Any, Callable

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    CredentialRetrievalError,
    LoginError,
    LoginInsufficientPermissions,
    LoginInvalidCachedTokenError,
    LoginRefreshRequired,
    LoginTokenLoadError,
    NoAuthTokenError,
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
    SSOError,
    SSOTokenLoadError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)

from services.log_parser import load_cloudtrail_file, parse_cloudtrail_payload

EXPIRED_SESSION_EXCEPTIONS = tuple(
    exc
    for exc in (
        LoginError,
        LoginRefreshRequired,
        LoginInvalidCachedTokenError,
        LoginTokenLoadError,
        LoginInsufficientPermissions,
        UnauthorizedSSOTokenError,
        SSOError,
        SSOTokenLoadError,
        TokenRetrievalError,
        NoAuthTokenError,
        CredentialRetrievalError,
    )
    if isinstance(exc, type) and issubclass(exc, BaseException)
)

MISSING_CREDENTIAL_EXCEPTIONS = (
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
)

AUTH_ERROR_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "AuthFailure",
    "ExpiredToken",
    "ExpiredTokenException",
    "InvalidClientTokenId",
    "InvalidToken",
    "SignatureDoesNotMatch",
    "UnrecognizedClientException",
}

EXPIRED_ERROR_CODES = {
    "ExpiredToken",
    "ExpiredTokenException",
    "InvalidToken",
}

THROTTLING_ERROR_CODES = {
    "LimitExceededException",
    "RequestLimitExceeded",
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
}


class RegionRateLimiter:
    """Thread-safe per-region limiter keeping CloudTrail API calls below 2 req/sec."""

    def __init__(
        self,
        min_interval_sec: float = 0.60,
        clock_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        # Enforce strictly < 2 requests/second (minimum > 0.50s between calls).
        self.min_interval_sec = max(0.55, float(min_interval_sec))
        self._clock_fn = clock_fn
        self._sleep_fn = sleep_fn
        self._lock = threading.Lock()
        self._last_call_by_region: dict[str, float] = {}

    def wait(self, region: str) -> float:
        """Wait if needed before making a request to ``region``; returns slept seconds."""
        with self._lock:
            now = self._clock_fn()
            last = self._last_call_by_region.get(region)
            slept = 0.0
            if last is not None:
                elapsed = now - last
                if elapsed < self.min_interval_sec:
                    slept = self.min_interval_sec - elapsed
                    self._sleep_fn(slept)
                    now = self._clock_fn()
            self._last_call_by_region[region] = now
            return slept


@dataclass
class RegionSyncState:
    """In-memory incremental sync state for a single AWS region."""

    events_by_id: dict[str, dict[str, Any]] = field(default_factory=dict)
    latest_event_dt: datetime | None = None
    last_sync_attempt_at: str | None = None
    last_successful_sync_at: str | None = None
    last_successful_sync_monotonic: float | None = None
    connection_status: str = "disconnected"
    status_message: str = "Not synced yet. Click Manual Refresh or wait for auto-sync."
    session_expired: bool = False
    warnings: list[str] = field(default_factory=list)
    last_fetched_count: int = 0
    last_new_count: int = 0
    last_pages_fetched: int = 0


class CloudTrailProvider(ABC):
    """Abstract interface for CloudTrail log retrieval."""

    @abstractmethod
    def get_dataset(self, force_refresh: bool = False, region: str | None = None) -> dict[str, Any]:
        """Return normalized CloudTrail events, sync status, and load metadata."""


class LocalJsonCloudTrailProvider(CloudTrailProvider):
    """Reads local CloudTrail JSON files with mtime-aware caching and manual refresh."""

    def __init__(self, file_path: Path) -> None:
        self.file_path = file_path
        self._lock = threading.Lock()
        self._cached_dataset: dict[str, Any] | None = None
        self._cached_mtime_ns: int | None = None

    def _current_mtime_ns(self) -> int | None:
        try:
            return self.file_path.stat().st_mtime_ns
        except OSError:
            return None

    def get_dataset(self, force_refresh: bool = False, region: str | None = None) -> dict[str, Any]:
        with self._lock:
            current_mtime = self._current_mtime_ns()
            cache_valid = (
                not force_refresh
                and self._cached_dataset is not None
                and current_mtime == self._cached_mtime_ns
            )
            if not cache_valid:
                dataset = load_cloudtrail_file(self.file_path)
                dataset.update(
                    {
                        "mode": "offline",
                        "region": "local",
                        "connection_status": "offline",
                        "status_message": f"Offline JSON mode ({Path(dataset['source_path']).name})",
                        "last_successful_sync": dataset["loaded_at"],
                        "last_sync_attempt": dataset["loaded_at"],
                        "is_stale": False,
                        "session_expired": False,
                        "sync_stats": {
                            "last_fetched": len(dataset["events"]),
                            "new_events": len(dataset["events"]),
                            "total_cached": len(dataset["events"]),
                            "pages_fetched": 1,
                        },
                    }
                )
                self._cached_dataset = dataset
                self._cached_mtime_ns = current_mtime
            return self._cached_dataset


class Boto3CloudTrailProvider(CloudTrailProvider):
    """Read-only live AWS CloudTrail provider using free LookupEvents Event History API."""

    def __init__(
        self,
        profile_name: str = "security-monitor-app",
        default_region: str = "ap-south-1",
        lookback_hours: int = 168,
        max_pages: int = 20,
        overlap_seconds: int = 60,
        min_request_interval_sec: float = 0.60,
        stale_after_seconds: int = 150,
        session_factory: Callable[..., Any] = boto3.Session,
        clock_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.profile_name = profile_name
        self.default_region = default_region
        self.lookback_hours = max(1, int(lookback_hours))
        self.max_pages = max(1, int(max_pages))
        self.overlap_seconds = max(0, int(overlap_seconds))
        self.stale_after_seconds = max(30, int(stale_after_seconds))
        self._session_factory = session_factory
        self._clock_fn = clock_fn
        self._sleep_fn = sleep_fn
        self._rate_limiter = RegionRateLimiter(
            min_interval_sec=min_request_interval_sec,
            clock_fn=clock_fn,
            sleep_fn=sleep_fn,
        )
        self._lock = threading.Lock()
        self._regions: dict[str, RegionSyncState] = {}

    def _get_state(self, region: str) -> RegionSyncState:
        if region not in self._regions:
            self._regions[region] = RegionSyncState()
        return self._regions[region]

    def _is_state_stale(self, state: RegionSyncState) -> bool:
        if state.last_successful_sync_monotonic is None:
            return False
        if state.connection_status in {"expired", "error", "stale"}:
            return True
        return (self._clock_fn() - state.last_successful_sync_monotonic) > self.stale_after_seconds

    def _build_response(self, region: str, state: RegionSyncState) -> dict[str, Any]:
        sorted_events = sorted(
            state.events_by_id.values(),
            key=lambda e: (e["eventTimestamp"], e["eventID"]),
            reverse=True,
        )
        is_stale = self._is_state_stale(state)
        connection_status = state.connection_status
        status_message = state.status_message
        if is_stale and connection_status == "connected":
            connection_status = "stale"
            status_message = (
                f"Cached telemetry for {region} is stale "
                f"(last synced {state.last_successful_sync_at or 'unknown'}). Click Manual Refresh."
            )

        return {
            "events": sorted_events,
            "format": "Live AWS LookupEvents",
            "source_path": f"aws:cloudtrail:{region} (profile={self.profile_name})",
            "loaded_at": state.last_successful_sync_at or state.last_sync_attempt_at or "Never",
            "warnings": list(state.warnings),
            "file_size_bytes": 0,
            "mode": "live",
            "region": region,
            "connection_status": connection_status,
            "status_message": status_message,
            "last_successful_sync": state.last_successful_sync_at,
            "last_sync_attempt": state.last_sync_attempt_at,
            "is_stale": is_stale,
            "session_expired": state.session_expired,
            "sync_stats": {
                "last_fetched": state.last_fetched_count,
                "new_events": state.last_new_count,
                "total_cached": len(sorted_events),
                "pages_fetched": state.last_pages_fetched,
            },
        }

    def _lookup_page_with_backoff(
        self,
        client: Any,
        region: str,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Call CloudTrail LookupEvents with <2 req/sec rate limit and throttling backoff."""
        attempts = 0
        while True:
            self._rate_limiter.wait(region)
            try:
                return client.lookup_events(**params)
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "")
                if code in THROTTLING_ERROR_CODES and attempts < 2:
                    attempts += 1
                    self._sleep_fn(1.2 * attempts)
                    continue
                raise

    def _sync_region(self, region: str) -> RegionSyncState:
        state = self._get_state(region)
        now_utc = datetime.now(timezone.utc)
        attempt_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        state.last_sync_attempt_at = attempt_iso
        warnings: list[str] = []

        try:
            session = self._session_factory(
                profile_name=self.profile_name,
                region_name=region,
            )
            credentials = session.get_credentials()
            if credentials is None:
                raise NoCredentialsError()

            frozen = credentials.get_frozen_credentials()
            if frozen.access_key and frozen.access_key.startswith("AKIA"):
                warnings.append(
                    "Profile is using a static IAM access key (AKIA...). Prefer short-lived "
                    "credentials via 'aws login --profile security-monitor-app' or IAM Identity Center."
                )

            client = session.client("cloudtrail", region_name=region)

            if state.latest_event_dt is not None:
                start_time = min(
                    state.latest_event_dt - timedelta(seconds=self.overlap_seconds),
                    now_utc - timedelta(seconds=1),
                )
            else:
                start_time = now_utc - timedelta(hours=self.lookback_hours)

            raw_events: list[dict[str, Any]] = []
            next_token: str | None = None
            pages_fetched = 0

            while pages_fetched < self.max_pages:
                params: dict[str, Any] = {
                    "StartTime": start_time,
                    "EndTime": now_utc,
                    "MaxResults": 50,
                }
                if next_token:
                    params["NextToken"] = next_token

                response = self._lookup_page_with_backoff(client, region, params)
                pages_fetched += 1
                batch = response.get("Events") or []
                raw_events.extend(batch)

                next_token = response.get("NextToken")
                if not next_token:
                    break

            if next_token and pages_fetched >= self.max_pages:
                warnings.append(
                    f"Reached page cap ({self.max_pages} pages / {len(raw_events)} events) for this sync cycle."
                )

            parsed_events, _, parse_warnings = parse_cloudtrail_payload({"Events": raw_events})
            warnings.extend(parse_warnings)

            new_count = 0
            for ev in parsed_events:
                eid = ev["eventID"]
                if eid not in state.events_by_id:
                    new_count += 1
                state.events_by_id[eid] = ev
                ts = ev.get("eventTimestamp", 0.0)
                if ts > 0:
                    ev_dt = datetime.fromtimestamp(ts, tz=timezone.utc)
                    if state.latest_event_dt is None or ev_dt > state.latest_event_dt:
                        state.latest_event_dt = ev_dt

            state.last_successful_sync_at = attempt_iso
            state.last_successful_sync_monotonic = self._clock_fn()
            state.connection_status = "connected"
            state.session_expired = False
            state.status_message = (
                f"Connected to {region} (profile '{self.profile_name}'). "
                f"Fetched {len(parsed_events)} events ({new_count} new)."
            )
            state.warnings = warnings
            state.last_fetched_count = len(parsed_events)
            state.last_new_count = new_count
            state.last_pages_fetched = pages_fetched

        except EXPIRED_SESSION_EXCEPTIONS as exc:
            state.session_expired = True
            state.connection_status = "expired"
            state.status_message = (
                f"AWS login session expired or invalid for profile '{self.profile_name}'. "
                f"Run 'aws login --profile {self.profile_name}' and click Manual Refresh."
            )
            state.warnings = warnings + [f"Session expired ({type(exc).__name__}): {exc}"]

        except MISSING_CREDENTIAL_EXCEPTIONS as exc:
            state.session_expired = True
            state.connection_status = "disconnected"
            state.status_message = (
                f"AWS profile '{self.profile_name}' not found or unauthenticated. "
                f"Configure and sign in with 'aws login --profile {self.profile_name}'."
            )
            state.warnings = warnings + [f"Authentication required: {exc}"]

        except ClientError as exc:
            err = exc.response.get("Error", {})
            code = err.get("Code", "ClientError")
            msg = err.get("Message", str(exc))

            if code in AUTH_ERROR_CODES:
                is_expired = code in EXPIRED_ERROR_CODES or "expired" in msg.lower()
                state.session_expired = is_expired
                state.connection_status = "expired" if is_expired else "error"
                state.status_message = (
                    f"AWS session expired ({code}). Re-authenticate with 'aws login --profile {self.profile_name}'."
                    if is_expired
                    else f"AWS authorization error ({code}): {msg}"
                )
            else:
                state.session_expired = False
                state.connection_status = "stale" if state.events_by_id else "error"
                state.status_message = f"CloudTrail LookupEvents error ({code}): {msg}"

            state.warnings = warnings + [state.status_message]

        except BotoCoreError as exc:
            state.session_expired = False
            state.connection_status = "stale" if state.events_by_id else "error"
            state.status_message = f"AWS network/client error while syncing {region}: {exc}"
            state.warnings = warnings + [state.status_message]

        return state

    def get_dataset(self, force_refresh: bool = False, region: str | None = None) -> dict[str, Any]:
        target_region = (region or self.default_region).strip() or self.default_region
        with self._lock:
            state = self._get_state(target_region)
            should_sync = (
                force_refresh
                or state.last_sync_attempt_at is None
                or (state.connection_status in {"expired", "disconnected", "error"} and not state.events_by_id)
            )
            if should_sync:
                state = self._sync_region(target_region)
            return self._build_response(target_region, state)


def build_provider(
    mode: str,
    file_path: Path,
    aws_profile: str = "security-monitor-app",
    aws_region: str = "ap-south-1",
    lookback_hours: int = 168,
    max_pages: int = 20,
    overlap_seconds: int = 60,
    min_request_interval_sec: float = 0.60,
    stale_after_seconds: int = 150,
) -> CloudTrailProvider:
    """Factory returning the configured CloudTrail provider."""
    normalized = (mode or "offline").strip().lower()
    if normalized in {"live", "boto3", "boto3_readonly"}:
        return Boto3CloudTrailProvider(
            profile_name=aws_profile,
            default_region=aws_region,
            lookback_hours=lookback_hours,
            max_pages=max_pages,
            overlap_seconds=overlap_seconds,
            min_request_interval_sec=min_request_interval_sec,
            stale_after_seconds=stale_after_seconds,
        )
    return LocalJsonCloudTrailProvider(file_path=file_path)
