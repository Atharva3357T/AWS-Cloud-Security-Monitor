"""Unit and integration tests for CloudTrail parsing, classification, Live Boto3 sync, and Flask API."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

from botocore.exceptions import ClientError, LoginRefreshRequired, NoCredentialsError

from app import create_app
from services.analytics import export_events_csv
from services.log_parser import load_cloudtrail_file, parse_cloudtrail_payload
from services.log_provider import Boto3CloudTrailProvider, RegionRateLimiter


class FakeClock:
    """Deterministic clock and sleep helper for rate-limit and staleness tests."""

    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class FakeCloudTrailClient:
    """Minimal deterministic CloudTrail client stub for LookupEvents unit tests."""

    def __init__(self, pages_by_call: list[dict] | None = None, error: Exception | None = None) -> None:
        self.pages_by_call = pages_by_call or []
        self.error = error
        self.calls: list[dict] = []

    def lookup_events(self, **kwargs):
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        if self.calls and len(self.calls) <= len(self.pages_by_call):
            return self.pages_by_call[len(self.calls) - 1]
        return {"Events": []}


class FakeCredentials:
    def __init__(self, access_key: str = "ASIATEMPEXAMPLE123") -> None:
        self.access_key = access_key

    def get_frozen_credentials(self):
        return self


class FakeSession:
    def __init__(self, client: FakeCloudTrailClient, has_creds: bool = True, access_key: str = "ASIATEMPEXAMPLE123") -> None:
        self._client = client
        self._has_creds = has_creds
        self._access_key = access_key

    def get_credentials(self):
        return FakeCredentials(self._access_key) if self._has_creds else None

    def client(self, service_name: str, region_name: str = "ap-south-1"):
        assert service_name == "cloudtrail"
        return self._client


class CloudTrailParserAndClassifierTests(unittest.TestCase):
    def test_parses_records_format_and_classifies_rules(self) -> None:
        payload = {
            "Records": [
                {
                    "eventID": "evt-failed-login",
                    "eventTime": "2026-12-16T06:00:00Z",
                    "eventSource": "signin.amazonaws.com",
                    "eventName": "ConsoleLogin",
                    "awsRegion": "us-east-1",
                    "sourceIPAddress": "203.0.113.10",
                    "userIdentity": {"type": "IAMUser", "userName": "alice"},
                    "responseElements": {"ConsoleLogin": "Failure"},
                    "errorMessage": "Failed authentication",
                    "readOnly": False,
                },
                {
                    "eventID": "evt-root-sg",
                    "eventTime": "2026-12-16T06:01:00Z",
                    "eventSource": "ec2.amazonaws.com",
                    "eventName": "AuthorizeSecurityGroupIngress",
                    "awsRegion": "ap-south-1",
                    "sourceIPAddress": "198.51.100.2",
                    "userIdentity": {"type": "Root", "accountId": "111122223333"},
                    "requestParameters": {
                        "ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}
                    },
                    "readOnly": False,
                },
                {
                    "eventID": "evt-iam-policy",
                    "eventTime": "2026-12-16T06:02:00Z",
                    "eventSource": "iam.amazonaws.com",
                    "eventName": "AttachUserPolicy",
                    "awsRegion": "us-east-1",
                    "sourceIPAddress": "198.51.100.3",
                    "userIdentity": {"type": "IAMUser", "userName": "admin-dev"},
                    "readOnly": False,
                },
                {
                    "eventID": "evt-delete-bucket",
                    "eventTime": "2026-12-16T06:03:00Z",
                    "eventSource": "s3.amazonaws.com",
                    "eventName": "DeleteBucket",
                    "awsRegion": "ap-south-1",
                    "sourceIPAddress": "198.51.100.4",
                    "userIdentity": {"type": "IAMUser", "userName": "ops-user"},
                    "readOnly": False,
                },
                {
                    "eventID": "evt-root-read",
                    "eventTime": "2026-12-16T06:04:00Z",
                    "eventSource": "ec2.amazonaws.com",
                    "eventName": "DescribeInstances",
                    "awsRegion": "ap-south-1",
                    "sourceIPAddress": "198.51.100.5",
                    "userIdentity": {"type": "Root"},
                    "readOnly": True,
                },
                {
                    "eventID": "evt-access-denied",
                    "eventTime": "2026-12-16T06:05:00Z",
                    "eventSource": "s3.amazonaws.com",
                    "eventName": "ListBuckets",
                    "awsRegion": "ap-south-1",
                    "sourceIPAddress": "198.51.100.6",
                    "userIdentity": {"type": "IAMUser", "userName": "auditor"},
                    "errorCode": "AccessDenied",
                    "readOnly": True,
                },
            ]
        }

        events, fmt, warnings = parse_cloudtrail_payload(payload)
        self.assertEqual(fmt, "CloudTrail Records")
        self.assertEqual(warnings, [])
        by_id = {e["eventID"]: e for e in events}

        self.assertEqual(by_id["evt-failed-login"]["severity"], "Critical")
        self.assertTrue(by_id["evt-failed-login"]["is_failed_login"])
        self.assertIn("Potential risk", by_id["evt-failed-login"]["risk_reason"])
        self.assertEqual(by_id["evt-root-sg"]["severity"], "Critical")
        self.assertEqual(by_id["evt-iam-policy"]["severity"], "High")
        self.assertEqual(by_id["evt-delete-bucket"]["severity"], "High")
        self.assertEqual(by_id["evt-root-read"]["severity"], "Medium")
        self.assertEqual(by_id["evt-access-denied"]["severity"], "Medium")

    def test_parses_lookup_events_format_including_malformed_embedded_json(self) -> None:
        embedded = json.dumps(
            {
                "eventID": "lookup-1",
                "eventTime": "2026-12-15T10:00:00Z",
                "eventSource": "iam.amazonaws.com",
                "eventName": "CreateAccessKey",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "203.0.113.55",
                "userIdentity": {"type": "IAMUser", "userName": "sec-admin"},
                "readOnly": False,
            }
        )
        payload = {
            "Events": [
                {
                    "EventId": "lookup-1",
                    "EventName": "CreateAccessKey",
                    "Username": "sec-admin",
                    "CloudTrailEvent": embedded,
                },
                {
                    "EventId": "lookup-2",
                    "EventName": "DescribeTrails",
                    "EventTime": 1765800000,
                    "EventSource": "cloudtrail.amazonaws.com",
                    "Username": "ci-bot",
                    "ReadOnly": "true",
                    "CloudTrailEvent": "{not-valid-json",
                },
            ]
        }

        events, fmt, warnings = parse_cloudtrail_payload(payload)
        self.assertEqual(fmt, "CloudTrail LookupEvents")
        self.assertEqual(len(events), 2)
        self.assertEqual(len(warnings), 1)
        by_id = {e["eventID"]: e for e in events}
        self.assertEqual(by_id["lookup-1"]["severity"], "High")
        self.assertEqual(by_id["lookup-2"]["actor"], "ci-bot")

    def test_graceful_handling_of_missing_empty_and_invalid_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            self.assertEqual(load_cloudtrail_file(tmp / "missing.json")["format"], "missing")

            empty_file = tmp / "empty.json"
            empty_file.write_text("", encoding="utf-8")
            self.assertEqual(load_cloudtrail_file(empty_file)["format"], "empty")

            bad_json = tmp / "bad.json"
            bad_json.write_text("{broken json", encoding="utf-8")
            self.assertEqual(load_cloudtrail_file(bad_json)["format"], "invalid_json")

    def test_csv_export_sanitizes_formula_injection(self) -> None:
        events, _, _ = parse_cloudtrail_payload(
            {
                "Records": [
                    {
                        "eventID": "evt-csv",
                        "eventTime": "2026-12-16T00:00:00Z",
                        "eventSource": "ec2.amazonaws.com",
                        "eventName": "=CMD()",
                        "userIdentity": {"type": "IAMUser", "userName": "+evil"},
                    }
                ]
            }
        )
        csv_text = export_events_csv(events)
        self.assertIn("'=CMD()", csv_text)
        self.assertIn("'+evil", csv_text)


class LiveBoto3SyncTests(unittest.TestCase):
    def test_rate_limiter_enforces_below_two_requests_per_second_per_region(self) -> None:
        clock = FakeClock()
        limiter = RegionRateLimiter(min_interval_sec=0.60, clock_fn=clock.monotonic, sleep_fn=clock.sleep)

        self.assertEqual(limiter.wait("ap-south-1"), 0.0)
        # Immediate second request in same region must wait >= 0.55s (0.60s).
        slept = limiter.wait("ap-south-1")
        self.assertAlmostEqual(slept, 0.60, places=3)
        # Different region is tracked independently and does not block.
        self.assertEqual(limiter.wait("us-east-1"), 0.0)

    def test_pagination_incremental_sync_and_event_id_deduplication(self) -> None:
        clock = FakeClock()
        captured_sessions: list[tuple[str, str]] = []

        page1 = {
            "Events": [
                {
                    "EventId": "evt-1",
                    "EventName": "DescribeInstances",
                    "EventTime": datetime(2026, 12, 16, 6, 0, 0, tzinfo=timezone.utc),
                    "EventSource": "ec2.amazonaws.com",
                    "CloudTrailEvent": json.dumps(
                        {
                            "eventID": "evt-1",
                            "eventTime": "2026-12-16T06:00:00Z",
                            "eventSource": "ec2.amazonaws.com",
                            "eventName": "DescribeInstances",
                            "awsRegion": "ap-south-1",
                            "userIdentity": {"type": "IAMUser", "userName": "sec-analyst"},
                            "readOnly": True,
                        }
                    ),
                }
            ],
            "NextToken": "page-2-token",
        }
        page2 = {
            "Events": [
                {
                    "EventId": "evt-2",
                    "EventName": "AttachRolePolicy",
                    "EventTime": datetime(2026, 12, 16, 6, 5, 0, tzinfo=timezone.utc),
                    "EventSource": "iam.amazonaws.com",
                    "CloudTrailEvent": json.dumps(
                        {
                            "eventID": "evt-2",
                            "eventTime": "2026-12-16T06:05:00Z",
                            "eventSource": "iam.amazonaws.com",
                            "eventName": "AttachRolePolicy",
                            "awsRegion": "ap-south-1",
                            "userIdentity": {"type": "IAMUser", "userName": "sec-analyst"},
                            "readOnly": False,
                        }
                    ),
                }
            ]
        }
        # Third call (incremental refresh) returns duplicate evt-2 + new evt-3.
        inc_page = {
            "Events": [
                page2["Events"][0],
                {
                    "EventId": "evt-3",
                    "EventName": "DeleteBucket",
                    "EventTime": datetime(2026, 12, 16, 6, 6, 0, tzinfo=timezone.utc),
                    "EventSource": "s3.amazonaws.com",
                    "CloudTrailEvent": json.dumps(
                        {
                            "eventID": "evt-3",
                            "eventTime": "2026-12-16T06:06:00Z",
                            "eventSource": "s3.amazonaws.com",
                            "eventName": "DeleteBucket",
                            "awsRegion": "ap-south-1",
                            "userIdentity": {"type": "IAMUser", "userName": "sec-analyst"},
                            "readOnly": False,
                        }
                    ),
                },
            ]
        }

        client = FakeCloudTrailClient(pages_by_call=[page1, page2, inc_page])

        def session_factory(profile_name: str, region_name: str):
            captured_sessions.append((profile_name, region_name))
            return FakeSession(client)

        provider = Boto3CloudTrailProvider(
            profile_name="security-monitor-app",
            default_region="ap-south-1",
            overlap_seconds=60,
            min_request_interval_sec=0.60,
            stale_after_seconds=120,
            session_factory=session_factory,
            clock_fn=clock.monotonic,
            sleep_fn=clock.sleep,
        )

        # Initial sync fetches 2 pages and enforces <2 req/sec sleep between page 1 and page 2.
        res1 = provider.get_dataset(force_refresh=True, region="ap-south-1")
        self.assertEqual(captured_sessions[0], ("security-monitor-app", "ap-south-1"))
        self.assertEqual(res1["connection_status"], "connected")
        self.assertFalse(res1["is_stale"])
        self.assertEqual(len(res1["events"]), 2)
        self.assertEqual(res1["sync_stats"]["pages_fetched"], 2)
        self.assertTrue(len(clock.sleeps) >= 1 and clock.sleeps[0] >= 0.55)

        # Incremental sync starts from latest_event_dt - 60s and deduplicates evt-2 by EventId.
        res2 = provider.get_dataset(force_refresh=True, region="ap-south-1")
        self.assertEqual(len(res2["events"]), 3)
        self.assertEqual(res2["sync_stats"]["new_events"], 1)
        inc_call = client.calls[2]
        self.assertEqual(inc_call["StartTime"], datetime(2026, 12, 16, 6, 4, 0, tzinfo=timezone.utc))

        # Advancing clock past stale_after_seconds marks cached data stale without hitting AWS.
        clock.now += 200.0
        res3 = provider.get_dataset(force_refresh=False, region="ap-south-1")
        self.assertTrue(res3["is_stale"])
        self.assertEqual(res3["connection_status"], "stale")

    def test_expired_session_and_missing_credentials_preserve_stale_cache(self) -> None:
        clock = FakeClock()
        good_client = FakeCloudTrailClient(
            pages_by_call=[
                {
                    "Events": [
                        {
                            "EventId": "cached-1",
                            "EventName": "DescribeTrails",
                            "EventTime": datetime(2026, 12, 16, 6, 0, 0, tzinfo=timezone.utc),
                            "EventSource": "cloudtrail.amazonaws.com",
                            "CloudTrailEvent": json.dumps(
                                {
                                    "eventID": "cached-1",
                                    "eventTime": "2026-12-16T06:00:00Z",
                                    "eventSource": "cloudtrail.amazonaws.com",
                                    "eventName": "DescribeTrails",
                                    "awsRegion": "ap-south-1",
                                    "userIdentity": {"type": "IAMUser", "userName": "analyst"},
                                    "readOnly": True,
                                }
                            ),
                        }
                    ]
                }
            ]
        )

        fail_mode = {"expired": False}

        def session_factory(profile_name: str, region_name: str):
            if fail_mode["expired"]:
                raise LoginRefreshRequired(msg="Login token expired")
            return FakeSession(good_client)

        provider = Boto3CloudTrailProvider(
            session_factory=session_factory,
            clock_fn=clock.monotonic,
            sleep_fn=clock.sleep,
        )

        ok_res = provider.get_dataset(force_refresh=True, region="ap-south-1")
        self.assertEqual(ok_res["connection_status"], "connected")
        self.assertEqual(len(ok_res["events"]), 1)

        fail_mode["expired"] = True
        expired_res = provider.get_dataset(force_refresh=True, region="ap-south-1")
        self.assertTrue(expired_res["session_expired"])
        self.assertEqual(expired_res["connection_status"], "expired")
        self.assertTrue(expired_res["is_stale"])
        self.assertEqual(len(expired_res["events"]), 1)
        self.assertIn("aws login --profile security-monitor-app", expired_res["status_message"])

        # Missing credentials on fresh region yields disconnected without crash.
        no_creds_provider = Boto3CloudTrailProvider(
            session_factory=lambda **_: FakeSession(FakeCloudTrailClient(), has_creds=False),
            clock_fn=clock.monotonic,
            sleep_fn=clock.sleep,
        )
        disc = no_creds_provider.get_dataset(force_refresh=True, region="us-east-1")
        self.assertEqual(disc["connection_status"], "disconnected")
        self.assertTrue(disc["session_expired"])
        self.assertEqual(disc["events"], [])


class FlaskDashboardApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.log_path = Path(self.tmpdir.name) / "sample_logs.json"
        self.log_path.write_text(
            json.dumps(
                {
                    "Records": [
                        {
                            "eventID": "api-1",
                            "eventTime": "2026-12-16T06:00:00Z",
                            "eventSource": "s3.amazonaws.com",
                            "eventName": "DeleteBucket",
                            "awsRegion": "ap-south-1",
                            "sourceIPAddress": "192.0.2.10",
                            "userIdentity": {"type": "Root"},
                            "readOnly": False,
                        },
                        {
                            "eventID": "api-2",
                            "eventTime": "2026-12-16T05:00:00Z",
                            "eventSource": "ec2.amazonaws.com",
                            "eventName": "DescribeInstances",
                            "awsRegion": "ap-south-1",
                            "sourceIPAddress": "192.0.2.11",
                            "userIdentity": {"type": "IAMUser", "userName": "viewer"},
                            "readOnly": True,
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )

        clock = FakeClock()
        live_client = FakeCloudTrailClient(
            pages_by_call=[
                {
                    "Events": [
                        {
                            "EventId": "live-evt-1",
                            "EventName": "ConsoleLogin",
                            "EventTime": datetime(2026, 12, 16, 6, 10, 0, tzinfo=timezone.utc),
                            "EventSource": "signin.amazonaws.com",
                            "CloudTrailEvent": json.dumps(
                                {
                                    "eventID": "live-evt-1",
                                    "eventTime": "2026-12-16T06:10:00Z",
                                    "eventSource": "signin.amazonaws.com",
                                    "eventName": "ConsoleLogin",
                                    "awsRegion": "us-east-1",
                                    "userIdentity": {"type": "IAMUser", "userName": "bob"},
                                    "responseElements": {"ConsoleLogin": "Failure"},
                                    "readOnly": False,
                                }
                            ),
                        }
                    ]
                }
            ]
        )
        live_provider = Boto3CloudTrailProvider(
            session_factory=lambda **_: FakeSession(live_client),
            clock_fn=clock.monotonic,
            sleep_fn=clock.sleep,
        )

        self.app = create_app(log_path=self.log_path, live_provider=live_provider)
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_offline_and_live_modes_via_flask_api(self) -> None:
        index_res = self.client.get("/")
        self.assertEqual(index_res.status_code, 200)
        html = index_res.get_data(as_text=True)
        self.assertIn("Live AWS", html)
        self.assertIn("Offline JSON", html)
        self.assertIn("ap-south-1", html)

        offline_res = self.client.get("/api/dashboard?mode=offline")
        self.assertEqual(offline_res.status_code, 200)
        offline_data = offline_res.get_json()
        self.assertEqual(offline_data["meta"]["mode"], "offline")
        self.assertEqual(offline_data["meta"]["connection_status"], "offline")
        self.assertEqual(offline_data["summary"]["kpis"]["total_events"], 2)

        live_res = self.client.get("/api/dashboard?mode=live&region=us-east-1")
        self.assertEqual(live_res.status_code, 200)
        live_data = live_res.get_json()
        self.assertEqual(live_data["meta"]["mode"], "live")
        self.assertEqual(live_data["meta"]["region"], "us-east-1")
        self.assertEqual(live_data["meta"]["connection_status"], "connected")
        self.assertEqual(live_data["summary"]["kpis"]["failed_logins"], 1)

        live_detail = self.client.get("/api/events/live-evt-1?mode=live&region=us-east-1")
        self.assertEqual(live_detail.status_code, 200)
        self.assertEqual(live_detail.get_json()["event"]["severity"], "Critical")

    def test_refresh_rules_and_csv_export(self) -> None:
        rules_res = self.client.get("/api/rules")
        self.assertEqual(rules_res.status_code, 200)
        self.assertGreaterEqual(len(rules_res.get_json()["rules"]), 10)

        refresh_res = self.client.post("/api/refresh?mode=live&region=us-east-1")
        self.assertEqual(refresh_res.status_code, 200)
        self.assertEqual(refresh_res.get_json()["status"], "refreshed")

        csv_res = self.client.get("/api/export.csv?mode=offline&severity=Critical")
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn("text/csv", csv_res.content_type)
        body = csv_res.get_data(as_text=True)
        self.assertIn("api-1", body)
        self.assertNotIn("api-2", body)

    def test_synthetic_demo_dataset_loads_cleanly(self) -> None:
        demo_path = Path(__file__).resolve().parent.parent / "demo" / "synthetic_cloudtrail_demo.json"
        dataset = load_cloudtrail_file(demo_path)
        self.assertEqual(dataset["format"], "CloudTrail Records")
        self.assertEqual(dataset["warnings"], [])
        self.assertEqual(len(dataset["events"]), 14)
        severities = {e["severity"] for e in dataset["events"]}
        self.assertEqual(severities, {"Critical", "High", "Medium", "Low", "Info"})


if __name__ == "__main__":
    unittest.main()
