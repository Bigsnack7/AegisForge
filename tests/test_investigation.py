import json
import unittest
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from sentinelforge.aws_readonly import ReadOnlyAWSClient, ReadOnlyAWSError
from sentinelforge.investigation import (
    build_timeline,
    detect_event,
    investigate_cloudtrail,
)

ACCOUNT_ID = "123456789012"
REGION = "us-east-1"
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/investigator"


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages
        self.request = None

    def paginate(self, **request):
        self.request = request
        return self.pages


class FakeCloudTrail:
    def __init__(self, pages):
        self.paginator = FakePaginator(pages)

    def get_paginator(self, operation):
        if operation != "lookup_events":
            raise AssertionError(f"Unexpected CloudTrail operation: {operation}")
        return self.paginator


class FakeCloudWatchLogs:
    def __init__(self, responses=None, error=None):
        self.responses = list(responses or [])
        self.error = error
        self.requests = []

    def filter_log_events(self, **request):
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        return self.responses.pop(0) if self.responses else {"events": []}


class FakeSTS:
    def get_caller_identity(self):
        return {"Account": ACCOUNT_ID, "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/test"}


class FakeSession:
    def __init__(self, pages, web_responses=None, web_error=None):
        self.cloudtrail = FakeCloudTrail(pages)
        self.logs = FakeCloudWatchLogs(web_responses, web_error)
        self.sts = FakeSTS()
        self.clients = []

    def client(self, name, region_name, **kwargs):
        if region_name != REGION:
            raise AssertionError(f"Unexpected region: {region_name}")
        self.clients.append((name, kwargs))
        if name == "cloudtrail":
            return self.cloudtrail
        if name == "logs":
            return self.logs
        if name == "sts":
            return self.sts
        raise AssertionError(f"Unexpected AWS service: {name}")


def lookup_record(
    event_id,
    event_name,
    event_source,
    event_time,
    *,
    identity=None,
    source_ip="198.51.100.20",
    request_parameters=None,
    response_elements=None,
    error_code=None,
    resources=None,
):
    event = {
        "eventVersion": "1.08",
        "eventTime": event_time.isoformat().replace("+00:00", "Z"),
        "eventSource": event_source,
        "eventName": event_name,
        "awsRegion": REGION,
        "sourceIPAddress": source_ip,
        "userIdentity": identity
        or {
            "type": "IAMUser",
            "principalId": "AIDATESTUSER",
            "arn": USER_ARN,
            "accountId": ACCOUNT_ID,
            "userName": "investigator",
        },
        "eventID": event_id,
    }
    if request_parameters is not None:
        event["requestParameters"] = request_parameters
    if response_elements is not None:
        event["responseElements"] = response_elements
    if error_code:
        event["errorCode"] = error_code
    if resources is not None:
        event["resources"] = resources
    return {
        "EventId": event_id,
        "EventName": event_name,
        "EventSource": event_source,
        "EventTime": event_time,
        "Resources": [],
        "CloudTrailEvent": json.dumps(event),
    }


def web_log_record(event_id, event_time, *, source_ip="198.51.100.20", **payload):
    log_message = {
        "method": "POST",
        "path": "/admin",
        "src_ip": source_ip,
        **payload,
    }
    return {
        "eventId": event_id,
        "timestamp": int(event_time.timestamp() * 1000),
        "ingestionTime": int(event_time.timestamp() * 1000) + 10,
        "logStreamName": "web/access",
        "message": json.dumps(log_message),
    }


class ReadOnlyCloudWatchClientTests(unittest.TestCase):
    def test_allows_filter_log_events_and_blocks_mutations(self):
        class FakeLogs:
            def filter_log_events(self, **request):
                return {"events": request}

            def put_log_events(self, **request):
                raise AssertionError(f"Mutation reached the fake client: {request}")

        client = ReadOnlyAWSClient(FakeLogs(), "logs")
        self.assertEqual(
            {"events": {"logGroupName": "test"}},
            client.filter_log_events(logGroupName="test"),
        )
        with self.assertRaises(ReadOnlyAWSError):
            client.put_log_events(logGroupName="test")


class CloudTrailDetectionTests(unittest.TestCase):
    def test_detects_requested_management_event_scenarios(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        root_identity = {
            "type": "Root",
            "principalId": ACCOUNT_ID,
            "accountId": ACCOUNT_ID,
        }
        cases = [
            (
                lookup_record(
                    "root-1", "GetCallerIdentity", "sts.amazonaws.com", now, identity=root_identity
                ),
                "AF-ROOT-001",
            ),
            (
                lookup_record(
                    "deny-1",
                    "DescribeInstances",
                    "ec2.amazonaws.com",
                    now,
                    error_code="Client.UnauthorizedOperation",
                ),
                "AF-AUTH-001",
            ),
            (
                lookup_record(
                    "auth-fail-1",
                    "DescribeInstances",
                    "ec2.amazonaws.com",
                    now,
                    error_code="InvalidClientTokenId",
                ),
                "AF-AUTH-003",
            ),
            (
                lookup_record(
                    "iam-1",
                    "AttachRolePolicy",
                    "iam.amazonaws.com",
                    now,
                    request_parameters={"roleName": "application"},
                ),
                "AF-IAM-001",
            ),
            (
                lookup_record(
                    "key-1",
                    "CreateAccessKey",
                    "iam.amazonaws.com",
                    now,
                    request_parameters={"userName": "application"},
                    response_elements={"accessKey": {"secretAccessKey": "do-not-export"}},
                ),
                "AF-IAM-002",
            ),
            (
                lookup_record(
                    "sg-1",
                    "AuthorizeSecurityGroupIngress",
                    "ec2.amazonaws.com",
                    now,
                    request_parameters={
                        "groupId": "sg-123",
                        "ipPermissions": {
                            "items": [{"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]
                        },
                    },
                ),
                "AF-NET-001",
            ),
            (
                lookup_record(
                    "s3-1",
                    "PutBucketPolicy",
                    "s3.amazonaws.com",
                    now,
                    request_parameters={"bucketName": "customer-data"},
                ),
                "AF-S3-001",
            ),
            (
                lookup_record(
                    "assume-1",
                    "AssumeRole",
                    "sts.amazonaws.com",
                    now,
                    request_parameters={"roleArn": "arn:aws:iam::210987654321:role/external"},
                ),
                "AF-IAM-003",
            ),
            (
                lookup_record(
                    "trail-1",
                    "StopLogging",
                    "cloudtrail.amazonaws.com",
                    now,
                    request_parameters={"name": "organization-trail"},
                ),
                "AF-CT-001",
            ),
            (
                lookup_record(
                    "login-1",
                    "ConsoleLogin",
                    "signin.amazonaws.com",
                    now,
                    response_elements={"ConsoleLogin": "Failure"},
                ),
                "AF-AUTH-002",
            ),
            (
                lookup_record(
                    "login-2",
                    "ConsoleLogin",
                    "signin.amazonaws.com",
                    now,
                    error_code="SigninFailure",
                ),
                "AF-AUTH-002",
            ),
        ]

        for record, expected_rule in cases:
            with self.subTest(rule=expected_rule):
                event = json.loads(record["CloudTrailEvent"])
                detection = detect_event(event, ACCOUNT_ID, REGION)
                self.assertIn(expected_rule, {item["rule_id"] for item in detection})
                matching = next(item for item in detection if item["rule_id"] == expected_rule)
                self.assertTrue(matching["detection_id"])
                self.assertIn("cloudtrail_event", matching["evidence"])
                self.assertTrue(matching["recommended_action"])
                self.assertGreaterEqual(matching["risk_score"], 0)
                self.assertLessEqual(matching["risk_score"], 100)
                self.assertEqual(
                    matching["detection_id"],
                    next(
                        item["detection_id"]
                        for item in detect_event(event, ACCOUNT_ID, REGION)
                        if item["rule_id"] == expected_rule
                    ),
                )

        access_key_event = json.loads(cases[4][0]["CloudTrailEvent"])
        key_detection = next(
            item
            for item in detect_event(access_key_event, ACCOUNT_ID, REGION)
            if item["rule_id"] == "AF-IAM-002"
        )
        self.assertEqual(
            "[REDACTED]",
            key_detection["evidence"]["cloudtrail_event"]["responseElements"]["accessKey"][
                "secretAccessKey"
            ],
        )

    def test_timeline_correlates_identity_ip_and_resource_within_window(self):
        base = datetime.now(timezone.utc) - timedelta(minutes=20)
        resources = [{"type": "AWS::IAM::Role", "ARN": "arn:aws:iam::123456789012:role/app"}]
        first = json.loads(
            lookup_record(
                "event-1",
                "UpdateAssumeRolePolicy",
                "iam.amazonaws.com",
                base,
                resources=resources,
            )["CloudTrailEvent"]
        )
        second = json.loads(
            lookup_record(
                "event-2",
                "AssumeRole",
                "sts.amazonaws.com",
                base + timedelta(minutes=5),
                resources=resources,
            )["CloudTrailEvent"]
        )
        isolated = json.loads(
            lookup_record(
                "event-3",
                "ListBuckets",
                "s3.amazonaws.com",
                base + timedelta(hours=1),
                source_ip="203.0.113.44",
            )["CloudTrailEvent"]
        )

        timeline = build_timeline(
            [second, isolated, first],
            [],
            timedelta(minutes=15),
        )

        self.assertEqual(["event-1", "event-2", "event-3"], [item["event_id"] for item in timeline])
        first_links = timeline[0]["correlations"]
        self.assertEqual("event-2", first_links[0]["event_id"])
        self.assertEqual(
            {"identity", "source_ip", "resource"},
            set(first_links[0]["shared_context"]),
        )
        self.assertEqual([], timeline[2]["correlations"])

    def test_investigation_paginates_and_marks_event_limit_truncation(self):
        end_time = datetime.now(timezone.utc) - timedelta(minutes=1)
        start_time = end_time - timedelta(hours=1)
        records = [
            lookup_record(
                f"event-{index}",
                "GetCallerIdentity",
                "sts.amazonaws.com",
                end_time - timedelta(minutes=index),
            )
            for index in range(3)
        ]
        session = FakeSession([{"Events": records}])

        report = investigate_cloudtrail(
            start_time=start_time,
            end_time=end_time,
            session=session,
            max_events=2,
        )

        self.assertEqual(2, report["scan"]["event_count"])
        self.assertEqual(2, report["coverage"]["records_received"])
        self.assertTrue(report["coverage"]["truncated"])
        self.assertEqual(2, len(report["timeline"]))
        self.assertEqual(
            {"StartTime", "EndTime", "PaginationConfig"},
            set(session.cloudtrail.paginator.request),
        )
        self.assertEqual(
            {"PageSize": 50},
            session.cloudtrail.paginator.request["PaginationConfig"],
        )
        self.assertTrue(session.clients[1][1]["config"].retries["mode"] == "adaptive")
        json.dumps(report)

    def test_malformed_events_are_reported_as_coverage_errors(self):
        end_time = datetime.now(timezone.utc) - timedelta(minutes=1)
        session = FakeSession([{"Events": [{"EventId": "broken", "CloudTrailEvent": "{invalid"}]}])
        report = investigate_cloudtrail(
            start_time=end_time - timedelta(hours=1),
            end_time=end_time,
            session=session,
        )
        self.assertEqual(1, len(report["coverage"]["processing_errors"]))
        self.assertEqual("broken", report["coverage"]["processing_errors"][0]["event_id"])
        self.assertEqual(0, report["scan"]["detection_count"])

    def test_honeypot_logs_paginate_detect_and_correlate_with_cloudtrail(self):
        end_time = datetime.now(timezone.utc) - timedelta(minutes=1)
        start_time = end_time - timedelta(hours=1)
        source_ip = "198.51.100.20"
        cloudtrail_record = lookup_record(
            "cloudtrail-event",
            "ConsoleLogin",
            "signin.amazonaws.com",
            end_time - timedelta(minutes=2),
            source_ip=source_ip,
        )
        web_records = [
            web_log_record(
                f"web-{index}",
                end_time - timedelta(seconds=30 - index),
                source_ip=source_ip,
                honeytoken=True,
                credential_submission=index == 2,
                password="must-not-leak",
            )
            for index in range(3)
        ]
        session = FakeSession(
            [{"Events": [cloudtrail_record]}],
            [
                {"events": web_records[:1], "nextToken": "next-page"},
                {"events": web_records[1:]},
            ],
        )

        report = investigate_cloudtrail(
            start_time=start_time,
            end_time=end_time,
            session=session,
            honeypot_web_log_group="/honeypot/dev/web/access",
        )

        web_coverage = report["coverage"]["honeypot_web_access"]
        self.assertEqual("COMPLETE", web_coverage["status"])
        self.assertEqual(3, web_coverage["records_received"])
        self.assertEqual(
            ["next-page"],
            [request["nextToken"] for request in session.logs.requests[1:]],
        )
        self.assertEqual("next-page", session.logs.requests[1]["nextToken"])
        self.assertEqual(1, report["scan"]["event_count_by_source"]["cloudtrail"])
        self.assertEqual(3, report["scan"]["event_count_by_source"]["honeypot_web_access"])
        rule_ids = [item["rule_id"] for item in report["detections"]]
        self.assertEqual(3, rule_ids.count("AF-WEB-001"))
        self.assertEqual(1, rule_ids.count("AF-WEB-002"))
        self.assertEqual(1, rule_ids.count("AF-WEB-003"))
        self.assertNotIn("must-not-leak", json.dumps(report))
        self.assertTrue(
            any(
                "cloudtrail-event"
                in {item["event_id"] for item in timeline_event["correlations"]}
                for timeline_event in report["timeline"]
                if timeline_event["event_source"] == "honeypot.web"
            )
        )
        self.assertEqual(
            "adaptive",
            session.clients[-1][1]["config"].retries["mode"],
        )

    def test_honeypot_client_errors_are_reported_as_source_coverage_errors(self):
        end_time = datetime.now(timezone.utc) - timedelta(minutes=1)
        access_denied = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "Not authorized"}},
            "FilterLogEvents",
        )
        session = FakeSession([{"Events": []}], web_error=access_denied)

        report = investigate_cloudtrail(
            start_time=end_time - timedelta(hours=1),
            end_time=end_time,
            session=session,
            honeypot_web_log_group="/honeypot/dev/web/access",
        )

        coverage = report["coverage"]["honeypot_web_access"]
        self.assertEqual("ERROR", coverage["status"])
        self.assertEqual("AccessDeniedException", coverage["error"]["error_code"])
        self.assertTrue(report["scan"]["read_only"])

    def test_malformed_honeypot_logs_mark_source_incomplete(self):
        end_time = datetime.now(timezone.utc) - timedelta(minutes=1)
        malformed = {
            "eventId": "bad-web",
            "timestamp": int(end_time.timestamp() * 1000),
            "logStreamName": "web/access",
            "message": "{invalid",
        }
        session = FakeSession([{"Events": []}], [{"events": [malformed]}])

        report = investigate_cloudtrail(
            start_time=end_time - timedelta(hours=1),
            end_time=end_time,
            session=session,
            honeypot_web_log_group="/honeypot/dev/web/access",
        )

        coverage = report["coverage"]["honeypot_web_access"]
        self.assertEqual("INCOMPLETE", coverage["status"])
        self.assertEqual("bad-web", coverage["processing_errors"][0]["event_id"])
        self.assertEqual(0, report["scan"]["event_count_by_source"]["honeypot_web_access"])

    def test_honeypot_event_limit_marks_source_and_scan_truncated(self):
        end_time = datetime.now(timezone.utc) - timedelta(minutes=1)
        record = web_log_record("web-1", end_time - timedelta(seconds=1))
        session = FakeSession(
            [],
            [{"events": [record], "nextToken": "more-events"}],
        )

        report = investigate_cloudtrail(
            start_time=end_time - timedelta(hours=1),
            end_time=end_time,
            session=session,
            honeypot_web_log_group="/honeypot/dev/web/access",
            max_web_log_events=1,
        )

        self.assertTrue(report["coverage"]["truncated"])
        self.assertTrue(report["coverage"]["truncation_by_source"]["honeypot_web_access"])
        self.assertEqual(
            "INCOMPLETE",
            report["coverage"]["honeypot_web_access"]["status"],
        )

    def test_rejects_invalid_time_range_and_event_limit(self):
        now = datetime.now(timezone.utc)
        session = FakeSession([])
        with self.assertRaisesRegex(ValueError, "earlier"):
            investigate_cloudtrail(
                start_time=now,
                end_time=now,
                session=session,
            )
        with self.assertRaisesRegex(ValueError, "90-day"):
            investigate_cloudtrail(
                start_time=now - timedelta(days=91),
                end_time=now - timedelta(days=90),
                session=session,
            )
        with self.assertRaisesRegex(ValueError, "positive"):
            investigate_cloudtrail(
                start_time=now - timedelta(hours=1),
                end_time=now - timedelta(minutes=1),
                session=session,
                max_events=0,
            )


if __name__ == "__main__":
    unittest.main()
