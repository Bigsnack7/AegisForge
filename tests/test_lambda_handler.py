import json
import os
import unittest
from unittest.mock import Mock, patch

from aegisforge.lambda_handler import (
    lambda_handler,
    process_cloudtrail_event,
    publish_scan_report,
)


class LambdaHandlerTests(unittest.TestCase):
    def test_publish_scan_report_writes_dated_and_latest_objects(self):
        report = {
            "scan": {
                "account_id": "123456789012",
                "region": "us-east-1",
            },
            "risk": {"score": 12},
            "findings": [],
        }
        with patch.dict(
            os.environ,
            {
                "REPORT_BUCKET": "aegisforge-reports",
                "REPORT_KEY_PREFIX": "aegisforge",
            },
        ), patch("aegisforge.lambda_handler.boto3.client") as client:
            s3 = client.return_value
            keys = publish_scan_report(report)

        self.assertEqual(keys["latest_key"], "aegisforge/latest.json")
        self.assertEqual(s3.put_object.call_count, 2)
        latest_call = s3.put_object.call_args_list[-1].kwargs
        self.assertEqual(latest_call["Bucket"], "aegisforge-reports")
        self.assertEqual(latest_call["Key"], "aegisforge/latest.json")
        self.assertEqual(latest_call["ContentType"], "application/json")
        self.assertEqual(latest_call["ServerSideEncryption"], "AES256")

    @patch("aegisforge.lambda_handler.publish_scan_report")
    @patch("aegisforge.lambda_handler.scan_account")
    def test_lambda_handler_returns_report_summary(self, scan_account, publish):
        scan_account.return_value = {
            "scan": {"account_id": "123456789012", "region": "us-east-1"},
            "risk": {"score": 25},
            "findings": [{}, {}],
        }
        publish.return_value = {
            "latest_key": "aegisforge/latest.json",
            "dated_key": "aegisforge/history/123456789012/report.json",
        }

        result = lambda_handler({}, object())

        self.assertEqual(result["statusCode"], 200)
        body = json.loads(result["body"])
        self.assertEqual(body["findings"], 2)
        self.assertEqual(body["risk_score"], 25)


def cloudtrail_event(event_name="DeleteBucketPublicAccessBlock", **overrides):
    detail = {
        "eventName": event_name,
        "eventSource": "s3.amazonaws.com",
        "recipientAccountId": "123456789012",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.10",
        "requestParameters": {"bucketName": "lab-bucket"},
        "userIdentity": {"arn": "arn:aws:iam::123456789012:user/alice"},
    }
    detail.update(overrides)
    return {"source": "aws.cloudtrail", "detail": detail}


class CloudTrailResponseTests(unittest.TestCase):
    def test_risky_s3_change_is_remediated(self):
        s3 = Mock()
        s3.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            }
        }
        with patch.dict(
            os.environ,
            {"DRY_RUN": "false", "S3_ALLOWLIST_BUCKETS": "", "S3_ALLOWLIST_ACCOUNTS": ""},
            clear=False,
        ), patch("aegisforge.lambda_handler.boto3.client", return_value=s3):
            outcome = process_cloudtrail_event(cloudtrail_event())

        self.assertEqual(outcome["actionTaken"], "REMEDIATED")
        s3.put_public_access_block.assert_called_once()

    def test_safe_s3_change_is_not_remediated(self):
        s3 = Mock()
        s3.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        }
        with patch.dict(
            os.environ,
            {"DRY_RUN": "false", "S3_ALLOWLIST_BUCKETS": "", "S3_ALLOWLIST_ACCOUNTS": ""},
            clear=False,
        ), patch("aegisforge.lambda_handler.boto3.client", return_value=s3):
            outcome = process_cloudtrail_event(cloudtrail_event())

        self.assertEqual(outcome["actionTaken"], "SAFE")
        s3.put_public_access_block.assert_not_called()

    def test_failed_api_call_is_ignored(self):
        with patch.dict(os.environ, {"DRY_RUN": "false"}, clear=False), patch(
            "aegisforge.lambda_handler.boto3.client"
        ) as client:
            outcome = process_cloudtrail_event(
                cloudtrail_event(errorCode="AccessDenied")
            )

        self.assertEqual(outcome["status"], "IGNORED")
        client.assert_not_called()

    def test_self_triggered_event_is_skipped(self):
        role_arn = "arn:aws:iam::123456789012:role/lab-cloudtrail-response"
        event = cloudtrail_event()
        event["detail"]["userIdentity"] = {
            "arn": "arn:aws:sts::123456789012:assumed-role/lab-cloudtrail-response/test",
            "sessionContext": {
                "sessionIssuer": {"arn": role_arn}
            },
        }
        with patch.dict(
            os.environ,
            {"EXECUTION_ROLE_ARN": role_arn, "DRY_RUN": "false"},
            clear=False,
        ), patch("aegisforge.lambda_handler.boto3.client") as client:
            outcome = process_cloudtrail_event(event)

        self.assertEqual(outcome["actionTaken"], "SKIPPED_SELF_TRIGGER")
        client.assert_not_called()

    def test_duplicate_event_is_not_remediated_twice(self):
        s3 = Mock()
        state = {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            }
        }
        s3.get_public_access_block.side_effect = [state, {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        }]

        def enable_pab(**kwargs):
            state["PublicAccessBlockConfiguration"] = {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }

        s3.put_public_access_block.side_effect = enable_pab
        event = cloudtrail_event()
        event["detail"]["eventID"] = "duplicate-event"
        with patch.dict(
            os.environ,
            {"DRY_RUN": "false", "S3_ALLOWLIST_BUCKETS": "", "S3_ALLOWLIST_ACCOUNTS": ""},
            clear=False,
        ), patch("aegisforge.lambda_handler.boto3.client", return_value=s3):
            first = process_cloudtrail_event(event)
            second = process_cloudtrail_event(event)

        self.assertEqual(first["actionTaken"], "REMEDIATED")
        self.assertEqual(second["actionTaken"], "SAFE")
        self.assertEqual(s3.put_public_access_block.call_count, 1)
