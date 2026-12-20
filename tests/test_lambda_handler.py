import json
import os
import unittest
from unittest.mock import patch

from sentinelforge.lambda_handler import lambda_handler, publish_scan_report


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
                "REPORT_BUCKET": "sentinelforge-reports",
                "REPORT_KEY_PREFIX": "sentinelforge",
            },
        ), patch("sentinelforge.lambda_handler.boto3.client") as client:
            s3 = client.return_value
            keys = publish_scan_report(report)

        self.assertEqual(keys["latest_key"], "sentinelforge/latest.json")
        self.assertEqual(s3.put_object.call_count, 2)
        latest_call = s3.put_object.call_args_list[-1].kwargs
        self.assertEqual(latest_call["Bucket"], "sentinelforge-reports")
        self.assertEqual(latest_call["Key"], "sentinelforge/latest.json")
        self.assertEqual(latest_call["ContentType"], "application/json")
        self.assertEqual(latest_call["ServerSideEncryption"], "AES256")

    @patch("sentinelforge.lambda_handler.publish_scan_report")
    @patch("sentinelforge.lambda_handler.scan_account")
    def test_lambda_handler_returns_report_summary(self, scan_account, publish):
        scan_account.return_value = {
            "scan": {"account_id": "123456789012", "region": "us-east-1"},
            "risk": {"score": 25},
            "findings": [{}, {}],
        }
        publish.return_value = {
            "latest_key": "sentinelforge/latest.json",
            "dated_key": "sentinelforge/history/123456789012/report.json",
        }

        result = lambda_handler({}, object())

        self.assertEqual(result["statusCode"], 200)
        body = json.loads(result["body"])
        self.assertEqual(body["findings"], 2)
        self.assertEqual(body["risk_score"], 25)
