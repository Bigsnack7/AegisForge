import json
import os
from datetime import datetime, timezone
from typing import Any

import boto3

from sentinelforge.scanner import APPROVED_REGION, scan_account


def publish_scan_report(report: dict[str, Any]) -> dict[str, str]:
    bucket = os.environ["REPORT_BUCKET"]
    prefix = os.environ.get("REPORT_KEY_PREFIX", "sentinelforge").strip("/")
    account_id = report["scan"]["account_id"]
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    body = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")

    latest_key = f"{prefix}/latest.json"
    dated_key = f"{prefix}/history/{account_id}/{timestamp}.json"
    s3 = boto3.client("s3")
    for key in (dated_key, latest_key):
        s3.put_object(
            Bucket=bucket,
            Key=key,
            Body=body,
            ContentType="application/json",
            ServerSideEncryption="AES256",
        )
    return {"latest_key": latest_key, "dated_key": dated_key}


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    report = scan_account(region=os.environ.get("AWS_REGION", APPROVED_REGION))
    keys = publish_scan_report(report)
    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "account_id": report["scan"]["account_id"],
                "findings": len(report["findings"]),
                "risk_score": report["risk"]["score"],
                **keys,
            },
            sort_keys=True,
        ),
    }
