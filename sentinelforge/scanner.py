from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
from typing import Any

import boto3
from botocore.exceptions import ClientError

from sentinelforge.aws_readonly import ReadOnlyAWSClient
from sentinelforge.checks.base import CheckContext
from sentinelforge.checks.registry import build_check_registry
from sentinelforge.models import Finding
from sentinelforge.scoring import calculate_risk
from sentinelforge.security_summary import build_security_summary

APPROVED_REGION = "us-east-1"


def _permission_error(error: ClientError) -> tuple[str, str]:
    code = error.response.get("Error", {}).get("Code", "Unknown")
    message = error.response.get("Error", {}).get("Message", str(error))
    return code, message


def scan_account(
    session: Any | None = None,
    region: str = APPROVED_REGION,
    remediation_audit: str | Path | None = None,
) -> dict:
    if region != APPROVED_REGION:
        raise ValueError(f"SentinelForge is locked to {APPROVED_REGION}; got {region}.")

    started_at = datetime.now(timezone.utc)
    started_clock = monotonic()
    aws_session = session or boto3.Session(region_name=region)
    identity = ReadOnlyAWSClient(
        aws_session.client("sts", region_name=region), "sts"
    ).get_caller_identity()
    account_id = identity["Account"]
    findings: list[Finding] = []
    check_results: list[dict[str, object]] = []
    clients = {
        "sts": ReadOnlyAWSClient(aws_session.client("sts", region_name=region), "sts"),
        "s3": ReadOnlyAWSClient(aws_session.client("s3", region_name=region), "s3"),
        "s3control": ReadOnlyAWSClient(
            aws_session.client("s3control", region_name=region), "s3control"
        ),
        "ec2": ReadOnlyAWSClient(aws_session.client("ec2", region_name=region), "ec2"),
        "cloudtrail": ReadOnlyAWSClient(
            aws_session.client("cloudtrail", region_name=region), "cloudtrail"
        ),
        "iam": ReadOnlyAWSClient(aws_session.client("iam", region_name=region), "iam"),
        "kms": ReadOnlyAWSClient(aws_session.client("kms", region_name=region), "kms"),
    }
    context = CheckContext(
        account_id=account_id,
        region=region,
        scan_timestamp=started_at.isoformat(),
        session=aws_session,
        clients=clients,
    )
    mapping_path = Path(__file__).resolve().parents[1] / "config" / "cis-mapping.json"
    if mapping_path.is_file():
        import json

        mapping_config = json.loads(mapping_path.read_text(encoding="utf-8"))
    else:
        import yaml

        yaml_path = mapping_path.with_suffix(".yaml")
        mapping_config = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    cis_mapping = mapping_config["mappings"]
    cis_metadata = mapping_config.get("cis_benchmark", {})

    for check_name, check in build_check_registry().items():
        try:
            service_findings = check.run(context)
            findings.extend(service_findings)
            check_results.append(
                {
                    "check": check_name,
                    "status": "PASSED",
                    "findings": len(service_findings),
                    "required_permissions": list(check.required_permissions),
                }
            )
        except ClientError as error:
            code, message = _permission_error(error)
            check_results.append(
                {
                    "check": check_name,
                    "status": "ERROR",
                    "error_code": code,
                    "error": message,
                    "required_permissions": list(check.required_permissions),
                }
            )
        except Exception as error:
            check_results.append(
                {
                    "check": check_name,
                    "status": "ERROR",
                    "error_code": type(error).__name__,
                    "error": str(error),
                    "required_permissions": list(check.required_permissions),
                }
            )

    finding_records = []
    for item in findings:
        record = item.to_dict(account_id=account_id, region=region)
        legacy_cis_reference = cis_mapping.get(item.check_id)
        record.update(
            {
                "account_id": account_id,
                "region": region,
                "scan_timestamp": started_at.isoformat(),
                "status": "FINDING",
                "cis_control": None,
                "cis_mapping_status": ("UNVERIFIED" if legacy_cis_reference else "NOT_MAPPED"),
                "legacy_cis_reference": legacy_cis_reference,
                "disposition": "FINDING",
            }
        )
        finding_records.append(record)

    risk = calculate_risk(findings)
    security_summary = build_security_summary(
        risk=risk,
        findings=finding_records,
        check_results=check_results,
        account_id=account_id,
        cis_mappings=cis_mapping,
        cis_metadata=cis_metadata,
        remediation_audit=remediation_audit,
    )

    return {
        "schema_version": "1.2",
        "tool": "AWS SentinelForge",
        "scan": {
            "account_id": account_id,
            "region": region,
            "started_at": started_at.isoformat(),
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "duration_seconds": round(monotonic() - started_clock, 3),
            "scope": [
                "IAM policies, role trust, passwords and credential activity",
                "S3 account and bucket access, encryption, versioning and policy controls",
                "EC2 exposure, EBS volumes and snapshots",
                "VPC routing and flow-log configuration",
                "CloudTrail logging and integrity configuration",
                "KMS key rotation and key-policy posture",
            ],
            "read_only": True,
        },
        "risk": risk,
        "check_results": check_results,
        "findings": finding_records,
        "security_summary": security_summary,
    }
