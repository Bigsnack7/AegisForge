import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError

from sentinelforge.aws_readonly import ReadOnlyAWSClient, ReadOnlyAWSError
from sentinelforge.checks.cloudtrail import scan_cloudtrail
from sentinelforge.checks.ec2 import scan_ec2
from sentinelforge.checks.iam import scan_iam
from sentinelforge.checks.iam_analysis import (
    analyze_policy_findings,
    analyze_privilege_escalation,
)
from sentinelforge.checks.kms import scan_kms
from sentinelforge.checks.registry import build_check_registry
from sentinelforge.checks.s3 import scan_s3
from sentinelforge.checks.vpc import scan_vpc
from sentinelforge.exceptions import apply_exceptions
from sentinelforge.models import Finding
from sentinelforge.policy import load_severity_policy
from sentinelforge.remediator import (
    remediate_ebs_default_encryption,
    remediate_iam_role_policy_attachment,
    remediate_iam_role_trust_policy,
    remediate_s3_default_encryption,
    remediate_s3_public_access_block,
    remediate_s3_versioning,
    rollback_iam_role_policy_attachment,
    rollback_iam_role_trust_policy,
    rollback_s3_default_encryption,
)
from sentinelforge.reporting import mask_account_id, write_json, write_jsonl
from sentinelforge.scanner import scan_account
from sentinelforge.scoring import calculate_risk, evaluate_gate, gate_failed


def aws_error(code):
    return ClientError({"Error": {"Code": code, "Message": "test"}}, "TestOperation")


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **_request):
        return self.pages


class FakeS3:
    def __init__(self, encryption=None, bucket_region=None):
        self.encryption = encryption
        self.bucket_region = bucket_region
        self.put_calls = []
        self.versioning = {"Status": "Enabled"}
        self.public_access_block = {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }

    def get_paginator(self, operation):
        if operation != "list_buckets":
            raise AssertionError(f"Unexpected S3 paginator: {operation}")
        return FakePaginator([{"Buckets": [{"Name": "example-bucket"}]}])

    def get_bucket_location(self, **_request):
        if _request.get("Bucket") != "example-bucket":
            raise AssertionError("Unexpected bucket lookup")
        return {"LocationConstraint": self.bucket_region}

    def get_bucket_acl(self, **_request):
        return {"Grants": []}

    def get_bucket_policy(self, **_request):
        raise aws_error("NoSuchBucketPolicy")

    def get_bucket_policy_status(self, **_request):
        return {"PolicyStatus": {"IsPublic": False}}

    def get_bucket_encryption(self, **_request):
        if _request.get("Bucket") != "example-bucket":
            raise AssertionError("Unexpected bucket lookup")
        if self.encryption is not None:
            return self.encryption
        raise aws_error("ServerSideEncryptionConfigurationNotFoundError")

    def put_bucket_encryption(self, **request):
        self.put_calls.append(request)
        self.encryption = request["ServerSideEncryptionConfiguration"]

    def get_bucket_website(self, **_request):
        raise aws_error("NoSuchWebsiteConfiguration")

    def delete_bucket_encryption(self, **request):
        self.put_calls.append({"delete_bucket_encryption": request})
        self.encryption = None

    def get_bucket_versioning(self, **_request):
        return self.versioning

    def put_bucket_versioning(self, **request):
        self.put_calls.append(request)
        self.versioning = request["VersioningConfiguration"]

    def get_public_access_block(self, **request):
        if request.get("AccountId"):
            raise AssertionError("Account-level block belongs to s3control")
        if request.get("Bucket") != "example-bucket":
            raise AssertionError("Unexpected bucket lookup")
        return {"PublicAccessBlockConfiguration": self.public_access_block}

    def put_public_access_block(self, **request):
        self.put_calls.append(request)
        self.public_access_block = request["PublicAccessBlockConfiguration"]

    def delete_public_access_block(self, **request):
        self.put_calls.append({"delete_public_access_block": request})


class FakeEC2:
    def __init__(self):
        self.ebs_encryption_enabled = True

    def get_ebs_encryption_by_default(self):
        return {"EbsEncryptionByDefault": self.ebs_encryption_enabled}

    def enable_ebs_encryption_by_default(self):
        self.ebs_encryption_enabled = True

    def disable_ebs_encryption_by_default(self):
        self.ebs_encryption_enabled = False

    def get_paginator(self, operation):
        if operation == "describe_security_groups":
            return FakePaginator(
                [
                    {
                        "SecurityGroups": [
                            {
                                "GroupId": "sg-test",
                                "GroupName": "intentional-decoy",
                                "IpPermissions": [
                                    {
                                        "IpProtocol": "tcp",
                                        "FromPort": 22,
                                        "ToPort": 22,
                                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                    }
                                ],
                            }
                        ]
                    }
                ]
            )
        if operation == "describe_volumes":
            return FakePaginator(
                [
                    {
                        "Volumes": [
                            {
                                "VolumeId": "vol-test",
                                "Encrypted": False,
                                "State": "available",
                                "AvailabilityZone": "us-east-1a",
                                "Attachments": [],
                            }
                        ]
                    }
                ]
            )
        if operation in {
            "describe_instances",
            "describe_snapshots",
            "describe_vpcs",
            "describe_flow_logs",
            "describe_subnets",
            "describe_route_tables",
        }:
            return FakePaginator([])
        raise AssertionError(f"Unexpected EC2 paginator: {operation}")

    def describe_snapshot_attribute(self, **_request):
        return {"CreateVolumePermissions": []}


class FakeS3Control:
    def get_public_access_block(self, **request):
        if request.get("AccountId") != "123456789012":
            raise AssertionError("Unexpected account-level S3 control lookup")
        return {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        }


class FakeCloudTrail:
    def describe_trails(self, **_request):
        if _request.get("includeShadowTrails") is not False:
            raise AssertionError("Unexpected CloudTrail lookup")
        return {
            "trailList": [
                {
                    "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/test",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": True,
                }
            ]
        }

    def get_trail_status(self, **_request):
        if not _request.get("Name", "").startswith("arn:aws:cloudtrail:"):
            raise AssertionError("Unexpected CloudTrail trail status lookup")
        return {"IsLogging": True}

    def get_trail(self, **_request):
        return {
            "Trail": {
                "KmsKeyId": "arn:aws:kms:us-east-1:123456789012:key/test",
                "S3BucketName": "audit-bucket",
            }
        }

    def get_event_selectors(self, **_request):
        return {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "All"}]}


class FakeIAM:
    def __init__(self):
        self.attached_policies = []
        self.role = {
            "RoleName": "app",
            "Arn": "arn:aws:iam::123456789012:role/app",
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
        }

    def get_role(self, RoleName):
        if RoleName != self.role["RoleName"]:
            raise AssertionError(f"Unexpected IAM role: {RoleName}")
        return {"Role": self.role}

    def detach_role_policy(self, RoleName, PolicyArn):
        self.attached_policies = [
            policy for policy in self.attached_policies if policy["PolicyArn"] != PolicyArn
        ]

    def attach_role_policy(self, RoleName, PolicyArn):
        self.attached_policies.append(
            {"PolicyArn": PolicyArn, "PolicyName": PolicyArn.rsplit("/", 1)[-1]}
        )

    def update_assume_role_policy(self, RoleName, PolicyDocument):
        self.role["AssumeRolePolicyDocument"] = json.loads(PolicyDocument)

    def get_account_password_policy(self):
        return {
            "PasswordPolicy": {
                "MinimumPasswordLength": 14,
                "RequireSymbols": True,
                "RequireNumbers": True,
                "RequireUppercaseCharacters": True,
                "RequireLowercaseCharacters": True,
            }
        }

    def get_paginator(self, operation):
        if operation == "list_users":
            return FakePaginator([{"Users": []}])
        if operation == "list_groups":
            return FakePaginator([{"Groups": []}])
        if operation == "list_roles":
            return FakePaginator([{"Roles": []}])
        if operation == "list_attached_role_policies":
            return FakePaginator([{"AttachedPolicies": list(self.attached_policies)}])
        if operation in {
            "list_access_keys",
            "list_attached_group_policies",
            "list_attached_role_policies",
            "list_attached_user_policies",
            "list_groups_for_user",
            "list_group_policies",
            "list_role_policies",
            "list_user_policies",
        }:
            result_key = {
                "list_access_keys": "AccessKeyMetadata",
                "list_attached_group_policies": "AttachedPolicies",
                "list_attached_role_policies": "AttachedPolicies",
                "list_attached_user_policies": "AttachedPolicies",
                "list_groups_for_user": "Groups",
                "list_group_policies": "PolicyNames",
                "list_role_policies": "PolicyNames",
                "list_user_policies": "PolicyNames",
            }[operation]
            return FakePaginator([{result_key: []}])
        raise AssertionError(f"Unexpected IAM paginator: {operation}")


class FakeKMS:
    def get_paginator(self, operation):
        if operation != "list_keys":
            raise AssertionError(f"Unexpected KMS paginator: {operation}")
        return FakePaginator([{"Keys": []}])


class FakeSTS:
    def __init__(self, account="123456789012"):
        self.account = account

    def get_caller_identity(self):
        return {"Account": self.account, "Arn": "arn:aws:iam::123456789012:role/test"}


class FakeSession:
    def __init__(self, encryption=None, account="123456789012", bucket_region=None):
        self.s3 = FakeS3(encryption, bucket_region)
        self.s3control = FakeS3Control()
        self.ec2 = FakeEC2()
        self.cloudtrail = FakeCloudTrail()
        self.iam = FakeIAM()
        self.kms = FakeKMS()
        self.sts = FakeSTS(account)
        self.put_calls = self.s3.put_calls

    def client(self, name, region_name):
        if region_name != "us-east-1":
            raise AssertionError(f"Unexpected AWS region: {region_name}")
        if name == "sts":
            return self.sts
        if name == "s3":
            return self.s3
        if name == "s3control":
            return self.s3control
        if name == "ec2":
            return self.ec2
        if name == "cloudtrail":
            return self.cloudtrail
        if name == "iam":
            return self.iam
        if name == "kms":
            return self.kms
        raise AssertionError(f"Unexpected AWS client: {name}")


class SentinelForgeTests(unittest.TestCase):
    def test_check_registry_exposes_interface_and_required_permissions(self):
        registry = build_check_registry()
        self.assertEqual(
            {
                "S3-POSTURE",
                "EC2-EBS-POSTURE",
                "CLOUDTRAIL-POSTURE",
                "IAM-POSTURE",
                "VPC-POSTURE",
                "KMS-POSTURE",
            },
            set(registry),
        )
        for check in registry.values():
            self.assertTrue(check.check_id)
            self.assertTrue(check.service)
            self.assertGreater(len(check.required_permissions), 0)
            self.assertTrue(callable(check.run))

    def test_severity_policy_is_single_source_for_weights_and_gate(self):
        policy = load_severity_policy()
        self.assertEqual("FAIL", policy["levels"]["CRITICAL"]["gate"])
        self.assertEqual("FAIL", policy["levels"]["HIGH"]["gate"])
        self.assertEqual("WARN", policy["levels"]["MEDIUM"]["gate"])
        high = Finding(
            "high",
            "s3",
            "bucket",
            "HIGH",
            "title",
            "detail",
            "fix",
            {},
        )
        medium = Finding(
            "medium",
            "s3",
            "bucket",
            "MEDIUM",
            "title",
            "detail",
            "fix",
            {},
        )
        self.assertEqual("FAIL", evaluate_gate([high])["result"])
        self.assertEqual("WARN", evaluate_gate([medium])["result"])

    def test_readonly_wrapper_allows_reads_and_generate_report_but_blocks_mutations(self):
        class FakeReadOnlyClient:
            def get_bucket_location(self, **kwargs):
                return {"LocationConstraint": "us-east-1"}

            def generate_credential_report(self):
                return {"State": "COMPLETE"}

            def put_bucket_encryption(self, **kwargs):
                raise AssertionError("Mutation should be blocked")

        client = ReadOnlyAWSClient(FakeReadOnlyClient(), "s3")
        self.assertEqual(
            "us-east-1",
            client.get_bucket_location(Bucket="example")["LocationConstraint"],
        )
        report_client = ReadOnlyAWSClient(
            type(
                "IamClient",
                (),
                {"generate_credential_report": lambda self: {"State": "COMPLETE"}},
            )(),
            "iam",
        )
        with self.assertRaises(ReadOnlyAWSError):
            report_client.generate_credential_report()
        with self.assertRaises(ReadOnlyAWSError):
            client.put_bucket_encryption(Bucket="example")

    def test_readonly_wrapper_allows_cloudtrail_event_history_only(self):
        class FakeCloudTrailClient:
            def lookup_events(self, **_request):
                return {"Events": []}

            def get_paginator(self, operation):
                if operation != "lookup_events":
                    raise AssertionError(f"Unexpected paginator: {operation}")
                return FakePaginator([{"Events": []}])

            def stop_logging(self, **_request):
                raise AssertionError("Mutation should be blocked")

        client = ReadOnlyAWSClient(FakeCloudTrailClient(), "cloudtrail")
        self.assertEqual({"Events": []}, client.lookup_events())
        self.assertEqual(
            [{"Events": []}],
            list(client.get_paginator("lookup_events").paginate()),
        )
        with self.assertRaises(ReadOnlyAWSError):
            client.stop_logging(Name="trail")

    def test_published_reports_mask_account_but_local_reports_keep_full_id(self):
        report = {
            "schema_version": "1.0",
            "tool": "AWS SentinelForge",
            "scan": {"account_id": "123456789012", "region": "us-east-1"},
            "risk": calculate_risk([]),
            "security_summary": {"overall_posture": {"status": "FINDINGS_PRESENT"}},
            "findings": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            local = Path(directory) / "local.json"
            published = Path(directory) / "published.json"
            write_json(report, local)
            write_json(report, published, published=True)
            local_id = json.loads(local.read_text())["scan"]["account_id"]
            published_id = json.loads(published.read_text())["scan"]["account_id"]
        self.assertEqual("123456789012", local_id)
        self.assertEqual("1234****9012", published_id)
        self.assertEqual("1234****9012", mask_account_id("123456789012"))

    def test_scanner_uses_only_read_calls_and_surfaces_known_findings(self):
        session = FakeSession()
        report = scan_account(session=session)

        checks = {finding["check_id"] for finding in report["findings"]}
        self.assertIn("s3-default-encryption", checks)
        self.assertIn("ec2-public-ingress", checks)
        self.assertIn("ec2-unencrypted-ebs-volume", checks)
        self.assertEqual("1.2", report["schema_version"])
        self.assertTrue(report["scan"]["read_only"])
        self.assertEqual("123456789012", report["scan"]["account_id"])
        self.assertEqual(0, len(session.put_calls))
        for finding in report["findings"]:
            for field in (
                "finding_id",
                "check_id",
                "service",
                "resource_id",
                "title",
                "description",
                "severity",
                "evidence",
                "remediation",
                "scan_timestamp",
                "account_id",
                "region",
                "status",
                "business_impact",
            ):
                self.assertIn(field, finding)
                self.assertTrue(finding[field])
        finding_ids = [item["finding_id"] for item in report["findings"]]
        self.assertEqual(len(finding_ids), len(set(finding_ids)))
        repeated = scan_account(session=FakeSession())
        self.assertEqual(
            finding_ids,
            [item["finding_id"] for item in repeated["findings"]],
        )
        mapped = next(
            item for item in report["findings"] if item["check_id"] == "s3-default-encryption"
        )
        self.assertIsNone(mapped["cis_control"])
        self.assertEqual("UNVERIFIED", mapped["cis_mapping_status"])
        self.assertEqual(
            "CIS AWS Foundations 2.1.4",
            mapped["legacy_cis_reference"],
        )
        self.assertIn("security_summary", report)
        self.assertEqual(
            "MAPPINGS_UNVERIFIED",
            report["security_summary"]["frameworks"]["cis_aws_foundations"]["status"],
        )

    def test_scanner_refuses_non_approved_region_before_aws_calls(self):
        with self.assertRaisesRegex(ValueError, "locked to us-east-1"):
            scan_account(session=object(), region="us-west-2")

    def test_permission_error_is_returned_as_explicit_error_check_result(self):
        class DeniedSession(FakeSession):
            def client(self, name, region_name):
                if name == "sts":
                    return self.sts
                if name in {"s3", "s3control", "ec2", "cloudtrail", "iam", "kms"}:

                    class DeniedClient:
                        def __getattr__(self, _operation):
                            def denied(**_kwargs):
                                raise aws_error("AccessDenied")

                            return denied

                    return DeniedClient()
                raise AssertionError(f"Unexpected AWS client: {name}")

        report = scan_account(session=DeniedSession())
        error_results = [item for item in report["check_results"] if item["status"] == "ERROR"]
        self.assertGreaterEqual(len(error_results), 1)
        self.assertIn("error_code", error_results[0])
        self.assertTrue(all("PASSED" not in item["status"] for item in error_results))

    def test_honeypot_listener_exception_is_explicit_and_does_not_hide_other_findings(self):
        report = {
            "findings": [
                {
                    "check_id": "ec2-public-ingress",
                    "resource_id": "sg-123",
                    "evidence": {"group_name": "honeypot-soc-dev-linux-honeypot"},
                    "disposition": "FINDING",
                },
                {
                    "check_id": "ec2-unencrypted-ebs-volume",
                    "resource_id": "vol-123",
                    "evidence": {},
                    "disposition": "FINDING",
                },
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exceptions.json"
            path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "exceptions": [
                            {
                                "id": "HONEY-LISTENER-EC2-001",
                                "check_id": "ec2-public-ingress",
                                "resource_id": "*",
                                "group_name": "honeypot-soc-dev-*",
                                "owner": "Workload security owner",
                                "reason": "Intentional decoy listener",
                                "created_date": "2026-12-04",
                                "expires_at": "2027-02-02",
                                "evidence_link": "docs/live-evidence/README.md",
                                "approved_by": "Security reviewer",
                                "approval_reference": (
                                    "https://github.com/Bigsnack7/Terraform-Honeypot_Lab/pull/1"
                                ),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            report = apply_exceptions(report, path)

        self.assertEqual(
            "ACCEPTED_EXCEPTION",
            report["findings"][0]["disposition"],
        )
        self.assertEqual("Security reviewer", report["findings"][0]["exception"]["approved_by"])
        self.assertIn("approval_reference", report["findings"][0]["exception"])
        self.assertEqual("FINDING", report["findings"][1]["disposition"])

    def test_critical_findings_cannot_be_suppressed_by_an_exception(self):
        report = {
            "findings": [
                {
                    "check_id": "ec2-public-ingress",
                    "resource_id": "sg-123",
                    "severity": "CRITICAL",
                    "evidence": {"group_name": "honeypot-soc-dev-linux-honeypot"},
                    "disposition": "FINDING",
                }
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exceptions.json"
            path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "exceptions": [
                            {
                                "id": "HONEY-LISTENER-EC2-001",
                                "check_id": "ec2-public-ingress",
                                "resource_id": "*",
                                "group_name": "honeypot-soc-dev-*",
                                "owner": "Workload security owner",
                                "reason": "Intentional decoy listener",
                                "created_date": "2026-12-04",
                                "expires_at": "2027-02-02",
                                "evidence_link": "docs/live-evidence/README.md",
                                "approved_by": "Security reviewer",
                                "approval_reference": (
                                    "https://github.com/Bigsnack7/Terraform-Honeypot_Lab/pull/1"
                                ),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            report = apply_exceptions(report, path)

        self.assertEqual("FINDING", report["findings"][0]["disposition"])

    def test_exception_without_approval_metadata_does_not_suppress_finding(self):
        report = {
            "findings": [
                {
                    "check_id": "ec2-public-ingress",
                    "resource_id": "sg-123",
                    "severity": "HIGH",
                    "evidence": {"group_name": "honeypot-soc-dev-linux-honeypot"},
                    "disposition": "FINDING",
                }
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exceptions.yaml"
            path.write_text(
                """
schema_version: "1.0"
exceptions:
  - id: HONEY-LISTENER
    check_id: ec2-public-ingress
    resource_id: "*"
    group_name: honeypot-soc-dev-*
    owner: Workload security owner
    reason: Intentional decoy listener
    created_date: "2026-12-04"
    expires_at: "2027-02-02"
    evidence_link: docs/live-evidence/README.md
""",
                encoding="utf-8",
            )
            report = apply_exceptions(report, path)

        self.assertEqual("FINDING", report["findings"][0]["disposition"])
        self.assertEqual(
            "Malformed exception; missing approved_by,approval_reference",
            report["exceptions"]["violations"][0]["error"],
        )

    def test_expired_exception_is_reported_as_a_gate_violation(self):
        report = {"findings": []}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exceptions.yaml"
            path.write_text(
                """
schema_version: "1.0"
exceptions:
  - id: EXPIRED
    check_id: ec2-public-ingress
    resource_id: "*"
    owner: Test owner
    reason: Expired test
    created_date: "2025-01-01"
    expires_at: "2025-02-01"
    evidence_link: docs/live-evidence/README.md
    approved_by: Security reviewer
    approval_reference: https://github.com/Bigsnack7/Terraform-Honeypot_Lab/pull/1
""",
                encoding="utf-8",
            )
            report = apply_exceptions(report, path)
        self.assertGreaterEqual(
            len(report["exceptions"]["violations"]),
            1,
        )

    def test_s3_access_denial_is_not_reported_as_missing_configuration(self):
        class DeniedS3Control:
            def get_public_access_block(self, **request):
                if request.get("AccountId") != "123456789012":
                    raise AssertionError("Unexpected account-level S3 control lookup")
                raise aws_error("AccessDenied")

        with self.assertRaises(ClientError):
            scan_s3(FakeS3(), DeniedS3Control(), "123456789012")

    def test_account_level_public_access_block_covers_incomplete_bucket_settings(self):
        client = FakeS3()

        def missing_bucket_block(**request):
            self.assertEqual("example-bucket", request.get("Bucket"))
            raise aws_error("NoSuchPublicAccessBlockConfiguration")

        client.get_public_access_block = missing_bucket_block
        self.assertNotIn(
            "s3-public-access-block",
            {finding.check_id for finding in scan_s3(client, FakeS3Control(), "123456789012")},
        )

    def test_cloudtrail_absence_is_critical(self):
        class NoTrails:
            def describe_trails(self, includeShadowTrails):
                if includeShadowTrails:
                    raise AssertionError("Unexpected CloudTrail lookup")
                return {"trailList": []}

        findings = scan_cloudtrail(NoTrails())
        self.assertEqual("CRITICAL", findings[0].severity)
        self.assertEqual("cloudtrail-no-trail", findings[0].check_id)

    def test_cloudtrail_detects_missing_management_event_capture(self):
        class NoManagementEvents(FakeCloudTrail):
            def get_event_selectors(self, **_request):
                return {
                    "EventSelectors": [
                        {
                            "IncludeManagementEvents": True,
                            "ReadWriteType": "WriteOnly",
                        }
                    ]
                }

        findings = scan_cloudtrail(NoManagementEvents())
        finding = next(
            item for item in findings if item.check_id == "cloudtrail-management-events-disabled"
        )
        self.assertEqual("HIGH", finding.severity)
        self.assertTrue(finding.business_impact)

    def test_cloudtrail_accepts_separate_read_and_write_management_selectors(self):
        class SplitManagementEvents(FakeCloudTrail):
            def get_event_selectors(self, **_request):
                return {
                    "EventSelectors": [
                        {
                            "IncludeManagementEvents": True,
                            "ReadWriteType": "ReadOnly",
                        },
                        {
                            "IncludeManagementEvents": True,
                            "ReadWriteType": "WriteOnly",
                        },
                    ]
                }

        findings = scan_cloudtrail(SplitManagementEvents())
        self.assertNotIn(
            "cloudtrail-management-events-disabled",
            {finding.check_id for finding in findings},
        )

    def test_cloudtrail_empty_selectors_preserve_default_management_logging(self):
        class DefaultManagementEvents(FakeCloudTrail):
            def get_event_selectors(self, **_request):
                return {"EventSelectors": [], "AdvancedEventSelectors": []}

        findings = scan_cloudtrail(DefaultManagementEvents())
        self.assertNotIn(
            "cloudtrail-management-events-disabled",
            {finding.check_id for finding in findings},
        )

    def test_cloudtrail_does_not_treat_read_only_advanced_selector_as_complete(self):
        class ReadOnlyAdvancedEvents(FakeCloudTrail):
            def get_event_selectors(self, **_request):
                return {
                    "AdvancedEventSelectors": [
                        {
                            "FieldSelectors": [
                                {"Field": "eventCategory", "Equals": ["Management"]},
                                {"Field": "readOnly", "Equals": ["true"]},
                            ]
                        }
                    ]
                }

        findings = scan_cloudtrail(ReadOnlyAdvancedEvents())
        self.assertIn(
            "cloudtrail-management-events-disabled",
            {finding.check_id for finding in findings},
        )

    def test_ec2_pagination_reads_all_volumes(self):
        class PaginatedEC2(FakeEC2):
            def get_paginator(self, operation):
                if operation == "describe_security_groups":
                    return FakePaginator([])
                if operation == "describe_volumes":
                    return FakePaginator(
                        [
                            {"Volumes": []},
                            {
                                "Volumes": [
                                    {
                                        "VolumeId": "vol-second",
                                        "Encrypted": False,
                                        "Attachments": [],
                                    }
                                ]
                            },
                        ]
                    )
                if operation in {"describe_instances", "describe_snapshots"}:
                    return FakePaginator([])
                raise AssertionError(f"Unexpected EC2 paginator: {operation}")

        client = PaginatedEC2()
        findings = scan_ec2(client)
        self.assertIn("vol-second", {item.resource_id for item in findings})

    def test_scanner_reports_public_snapshot_permissions(self):
        class PublicSnapshotEC2(FakeEC2):
            def get_paginator(self, operation):
                if operation == "describe_security_groups":
                    return FakePaginator([])
                if operation == "describe_volumes":
                    return FakePaginator([])
                if operation == "describe_instances":
                    return FakePaginator([])
                if operation == "describe_snapshots":
                    return FakePaginator(
                        [
                            {
                                "Snapshots": [
                                    {
                                        "SnapshotId": "snap-public",
                                        "VolumeId": "vol-source",
                                        "Encrypted": True,
                                        "State": "completed",
                                    }
                                ]
                            }
                        ]
                    )
                raise AssertionError(f"Unexpected EC2 paginator: {operation}")

            def describe_snapshot_attribute(self, **request):
                self.assert_snapshot = request["SnapshotId"]
                return {"CreateVolumePermissions": [{"Group": "all"}]}

        findings = scan_ec2(PublicSnapshotEC2())
        finding = next(item for item in findings if item.check_id == "ebs-snapshot-public")
        self.assertEqual("snap-public", finding.resource_id)
        self.assertEqual("HIGH", finding.severity)
        self.assertIn("public_permission", finding.evidence)
        self.assertTrue(finding.business_impact)

    def test_vpc_scanner_reports_missing_telemetry_and_public_subnets(self):
        class VPCClient:
            def get_paginator(self, operation):
                pages = {
                    "describe_vpcs": [{"Vpcs": [{"VpcId": "vpc-1"}]}],
                    "describe_flow_logs": [
                        {
                            "FlowLogs": [
                                {
                                    "FlowLogId": "fl-1",
                                    "ResourceId": "vpc-1",
                                    "FlowLogStatus": "ACTIVE",
                                    "DeliverLogsStatus": "FAILED",
                                }
                            ]
                        }
                    ],
                    "describe_subnets": [
                        {
                            "Subnets": [
                                {
                                    "SubnetId": "subnet-public",
                                    "VpcId": "vpc-1",
                                    "MapPublicIpOnLaunch": True,
                                },
                                {
                                    "SubnetId": "subnet-private",
                                    "VpcId": "vpc-1",
                                    "MapPublicIpOnLaunch": True,
                                },
                            ]
                        }
                    ],
                    "describe_route_tables": [
                        {
                            "RouteTables": [
                                {
                                    "VpcId": "vpc-1",
                                    "RouteTableId": "rtb-main",
                                    "Associations": [{"Main": True, "RouteTableId": "rtb-main"}],
                                    "Routes": [
                                        {
                                            "DestinationCidrBlock": "0.0.0.0/0",
                                            "GatewayId": "igw-1",
                                            "State": "active",
                                        }
                                    ],
                                },
                                {
                                    "VpcId": "vpc-1",
                                    "RouteTableId": "rtb-private",
                                    "Associations": [{"SubnetId": "subnet-private", "Main": False}],
                                    "Routes": [],
                                },
                            ]
                        }
                    ],
                }
                return FakePaginator(pages[operation])

        findings = scan_vpc(VPCClient(), "us-east-1")
        self.assertEqual(
            {"vpc-flow-logs-disabled", "vpc-public-subnet"},
            {item.check_id for item in findings},
        )
        self.assertEqual(
            ["subnet-public"],
            [item.resource_id for item in findings if item.check_id == "vpc-public-subnet"],
        )
        self.assertTrue(all(item.business_impact for item in findings))

    def test_kms_scanner_reports_disabled_rotation_and_wildcard_key_trust(self):
        class KMSClient:
            def get_paginator(self, operation):
                if operation != "list_keys":
                    raise AssertionError(f"Unexpected KMS paginator: {operation}")
                return FakePaginator([{"Keys": [{"KeyId": "key-1"}]}])

            def describe_key(self, **_request):
                return {
                    "KeyMetadata": {
                        "KeyId": "key-1",
                        "Arn": "arn:aws:kms:us-east-1:123456789012:key/key-1",
                        "KeyManager": "CUSTOMER",
                        "KeyState": "Enabled",
                        "KeySpec": "SYMMETRIC_DEFAULT",
                        "KeyUsage": "ENCRYPT_DECRYPT",
                        "Origin": "AWS_KMS",
                    }
                }

            def get_key_rotation_status(self, **_request):
                return {"KeyRotationEnabled": False}

            def get_key_policy(self, **_request):
                return {
                    "Policy": json.dumps(
                        {
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": "*",
                                    "Action": "kms:Decrypt",
                                    "Resource": "*",
                                }
                            ]
                        }
                    )
                }

        findings = scan_kms(KMSClient())
        self.assertEqual(
            {"kms-key-rotation-disabled", "kms-key-policy-wildcard-principal"},
            {item.check_id for item in findings},
        )
        self.assertTrue(all(item.business_impact for item in findings))

    def test_iam_scanner_reviews_inactive_users_policies_and_role_trust(self):
        class IAMClient:
            def get_paginator(self, operation):
                pages = {
                    "list_users": [
                        {
                            "Users": [
                                {
                                    "UserName": "dormant",
                                    "Arn": "arn:aws:iam::123456789012:user/dormant",
                                    "PasswordLastUsed": datetime.now(timezone.utc)
                                    - timedelta(days=100),
                                }
                            ]
                        }
                    ],
                    "list_groups": [
                        {
                            "Groups": [
                                {
                                    "GroupName": "developers",
                                    "Arn": "arn:aws:iam::123456789012:group/developers",
                                }
                            ]
                        }
                    ],
                    "list_roles": [
                        {
                            "Roles": [
                                {
                                    "RoleName": "open-trust",
                                    "Arn": "arn:aws:iam::123456789012:role/open-trust",
                                    "AssumeRolePolicyDocument": {
                                        "Statement": [
                                            {
                                                "Effect": "Allow",
                                                "Principal": "*",
                                                "Action": "sts:AssumeRole",
                                            }
                                        ]
                                    },
                                },
                                {
                                    "RoleName": "vendor-access",
                                    "Arn": "arn:aws:iam::123456789012:role/vendor-access",
                                    "AssumeRolePolicyDocument": {
                                        "Statement": [
                                            {
                                                "Effect": "Allow",
                                                "Principal": {
                                                    "AWS": "arn:aws:iam::210987654321:root"
                                                },
                                                "Action": "sts:AssumeRole",
                                                "Condition": {
                                                    "StringEquals": {
                                                        "sts:ExternalId": "approved-vendor"
                                                    }
                                                },
                                            }
                                        ]
                                    },
                                },
                            ]
                        }
                    ],
                    "list_attached_group_policies": [{"AttachedPolicies": []}],
                    "list_attached_role_policies": [{"AttachedPolicies": []}],
                    "list_attached_user_policies": [
                        {
                            "AttachedPolicies": [
                                {
                                    "PolicyArn": "arn:aws:iam::123456789012:policy/broad",
                                    "PolicyName": "broad",
                                }
                            ]
                        }
                    ],
                    "list_groups_for_user": [
                        {
                            "Groups": [
                                {
                                    "GroupName": "developers",
                                    "Arn": "arn:aws:iam::123456789012:group/developers",
                                }
                            ]
                        }
                    ],
                    "list_group_policies": [{"PolicyNames": ["modify-role"]}],
                    "list_role_policies": [{"PolicyNames": []}],
                    "list_user_policies": [{"PolicyNames": ["inline-read"]}],
                    "list_access_keys": [
                        {
                            "AccessKeyMetadata": [
                                {
                                    "AccessKeyId": "AKIAOLDKEY",
                                    "Status": "Active",
                                    "CreateDate": datetime.now(timezone.utc) - timedelta(days=100),
                                },
                                {
                                    "AccessKeyId": "AKIARECENTUSE",
                                    "Status": "Active",
                                    "CreateDate": datetime.now(timezone.utc) - timedelta(days=120),
                                },
                            ]
                        }
                    ],
                }
                return FakePaginator(pages[operation])

            def get_policy(self, **_request):
                return {
                    "Policy": {
                        "PolicyName": "broad",
                        "DefaultVersionId": "v1",
                        "AttachmentCount": 1,
                    }
                }

            def get_policy_version(self, **_request):
                return {
                    "PolicyVersion": {
                        "Document": {
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": "s3:Get*",
                                    "Resource": "*",
                                },
                            ]
                        }
                    }
                }

            def get_account_password_policy(self):
                return {
                    "PasswordPolicy": {
                        "MinimumPasswordLength": 14,
                        "RequireSymbols": True,
                        "RequireNumbers": True,
                        "RequireUppercaseCharacters": True,
                        "RequireLowercaseCharacters": True,
                    }
                }

            def get_login_profile(self, **_request):
                raise aws_error("NoSuchEntity")

            def get_user_policy(self, **_request):
                return {
                    "PolicyDocument": {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "s3:Get*",
                                "Resource": "*",
                            },
                            {
                                "Effect": "Allow",
                                "Action": "iam:PassRole",
                                "Resource": "arn:aws:iam::123456789012:role/target",
                            },
                        ]
                    }
                }

            def get_group_policy(self, **_request):
                return {
                    "PolicyDocument": {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "iam:PutRolePolicy",
                                "Resource": "arn:aws:iam::123456789012:role/target",
                            }
                        ]
                    }
                }

            def get_access_key_last_used(self, **_request):
                if _request["AccessKeyId"] == "AKIARECENTUSE":
                    return {
                        "AccessKeyLastUsed": {
                            "LastUsedDate": datetime.now(timezone.utc) - timedelta(days=1)
                        }
                    }
                return {"AccessKeyLastUsed": {}}

        findings = scan_iam(IAMClient(), "123456789012")
        self.assertEqual(
            {
                "iam-wildcard-policy",
                "iam-wildcard-resource",
                "iam-privilege-escalation-path",
                "iam-inactive-console-credential",
                "iam-unused-access-key",
                "iam-long-lived-access-key",
                "iam-risky-role-trust-policy",
                "iam-cross-account-role-trust",
            },
            {item.check_id for item in findings},
        )
        self.assertTrue(all(item.business_impact for item in findings))
        external_trust = next(
            item for item in findings if item.check_id == "iam-cross-account-role-trust"
        )
        self.assertEqual("MEDIUM", external_trust.severity)
        self.assertEqual(
            "210987654321",
            external_trust.evidence["external_account_ids"][0],
        )
        self.assertTrue(
            any(
                source.get("policy", {}).get("inline_policy_name") == "inline-read"
                for finding in findings
                for source in finding.evidence.get("policy_statements", [])
            )
        )
        escalation = next(
            item for item in findings if item.check_id == "iam-privilege-escalation-path"
        )
        self.assertTrue(
            any(
                permission["policy"].get("inherited_from_group", {}).get("GroupName")
                == "developers"
                for combination in escalation.evidence["permission_combinations"]
                for permission in (
                    combination["first_permission"],
                    combination["second_permission"],
                )
            )
        )

    def test_iam_policy_risk_distinguishes_scoped_wildcards_from_admin(self):
        scoped = analyze_policy_findings(
            "arn:aws:iam::123456789012:role/app",
            [
                {
                    "inline_policy_name": "bucket-reader",
                    "document": {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "s3:Get*",
                            "Resource": "arn:aws:s3:::app-data/*",
                        }
                    },
                }
            ],
        )
        wildcard = next(item for item in scoped if item.check_id == "iam-wildcard-policy")
        self.assertEqual("LOW", wildcard.severity)
        self.assertNotIn(
            "iam-admin-access",
            {item.check_id for item in scoped},
        )
        self.assertNotIn(
            "iam-wildcard-resource",
            {item.check_id for item in scoped},
        )

        administrator = analyze_policy_findings(
            "arn:aws:iam::123456789012:role/app",
            [
                {
                    "policy_arn": "arn:aws:iam::123456789012:policy/admin",
                    "document": {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "*",
                            "Resource": "*",
                        }
                    },
                }
            ],
        )
        admin = next(item for item in administrator if item.check_id == "iam-admin-access")
        self.assertEqual("CRITICAL", admin.severity)

        conditional = analyze_policy_findings(
            "arn:aws:iam::123456789012:role/app",
            [
                {
                    "inline_policy_name": "conditional-admin",
                    "document": {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": "*",
                            "Resource": "*",
                            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                        }
                    },
                }
            ],
        )
        self.assertIn(
            "iam-conditional-admin-access",
            {item.check_id for item in conditional},
        )
        self.assertNotIn(
            "iam-admin-access",
            {item.check_id for item in conditional},
        )

    def test_iam_escalation_combination_requires_intersecting_resource_scope(self):
        policies = [
            {
                "inline_policy_name": "role-writer",
                "document": {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "iam:PutRolePolicy",
                        "Resource": "arn:aws:iam::123456789012:role/role-a",
                    }
                },
            },
            {
                "inline_policy_name": "role-passer",
                "document": {
                    "Statement": {
                        "Effect": "Allow",
                        "Action": "iam:PassRole",
                        "Resource": "arn:aws:iam::123456789012:role/role-b",
                    }
                },
            },
        ]
        findings = analyze_privilege_escalation(
            "arn:aws:iam::123456789012:user/operator",
            policies,
        )
        self.assertEqual([], findings)

        policies[1]["document"]["Statement"]["Resource"] = "arn:aws:iam::123456789012:role/role-a"
        findings = analyze_privilege_escalation(
            "arn:aws:iam::123456789012:user/operator",
            policies,
        )
        self.assertEqual(
            ["iam-privilege-escalation-path"],
            [item.check_id for item in findings],
        )

    def test_s3_reports_public_acl_policy_and_missing_transport_deny(self):
        class ExposedS3(FakeS3):
            def get_public_access_block(self, **_request):
                return {
                    "PublicAccessBlockConfiguration": {
                        "BlockPublicAcls": False,
                        "IgnorePublicAcls": False,
                        "BlockPublicPolicy": False,
                        "RestrictPublicBuckets": False,
                    }
                }

            def get_bucket_acl(self, **_request):
                return {
                    "Grants": [
                        {
                            "Permission": "READ",
                            "Grantee": {
                                "Type": "Group",
                                "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
                            },
                        }
                    ]
                }

            def get_bucket_policy_status(self, **_request):
                return {"PolicyStatus": {"IsPublic": True}}

            def get_bucket_policy(self, **_request):
                return {
                    "Policy": json.dumps(
                        {
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": "*",
                                    "Action": "s3:GetObject",
                                    "Resource": "arn:aws:s3:::example-bucket/*",
                                }
                            ]
                        }
                    )
                }

        class NoAccountBlock:
            def get_public_access_block(self, **_request):
                return {
                    "PublicAccessBlockConfiguration": {
                        "BlockPublicAcls": False,
                        "IgnorePublicAcls": False,
                        "BlockPublicPolicy": False,
                        "RestrictPublicBuckets": False,
                    }
                }

        encryption = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}
        findings = scan_s3(ExposedS3(encryption=encryption), NoAccountBlock(), "123456789012")
        self.assertTrue(
            {
                "s3-public-bucket-acl",
                "s3-bucket-policy-public",
                "s3-insecure-transport-not-denied",
            }.issubset({item.check_id for item in findings})
        )
        self.assertTrue(all(item.business_impact for item in findings))

    def test_risk_score_and_severity_gate_are_deterministic(self):
        high = Finding("x", "s3", "bucket", "high", "title", "detail", "fix", {})
        medium = Finding("y", "ec2", "volume", "medium", "title", "detail", "fix", {})

        self.assertEqual(78, calculate_risk([high, medium])["score"])
        self.assertTrue(gate_failed([high, medium], "high"))
        self.assertFalse(gate_failed([medium], "high"))

    def test_report_outputs_have_json_and_audit_jsonl_records(self):
        report = {
            "schema_version": "1.0",
            "tool": "AWS SentinelForge",
            "scan": {"account_id": "123456789012", "region": "us-east-1"},
            "risk": calculate_risk([]),
            "security_summary": {"overall_posture": {"status": "FINDINGS_PRESENT"}},
            "findings": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            json_path = Path(directory) / "report.json"
            jsonl_path = Path(directory) / "audit.jsonl"
            write_json(report, json_path)
            write_jsonl(report, jsonl_path)
            self.assertEqual(report, json.loads(json_path.read_text(encoding="utf-8")))
            records = [
                json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines()
            ]
        self.assertEqual(["scan_summary"], [item["record_type"] for item in records])
        self.assertEqual(
            report["security_summary"],
            records[0]["security_summary"],
        )

    def test_remediator_defaults_to_dry_run_and_requires_allowlist(self):
        session = FakeSession()
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"}):
            with tempfile.TemporaryDirectory() as directory:
                audit_path = Path(directory) / "audit.jsonl"
                result = remediate_s3_default_encryption(
                    bucket="example-bucket",
                    expected_account="123456789012",
                    confirm_account=None,
                    confirm_bucket=None,
                    apply=False,
                    session=session,
                    audit_path=audit_path,
                    reason="test plan",
                )
                self.assertEqual("planned", result["status"])
                self.assertEqual(0, len(session.put_calls))
                self.assertEqual("remediation", json.loads(audit_path.read_text())["record_type"])

    def test_remediator_apply_requires_dual_confirmation_and_account_match(self):
        session = FakeSession()
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"}):
            with self.assertRaisesRegex(ValueError, "exact"):
                remediate_s3_default_encryption(
                    "example-bucket",
                    "123456789012",
                    None,
                    None,
                    True,
                    session=session,
                    confirm_action=None,
                    reason="test apply",
                )
            with self.assertRaisesRegex(ValueError, "does not match"):
                remediate_s3_default_encryption(
                    "example-bucket",
                    "000000000000",
                    "000000000000",
                    "example-bucket",
                    True,
                    session=session,
                    confirm_action="SET_DEFAULT_ENCRYPTION:example-bucket",
                    reason="test apply",
                )
        self.assertEqual(0, len(session.put_calls))

    def test_remediator_rejects_bucket_outside_approved_region(self):
        session = FakeSession(bucket_region="us-west-2")
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"}):
            with self.assertRaisesRegex(ValueError, "outside the approved region"):
                remediate_s3_default_encryption(
                    "example-bucket",
                    "123456789012",
                    None,
                    None,
                    False,
                    session=session,
                    reason="test plan",
                )
        self.assertEqual(0, len(session.put_calls))

    def test_remediator_applies_only_to_allowlisted_bucket_and_audits_change(self):
        session = FakeSession()
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"}):
            with tempfile.TemporaryDirectory() as directory:
                audit_path = Path(directory) / "audit.jsonl"
                result = remediate_s3_default_encryption(
                    bucket="example-bucket",
                    expected_account="123456789012",
                    confirm_account="123456789012",
                    confirm_bucket="example-bucket",
                    apply=True,
                    session=session,
                    audit_path=audit_path,
                    rollback_path=Path(directory) / "rollback.json",
                    confirm_action="SET_DEFAULT_ENCRYPTION:example-bucket",
                    reason="test apply",
                )
                self.assertEqual("applied", result["status"])
                self.assertEqual(
                    "AES256",
                    session.put_calls[0]["ServerSideEncryptionConfiguration"]["Rules"][0][
                        "ApplyServerSideEncryptionByDefault"
                    ]["SSEAlgorithm"],
                )
                self.assertEqual("applied", json.loads(audit_path.read_text())["status"])

    def test_remediator_refuses_protected_resource_and_logs_actor(self):
        session = FakeSession()
        env = {
            "SENTINELFORGE_REMEDIATION_BUCKETS": "honeypot-soc-dev-audit",
            "SENTINELFORGE_PROTECTED_RESOURCE_PATTERNS": ("arn:aws:s3:::honeypot-soc-dev-audit"),
        }
        with patch.dict(os.environ, env):
            with tempfile.TemporaryDirectory() as directory:
                audit_path = Path(directory) / "audit.jsonl"
                with self.assertRaisesRegex(ValueError, "protected"):
                    remediate_s3_default_encryption(
                        bucket="honeypot-soc-dev-audit",
                        expected_account="123456789012",
                        confirm_account="123456789012",
                        confirm_bucket="honeypot-soc-dev-audit",
                        apply=True,
                        session=session,
                        audit_path=audit_path,
                        confirm_action="SET_DEFAULT_ENCRYPTION:honeypot-soc-dev-audit",
                        reason="test protected resource",
                    )
                record = json.loads(audit_path.read_text())
        self.assertEqual("refused-protected", record["status"])
        self.assertIn("actor_arn", record)
        self.assertEqual("BLOCKED", record["result"])

    def test_remediator_refuses_website_dependency_without_stronger_confirmation(self):
        session = FakeSession()
        session.s3.get_bucket_website = lambda **_request: {
            "IndexDocument": {"Suffix": "index.html"}
        }
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"}):
            with tempfile.TemporaryDirectory() as directory:
                audit_path = Path(directory) / "audit.jsonl"
                with self.assertRaisesRegex(ValueError, "website"):
                    remediate_s3_default_encryption(
                        bucket="example-bucket",
                        expected_account="123456789012",
                        confirm_account="123456789012",
                        confirm_bucket="example-bucket",
                        apply=True,
                        session=session,
                        audit_path=audit_path,
                        confirm_action="SET_DEFAULT_ENCRYPTION:example-bucket",
                        reason="test dependency",
                    )
        self.assertEqual(0, len(session.put_calls))

    def test_remediation_can_rollback_captured_prechange_state(self):
        session = FakeSession()
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"}):
            with tempfile.TemporaryDirectory() as directory:
                rollback_path = Path(directory) / "rollback.json"
                audit_path = Path(directory) / "audit.jsonl"
                remediate_s3_default_encryption(
                    bucket="example-bucket",
                    expected_account="123456789012",
                    confirm_account="123456789012",
                    confirm_bucket="example-bucket",
                    apply=True,
                    session=session,
                    audit_path=audit_path,
                    rollback_path=rollback_path,
                    confirm_action="SET_DEFAULT_ENCRYPTION:example-bucket",
                    reason="test apply",
                )
                result = rollback_s3_default_encryption(
                    bucket="example-bucket",
                    expected_account="123456789012",
                    confirm_account="123456789012",
                    confirm_bucket="example-bucket",
                    confirm_action="ROLLBACK_DEFAULT_ENCRYPTION:example-bucket",
                    rollback_path=rollback_path,
                    audit_path=audit_path,
                    session=session,
                    reason="test rollback",
                )
        self.assertEqual("rolled-back", result["status"])
        self.assertTrue(any("delete_bucket_encryption" in call for call in session.put_calls))

    def test_s3_public_access_and_versioning_actions_are_dry_run_by_default(self):
        session = FakeSession()
        session.s3.public_access_block = {
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        }
        session.s3.versioning = {"Status": "Suspended"}
        with patch.dict(
            os.environ,
            {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"},
        ):
            with tempfile.TemporaryDirectory() as directory:
                public = remediate_s3_public_access_block(
                    bucket="example-bucket",
                    expected_account="123456789012",
                    confirm_account=None,
                    confirm_action=None,
                    apply=False,
                    session=session,
                    audit_path=Path(directory) / "audit.jsonl",
                    reason="test plan",
                )
                versioning = remediate_s3_versioning(
                    bucket="example-bucket",
                    expected_account="123456789012",
                    confirm_account=None,
                    confirm_action=None,
                    apply=False,
                    session=session,
                    audit_path=Path(directory) / "audit.jsonl",
                    reason="test plan",
                )
        self.assertEqual("PLANNED", public["result"])
        self.assertEqual("PLANNED", versioning["result"])
        self.assertEqual(0, len(session.put_calls))

    def test_ebs_default_encryption_requires_region_action_confirmation(self):
        session = FakeSession()
        with self.assertRaisesRegex(ValueError, "exact"):
            remediate_ebs_default_encryption(
                expected_account="123456789012",
                confirm_account="123456789012",
                confirm_action=None,
                apply=True,
                session=session,
                reason="test apply",
            )
        session.ec2.ebs_encryption_enabled = False
        with tempfile.TemporaryDirectory() as directory:
            result = remediate_ebs_default_encryption(
                expected_account="123456789012",
                confirm_account="123456789012",
                confirm_action="ENABLE_EBS_DEFAULT_ENCRYPTION:us-east-1",
                apply=True,
                session=session,
                audit_path=Path(directory) / "audit.jsonl",
                rollback_path=Path(directory) / "rollback.json",
                reason="test apply",
            )
        self.assertEqual("applied", result["status"])

    def test_iam_role_policy_detachment_is_allowlisted_audited_and_rollbackable(self):
        session = FakeSession()
        policy_arn = "arn:aws:iam::123456789012:policy/legacy-admin"
        session.iam.attached_policies = [
            {
                "PolicyArn": policy_arn,
                "PolicyName": "legacy-admin",
                "CreateDate": datetime(2024, 1, 1, tzinfo=timezone.utc),
            }
        ]
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_IAM_ROLES": "app"}):
            with tempfile.TemporaryDirectory() as directory:
                rollback_path = Path(directory) / "rollback.json"
                audit_path = Path(directory) / "audit.jsonl"
                original_policies = list(session.iam.attached_policies)
                plan = remediate_iam_role_policy_attachment(
                    role_name="app",
                    policy_arn=policy_arn,
                    expected_account="123456789012",
                    confirm_account=None,
                    confirm_action=None,
                    apply=False,
                    session=session,
                    audit_path=audit_path,
                    reason="test plan",
                )
                self.assertEqual("planned", plan["status"])
                self.assertEqual("plan", plan["mode"])
                self.assertEqual(original_policies, session.iam.attached_policies)

                applied = remediate_iam_role_policy_attachment(
                    role_name="app",
                    policy_arn=policy_arn,
                    expected_account="123456789012",
                    confirm_account="123456789012",
                    confirm_action=f"DETACH_IAM_ROLE_POLICY:app:{policy_arn}",
                    apply=True,
                    session=session,
                    audit_path=audit_path,
                    rollback_path=rollback_path,
                    reason="approved test change",
                )
                self.assertEqual("applied", applied["status"])
                self.assertEqual([], session.iam.attached_policies)
                self.assertTrue(rollback_path.is_file())
                rollback = rollback_iam_role_policy_attachment(
                    role_name="app",
                    policy_arn=policy_arn,
                    expected_account="123456789012",
                    confirm_account="123456789012",
                    confirm_action=f"ATTACH_IAM_ROLE_POLICY:app:{policy_arn}",
                    rollback_path=rollback_path,
                    session=session,
                    audit_path=audit_path,
                    reason="test rollback",
                )
                records = [json.loads(line) for line in audit_path.read_text().splitlines()]
        self.assertEqual("rolled-back", rollback["status"])
        self.assertEqual(
            [policy_arn],
            [item["PolicyArn"] for item in session.iam.attached_policies],
        )
        self.assertEqual("approved test change", records[1]["reason"])
        self.assertEqual(
            "2024-01-01 00:00:00+00:00",
            records[1]["old_state"]["policy"]["CreateDate"],
        )

    def test_iam_trust_policy_plan_apply_and_rollback_refuse_drift(self):
        session = FakeSession()
        original_policy = session.iam.role["AssumeRolePolicyDocument"]
        proposed_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::210987654321:root"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"sts:ExternalId": "approved"}},
                }
            ],
        }
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_IAM_ROLES": "app"}):
            with tempfile.TemporaryDirectory() as directory:
                policy_path = Path(directory) / "trust-policy.json"
                rollback_path = Path(directory) / "rollback.json"
                audit_path = Path(directory) / "audit.jsonl"
                policy_path.write_text(json.dumps(proposed_policy), encoding="utf-8")
                planned = remediate_iam_role_trust_policy(
                    role_name="app",
                    policy_path=policy_path,
                    expected_account="123456789012",
                    confirm_account=None,
                    confirm_action=None,
                    apply=False,
                    session=session,
                    audit_path=audit_path,
                    reason="test plan",
                )
                self.assertEqual("planned", planned["status"])
                self.assertEqual(original_policy, session.iam.role["AssumeRolePolicyDocument"])
                self.assertTrue(
                    planned["required_confirmation"].startswith(
                        "SET_IAM_ROLE_TRUST_POLICY:app:sha256:"
                    )
                )
                with self.assertRaisesRegex(ValueError, "confirmation from the plan"):
                    remediate_iam_role_trust_policy(
                        role_name="app",
                        policy_path=policy_path,
                        expected_account="123456789012",
                        confirm_account="123456789012",
                        confirm_action="SET_IAM_ROLE_TRUST_POLICY:app",
                        apply=True,
                        session=session,
                        audit_path=audit_path,
                        reason="incorrect confirmation",
                    )
                self.assertEqual(original_policy, session.iam.role["AssumeRolePolicyDocument"])

                applied = remediate_iam_role_trust_policy(
                    role_name="app",
                    policy_path=policy_path,
                    expected_account="123456789012",
                    confirm_account="123456789012",
                    confirm_action=planned["required_confirmation"],
                    apply=True,
                    session=session,
                    audit_path=audit_path,
                    rollback_path=rollback_path,
                    reason="approved trust change",
                )
                self.assertEqual("applied", applied["status"])
                self.assertEqual(proposed_policy, session.iam.role["AssumeRolePolicyDocument"])
                rollback_confirmation = json.loads(rollback_path.read_text(encoding="utf-8"))[
                    "rollback_confirmation"
                ]

                session.iam.role["AssumeRolePolicyDocument"] = {"Statement": []}
                with self.assertRaisesRegex(ValueError, "drifted"):
                    rollback_iam_role_trust_policy(
                        role_name="app",
                        expected_account="123456789012",
                        confirm_account="123456789012",
                        confirm_action=rollback_confirmation,
                        rollback_path=rollback_path,
                        session=session,
                        audit_path=audit_path,
                        reason="test rollback",
                    )
                session.iam.role["AssumeRolePolicyDocument"] = proposed_policy
                rolled_back = rollback_iam_role_trust_policy(
                    role_name="app",
                    expected_account="123456789012",
                    confirm_account="123456789012",
                    confirm_action=rollback_confirmation,
                    rollback_path=rollback_path,
                    session=session,
                    audit_path=audit_path,
                    reason="test rollback",
                )
        self.assertEqual("rolled-back", rolled_back["status"])
        self.assertEqual(original_policy, session.iam.role["AssumeRolePolicyDocument"])

    def test_iam_role_remediation_requires_exact_role_allowlist(self):
        session = FakeSession()
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_IAM_ROLES": ""}):
            with self.assertRaisesRegex(ValueError, "not in SENTINELFORGE_REMEDIATION_IAM_ROLES"):
                remediate_iam_role_policy_attachment(
                    role_name="app",
                    policy_arn="arn:aws:iam::123456789012:policy/legacy-admin",
                    expected_account="123456789012",
                    confirm_account=None,
                    confirm_action=None,
                    apply=False,
                    session=session,
                    reason="test allowlist",
                )


if __name__ == "__main__":
    unittest.main()
