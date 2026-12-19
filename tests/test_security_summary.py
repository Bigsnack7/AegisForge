import json
import tempfile
import unittest
from pathlib import Path

from sentinelforge.security_summary import build_security_summary


class SecuritySummaryTests(unittest.TestCase):
    def setUp(self):
        self.findings = [
            {
                "check_id": "iam-admin-access",
                "service": "iam",
                "severity": "HIGH",
            },
            {
                "check_id": "s3-default-encryption",
                "service": "s3",
                "severity": "MEDIUM",
            },
            {
                "check_id": "ec2-public-instance",
                "service": "ec2",
                "severity": "CRITICAL",
            },
            {
                "check_id": "ebs-snapshot-public",
                "service": "ec2",
                "severity": "MEDIUM",
            },
            {
                "check_id": "cloudtrail-not-logging",
                "service": "cloudtrail",
                "severity": "HIGH",
            },
        ]
        self.check_results = [
            {"check": "IAM-POSTURE", "status": "PASSED"},
            {"check": "S3-POSTURE", "status": "PASSED"},
            {"check": "EC2-EBS-POSTURE", "status": "PASSED"},
            {"check": "CLOUDTRAIL-POSTURE", "status": "ERROR", "error_code": "AccessDenied"},
            {"check": "VPC-POSTURE", "status": "PASSED"},
            {"check": "KMS-POSTURE", "status": "PASSED"},
        ]

    def make_summary(self, remediation_audit=None):
        return build_security_summary(
            risk={"score": 64},
            findings=self.findings,
            check_results=self.check_results,
            account_id="123456789012",
            cis_mappings={"iam-admin-access": "CIS AWS Foundations 1.16"},
            cis_metadata={
                "current_version": "7.1.0",
                "version_source": "https://www.cisecurity.org/benchmark/amazon_web_services",
            },
            remediation_audit=remediation_audit,
        )

    def test_summary_separates_internal_posture_from_framework_coverage(self):
        summary = self.make_summary()

        self.assertEqual("ASSESSMENT_INCOMPLETE", summary["overall_posture"]["status"])
        self.assertEqual(64, summary["overall_posture"]["internal_score"])
        self.assertEqual(1, summary["overall_posture"]["checks_with_errors"])
        self.assertEqual(5, summary["overall_posture"]["checks_completed"])
        self.assertEqual(1, summary["overall_posture"]["critical_findings"])
        self.assertEqual(2, summary["overall_posture"]["high_findings"])
        self.assertEqual(1, summary["iam_risk"]["finding_count"])
        self.assertEqual(1, summary["encryption"]["finding_count"])
        self.assertEqual(1, summary["network_exposure"]["finding_count"])
        self.assertEqual("ERROR", summary["logging_coverage"]["cloudtrail_check_status"])
        self.assertEqual(
            "MAPPINGS_UNVERIFIED",
            summary["frameworks"]["cis_aws_foundations"]["status"],
        )
        self.assertEqual(
            ["CIS AWS Foundations 1.16"],
            summary["frameworks"]["cis_aws_foundations"]["unverified_legacy_references"],
        )
        data_protection = next(
            area
            for area in summary["frameworks"]["aws_well_architected_security_pillar"]["areas"]
            if area["name"] == "Data protection"
        )
        self.assertEqual(2, data_protection["finding_count"])
        self.assertEqual(
            0,
            summary["frameworks"]["nist_csf"]["verified_control_mappings"],
        )
        self.assertIn("not formal certification", summary["disclaimer"])

    def test_summary_does_not_call_empty_findings_compliance(self):
        summary = build_security_summary(
            risk={"score": 100},
            findings=[],
            check_results=[{"check": "IAM-POSTURE", "status": "PASSED"}],
            account_id="123456789012",
            cis_mappings={},
            cis_metadata={},
        )

        self.assertEqual(
            "NO_FINDINGS_IN_ASSESSED_CHECKS",
            summary["overall_posture"]["status"],
        )
        self.assertNotEqual("COMPLIANT", summary["overall_posture"]["status"])
        self.assertEqual("NOT_PROVIDED", summary["remediation_progress"]["status"])

    def test_remediation_progress_is_account_scoped_and_aggregated(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "remediation.jsonl"
            records = [
                {
                    "record_type": "remediation",
                    "account_id": "123456789012",
                    "result": "PLANNED",
                    "status": "planned",
                },
                {
                    "record_type": "remediation",
                    "account_id": "123456789012",
                    "result": "SUCCESS",
                    "status": "applied",
                },
                {
                    "record_type": "remediation",
                    "account_id": "999999999999",
                    "result": "SUCCESS",
                    "status": "applied",
                },
            ]
            path.write_text(
                "".join(json.dumps(record) + "\n" for record in records),
                encoding="utf-8",
            )

            progress = self.make_summary(path)["remediation_progress"]

        self.assertEqual("AVAILABLE", progress["status"])
        self.assertEqual(2, progress["records_for_scanned_account"])
        self.assertEqual(1, progress["records_excluded_by_account_scope"])
        self.assertEqual(1, progress["planned"])
        self.assertEqual(1, progress["verified_applied"])

    def test_invalid_remediation_audit_is_not_silently_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "remediation.jsonl"
            path.write_text("{invalid json}\n", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "line 1"):
                self.make_summary(path)


if __name__ == "__main__":
    unittest.main()
