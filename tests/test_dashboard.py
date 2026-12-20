import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException, Request

from sentinelforge.cli import main
from sentinelforge.dashboard import (
    create_app,
    import_investigation_report,
    import_remediation_audit,
    import_remediation_audit_file,
    import_scan_report,
    validate_loopback_host,
)

ACCOUNT_ID = "123456789012"


def scan_report():
    return {
        "schema_version": "1.2",
        "tool": "AWS SentinelForge",
        "scan": {
            "account_id": ACCOUNT_ID,
            "region": "us-east-1",
            "started_at": "2026-12-19T10:00:00+00:00",
            "completed_at": "2026-12-19T10:00:05+00:00",
        },
        "risk": {"score": 72, "by_severity": {"critical": 1, "high": 1}},
        "check_results": [
            {"check": "IAM-POSTURE", "status": "PASSED"},
            {"check": "S3-POSTURE", "status": "PASSED"},
            {"check": "EC2-EBS-POSTURE", "status": "PASSED"},
            {"check": "VPC-POSTURE", "status": "ERROR", "error_code": "AccessDenied"},
        ],
        "security_summary": {
            "overall_posture": {
                "status": "ASSESSMENT_INCOMPLETE",
                "coverage_gaps": [{"check": "VPC-POSTURE", "error_code": "AccessDenied"}],
            },
            "frameworks": {
                "cis_aws_foundations": {
                    "version": "7.1.0",
                    "status": "MAPPINGS_UNVERIFIED",
                    "verified_control_mappings": 0,
                    "note": "Legacy references unverified.",
                },
                "aws_well_architected_security_pillar": {
                    "mapping_type": "Thematic crosswalk.",
                    "areas": [
                        {
                            "name": "Data protection",
                            "assessment_status": "CHECKS_RAN",
                            "finding_count": 1,
                        }
                    ],
                    "note": "Partial scope.",
                },
                "nist_csf": {
                    "version": "2.0",
                    "status": "CONTROL_MAPPING_NOT_VERIFIED",
                    "verified_control_mappings": 0,
                    "note": "No mappings asserted.",
                },
            },
        },
        "findings": [
            {
                "finding_id": "finding-iam-1",
                "service": "iam",
                "check_id": "iam-admin-access",
                "severity": "HIGH",
                "title": "<img src=x onerror=alert(1)>",
                "resource_id": f"arn:aws:iam::{ACCOUNT_ID}:role/admin",
                "description": "=SUM(1,1)",
                "remediation": "Restrict the policy.",
                "evidence": {"policy": {"Action": "*"}},
            },
            {
                "finding_id": "finding-ec2-1",
                "service": "ec2",
                "check_id": "ec2-public-instance",
                "severity": "CRITICAL",
                "title": "Public instance",
                "resource_id": "i-1234567890abcdef0",
                "description": "Public address assigned.",
                "remediation": "Restrict access.",
                "evidence": {"public_ip": "203.0.113.8"},
            },
        ],
    }


def investigation_report():
    return {
        "scan": {
            "account_id": ACCOUNT_ID,
            "region": "us-east-1",
            "started_at": "2026-12-19T11:00:00+00:00",
            "sources": ["CloudTrail Event History management events"],
        },
        "coverage": {"records_received": 1, "processing_errors": []},
        "detections": [
            {
                "detection_id": "det-standalone",
                "event_time": "2026-12-19T10:55:00+00:00",
                "rule_id": "AF-IAM-002",
                "severity": "HIGH",
                "event_name": "CreateAccessKey",
            }
        ],
        "timeline": [
            {
                "event_id": "event-standalone",
                "event_time": "2026-12-19T10:54:00+00:00",
                "event_source": "aws.iam",
                "event_name": "CreateAccessKey",
                "rule_ids": ["AF-IAM-002"],
                "correlations": [],
            }
        ],
    }


class DashboardTests(unittest.TestCase):
    def test_live_scan_is_opt_in_and_imports_read_only_scan_result(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "dashboard.sqlite3"
            disabled_app = create_app(database)
            page_endpoint = next(
                route.endpoint for route in disabled_app.routes if route.path == "/"
            )
            self.assertIn('data-live-scan-enabled="false"', page_endpoint())

            app = create_app(database, enable_live_scan=True)
            page_endpoint = next(route.endpoint for route in app.routes if route.path == "/")
            scan_endpoint = next(
                route.endpoint for route in app.routes if route.path == "/api/scan"
            )
            self.assertIn('data-live-scan-enabled="true"', page_endpoint())
            request = Request(
                {
                    "type": "http",
                    "method": "POST",
                    "scheme": "http",
                    "path": "/api/scan",
                    "query_string": b"",
                    "headers": [
                        (b"host", b"127.0.0.1:8000"),
                        (b"origin", b"http://127.0.0.1:8000"),
                        (b"sec-fetch-site", b"same-origin"),
                    ],
                    "client": ("127.0.0.1", 54321),
                    "server": ("127.0.0.1", 8000),
                }
            )
            report = scan_report()
            for finding in report["findings"]:
                finding["disposition"] = "FINDING"
            with patch("sentinelforge.scanner.scan_account", return_value=report) as scan:
                result = scan_endpoint(request)

            scan.assert_called_once_with(region="us-east-1")

            self.assertEqual("ok", result["status"])
            self.assertEqual(2, result["findings"])
            self.assertEqual("1234****9012", result["account_id"])
            data_endpoint = next(
                route.endpoint
                for route in app.routes
                if route.path == "/api/dashboard"
            )
            self.assertEqual(
                "2026-12-19T10:00:00+00:00",
                data_endpoint()["latest_scan"]["started_at"],
            )

    def test_live_scan_rejects_cross_origin_requests(self):
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(Path(directory) / "dashboard.sqlite3", enable_live_scan=True)
            endpoint = next(route.endpoint for route in app.routes if route.path == "/api/scan")
            request = Request(
                {
                    "type": "http",
                    "method": "POST",
                    "scheme": "http",
                    "path": "/api/scan",
                    "query_string": b"",
                    "headers": [
                        (b"host", b"127.0.0.1:8000"),
                        (b"origin", b"http://attacker.example"),
                        (b"sec-fetch-site", b"cross-site"),
                    ],
                    "client": ("127.0.0.1", 54321),
                    "server": ("127.0.0.1", 8000),
                }
            )
            with self.assertRaises(HTTPException) as error:
                endpoint(request)

        self.assertEqual(403, error.exception.status_code)

    def test_imports_reports_and_serves_account_scoped_dashboard_data(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "dashboard.sqlite3"
            scan = scan_report()
            first = import_scan_report(database, scan)
            duplicate = import_scan_report(database, scan)
            self.assertTrue(first["inserted"])
            self.assertFalse(duplicate["inserted"])

            old_account = deepcopy(scan)
            old_account["scan"]["account_id"] = "999999999999"
            old_account["scan"]["started_at"] = "2026-12-18T10:00:00+00:00"
            old_account["findings"] = []
            import_scan_report(database, old_account)

            investigation = {
                "scan": {
                    "account_id": ACCOUNT_ID,
                    "region": "us-east-1",
                    "started_at": "2026-12-19T11:00:00+00:00",
                    "sources": [
                        "CloudTrail Event History management events",
                        "CloudWatch Logs: /honeypot/dev/web/access",
                    ],
                },
                "coverage": {
                    "records_received": 1,
                    "processing_errors": [],
                    "truncation_by_source": {"cloudtrail": False},
                    "honeypot_web_access": {
                        "status": "ERROR",
                        "log_group": "/honeypot/dev/web/access",
                        "records_received": 0,
                        "processing_errors": [],
                        "error": {
                            "error_code": "AccessDeniedException",
                            "message": f"Denied for account {ACCOUNT_ID}",
                        },
                    },
                },
                "detections": [
                    {
                        "detection_id": "det-1",
                        "event_time": "2026-12-19T10:55:00+00:00",
                        "rule_id": "AF-IAM-002",
                        "severity": "HIGH",
                        "category": "Credential Threat",
                        "risk_score": 90,
                        "event_name": "CreateAccessKey",
                        "recommended_action": "Validate key creation.",
                        "evidence": {"user": "example"},
                    }
                ],
                "timeline": [
                    {
                        "event_id": "web-event-1",
                        "event_time": "2026-12-19T10:54:00+00:00",
                        "event_source": "honeypot.web",
                        "event_name": "POST /admin",
                        "source_ip": "198.51.100.20",
                        "rule_ids": ["AF-WEB-001"],
                        "correlations": [],
                    }
                ],
            }
            import_investigation_report(database, investigation)
            audit = [
                {
                    "record_type": "remediation",
                    "account_id": ACCOUNT_ID,
                    "timestamp": "2026-12-19T12:00:00+00:00",
                    "action": "enable-s3-versioning",
                    "resource": f"arn:aws:s3:::example-{ACCOUNT_ID}",
                    "actor_arn": f"arn:aws:iam::{ACCOUNT_ID}:role/operator",
                    "reason": "Approved change.",
                    "mode": "apply",
                    "status": "applied",
                    "result": "SUCCESS",
                },
                {
                    "record_type": "remediation",
                    "account_id": "1234****9012",
                    "timestamp": "2026-12-19T12:01:00+00:00",
                    "action": "masked-record",
                },
            ]
            self.assertEqual(
                {"inserted": 1, "unscoped": 1},
                import_remediation_audit(database, audit),
            )

            app = create_app(database)

            def route_endpoint(path):
                return next(
                    route.endpoint for route in app.routes if getattr(route, "path", None) == path
                )

            endpoint = next(
                route.endpoint
                for route in app.routes
                if getattr(route, "path", None) == "/api/dashboard"
            )
            data = endpoint()
            json_export = route_endpoint("/exports/latest.json")()
            jsonl_export = route_endpoint("/exports/latest.jsonl")()
            csv_export = route_endpoint("/exports/latest.csv")()
            html_export = route_endpoint("/exports/latest.html")()

        self.assertTrue(data["has_data"])
        self.assertEqual("1234****9012", data["latest_scan"]["account_id"])
        self.assertEqual(72, data["latest_scan"]["score"])
        self.assertEqual(1, data["latest_scan"]["coverage_gaps"])
        self.assertEqual(1, data["latest_scan"]["severity_counts"]["CRITICAL"])
        self.assertEqual(1, data["latest_scan"]["services"]["IAM"]["finding_count"])
        self.assertEqual(
            "INCOMPLETE",
            data["latest_scan"]["services"]["EC2 / Network"]["assessment_status"],
        )
        self.assertEqual(
            "MAPPINGS_UNVERIFIED",
            data["latest_scan"]["frameworks"]["cis_aws_foundations"]["status"],
        )
        self.assertEqual(1, data["threats"]["count"])
        self.assertEqual("AF-IAM-002", data["threats"]["recent"][0]["rule_id"])
        self.assertIn("CloudWatch Logs:", data["threats"]["sources"][1])
        self.assertEqual("ERROR", data["threats"]["coverage"]["honeypot_web_access"]["status"])
        self.assertEqual("honeypot.web", data["threats"]["timeline"][0]["event_source"])
        self.assertEqual(
            "1234****9012",
            data["threats"]["coverage"]["honeypot_web_access"]["error"]["message"].split()[-1],
        )
        self.assertEqual(1, data["remediations"]["count"])
        self.assertEqual("SUCCESS", data["remediations"]["recent"][0]["result"])
        self.assertEqual(
            {"GET"},
            next(
                route.methods
                for route in app.routes
                if getattr(route, "path", None) == "/api/dashboard"
            ),
        )
        self.assertTrue(all(item["account_id"] != "999999999999" for item in data["scan_history"]))
        self.assertEqual("1234****9012", json.loads(json_export.body)["scan"]["account_id"])
        jsonl_rows = [json.loads(line) for line in jsonl_export.body.decode("utf-8").splitlines()]
        self.assertEqual(3, len(jsonl_rows))
        self.assertNotIn(ACCOUNT_ID, jsonl_export.body.decode("utf-8"))
        csv_rows = list(csv.reader(io.StringIO(csv_export.body.decode("utf-8"))))
        self.assertEqual("'=SUM(1,1)", csv_rows[1][6])
        self.assertNotIn(ACCOUNT_ID, csv_export.body.decode("utf-8"))
        html_content = html_export.body.decode("utf-8")
        self.assertNotIn(ACCOUNT_ID, html_content)
        self.assertIn("AegisForge AWS Security Report", html_content)
        self.assertIn("Honeypot CloudWatch Logs: ERROR", html_content)
        self.assertIn("Investigation timeline", html_content)
        self.assertIn("POST /admin", html_content)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html_content)
        self.assertNotIn("<img src=x onerror=alert(1)>", html_content)

    def test_investigation_and_remediation_reports_display_without_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "dashboard.sqlite3"
            import_investigation_report(database, investigation_report())
            import_remediation_audit(
                database,
                [
                    {
                        "record_type": "remediation",
                        "account_id": ACCOUNT_ID,
                        "timestamp": "2026-12-19T12:00:00+00:00",
                        "action": "enable-s3-versioning",
                        "mode": "apply",
                        "status": "applied",
                    }
                ],
            )
            app = create_app(database)
            endpoint = next(
                route.endpoint
                for route in app.routes
                if getattr(route, "path", None) == "/api/dashboard"
            )
            data = endpoint()

        self.assertTrue(data["has_data"])
        self.assertIsNone(data["latest_scan"])
        self.assertEqual("AVAILABLE", data["threats"]["status"])
        self.assertEqual(1, data["threats"]["count"])
        self.assertEqual("AF-IAM-002", data["threats"]["recent"][0]["rule_id"])
        self.assertEqual("AVAILABLE", data["remediations"]["status"])
        self.assertEqual(1, data["remediations"]["count"])

    def test_remediation_only_report_displays_without_scan_or_investigation(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "dashboard.sqlite3"
            import_remediation_audit(
                database,
                [
                    {
                        "record_type": "remediation",
                        "account_id": ACCOUNT_ID,
                        "timestamp": "2026-12-19T12:00:00+00:00",
                        "action": "enable-s3-versioning",
                        "mode": "apply",
                        "status": "applied",
                    }
                ],
            )
            app = create_app(database)
            endpoint = next(
                route.endpoint
                for route in app.routes
                if getattr(route, "path", None) == "/api/dashboard"
            )
            data = endpoint()

        self.assertTrue(data["has_data"])
        self.assertIsNone(data["latest_scan"])
        self.assertEqual("NOT_IMPORTED", data["threats"]["status"])
        self.assertEqual("AVAILABLE", data["remediations"]["status"])
        self.assertEqual(1, data["remediations"]["count"])

    def test_masked_scan_reports_are_rejected_for_account_scoping(self):
        report = scan_report()
        report["scan"]["account_id"] = "1234****9012"

        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "full 12-digit"):
                import_scan_report(Path(directory) / "dashboard.sqlite3", report)

    def test_scan_import_rejects_invalid_timestamps_and_scores(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "dashboard.sqlite3"
            naive_time = scan_report()
            naive_time["scan"]["started_at"] = "2026-12-19T10:00:00"
            excessive_score = scan_report()
            excessive_score["risk"]["score"] = 101
            for report, message in (
                (naive_time, "timezone-aware"),
                (excessive_score, "risk score"),
            ):
                with (
                    self.subTest(message=message),
                    self.assertRaisesRegex(
                        ValueError,
                        message,
                    ),
                ):
                    import_scan_report(database, report)

    def test_invalid_dashboard_port_is_rejected_before_database_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "dashboard.sqlite3"
            with redirect_stderr(io.StringIO()):
                result = main(["dashboard", "--database", str(database), "--port", "0"])
            self.assertEqual(2, result)
            self.assertFalse(database.exists())

    def test_dashboard_has_an_empty_state_and_no_external_assets(self):
        with tempfile.TemporaryDirectory() as directory:
            app = create_app(Path(directory) / "dashboard.sqlite3")
            data_endpoint = next(
                route.endpoint
                for route in app.routes
                if getattr(route, "path", None) == "/api/dashboard"
            )
            page_endpoint = next(
                route.endpoint for route in app.routes if getattr(route, "path", None) == "/"
            )
            script_endpoint = next(
                route.endpoint
                for route in app.routes
                if getattr(route, "path", None) == "/dashboard.js"
            )
            styles_endpoint = next(
                route.endpoint
                for route in app.routes
                if getattr(route, "path", None) == "/dashboard.css"
            )
            data = data_endpoint()
            page = page_endpoint()
            script = script_endpoint().body.decode("utf-8")
            styles = styles_endpoint().body.decode("utf-8")

        self.assertFalse(data["has_data"])
        self.assertEqual("NOT_IMPORTED", data["threats"]["status"])
        self.assertIn('id="app"', page)
        self.assertIn('/dashboard.js', page)
        self.assertIn("textContent", script)
        self.assertIn("function refresh", script)
        self.assertIn("finding-search", script)
        self.assertNotIn("--scan-report", script)
        self.assertIn("does not upload files", script)
        self.assertIn(".summary-grid", styles)
        self.assertNotIn("Security overview", page)
        self.assertNotIn("https://", page + script + styles)

    def test_dashboard_only_allows_loopback_hosts(self):
        for host in ("127.0.0.1", "::1", "localhost"):
            validate_loopback_host(host)
        for host in ("0.0.0.0", "192.0.2.1", "dashboard.example"):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, "loopback"):
                validate_loopback_host(host)

    def test_remediation_jsonl_rejects_malformed_records(self):
        with tempfile.TemporaryDirectory() as directory:
            audit_path = Path(directory) / "bad.jsonl"
            audit_path.write_text("{bad json}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "line 1"):
                import_remediation_audit_file(Path(directory) / "dashboard.sqlite3", audit_path)


if __name__ == "__main__":
    unittest.main()
