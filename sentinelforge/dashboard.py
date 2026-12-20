import csv
import hashlib
import html
import io
import ipaddress
import json
import math
import re
import sqlite3
import threading
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from importlib.resources import files
from pathlib import Path
from typing import Any, Callable, Generator
from urllib.parse import urlsplit

import yaml
from botocore.exceptions import BotoCoreError, ClientError
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from sentinelforge.reporting import mask_account_id, published_report

DATABASE_SCHEMA_VERSION = 1
ACCOUNT_ID_PATTERN = re.compile(r"^\d{12}$")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")

DASHBOARD_HTML = files("sentinelforge").joinpath("dashboard.html").read_text(encoding="utf-8")
DASHBOARD_CSS = files("sentinelforge").joinpath("dashboard.css").read_text(encoding="utf-8")
DASHBOARD_JS = files("sentinelforge").joinpath("dashboard.js").read_text(encoding="utf-8")


@contextmanager
def _connection(database_path: Path) -> Generator[sqlite3.Connection, None, None]:
    connection = sqlite3.connect(str(database_path), timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _resolved_path(database_path: str | Path) -> Path:
    return Path(database_path).expanduser().resolve()


def _validate_account_id(account_id: Any, source: str) -> str:
    if not isinstance(account_id, str) or not ACCOUNT_ID_PATTERN.fullmatch(account_id):
        raise ValueError(
            f"{source} must contain a full 12-digit AWS account ID; "
            "published/masked reports cannot be safely joined."
        )
    return account_id


def _normalize_timestamp(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a timezone-aware ISO-8601 timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(f"{field} must be a timezone-aware ISO-8601 timestamp.") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must be a timezone-aware ISO-8601 timestamp.")
    return parsed.astimezone(timezone.utc).isoformat()


def _normalize_severity(value: Any, source: str) -> str:
    if not isinstance(value, str) or value.upper() not in SEVERITIES:
        raise ValueError(f"{source} has an unsupported severity: {value!r}.")
    return value.upper()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def _content_id(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def initialize_database(database_path: str | Path) -> Path:
    path = _resolved_path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _connection(path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version > DATABASE_SCHEMA_VERSION:
            raise ValueError(
                f"Dashboard database schema {version} is newer than supported "
                f"schema {DATABASE_SCHEMA_VERSION}."
            )
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS scan_reports (
                scan_id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                region TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT,
                score REAL,
                posture_status TEXT NOT NULL,
                report_json TEXT NOT NULL,
                imported_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS scan_reports_latest
                ON scan_reports(started_at DESC, imported_at DESC);
            CREATE TABLE IF NOT EXISTS findings (
                scan_id TEXT NOT NULL REFERENCES scan_reports(scan_id) ON DELETE CASCADE,
                finding_id TEXT NOT NULL,
                service TEXT NOT NULL,
                check_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                description TEXT NOT NULL,
                remediation TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                PRIMARY KEY (scan_id, finding_id)
            );
            CREATE INDEX IF NOT EXISTS findings_by_scan
                ON findings(scan_id, severity);
            CREATE TABLE IF NOT EXISTS investigation_reports (
                report_id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                region TEXT NOT NULL,
                started_at TEXT NOT NULL,
                report_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS investigation_reports_latest
                ON investigation_reports(account_id, started_at DESC);
            CREATE TABLE IF NOT EXISTS detections (
                report_id TEXT NOT NULL REFERENCES
                    investigation_reports(report_id) ON DELETE CASCADE,
                detection_id TEXT NOT NULL,
                event_time TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                risk_score INTEGER,
                event_name TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                PRIMARY KEY (report_id, detection_id)
            );
            CREATE INDEX IF NOT EXISTS detections_by_report
                ON detections(report_id, event_time DESC);
            CREATE TABLE IF NOT EXISTS remediation_events (
                record_id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                actor_arn TEXT NOT NULL,
                reason TEXT NOT NULL,
                mode TEXT NOT NULL,
                status TEXT NOT NULL,
                result TEXT NOT NULL,
                record_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS remediation_events_latest
                ON remediation_events(account_id, occurred_at DESC);
            """
        )
        connection.execute(f"PRAGMA user_version = {DATABASE_SCHEMA_VERSION}")
    return path


def load_json_report(report_path: str | Path) -> dict[str, Any]:
    path = Path(report_path)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid JSON report {path}: {error.msg}") from error
    if not isinstance(value, dict):
        raise ValueError(f"JSON report {path} must contain an object.")
    return value


def load_s3_json_report(
    bucket: str,
    key: str,
    session: Any | None = None,
) -> dict[str, Any]:
    """Download one private S3 JSON report without exposing or persisting AWS credentials."""
    import boto3

    aws_session = session or boto3.Session()
    response = aws_session.client("s3").get_object(Bucket=bucket, Key=key)
    body = response["Body"].read()
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Invalid JSON report s3://{bucket}/{key}: {error}") from error
    if not isinstance(value, dict):
        raise ValueError(f"JSON report s3://{bucket}/{key} must contain an object.")
    return value


def import_scan_report(
    database_path: str | Path,
    report: dict[str, Any],
) -> dict[str, Any]:
    scan = report.get("scan")
    findings = report.get("findings")
    if not isinstance(scan, dict) or not isinstance(findings, list):
        raise ValueError("Scan report must contain a scan object and findings list.")
    account_id = _validate_account_id(scan.get("account_id"), "Scan report")
    region = scan.get("region")
    started_at = _normalize_timestamp(scan.get("started_at"), "Scan report started_at")
    if not isinstance(region, str) or not region:
        raise ValueError("Scan report must include a region and started_at timestamp.")
    risk = report.get("risk", {})
    if not isinstance(risk, dict):
        raise ValueError("Scan report risk summary must be an object.")
    score = risk.get("score")
    if score is not None and (
        not isinstance(score, (int, float))
        or isinstance(score, bool)
        or not math.isfinite(score)
        or not 0 <= score <= 100
    ):
        raise ValueError("Scan report risk score must be a finite number from 0 to 100.")
    completed_at = scan.get("completed_at")
    if completed_at is not None:
        completed_at = _normalize_timestamp(completed_at, "Scan report completed_at")
    if any(not isinstance(item, dict) for item in findings):
        raise ValueError("Each scan finding must be an object.")
    for index, finding in enumerate(findings):
        required = ("finding_id", "service", "check_id", "severity", "title", "resource_id")
        if any(not isinstance(finding.get(key), str) or not finding[key] for key in required):
            raise ValueError(f"Scan finding at index {index} is missing required identity fields.")
        _normalize_severity(finding["severity"], f"Scan finding at index {index}")

    summary = report.get("security_summary")
    posture = (
        summary.get("overall_posture", {}).get("status", "NOT_AVAILABLE")
        if isinstance(summary, dict) and isinstance(summary.get("overall_posture"), dict)
        else "NOT_AVAILABLE"
    )
    report_id = _content_id(report)
    database = initialize_database(database_path)
    with _connection(database) as connection:
        inserted = (
            connection.execute(
                """
            INSERT OR IGNORE INTO scan_reports
                (scan_id, account_id, region, started_at, completed_at, score,
                 posture_status, report_json, imported_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
                (
                    report_id,
                    account_id,
                    region,
                    started_at,
                    completed_at,
                    score,
                    str(posture),
                    _canonical_json(report),
                    datetime.now(timezone.utc).isoformat(),
                ),
            ).rowcount
            == 1
        )
        if inserted:
            for finding in findings:
                connection.execute(
                    """
                    INSERT INTO findings
                        (scan_id, finding_id, service, check_id, severity, title,
                         resource_id, description, remediation, evidence_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report_id,
                        finding["finding_id"],
                        finding["service"].lower(),
                        finding["check_id"],
                        _normalize_severity(finding["severity"], "Scan finding"),
                        finding["title"],
                        finding["resource_id"],
                        str(finding.get("description", "")),
                        str(finding.get("remediation", "")),
                        _canonical_json(finding.get("evidence", {})),
                    ),
                )
    return {
        "report_id": report_id,
        "inserted": inserted,
        "findings": len(findings),
        "account_id": account_id,
        "region": region,
    }


def import_investigation_report(
    database_path: str | Path,
    report: dict[str, Any],
) -> dict[str, Any]:
    scan = report.get("scan")
    detections = report.get("detections")
    if not isinstance(scan, dict) or not isinstance(detections, list):
        raise ValueError("Investigation report must contain a scan object and detections list.")
    account_id = _validate_account_id(scan.get("account_id"), "Investigation report")
    region = scan.get("region")
    started_at = _normalize_timestamp(
        scan.get("started_at"),
        "Investigation report started_at",
    )
    if not isinstance(region, str) or not region:
        raise ValueError("Investigation report must include a region and started_at timestamp.")
    if any(not isinstance(item, dict) for item in detections):
        raise ValueError("Each threat detection must be an object.")
    for index, detection in enumerate(detections):
        required = ("detection_id", "event_time", "rule_id", "severity", "event_name")
        if any(not isinstance(detection.get(key), str) or not detection[key] for key in required):
            raise ValueError(f"Threat detection at index {index} is missing required fields.")
        _normalize_severity(detection["severity"], f"Threat detection at index {index}")
        _normalize_timestamp(
            detection["event_time"],
            f"Threat detection at index {index} event_time",
        )

    report_id = _content_id(report)
    database = initialize_database(database_path)
    with _connection(database) as connection:
        inserted = (
            connection.execute(
                """
            INSERT OR IGNORE INTO investigation_reports
                (report_id, account_id, region, started_at, report_json)
            VALUES (?, ?, ?, ?, ?)
            """,
                (report_id, account_id, region, started_at, _canonical_json(report)),
            ).rowcount
            == 1
        )
        if inserted:
            for detection in detections:
                connection.execute(
                    """
                    INSERT INTO detections
                        (report_id, detection_id, event_time, rule_id, severity, category,
                         risk_score, event_name, recommended_action, evidence_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report_id,
                        detection["detection_id"],
                        _normalize_timestamp(
                            detection["event_time"],
                            "Threat detection event_time",
                        ),
                        detection["rule_id"],
                        _normalize_severity(detection["severity"], "Threat detection"),
                        str(detection.get("category", "")),
                        detection.get("risk_score")
                        if isinstance(detection.get("risk_score"), int)
                        else None,
                        detection["event_name"],
                        str(detection.get("recommended_action", "")),
                        _canonical_json(detection.get("evidence", {})),
                    ),
                )
    return {
        "report_id": report_id,
        "inserted": inserted,
        "detections": len(detections),
        "account_id": account_id,
        "region": region,
    }


def import_remediation_audit(
    database_path: str | Path,
    records: list[dict[str, Any]],
) -> dict[str, int]:
    if any(
        not isinstance(record, dict) or record.get("record_type") != "remediation"
        for record in records
    ):
        raise ValueError("Each remediation record must have record_type 'remediation'.")
    database = initialize_database(database_path)
    inserted_count = 0
    unscoped_count = 0
    with _connection(database) as connection:
        for record in records:
            account_id = record.get("account_id")
            if not isinstance(account_id, str) or not ACCOUNT_ID_PATTERN.fullmatch(account_id):
                unscoped_count += 1
                continue
            timestamp = record.get("timestamp")
            action = record.get("action")
            if not isinstance(action, str) or not action:
                raise ValueError("Remediation records require timestamp and action fields.")
            timestamp = _normalize_timestamp(timestamp, "Remediation record timestamp")
            inserted_count += connection.execute(
                """
                INSERT OR IGNORE INTO remediation_events
                    (record_id, account_id, occurred_at, action, resource, actor_arn,
                     reason, mode, status, result, record_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _content_id(record),
                    account_id,
                    timestamp,
                    action,
                    str(record.get("resource", "")),
                    str(record.get("actor_arn", "")),
                    str(record.get("reason", "")),
                    str(record.get("mode", "")),
                    str(record.get("status", "")),
                    str(record.get("result", "")),
                    _canonical_json(record),
                ),
            ).rowcount
    return {"inserted": inserted_count, "unscoped": unscoped_count}


def import_remediation_audit_file(
    database_path: str | Path,
    audit_path: str | Path,
) -> dict[str, int]:
    path = Path(audit_path)
    records: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as audit_file:
        for line_number, line in enumerate(audit_file, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid remediation JSONL {path} at line {line_number}: {error.msg}"
                ) from error
            if not isinstance(record, dict) or record.get("record_type") != "remediation":
                raise ValueError(f"Unexpected remediation record in {path} at line {line_number}.")
            records.append(record)
    return import_remediation_audit(database_path, records)


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = Counter(str(item.get("severity", "")).upper() for item in findings)
    return {severity: counts[severity] for severity in SEVERITIES}


def _service_summary(
    findings: list[dict[str, Any]],
    predicate: Callable[[dict[str, Any]], bool],
) -> dict[str, Any]:
    matching = [item for item in findings if predicate(item)]
    return {
        "finding_count": len(matching),
        "by_severity": _severity_counts(matching),
    }


def _service_assessment(
    check_results: list[dict[str, Any]],
    expected_checks: set[str],
) -> list[dict[str, str]]:
    return [
        {"check": str(item["check"]), "status": str(item["status"])}
        for item in check_results
        if isinstance(item, dict) and item.get("check") in expected_checks
    ]


def _assessment_status(checks: list[dict[str, str]]) -> str:
    if not checks:
        return "NOT_ASSESSED"
    if any(item["status"] == "ERROR" for item in checks):
        return "INCOMPLETE"
    return "CHECKS_RAN"


def _threats_for_account(
    connection: sqlite3.Connection,
    account_id: str | None,
) -> dict[str, Any]:
    if account_id is None:
        return {
            "status": "NOT_IMPORTED",
            "count": 0,
            "by_severity": {},
            "recent": [],
            "sources": [],
            "coverage": {},
            "timeline": [],
        }

    investigation = connection.execute(
        """
        SELECT report_id, started_at, report_json
        FROM investigation_reports
        WHERE account_id = ?
        ORDER BY started_at DESC
        LIMIT 1
        """,
        (account_id,),
    ).fetchone()
    if investigation is None:
        return {
            "status": "NOT_IMPORTED",
            "count": 0,
            "by_severity": {},
            "recent": [],
            "sources": [],
            "coverage": {},
            "timeline": [],
        }

    investigation_report = json.loads(investigation["report_json"])
    threat_rows = connection.execute(
        """
        SELECT * FROM detections WHERE report_id = ?
        ORDER BY event_time DESC LIMIT 20
        """,
        (investigation["report_id"],),
    ).fetchall()
    threat_count = connection.execute(
        "SELECT COUNT(*) AS count FROM detections WHERE report_id = ?",
        (investigation["report_id"],),
    ).fetchone()["count"]
    threat_severity = connection.execute(
        """
        SELECT severity, COUNT(*) AS count FROM detections
        WHERE report_id = ? GROUP BY severity
        """,
        (investigation["report_id"],),
    ).fetchall()
    threat_records = [
        {
            "detection_id": row["detection_id"],
            "event_time": row["event_time"],
            "rule_id": row["rule_id"],
            "severity": row["severity"],
            "category": row["category"],
            "risk_score": row["risk_score"],
            "event_name": row["event_name"],
            "recommended_action": row["recommended_action"],
            "evidence": json.loads(row["evidence_json"]),
        }
        for row in threat_rows
    ]
    investigation_scan = investigation_report.get("scan", {})
    source_names = (
        investigation_scan.get("sources", [])
        if isinstance(investigation_scan, dict)
        else []
    )
    if not isinstance(source_names, list):
        source_names = []
    source_names = [source for source in source_names if isinstance(source, str)]
    timeline = investigation_report.get("timeline", [])
    if not isinstance(timeline, list):
        timeline = []
    timeline = [event for event in timeline if isinstance(event, dict)]
    investigation_coverage = investigation_report.get("coverage", {})
    if not isinstance(investigation_coverage, dict):
        investigation_coverage = {}
    return {
        "status": "AVAILABLE",
        "report_started_at": investigation["started_at"],
        "count": threat_count,
        "by_severity": {row["severity"]: row["count"] for row in threat_severity},
        "recent": published_report(
            {"scan": {"account_id": account_id}, "records": threat_records}
        )["records"],
        "sources": published_report(
            {"scan": {"account_id": account_id}, "sources": source_names}
        )["sources"],
        "coverage": published_report(
            {"scan": {"account_id": account_id}, "coverage": investigation_coverage}
        )["coverage"],
        "timeline": published_report(
            {"scan": {"account_id": account_id}, "records": timeline[-50:]}
        )["records"],
    }


def _remediations_for_account(
    connection: sqlite3.Connection,
    account_id: str | None,
) -> dict[str, Any]:
    if account_id is None:
        return {"status": "NOT_IMPORTED", "count": 0, "recent": []}

    remediation_rows = connection.execute(
        "SELECT COUNT(*) AS count FROM remediation_events WHERE account_id = ?",
        (account_id,),
    ).fetchone()
    recent_rows = connection.execute(
        """
        SELECT * FROM remediation_events WHERE account_id = ?
        ORDER BY occurred_at DESC LIMIT 20
        """,
        (account_id,),
    ).fetchall()
    records = [
        {
            "occurred_at": row["occurred_at"],
            "action": row["action"],
            "resource": row["resource"],
            "actor_arn": row["actor_arn"],
            "reason": row["reason"],
            "mode": row["mode"],
            "status": row["status"],
            "result": row["result"],
        }
        for row in recent_rows
    ]
    return {
        "status": "AVAILABLE" if remediation_rows["count"] else "NO_RECORDS",
        "count": remediation_rows["count"],
        "recent": published_report(
            {"scan": {"account_id": account_id}, "records": records}
        )["records"],
    }


def _dashboard_payload(database_path: Path) -> dict[str, Any]:
    with _connection(database_path) as connection:
        latest = connection.execute(
            """
            SELECT * FROM scan_reports
            ORDER BY started_at DESC, imported_at DESC
            LIMIT 1
            """
        ).fetchone()
        history_rows = connection.execute(
            """
            SELECT account_id, region, started_at, score, posture_status
            FROM scan_reports
            ORDER BY started_at DESC, imported_at DESC
            LIMIT 10
            """
        ).fetchall()
        if latest is None:
            standalone_investigation = connection.execute(
                """
                SELECT account_id FROM investigation_reports
                ORDER BY started_at DESC LIMIT 1
                """
            ).fetchone()
            if standalone_investigation is not None:
                account_id = standalone_investigation["account_id"]
            else:
                latest_remediation = connection.execute(
                    """
                    SELECT account_id FROM remediation_events
                    ORDER BY occurred_at DESC LIMIT 1
                    """
                ).fetchone()
                account_id = (
                    latest_remediation["account_id"]
                    if latest_remediation is not None
                    else None
                )
            threats = _threats_for_account(connection, account_id)
            remediations = _remediations_for_account(connection, account_id)
            return {
                "has_data": (
                    threats["status"] == "AVAILABLE"
                    or remediations["status"] == "AVAILABLE"
                ),
                "latest_scan": None,
                "empty_services": {
                    name: {
                        "finding_count": 0,
                        "by_severity": _severity_counts([]),
                    }
                    for name in ("IAM", "S3", "EC2 / Network")
                },
                "threats": threats,
                "remediations": remediations,
                "scan_history": [],
            }

        report = json.loads(latest["report_json"])
        account_id = latest["account_id"]
        rows = connection.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY severity, title",
            (latest["scan_id"],),
        ).fetchall()
        findings = [
            {
                "finding_id": row["finding_id"],
                "service": row["service"],
                "check_id": row["check_id"],
                "severity": row["severity"],
                "title": row["title"],
                "resource_id": row["resource_id"],
                "description": row["description"],
                "remediation": row["remediation"],
                "evidence": json.loads(row["evidence_json"]),
            }
            for row in rows
        ]
        displayed_report = published_report(report)
        displayed_findings = published_report(
            {"scan": {"account_id": account_id}, "findings": findings}
        )["findings"]
        risk = report.get("risk", {})
        if not isinstance(risk, dict):
            risk = {}
        summary = report.get("security_summary", {})
        severity_counts = _severity_counts(findings)
        check_results = report.get("check_results", [])
        if not isinstance(check_results, list):
            check_results = []
        services = {
            "IAM": _service_summary(findings, lambda item: item["service"] == "iam"),
            "S3": _service_summary(findings, lambda item: item["service"] == "s3"),
            "EC2 / Network": _service_summary(
                findings,
                lambda item: item["service"] == "ec2" or item["check_id"].startswith("vpc-"),
            ),
        }
        service_checks = {
            "IAM": {"IAM-POSTURE"},
            "S3": {"S3-POSTURE"},
            "EC2 / Network": {"EC2-EBS-POSTURE", "VPC-POSTURE"},
        }
        for name, checks in service_checks.items():
            assessments = _service_assessment(check_results, checks)
            services[name]["assessment_status"] = _assessment_status(assessments)

        threats = _threats_for_account(connection, account_id)
        remediations = _remediations_for_account(connection, account_id)
        history = [
            {
                "account_id": row["account_id"],
                "region": row["region"],
                "started_at": row["started_at"],
                "score": row["score"],
                "posture_status": row["posture_status"],
            }
            for row in history_rows
        ]
        for item in history:
            item["account_id"] = mask_account_id(item["account_id"])

        scan_display = displayed_report["scan"]
        return {
            "has_data": True,
            "latest_scan": {
                "account_id": scan_display["account_id"],
                "region": latest["region"],
                "started_at": latest["started_at"],
                "completed_at": latest["completed_at"],
                "score": risk.get("score"),
                "posture_status": latest["posture_status"],
                "coverage_gaps": len(
                    summary.get("overall_posture", {}).get("coverage_gaps", [])
                    if isinstance(summary, dict)
                    and isinstance(summary.get("overall_posture"), dict)
                    else []
                ),
                "severity_counts": severity_counts,
                "services": services,
                "frameworks": summary.get("frameworks", {}),
                "recent_findings": displayed_findings[:50],
            },
            "threats": threats,
            "remediations": remediations,
            "scan_history": history,
        }


def _latest_stored_report(database_path: Path) -> dict[str, Any]:
    with _connection(database_path) as connection:
        row = connection.execute(
            """
            SELECT report_json FROM scan_reports
            ORDER BY started_at DESC, imported_at DESC
            LIMIT 1
            """
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="No scan report has been imported.")
    return published_report(json.loads(row["report_json"]))


def _render_html_report(report: dict[str, Any], dashboard: dict[str, Any]) -> str:
    scan = report["scan"]
    risk = report.get("risk", {})
    summary = report.get("security_summary", {})

    def escaped(value: Any) -> str:
        return html.escape(str(value if value is not None else "—"), quote=True)

    def joined(values: Any) -> str:
        if not isinstance(values, list):
            return ""
        return ", ".join(str(value) for value in values if isinstance(value, str))

    def item_count(value: Any) -> int:
        return len(value) if isinstance(value, list) else 0

    finding_rows = []
    for finding in report.get("findings", []):
        evidence = json.dumps(finding.get("evidence", {}), indent=2, sort_keys=True)
        finding_rows.append(
            "<tr>"
            f"<td>{escaped(finding.get('severity'))}</td>"
            f"<td>{escaped(finding.get('title'))}</td>"
            f"<td>{escaped(finding.get('service'))}</td>"
            f"<td>{escaped(finding.get('resource_id'))}</td>"
            f"<td>{escaped(finding.get('remediation'))}</td>"
            f"<td><details><summary>Evidence</summary><pre>{escaped(evidence)}</pre></details></td>"
            "</tr>"
        )
    framework_rows = []
    frameworks = summary.get("frameworks", {}) if isinstance(summary, dict) else {}
    if isinstance(frameworks, dict):
        for name, framework in frameworks.items():
            status = framework.get("status", framework.get("mapping_type", "NOT_AVAILABLE"))
            framework_rows.append(
                f"<tr><td>{escaped(name.replace('_', ' '))}</td>"
                f"<td>{escaped(framework.get('version'))}</td>"
                f"<td>{escaped(status)}</td>"
                f"<td>{escaped(framework.get('note'))}</td></tr>"
            )
    threat_rows = [
        "<tr>"
        f"<td>{escaped(event.get('event_time'))}</td>"
        f"<td>{escaped(event.get('rule_id'))}</td>"
        f"<td>{escaped(event.get('severity'))}</td>"
        f"<td>{escaped(event.get('event_name'))}</td>"
        f"<td>{escaped(event.get('recommended_action'))}</td>"
        "</tr>"
        for event in dashboard.get("threats", {}).get("recent", [])
    ]
    timeline_rows = [
        "<tr>"
        f"<td>{escaped(event.get('event_time'))}</td>"
        f"<td>{escaped(event.get('event_source'))}</td>"
        f"<td>{escaped(event.get('event_name'))}</td>"
        f"<td>{escaped(event.get('source_ip'))}</td>"
        f"<td>{escaped(joined(event.get('rule_ids')))}</td>"
        f"<td>{escaped(item_count(event.get('correlations')))}</td>"
        "</tr>"
        for event in dashboard.get("threats", {}).get("timeline", [])
    ]
    remediation_rows = [
        "<tr>"
        f"<td>{escaped(event.get('occurred_at'))}</td>"
        f"<td>{escaped(event.get('action'))}</td>"
        f"<td>{escaped(event.get('mode'))}</td>"
        f"<td>{escaped(event.get('status') or event.get('result'))}</td>"
        f"<td>{escaped(event.get('resource'))}</td>"
        f"<td>{escaped(event.get('reason'))}</td>"
        "</tr>"
        for event in dashboard.get("remediations", {}).get("recent", [])
    ]
    threats = dashboard.get("threats", {})
    web_coverage = threats.get("coverage", {}).get("honeypot_web_access", {})
    if isinstance(web_coverage, dict):
        web_coverage_summary = (
            f"{web_coverage.get('status', 'NOT_REPORTED')} · "
            f"{web_coverage.get('records_received', 0)} records · "
            f"{item_count(web_coverage.get('processing_errors'))} processing errors"
        )
        if isinstance(web_coverage.get("error"), dict):
            web_coverage_summary += (
                f" · {web_coverage['error'].get('error_code', 'Error')}: "
                f"{web_coverage['error'].get('message', '')}"
            )
    else:
        web_coverage_summary = "Coverage detail not available"
    posture = summary.get("overall_posture", {}) if isinstance(summary, dict) else {}
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>AegisForge AWS Security Report</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;max-width:1400px;margin:32px auto;
padding:0 18px;color:#172033}}
h1,h2{{color:#102a43}}section{{margin:24px 0}}
table{{border-collapse:collapse;width:100%;margin:12px 0}}
th,td{{border:1px solid #ccd5df;padding:8px;text-align:left;vertical-align:top;
overflow-wrap:anywhere}}
th{{background:#edf2f7}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;max-height:300px;overflow:auto}}
.notice{{padding:12px;background:#eef5fa;border-left:4px solid #247a70}}
</style></head><body>
<h1>AegisForge AWS Security Report</h1>
<p>Account {escaped(scan.get("account_id"))} · Region {escaped(scan.get("region"))} ·
Scan {escaped(scan.get("started_at"))}</p>
<p class="notice">Internal finding-priority score: {escaped(risk.get("score"))}.
This report is a partial assessment, not a compliance score or certification.</p>
<section><h2>Posture and coverage</h2>
<p>Status: {escaped(posture.get("status", "NOT_AVAILABLE"))}</p>
<p>Critical: {escaped(posture.get("critical_findings", "NOT_AVAILABLE"))} ·
High: {escaped(posture.get("high_findings", "NOT_AVAILABLE"))} ·
Coverage gaps: {escaped(len(posture.get("coverage_gaps", [])))}</p></section>
<section><h2>Framework coverage</h2><table><thead><tr><th>Framework</th><th>Version</th>
<th>Mapping status</th><th>Notes</th></tr></thead><tbody>
{"".join(framework_rows) or "<tr><td colspan='4'>No framework summary in this report.</td></tr>"}
</tbody></table></section>
<section><h2>Threat detections</h2><table><thead><tr><th>Time</th><th>Rule</th>
<th>Severity</th><th>Event</th><th>Recommended action</th></tr></thead><tbody>
{"".join(threat_rows) or "<tr><td colspan='5'>No imported detections.</td></tr>"}
</tbody></table></section>
<section><h2>Investigation timeline</h2>
<p>Sources: {escaped(joined(threats.get("sources")))}</p>
<p>Honeypot CloudWatch Logs: {escaped(web_coverage_summary)}</p>
<table><thead><tr><th>Time</th><th>Source</th><th>Event</th><th>Source IP</th>
<th>Detections</th><th>Correlations</th></tr></thead><tbody>
{"".join(timeline_rows) or "<tr><td colspan='6'>No timeline entries.</td></tr>"}
</tbody></table></section>
<section><h2>Remediation history</h2><table><thead><tr><th>Time</th><th>Action</th>
<th>Mode</th><th>Result</th><th>Resource</th><th>Reason</th></tr></thead><tbody>
{"".join(remediation_rows) or "<tr><td colspan='6'>No imported remediation records.</td></tr>"}
</tbody></table></section>
<section><h2>Findings ({len(report.get("findings", []))})</h2>
<table><thead><tr><th>Severity</th><th>Finding</th><th>Service</th><th>Resource</th>
<th>Recommended action</th><th>API evidence</th></tr></thead><tbody>
{"".join(finding_rows) or "<tr><td colspan='6'>No findings.</td></tr>"}
</tbody></table></section>
</body></html>"""


def create_app(
    database_path: str | Path = "sentinelforge-dashboard.sqlite3",
    enable_live_scan: bool = False,
) -> FastAPI:
    database = initialize_database(database_path)
    scan_lock = threading.Lock()
    app = FastAPI(
        title="AegisForge Security Dashboard",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'"
        )
        return response

    @app.get("/", response_class=HTMLResponse)
    def dashboard_page() -> str:
        enabled = "true" if enable_live_scan else "false"
        return DASHBOARD_HTML.replace(
            'data-live-scan-enabled="false"',
            f'data-live-scan-enabled="{enabled}"',
            1,
        )

    @app.get("/dashboard.css")
    def dashboard_styles() -> Response:
        return Response(content=DASHBOARD_CSS, media_type="text/css")

    @app.get("/dashboard.js")
    def dashboard_script() -> Response:
        return Response(content=DASHBOARD_JS, media_type="application/javascript")

    @app.get("/api/dashboard")
    def dashboard_data() -> dict[str, Any]:
        return _dashboard_payload(database)

    @app.post("/api/scan")
    def run_live_scan(request: Request) -> dict[str, Any]:
        if not enable_live_scan:
            raise HTTPException(status_code=404, detail="Live scanning is not enabled.")
        _validate_same_origin_scan_request(request)
        if not scan_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="A live scan is already running.")
        try:
            from sentinelforge.exceptions import apply_exceptions
            from sentinelforge.scanner import APPROVED_REGION, scan_account

            report = scan_account(region=APPROVED_REGION)
            exceptions_path = Path(__file__).resolve().parents[1] / "config" / "exceptions.yaml"
            apply_exceptions(report, exceptions_path)
            result = import_scan_report(database, report)
            return {
                "status": "ok",
                "findings": result["findings"],
                "risk_score": report.get("risk", {}).get("score"),
                "account_id": mask_account_id(result["account_id"]),
                "region": result["region"],
            }
        except (BotoCoreError, ClientError, OSError, ValueError, yaml.YAMLError) as error:
            raise HTTPException(
                status_code=502,
                detail=f"Live AWS scan failed: {error}",
            ) from error
        finally:
            scan_lock.release()

    @app.get("/exports/latest.json")
    def export_json() -> JSONResponse:
        report = _latest_stored_report(database)
        return JSONResponse(
            content=report,
            headers={"Content-Disposition": 'attachment; filename="aegisforge-report.json"'},
        )

    @app.get("/exports/latest.jsonl")
    def export_jsonl() -> Response:
        report = _latest_stored_report(database)
        summary = {
            "record_type": "scan_summary",
            "schema_version": report.get("schema_version"),
            "tool": report.get("tool"),
            "scan": report.get("scan"),
            "risk": report.get("risk"),
            "check_results": report.get("check_results", []),
            "security_summary": report.get("security_summary"),
            "exceptions": report.get("exceptions"),
        }
        records = [
            summary,
            *({"record_type": "finding", **finding} for finding in report.get("findings", [])),
        ]
        content = "".join(
            json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n" for record in records
        )
        return Response(
            content=content,
            media_type="application/x-ndjson",
            headers={"Content-Disposition": 'attachment; filename="aegisforge-report.jsonl"'},
        )

    @app.get("/exports/latest.csv")
    def export_csv() -> Response:
        report = _latest_stored_report(database)
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(
            [
                "finding_id",
                "severity",
                "service",
                "check_id",
                "title",
                "resource_id",
                "description",
                "remediation",
                "evidence_json",
            ]
        )
        for finding in report.get("findings", []):
            writer.writerow(
                [
                    _csv_safe(finding.get("finding_id", "")),
                    _csv_safe(finding.get("severity", "")),
                    _csv_safe(finding.get("service", "")),
                    _csv_safe(finding.get("check_id", "")),
                    _csv_safe(finding.get("title", "")),
                    _csv_safe(finding.get("resource_id", "")),
                    _csv_safe(finding.get("description", "")),
                    _csv_safe(finding.get("remediation", "")),
                    _csv_safe(_canonical_json(finding.get("evidence", {}))),
                ]
            )
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="aegisforge-findings.csv"'},
        )

    @app.get("/exports/latest.html", response_class=HTMLResponse)
    def export_html() -> HTMLResponse:
        report = _latest_stored_report(database)
        dashboard = _dashboard_payload(database)
        content = _render_html_report(report, dashboard)
        return HTMLResponse(
            content=content,
            headers={"Content-Disposition": 'attachment; filename="aegisforge-report.html"'},
        )

    @app.get("/healthz")
    def health_check() -> dict[str, str]:
        with _connection(database) as connection:
            connection.execute("SELECT 1").fetchone()
        return {"status": "ok"}

    return app


def validate_loopback_host(host: str) -> None:
    if host.casefold() == "localhost":
        return
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise ValueError("The dashboard only supports localhost/loopback binding.") from error
    if not address.is_loopback:
        raise ValueError("The dashboard only supports localhost/loopback binding.")


def _validate_same_origin_scan_request(request: Request) -> None:
    host = request.headers.get("host", "")
    origin = request.headers.get("origin", "")
    fetch_site = request.headers.get("sec-fetch-site")
    if not host or not origin or fetch_site not in (None, "same-origin", "none"):
        raise HTTPException(status_code=403, detail="Live scans require a same-origin request.")

    parsed_host = urlsplit(f"//{host}")
    parsed_origin = urlsplit(origin)
    try:
        if not parsed_host.hostname:
            raise ValueError
        validate_loopback_host(parsed_host.hostname)
        expected_port = parsed_host.port
        origin_port = parsed_origin.port
    except ValueError as error:
        raise HTTPException(
            status_code=403,
            detail="Live scans are limited to loopback.",
        ) from error

    if (
        parsed_origin.scheme != request.url.scheme
        or parsed_origin.hostname is None
        or parsed_origin.hostname.casefold() != parsed_host.hostname.casefold()
        or origin_port != expected_port
        or parsed_origin.path not in ("", "/")
        or parsed_origin.query
        or parsed_origin.fragment
        or parsed_origin.username
        or parsed_origin.password
    ):
        raise HTTPException(status_code=403, detail="Live scans require a same-origin request.")

    client_host = request.client.host if request.client else ""
    try:
        validate_loopback_host(client_host)
    except ValueError as error:
        raise HTTPException(
            status_code=403,
            detail="Live scans are limited to loopback.",
        ) from error


def run_server(app: FastAPI, host: str, port: int) -> None:
    validate_loopback_host(host)
    if not 1 <= port <= 65535:
        raise ValueError("Dashboard port must be between 1 and 65535.")
    try:
        import uvicorn
    except ModuleNotFoundError as error:
        if error.name == "uvicorn":
            raise ValueError(
                'Install the dashboard dependencies with `python -m pip install -e ".[dashboard]"`.'
            ) from error
        raise

    uvicorn.run(app, host=host, port=port, log_level="info")
