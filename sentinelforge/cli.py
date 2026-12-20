import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml
from botocore.exceptions import BotoCoreError, ClientError

from sentinelforge.exceptions import apply_exceptions
from sentinelforge.investigation import investigate_cloudtrail
from sentinelforge.models import Finding
from sentinelforge.policy import load_severity_policy
from sentinelforge.remediator import (
    remediate_cloudtrail_logging,
    remediate_ebs_default_encryption,
    remediate_iam_password_policy,
    remediate_iam_role_policy_attachment,
    remediate_iam_role_trust_policy,
    remediate_s3_default_encryption,
    remediate_s3_public_access_block,
    remediate_s3_versioning,
    remediate_security_group_ssh_rdp,
    remediate_unused_access_key,
    rollback_access_key,
    rollback_cloudtrail_logging,
    rollback_ebs_default_encryption,
    rollback_iam_password_policy,
    rollback_iam_role_policy_attachment,
    rollback_iam_role_trust_policy,
    rollback_s3_default_encryption,
    rollback_s3_public_access_block,
    rollback_s3_versioning,
    rollback_security_group_rule,
)
from sentinelforge.reporting import write_json, write_jsonl
from sentinelforge.scanner import APPROVED_REGION, scan_account
from sentinelforge.scoring import evaluate_gate


def _scan_command(args: argparse.Namespace) -> int:
    report = scan_account(
        region=args.region,
        remediation_audit=args.remediation_audit,
    )
    apply_exceptions(report, args.exceptions)
    print(json.dumps({"risk": report["risk"], "findings": len(report["findings"])}))
    findings = [
        Finding(
            check_id=item["check_id"],
            service=item["service"],
            resource_id=item["resource_id"],
            severity=item["severity"],
            title=item["title"],
            description=item["description"],
            remediation=item["remediation"],
            evidence=item["evidence"],
        )
        for item in report["findings"]
        if item["disposition"] != "ACCEPTED_EXCEPTION"
    ]
    gate = evaluate_gate(findings)
    violations = report.get("exceptions", {}).get("violations", [])
    errors = [item for item in report.get("check_results", []) if item["status"] == "ERROR"]
    if violations or errors:
        gate["result"] = "FAIL"
    gate["malformed_or_expired_exceptions"] = violations
    gate["permission_or_api_errors"] = errors
    report["gate"] = gate
    write_json(report, args.json_out, published=args.published)
    write_jsonl(report, args.jsonl_out, published=args.published)
    if gate["result"] == "FAIL":
        return 1
    if gate["result"] == "WARN":
        return 0
    return 0


def _policy_check_command(args: argparse.Namespace) -> int:
    exceptions_path = Path(args.exceptions)
    if not exceptions_path.is_file():
        raise ValueError(f"Exception policy file not found: {exceptions_path}")
    load_severity_policy(args.severity_policy)
    report = apply_exceptions({"findings": []}, exceptions_path)
    violations = report.get("exceptions", {}).get("violations", [])
    result = "FAIL" if violations else "PASS"
    print(json.dumps({"result": result, "violations": violations}, sort_keys=True))
    return 1 if violations else 0


def _parse_investigation_time(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(f"Invalid ISO-8601 timestamp: {value}") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Investigation timestamps must include a timezone.")
    return parsed.astimezone(timezone.utc)


def _investigate_command(args: argparse.Namespace) -> int:
    if args.start_time or args.end_time:
        if not args.start_time or not args.end_time:
            raise ValueError("Specify both --start-time and --end-time.")
        start_time = _parse_investigation_time(args.start_time)
        end_time = _parse_investigation_time(args.end_time)
    else:
        if args.lookback_hours <= 0:
            raise ValueError("--lookback-hours must be a positive integer.")
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(hours=args.lookback_hours)

    report = investigate_cloudtrail(
        start_time=start_time,
        end_time=end_time,
        region=args.region,
        max_events=args.max_events,
        correlation_window=timedelta(minutes=args.correlation_window_minutes),
        honeypot_web_log_group=args.honeypot_web_log_group,
        max_web_log_events=args.max_web_log_events,
    )
    write_json(report, args.json_out, published=args.published)
    print(
        json.dumps(
            {
                "events": report["scan"]["event_count"],
                "detections": report["scan"]["detection_count"],
                "timeline_entries": len(report["timeline"]),
                "truncated": report["coverage"]["truncated"],
                "processing_errors": len(report["coverage"]["processing_errors"]),
                "web_log_status": report["coverage"]["honeypot_web_access"]["status"],
                "web_log_events": report["scan"]["event_count_by_source"][
                    "honeypot_web_access"
                ],
                "web_log_processing_errors": len(
                    report["coverage"]["honeypot_web_access"]["processing_errors"]
                ),
                "web_log_error": report["coverage"]["honeypot_web_access"]["error"],
                "report": args.json_out,
            },
            sort_keys=True,
        )
    )
    web_coverage = report["coverage"]["honeypot_web_access"]
    return int(
        report["coverage"]["truncated"]
        or bool(report["coverage"]["processing_errors"])
        or web_coverage["status"] == "ERROR"
        or bool(web_coverage["processing_errors"])
    )


def _dashboard_command(args: argparse.Namespace) -> int:
    try:
        from sentinelforge.dashboard import (
            create_app,
            import_investigation_report,
            import_remediation_audit_file,
            import_scan_report,
            load_json_report,
            load_s3_json_report,
            run_server,
            validate_loopback_host,
        )
    except ModuleNotFoundError as error:
        if error.name == "fastapi":
            raise ValueError(
                'Install the dashboard dependencies with `python -m pip install -e ".[dashboard]"`.'
            ) from error
        raise

    validate_loopback_host(args.host)
    if not 1 <= args.port <= 65535:
        raise ValueError("Dashboard port must be between 1 and 65535.")
    database = Path(args.database).expanduser().resolve()
    imports = []
    s3_scan_reports = []
    if args.s3_bucket:
        s3_scan_reports.append((args.s3_bucket, args.s3_key))
    for bucket, key in s3_scan_reports:
        report = load_s3_json_report(bucket, key)
        result = import_scan_report(database, report)
        imports.append(
            {
                "type": "scan",
                "source": f"s3://{bucket}/{key}",
                "inserted": result["inserted"],
                "findings": result["findings"],
            }
        )
    for report_path in args.scan_report:
        result = import_scan_report(database, load_json_report(report_path))
        imports.append(
            {
                "type": "scan",
                "source": Path(report_path).name,
                "inserted": result["inserted"],
                "findings": result["findings"],
            }
        )
    for report_path in args.investigation_report:
        result = import_investigation_report(database, load_json_report(report_path))
        imports.append(
            {
                "type": "investigation",
                "source": Path(report_path).name,
                "inserted": result["inserted"],
                "detections": result["detections"],
            }
        )
    for audit_path in args.remediation_audit:
        result = import_remediation_audit_file(database, audit_path)
        imports.append(
            {
                "type": "remediation",
                "source": Path(audit_path).name,
                **result,
            }
        )

    app = create_app(database, enable_live_scan=args.enable_live_scan)
    print(
        json.dumps(
            {
                "database": str(database),
                "imports": imports,
                "url": (
                    f"http://[{args.host}]:{args.port}"
                    if ":" in args.host
                    else f"http://{args.host}:{args.port}"
                ),
            },
            sort_keys=True,
        )
    )
    run_server(app, args.host, args.port)
    return 0


def _remediate_command(args: argparse.Namespace) -> int:
    result = remediate_s3_default_encryption(
        bucket=args.bucket,
        expected_account=args.expected_account,
        confirm_account=args.confirm_account,
        confirm_bucket=args.confirm_bucket,
        apply=_apply_requested(args),
        audit_path=args.audit_out,
        published=args.published,
        rollback_path=args.rollback_out,
        confirm_action=args.confirm_action,
        confirm_dependency=args.confirm_dependency,
        reason=args.reason,
    )
    print(json.dumps(result, sort_keys=True))
    return 1 if result.get("result") == "VERIFICATION_ERROR" else 0


def _rollback_command(args: argparse.Namespace) -> int:
    result = rollback_s3_default_encryption(
        bucket=args.bucket,
        expected_account=args.expected_account,
        confirm_account=args.confirm_account,
        confirm_bucket=args.confirm_bucket,
        confirm_action=args.confirm_action,
        rollback_path=args.rollback_file,
        audit_path=args.audit_out,
        published=args.published,
        reason=args.reason,
    )
    print(json.dumps(result, sort_keys=True))
    return 0


def _rollback_action_command(args: argparse.Namespace) -> int:
    common = {
        "expected_account": args.expected_account,
        "confirm_action": args.confirm_action,
        "rollback_path": args.rollback_file,
        "audit_path": args.audit_out,
        "published": args.published,
        "reason": args.reason,
    }
    if args.action == "rollback-s3-public-access-block":
        result = rollback_s3_public_access_block(
            bucket=args.resource,
            confirm_account=args.confirm_account,
            **common,
        )
    elif args.action == "rollback-s3-versioning":
        result = rollback_s3_versioning(bucket=args.resource, **common)
    elif args.action == "rollback-security-group-rule":
        result = rollback_security_group_rule(
            security_group_id=args.resource,
            port=args.port,
            confirm_account=args.confirm_account,
            **common,
        )
    elif args.action == "rollback-access-key":
        result = rollback_access_key(
            access_key_id=args.resource,
            user_name=args.user_name,
            **common,
        )
    elif args.action == "rollback-iam-password-policy":
        result = rollback_iam_password_policy(**common)
    elif args.action == "rollback-ebs-default-encryption":
        result = rollback_ebs_default_encryption(
            confirm_account=args.confirm_account,
            **common,
        )
    elif args.action == "rollback-cloudtrail-logging":
        result = rollback_cloudtrail_logging(
            trail_arn=args.resource,
            fixture_allowlist=args.fixture_allowlist,
            **common,
        )
    elif args.action == "rollback-iam-role-policy-attachment":
        result = rollback_iam_role_policy_attachment(
            role_name=args.resource,
            policy_arn=args.policy_arn,
            **common,
        )
    elif args.action == "rollback-iam-role-trust-policy":
        result = rollback_iam_role_trust_policy(
            role_name=args.resource,
            **common,
        )
    else:
        raise ValueError(f"Unknown rollback action: {args.action}")
    print(json.dumps(result, sort_keys=True))
    return 1 if result.get("result") == "VERIFICATION_ERROR" else 0


def _apply_action_command(args: argparse.Namespace) -> int:
    apply = _apply_requested(args)
    common = {
        "expected_account": args.expected_account,
        "confirm_account": args.confirm_account,
        "apply": apply,
        "audit_path": args.audit_out,
        "rollback_path": args.rollback_out,
        "published": args.published,
        "reason": args.reason,
    }
    if args.action == "enable-s3-public-access-block":
        result = remediate_s3_public_access_block(
            bucket=args.resource,
            confirm_action=args.confirm_action,
            **common,
        )
    elif args.action == "enable-s3-versioning":
        result = remediate_s3_versioning(
            bucket=args.resource,
            confirm_action=args.confirm_action,
            **common,
        )
    elif args.action == "revoke-public-security-group":
        result = remediate_security_group_ssh_rdp(
            security_group_id=args.resource,
            port=args.port,
            confirm_action=args.confirm_action,
            **common,
        )
    elif args.action == "apply-iam-password-policy":
        result = remediate_iam_password_policy(
            confirm_action=args.confirm_action,
            policy_path=args.policy_file,
            **common,
        )
    elif args.action == "deactivate-unused-access-key":
        result = remediate_unused_access_key(
            access_key_id=args.resource,
            user_name=args.user_name,
            confirm_action=args.confirm_action,
            **common,
        )
    elif args.action == "enable-ebs-default-encryption":
        result = remediate_ebs_default_encryption(
            confirm_action=args.confirm_action,
            **common,
        )
    elif args.action == "start-cloudtrail-logging":
        result = remediate_cloudtrail_logging(
            trail_arn=args.resource,
            confirm_action=args.confirm_action,
            fixture_allowlist=args.fixture_allowlist,
            **common,
        )
    elif args.action == "detach-iam-role-policy":
        result = remediate_iam_role_policy_attachment(
            role_name=args.resource,
            policy_arn=args.policy_arn,
            confirm_action=args.confirm_action,
            **common,
        )
    elif args.action == "set-iam-role-trust-policy":
        result = remediate_iam_role_trust_policy(
            role_name=args.resource,
            policy_path=args.policy_file,
            confirm_action=args.confirm_action,
            **common,
        )
    else:
        raise ValueError(f"Unknown remediation action: {args.action}")
    print(json.dumps(result, sort_keys=True))
    return 1 if result.get("result") == "VERIFICATION_ERROR" else 0


def _apply_requested(args: argparse.Namespace) -> bool:
    apply = args.mode == "apply" or args.apply
    if args.dry_run and apply:
        raise ValueError("Choose either plan/dry-run or apply mode, not both.")
    return False if args.dry_run else apply


def _add_mode_arguments(command: argparse.ArgumentParser) -> None:
    command.add_argument("--mode", choices=("plan", "apply"), default="plan")
    command.add_argument("--dry-run", action="store_true", help="Plan without changing AWS.")
    command.add_argument(
        "--apply", action="store_true", help="Compatibility alias for --mode apply."
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinelforge")
    commands = parser.add_subparsers(dest="command", required=True)

    policy_check = commands.add_parser(
        "policy-check",
        help="Validate severity policy and auditable exception metadata without AWS access.",
    )
    policy_check.add_argument("--exceptions", default="config/exceptions.yaml")
    policy_check.add_argument("--severity-policy", default="config/severity-policy.yaml")
    policy_check.set_defaults(handler=_policy_check_command)

    scan = commands.add_parser("scan", help="Run the read-only AWS posture scan.")
    scan.add_argument("--region", default=APPROVED_REGION)
    scan.add_argument(
        "--fail-on",
        default=None,
        help="Deprecated; severity gating is imported only from config/severity-policy.yaml.",
    )
    scan.add_argument("--json-out", default="sentinelforge-report.json")
    scan.add_argument("--jsonl-out", default="sentinelforge-audit.jsonl")
    scan.add_argument(
        "--remediation-audit",
        help="Optional JSONL remediation audit to summarize for the scanned account.",
    )
    scan.add_argument(
        "--exceptions",
        default="config/exceptions.yaml",
        help="YAML or JSON finding-exception policy.",
    )
    scan.add_argument(
        "--published",
        action="store_true",
        help="Mask the account ID for CI artifacts and public reports.",
    )
    scan.set_defaults(handler=_scan_command)

    investigate = commands.add_parser(
        "investigate",
        help=(
            "Investigate regional CloudTrail history and optionally honeypot "
            "CloudWatch Logs, then build a timeline."
        ),
    )
    investigate.add_argument("--region", choices=(APPROVED_REGION,), default=APPROVED_REGION)
    investigate.add_argument("--start-time", help="ISO-8601 timestamp, including timezone.")
    investigate.add_argument("--end-time", help="ISO-8601 timestamp, including timezone.")
    investigate.add_argument(
        "--lookback-hours",
        type=int,
        default=24,
        help="Default query window when explicit start/end times are omitted.",
    )
    investigate.add_argument("--max-events", type=int, default=5000)
    investigate.add_argument(
        "--honeypot-web-log-group",
        help="Optional exact /honeypot/<environment>/web/access CloudWatch Logs group.",
    )
    investigate.add_argument(
        "--max-web-log-events",
        type=int,
        default=5000,
        help="Maximum web access log events to process when that source is enabled.",
    )
    investigate.add_argument("--correlation-window-minutes", type=int, default=15)
    investigate.add_argument("--json-out", default="sentinelforge-investigation.json")
    investigate.add_argument("--published", action="store_true")
    investigate.set_defaults(handler=_investigate_command)

    dashboard = commands.add_parser(
        "dashboard",
        help="Serve a local read-only dashboard for imported AWS security reports.",
    )
    dashboard.add_argument(
        "--database",
        default="sentinelforge-dashboard.sqlite3",
        help="SQLite database path.",
    )
    dashboard.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback host only; non-local interfaces are rejected.",
    )
    dashboard.add_argument("--port", type=int, default=8000)
    dashboard.add_argument(
        "--scan-report",
        action="append",
        default=[],
        metavar="JSON",
        help="Import a local scan report; may be supplied more than once.",
    )
    dashboard.add_argument(
        "--investigation-report",
        action="append",
        default=[],
        metavar="JSON",
        help="Import a local CloudTrail investigation report; repeatable.",
    )
    dashboard.add_argument(
        "--remediation-audit",
        action="append",
        default=[],
        metavar="JSONL",
        help="Import local remediation audit records; repeatable.",
    )
    dashboard.add_argument(
        "--s3-bucket",
        default=None,
        help="Read the latest scan report from this private S3 bucket.",
    )
    dashboard.add_argument(
        "--s3-key",
        default="sentinelforge/latest.json",
        help="Object key for --s3-bucket.",
    )
    dashboard.add_argument(
        "--enable-live-scan",
        action="store_true",
        help="Show the local read-only AWS scan button (uses this process's AWS credentials).",
    )
    dashboard.set_defaults(handler=_dashboard_command)

    remediate = commands.add_parser(
        "remediate", help="Apply one explicitly guarded S3 default-encryption fix."
    )
    remediate.add_argument("check_id", choices=("s3-default-encryption",))
    remediate.add_argument("--bucket", required=True)
    remediate.add_argument("--expected-account", required=True)
    remediate.add_argument("--confirm-account")
    remediate.add_argument("--confirm-bucket")
    _add_mode_arguments(remediate)
    remediate.add_argument("--audit-out", default="sentinelforge-remediation.jsonl")
    remediate.add_argument("--reason", required=True)
    remediate.add_argument(
        "--published",
        action="store_true",
        help="Mask the account ID in the remediation audit artifact.",
    )
    remediate.add_argument("--confirm-action")
    remediate.add_argument(
        "--confirm-dependency",
        action="store_true",
        help="Explicitly confirm remediation of a bucket with in-use website dependencies.",
    )
    remediate.add_argument(
        "--rollback-out",
        default="sentinelforge-rollback.json",
        help="Write the pre-change state for a future rollback.",
    )
    remediate.set_defaults(handler=_remediate_command)

    rollback = commands.add_parser(
        "rollback",
        help="Restore the state captured before an S3 default-encryption remediation.",
    )
    rollback.add_argument("check_id", choices=("s3-default-encryption",))
    rollback.add_argument("--bucket", required=True)
    rollback.add_argument("--expected-account", required=True)
    rollback.add_argument("--confirm-account")
    rollback.add_argument("--confirm-bucket")
    rollback.add_argument("--confirm-action")
    rollback.add_argument("--rollback-file", required=True)
    rollback.add_argument("--audit-out", default="sentinelforge-remediation.jsonl")
    rollback.add_argument("--reason", required=True)
    rollback.add_argument("--published", action="store_true")
    rollback.set_defaults(handler=_rollback_command)

    rollback_action = commands.add_parser(
        "rollback-action", help="Restore the saved state for one supported remediation."
    )
    rollback_action.add_argument(
        "action",
        choices=(
            "rollback-s3-public-access-block",
            "rollback-s3-versioning",
            "rollback-security-group-rule",
            "rollback-access-key",
            "rollback-iam-password-policy",
            "rollback-ebs-default-encryption",
            "rollback-cloudtrail-logging",
            "rollback-iam-role-policy-attachment",
            "rollback-iam-role-trust-policy",
        ),
    )
    rollback_action.add_argument("--resource")
    rollback_action.add_argument("--port", type=int)
    rollback_action.add_argument("--user-name")
    rollback_action.add_argument("--policy-arn")
    rollback_action.add_argument("--expected-account", required=True)
    rollback_action.add_argument("--confirm-account", required=True)
    rollback_action.add_argument("--confirm-action", required=True)
    rollback_action.add_argument("--rollback-file", required=True)
    rollback_action.add_argument("--audit-out", default="sentinelforge-remediation.jsonl")
    rollback_action.add_argument("--fixture-allowlist")
    rollback_action.add_argument("--reason", required=True)
    rollback_action.add_argument("--published", action="store_true")
    rollback_action.set_defaults(handler=_rollback_action_command)

    action = commands.add_parser(
        "apply-action",
        help="Apply one reversible SentinelForge remediation.",
    )
    action.add_argument(
        "action",
        choices=(
            "enable-s3-public-access-block",
            "enable-s3-versioning",
            "revoke-public-security-group",
            "apply-iam-password-policy",
            "deactivate-unused-access-key",
            "enable-ebs-default-encryption",
            "start-cloudtrail-logging",
            "detach-iam-role-policy",
            "set-iam-role-trust-policy",
        ),
    )
    action.add_argument("--resource")
    action.add_argument("--port", type=int)
    action.add_argument("--user-name")
    action.add_argument("--policy-file", default="config/iam-password-policy.json")
    action.add_argument("--policy-arn")
    action.add_argument("--fixture-allowlist")
    action.add_argument("--expected-account", required=True)
    action.add_argument("--confirm-account")
    action.add_argument("--confirm-action")
    _add_mode_arguments(action)
    action.add_argument("--reason", required=True)
    action.add_argument("--audit-out", default="sentinelforge-remediation.jsonl")
    action.add_argument("--rollback-out", default="sentinelforge-rollback.json")
    action.add_argument("--published", action="store_true")
    action.set_defaults(handler=_apply_action_command)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except (BotoCoreError, ClientError, OSError, ValueError, yaml.YAMLError) as error:
        print(f"SentinelForge error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
