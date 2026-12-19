import json
from collections import Counter
from pathlib import Path
from typing import Any

CIS_SOURCE = "https://www.cisecurity.org/benchmark/amazon_web_services"
CIS_VERSION = "7.1.0"
AWS_WELL_ARCHITECTED_SOURCE = (
    "https://docs.aws.amazon.com/wellarchitected/latest/framework/security.html"
)
NIST_CSF_SOURCE = "https://doi.org/10.6028/NIST.CSWP.29"

_WELL_ARCHITECTED_AREAS = {
    "security_governance_and_operations": "Security governance and operations",
    "identity_and_access_management": "Identity and access management",
    "data_protection": "Data protection",
    "infrastructure_and_application_protection": "Infrastructure and application protection",
}

_ENCRYPTION_CHECK_IDS = {
    "cloudtrail-no-kms",
    "ec2-ebs-default-encryption-disabled",
    "ec2-unencrypted-ebs-volume",
    "kms-key-rotation-disabled",
    "kms-key-policy-wildcard-principal",
    "s3-default-encryption",
    "s3-unexpected-encryption-type",
}

_NETWORK_CHECK_IDS = {
    "ec2-public-ingress",
    "ec2-public-instance",
    "vpc-flow-logs-disabled",
    "vpc-public-subnet",
}

_WELL_ARCHITECTED_CHECKS = {
    "security_governance_and_operations": {"CLOUDTRAIL-POSTURE"},
    "identity_and_access_management": {"IAM-POSTURE", "KMS-POSTURE"},
    "data_protection": {"S3-POSTURE", "EC2-EBS-POSTURE", "KMS-POSTURE"},
    "infrastructure_and_application_protection": {"EC2-EBS-POSTURE", "VPC-POSTURE"},
}


def _well_architected_area(finding: dict[str, Any]) -> str | None:
    check_id = str(finding.get("check_id", ""))
    service = str(finding.get("service", "")).lower()
    if check_id.startswith("iam-") or check_id == "kms-key-policy-wildcard-principal":
        return "identity_and_access_management"
    if service == "cloudtrail":
        return "security_governance_and_operations"
    if (
        service == "s3"
        or check_id == "ebs-snapshot-public"
        or check_id in _ENCRYPTION_CHECK_IDS
        or check_id.startswith("kms-")
    ):
        return "data_protection"
    if service == "ec2" or check_id.startswith("vpc-"):
        return "infrastructure_and_application_protection"
    return None


def _check_statuses(
    check_results: list[dict[str, Any]],
    expected_checks: set[str],
) -> list[dict[str, str]]:
    return [
        {"check": str(item["check"]), "status": str(item["status"])}
        for item in check_results
        if item.get("check") in expected_checks
    ]


def _assessment_status(checks: list[dict[str, str]]) -> str:
    if not checks:
        return "NOT_ASSESSED"
    if any(item["status"] == "ERROR" for item in checks):
        return "INCOMPLETE"
    return "CHECKS_RAN"


def _remediation_progress(
    remediation_audit: str | Path | None,
    account_id: str,
) -> dict[str, Any]:
    if remediation_audit is None:
        return {
            "status": "NOT_PROVIDED",
            "note": "Provide --remediation-audit to include operator-supplied audit progress.",
        }

    path = Path(remediation_audit)
    if not path.is_file():
        raise FileNotFoundError(f"Remediation audit file not found: {path}")

    matched: list[dict[str, Any]] = []
    excluded = 0
    with path.open(encoding="utf-8") as audit_file:
        for line_number, line in enumerate(audit_file, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid remediation audit JSON on line {line_number}: {error.msg}"
                ) from error
            if not isinstance(record, dict) or record.get("record_type") != "remediation":
                raise ValueError(f"Unexpected remediation audit record on line {line_number}.")
            if record.get("account_id") != account_id:
                excluded += 1
                continue
            matched.append(record)

    counts: Counter[str] = Counter()
    for record in matched:
        status = str(record.get("status", "")).lower()
        result = str(record.get("result", "")).upper()
        if result == "PLANNED" or status == "planned":
            counts["planned"] += 1
        elif status in {"rolled-back", "rolled_back"}:
            counts["rolled_back"] += 1
        elif result == "SUCCESS" and status in {"applied", "success"}:
            counts["verified_applied"] += 1
        elif result in {"API_ERROR", "VERIFICATION_ERROR", "BLOCKED"} or status in {
            "failed",
            "verification-failed",
        }:
            counts["failed_or_blocked"] += 1
        else:
            counts["unclassified"] += 1

    return {
        "status": "AVAILABLE",
        "source": path.name,
        "source_integrity": "operator-supplied; not independently verified",
        "records_for_scanned_account": len(matched),
        "records_excluded_by_account_scope": excluded,
        "planned": counts["planned"],
        "verified_applied": counts["verified_applied"],
        "rolled_back": counts["rolled_back"],
        "failed_or_blocked": counts["failed_or_blocked"],
        "unclassified": counts["unclassified"],
    }


def build_security_summary(
    *,
    risk: dict[str, Any],
    findings: list[dict[str, Any]],
    check_results: list[dict[str, Any]],
    account_id: str,
    cis_mappings: dict[str, str],
    cis_metadata: dict[str, Any],
    remediation_audit: str | Path | None = None,
) -> dict[str, Any]:
    severity_counts: Counter[str] = Counter(
        str(finding.get("severity", "")).upper() for finding in findings
    )
    errors = [item for item in check_results if item.get("status") == "ERROR"]
    if errors:
        posture_status = "ASSESSMENT_INCOMPLETE"
    elif findings:
        posture_status = "FINDINGS_PRESENT"
    else:
        posture_status = "NO_FINDINGS_IN_ASSESSED_CHECKS"

    legacy_cis_references = sorted({reference for reference in cis_mappings.values() if reference})
    well_architected_counts: Counter[str] = Counter(
        area for finding in findings if (area := _well_architected_area(finding)) is not None
    )
    cloudtrail_results = [
        item for item in check_results if item.get("check") == "CLOUDTRAIL-POSTURE"
    ]
    cloudtrail_findings = [item for item in findings if item.get("service") == "cloudtrail"]
    well_architected_areas = []
    for key, name in _WELL_ARCHITECTED_AREAS.items():
        checks = _check_statuses(check_results, _WELL_ARCHITECTED_CHECKS[key])
        well_architected_areas.append(
            {
                "name": name,
                "assessment_status": _assessment_status(checks),
                "assessed_checks": checks,
                "finding_count": well_architected_counts[key],
            }
        )
    encryption_checks = _check_statuses(
        check_results,
        {"EC2-EBS-POSTURE", "S3-POSTURE", "KMS-POSTURE"},
    )
    network_checks = _check_statuses(
        check_results,
        {"EC2-EBS-POSTURE", "VPC-POSTURE"},
    )

    return {
        "overall_posture": {
            "status": posture_status,
            "internal_score": risk.get("score"),
            "score_type": "Internal finding-priority score; not a compliance score.",
            "checks_total": len(check_results),
            "checks_completed": len(check_results) - len(errors),
            "checks_with_errors": len(errors),
            "critical_findings": severity_counts["CRITICAL"],
            "high_findings": severity_counts["HIGH"],
            "coverage_gaps": [
                {
                    "check": item.get("check"),
                    "error_code": item.get("error_code"),
                }
                for item in errors
            ],
        },
        "iam_risk": {
            "finding_count": sum(1 for item in findings if item.get("service") == "iam"),
            "by_severity": dict(
                sorted(
                    Counter(
                        str(item.get("severity", "")).upper()
                        for item in findings
                        if item.get("service") == "iam"
                    ).items()
                )
            ),
        },
        "encryption": {
            "assessment_status": _assessment_status(encryption_checks),
            "finding_count": sum(
                1 for item in findings if item.get("check_id") in _ENCRYPTION_CHECK_IDS
            ),
            "assessed_checks": encryption_checks,
        },
        "network_exposure": {
            "assessment_status": _assessment_status(network_checks),
            "finding_count": sum(
                1 for item in findings if item.get("check_id") in _NETWORK_CHECK_IDS
            ),
            "assessed_checks": network_checks,
        },
        "logging_coverage": {
            "cloudtrail_check_status": (
                cloudtrail_results[0].get("status") if cloudtrail_results else "NOT_RUN"
            ),
            "cloudtrail_findings": len(cloudtrail_findings),
            "vpc_flow_log_findings": sum(
                1 for item in findings if item.get("check_id") == "vpc-flow-logs-disabled"
            ),
            "note": (
                "Assessment results describe checked configuration, not complete log "
                "ingestion or retention."
            ),
        },
        "frameworks": {
            "cis_aws_foundations": {
                "version": cis_metadata.get("current_version", CIS_VERSION),
                "version_source": cis_metadata.get("version_source", CIS_SOURCE),
                "status": "MAPPINGS_UNVERIFIED",
                "verified_control_mappings": 0,
                "unverified_legacy_references": legacy_cis_references,
                "note": (
                    "Legacy control references are retained for review; the benchmark "
                    "control text has not been verified for this version."
                ),
            },
            "aws_well_architected_security_pillar": {
                "version": "Current AWS documentation; no numeric version stated.",
                "source": AWS_WELL_ARCHITECTED_SOURCE,
                "mapping_type": "AegisForge thematic crosswalk; not a compliance attestation.",
                "areas": well_architected_areas,
                "note": (
                    "Thematic grouping does not assess every AWS Well-Architected best practice."
                ),
            },
            "nist_csf": {
                "version": "2.0",
                "source": NIST_CSF_SOURCE,
                "status": "CONTROL_MAPPING_NOT_VERIFIED",
                "verified_control_mappings": 0,
                "note": (
                    "No NIST CSF categories or subcategories are asserted until an "
                    "exact, reviewed crosswalk is available."
                ),
            },
        },
        "remediation_progress": _remediation_progress(remediation_audit, account_id),
        "disclaimer": (
            "This is a partial assessment of implemented checks, not formal certification "
            "or proof of full compliance. No findings means only that no findings were "
            "returned by the checks that completed."
        ),
    }
