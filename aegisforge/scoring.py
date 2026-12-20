from collections import Counter
from collections.abc import Iterable

from aegisforge.models import Finding
from aegisforge.policy import load_severity_policy, normalized_severity


def calculate_risk(findings: Iterable[Finding]) -> dict[str, object]:
    policy = load_severity_policy()["levels"]
    deduped: dict[tuple[str, str], Finding] = {}
    for finding in findings:
        key = (finding.check_id, finding.resource_id)
        deduped.setdefault(key, finding)

    severity_counts: Counter[str] = Counter()
    weighted_findings = 0
    total = 0

    for finding in deduped.values():
        severity = normalized_severity(finding.severity).value
        if severity not in policy:
            raise ValueError(f"Unknown finding severity: {finding.severity}")
        severity_counts[severity] += 1
        weighted_findings += policy[severity]["weight"]
        total += 1

    return {
        "score": max(0, 100 - weighted_findings),
        "findings_total": total,
        "by_severity": {severity.lower(): severity_counts[severity] for severity in policy},
        "formula": "max(0, 100 - sum(weight for unique check_id/resource_id))",
        "weights": {severity: data["weight"] for severity, data in policy.items()},
        "deduplicated_findings": len(deduped),
    }


def evaluate_gate(findings: Iterable[Finding]) -> dict[str, object]:
    policy = load_severity_policy()["levels"]
    deduped: dict[tuple[str, str], Finding] = {}
    for finding in findings:
        deduped.setdefault((finding.check_id, finding.resource_id), finding)
    counts = {"FAIL": 0, "WARN": 0, "REPORT": 0}
    for finding in deduped.values():
        severity = normalized_severity(finding.severity).value
        counts[policy[severity]["gate"]] += 1
    failed = counts["FAIL"] > 0
    warned = counts["WARN"] > 0
    return {
        "result": "FAIL" if failed else ("WARN" if warned else "PASS"),
        "counts": counts,
    }


def gate_failed(findings: Iterable[Finding], fail_on: str = "high") -> bool:
    del fail_on
    return evaluate_gate(findings)["result"] == "FAIL"
