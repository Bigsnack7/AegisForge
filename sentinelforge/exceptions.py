import fnmatch
import json
import re
from datetime import date
from pathlib import Path
from typing import Any

import yaml


def _read_exception_document(path: Path) -> dict[str, Any]:
    if path.suffix.lower() in (".yaml", ".yml"):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    else:
        document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError("Exception policy must be a mapping")
    if not isinstance(document.get("exceptions"), list):
        raise ValueError("Exception policy must contain an exceptions list")
    return document


def _validate_exceptions(
    exceptions: list[Any],
    today: date,
) -> tuple[list[dict[str, str]], set[int]]:
    violations: list[dict[str, str]] = []
    valid_indices: set[int] = set()
    seen_ids: set[str] = set()
    required = (
        "id",
        "check_id",
        "resource_id",
        "owner",
        "reason",
        "created_date",
        "expires_at",
        "evidence_link",
        "approved_by",
        "approval_reference",
    )
    placeholders = {"repository owner", "tbd", "todo", "unknown", "n/a"}

    for index, exception in enumerate(exceptions):
        if not isinstance(exception, dict):
            violations.append({"id": "UNKNOWN", "error": "Exception entry must be a mapping"})
            continue
        exception_id = str(exception.get("id", "UNKNOWN"))
        missing = [field for field in required if not exception.get(field)]
        if missing:
            violations.append(
                {
                    "id": exception_id,
                    "error": f"Malformed exception; missing {','.join(missing)}",
                }
            )
            continue
        if exception_id in seen_ids:
            violations.append({"id": exception_id, "error": "Duplicate exception ID"})
            continue
        seen_ids.add(exception_id)
        if str(exception["owner"]).strip().casefold() in placeholders:
            violations.append({"id": exception_id, "error": "Exception owner must be identified"})
            continue
        if str(exception["approved_by"]).strip().casefold() in placeholders:
            violations.append(
                {"id": exception_id, "error": "Exception approver must be identified"}
            )
            continue
        owner = str(exception["owner"]).strip().casefold()
        approver = str(exception["approved_by"]).strip().casefold()
        if owner == approver:
            violations.append(
                {"id": exception_id, "error": "Exception approver must differ from owner"}
            )
            continue
        if not re.fullmatch(
            r"https://github\.com/[^/\s]+/[^/\s]+/pull/\d+(?:#.*)?",
            str(exception["approval_reference"]),
        ):
            violations.append(
                {
                    "id": exception_id,
                    "error": "Approval reference must link to a GitHub pull request",
                }
            )
            continue
        try:
            created = date.fromisoformat(str(exception["created_date"]))
            expires = date.fromisoformat(str(exception["expires_at"]))
        except ValueError:
            violations.append({"id": exception_id, "error": "Malformed exception date"})
            continue
        if created > today:
            violations.append(
                {"id": exception_id, "error": "Exception creation date is in the future"}
            )
            continue
        if expires <= today:
            violations.append({"id": exception_id, "error": "Expired exception"})
            continue
        if expires <= created:
            violations.append(
                {"id": exception_id, "error": "Exception expiry must follow creation"}
            )
            continue
        if (expires - created).days > 90:
            violations.append(
                {
                    "id": exception_id,
                    "error": "Exception exceeds the 90-day maximum",
                }
            )
            continue
        valid_indices.add(index)

    return violations, valid_indices


def apply_exceptions(
    report: dict[str, Any],
    exceptions_path: str | Path,
) -> dict[str, Any]:
    path = Path(exceptions_path)
    if not path.exists():
        return report

    document = _read_exception_document(path)
    exceptions = document["exceptions"]
    violations, valid_indices = _validate_exceptions(exceptions, date.today())

    for finding in report["findings"]:
        if str(finding.get("severity", "")).upper() == "CRITICAL":
            continue
        for index, exception in enumerate(exceptions):
            if index not in valid_indices:
                continue
            if finding["check_id"] != exception.get("check_id"):
                continue
            resource_pattern = exception.get("resource_id", "*")
            evidence_pattern = exception.get("group_name")
            port = exception.get("port")
            resource_matches = fnmatch.fnmatch(finding["resource_id"], resource_pattern)
            group_matches = not evidence_pattern or fnmatch.fnmatch(
                finding.get("evidence", {}).get("group_name", ""),
                evidence_pattern,
            )
            port_matches = port is None or finding.get("evidence", {}).get("from_port") == port
            if resource_matches and group_matches and port_matches:
                finding["disposition"] = "ACCEPTED_EXCEPTION"
                finding["exception"] = {
                    "id": exception["id"],
                    "reason": exception["reason"],
                    "owner": exception["owner"],
                    "approved_by": exception["approved_by"],
                    "approval_reference": exception["approval_reference"],
                    "expires_at": exception.get("expires_at"),
                    "evidence_link": exception["evidence_link"],
                }
                break

    report["exceptions"] = {
        "source": str(path),
        "document_version": document.get("schema_version"),
        "applied": sum(
            finding["disposition"] == "ACCEPTED_EXCEPTION" for finding in report["findings"]
        ),
        "violations": violations,
    }
    return report
