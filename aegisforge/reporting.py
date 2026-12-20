import json
from pathlib import Path
from typing import Any


def mask_account_id(account_id: str) -> str:
    if len(account_id) <= 8:
        return "****"
    return f"{account_id[:4]}****{account_id[-4:]}"


def _mask_value(value: Any, account_id: str) -> Any:
    if isinstance(value, dict):
        return {key: _mask_value(item, account_id) for key, item in value.items()}
    if isinstance(value, list):
        return [_mask_value(item, account_id) for item in value]
    if isinstance(value, str):
        return value.replace(account_id, mask_account_id(account_id))
    return value


def published_report(report: dict[str, Any]) -> dict[str, Any]:
    result = json.loads(json.dumps(report))
    account_id = result.get("scan", {}).get("account_id")
    if account_id:
        result = _mask_value(result, account_id)
    return result


def write_json(
    report: dict[str, Any],
    path: str | Path,
    published: bool = False,
) -> None:
    output = published_report(report) if published else report
    Path(path).write_text(
        json.dumps(output, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def write_jsonl(
    report: dict[str, Any],
    path: str | Path,
    published: bool = False,
) -> None:
    output = published_report(report) if published else report
    records = [
        {
            "record_type": "scan_summary",
            "schema_version": output["schema_version"],
            "tool": output["tool"],
            "scan": output["scan"],
            "risk": output["risk"],
            "check_results": output.get("check_results", []),
            "security_summary": output.get("security_summary"),
            "exceptions": output.get("exceptions"),
        },
        *({"record_type": "finding", **finding} for finding in output["findings"]),
    ]
    Path(path).write_text(
        "".join(json.dumps(record, sort_keys=True) + "\n" for record in records),
        encoding="utf-8",
    )
