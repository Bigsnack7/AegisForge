import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import NAMESPACE_URL, uuid5


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


@dataclass(frozen=True)
class Finding:
    check_id: str
    service: str
    resource_id: str
    severity: Severity
    title: str
    description: str
    remediation: str
    evidence: dict[str, Any]
    finding_id: str = ""
    scan_timestamp: str = ""
    account_id: str = ""
    region: str = ""
    status: str = "FINDING"
    cis_control: str | None = None
    business_impact: str = ""

    def to_dict(
        self,
        *,
        account_id: str | None = None,
        region: str | None = None,
    ) -> dict[str, Any]:
        value = asdict(self)
        if account_id is not None:
            value["account_id"] = account_id
        if region is not None:
            value["region"] = region
        value["severity"] = (
            self.severity.value
            if isinstance(self.severity, Severity)
            else str(self.severity).upper()
        )
        if not value["finding_id"]:
            identity = json.dumps(
                {
                    "check_id": self.check_id,
                    "service": self.service,
                    "resource_id": self.resource_id,
                    "account_id": value["account_id"],
                    "region": value["region"],
                    "evidence": self.evidence,
                },
                sort_keys=True,
                default=str,
                separators=(",", ":"),
            )
            value["finding_id"] = str(uuid5(NAMESPACE_URL, identity))
        if not value["scan_timestamp"]:
            value["scan_timestamp"] = datetime.now(timezone.utc).isoformat()
        return value
