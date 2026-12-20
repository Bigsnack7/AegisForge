from dataclasses import dataclass
from typing import Any, Protocol

from aegisforge.models import Finding


@dataclass(frozen=True)
class CheckContext:
    account_id: str
    region: str
    scan_timestamp: str
    session: Any
    clients: dict[str, Any]


class Check(Protocol):
    check_id: str
    service: str
    required_permissions: tuple[str, ...]

    def run(self, context: CheckContext) -> list[Finding]: ...
