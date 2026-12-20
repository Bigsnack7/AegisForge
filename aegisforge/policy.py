from pathlib import Path
from typing import Any

import yaml

from aegisforge.models import Severity

POLICY_PATH = Path("config/severity-policy.yaml")


def load_severity_policy(path: str | Path = POLICY_PATH) -> dict[str, Any]:
    document = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    levels = document.get("levels", {})
    for severity in Severity:
        name = severity.value
        if name not in levels:
            raise ValueError(f"Severity policy missing {name}")
        if not isinstance(levels[name].get("weight"), int):
            raise ValueError(f"Severity policy weight missing for {name}")
        if levels[name].get("gate") not in ("FAIL", "WARN", "REPORT"):
            raise ValueError(f"Severity policy gate missing for {name}")
    return document


def normalized_severity(severity: Severity | str) -> Severity:
    name = severity.value if isinstance(severity, Severity) else str(severity)
    return Severity(name.upper())
