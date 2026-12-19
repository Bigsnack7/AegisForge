from collections.abc import Callable
from typing import Any

READONLY_PREFIXES = ("Get", "List", "Describe")


class ReadOnlyAWSError(RuntimeError):
    pass


class ReadOnlyAWSClient:
    """Allowlist wrapper that prevents mutation calls from scanner code."""

    def __init__(self, client: Any, service: str):
        self._client = client
        self._service = service

    def _operation_allowed(self, operation: str) -> bool:
        operation_name = "".join(part.capitalize() for part in operation.split("_"))
        if operation_name.startswith(READONLY_PREFIXES):
            return True
        if self._service == "cloudtrail":
            return operation_name.casefold() == "lookupevents"
        return self._service == "logs" and operation_name.casefold() == "filterlogevents"

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        if operation == "get_paginator":
            return self._get_paginator
        if not self._operation_allowed(operation):
            raise ReadOnlyAWSError(
                f"Mutation or unsupported AWS operation blocked: {self._service}.{operation}"
            )
        return getattr(self._client, operation)

    def _get_paginator(self, operation: str) -> Any:
        if not self._operation_allowed(operation):
            raise ReadOnlyAWSError(
                f"Mutation or unsupported AWS paginator blocked: {self._service}.{operation}"
            )
        return getattr(self._client, "get_paginator")(operation)
