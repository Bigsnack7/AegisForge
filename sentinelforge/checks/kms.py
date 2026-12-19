import json

from sentinelforge.models import Finding


def _statements(document: object) -> list[dict]:
    if isinstance(document, str):
        document = json.loads(document)
    if not isinstance(document, dict):
        return []
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        return [statements]
    return statements if isinstance(statements, list) else []


def _has_wildcard_principal(statement: dict) -> bool:
    principal = statement.get("Principal")
    if principal == "*":
        return True
    if not isinstance(principal, dict):
        return False
    return any(
        value == "*" or (isinstance(value, list) and "*" in value)
        for value in principal.values()
    )


def scan_kms(client) -> list[Finding]:
    findings: list[Finding] = []
    paginator = client.get_paginator("list_keys")
    for page in paginator.paginate():
        for key in page.get("Keys", []):
            key_id = key["KeyId"]
            metadata = client.describe_key(KeyId=key_id).get("KeyMetadata", {})
            if metadata.get("KeyManager") != "CUSTOMER":
                continue
            if (
                metadata.get("KeyState") == "Enabled"
                and metadata.get("KeySpec") == "SYMMETRIC_DEFAULT"
                and metadata.get("KeyUsage") == "ENCRYPT_DECRYPT"
                and metadata.get("Origin") == "AWS_KMS"
            ):
                rotation = client.get_key_rotation_status(KeyId=key_id)
                if not rotation.get("KeyRotationEnabled", False):
                    findings.append(
                        Finding(
                            check_id="kms-key-rotation-disabled",
                            service="kms",
                            resource_id=metadata.get("Arn", key_id),
                            severity="MEDIUM",
                            title="Customer-managed KMS key rotation is disabled",
                            description=(
                                "The eligible symmetric customer-managed key reports rotation "
                                "disabled."
                            ),
                            remediation=(
                                "Enable automatic annual rotation after checking application "
                                "compatibility and key-management requirements."
                            ),
                            evidence={
                                "key_id": key_id,
                                "key_state": metadata.get("KeyState"),
                                "key_spec": metadata.get("KeySpec"),
                                "key_usage": metadata.get("KeyUsage"),
                                "key_rotation_enabled": rotation.get("KeyRotationEnabled"),
                            },
                            business_impact=(
                                "Long-lived cryptographic material increases the impact of key "
                                "compromise and may violate cryptographic lifecycle controls."
                            ),
                        )
                    )

            policy_response = client.get_key_policy(KeyId=key_id, PolicyName="default")
            wildcard_statements = [
                {
                    "effect": statement.get("Effect"),
                    "principal": statement.get("Principal"),
                    "action": statement.get("Action"),
                    "condition": statement.get("Condition"),
                }
                for statement in _statements(policy_response.get("Policy"))
                if statement.get("Effect") == "Allow" and _has_wildcard_principal(statement)
            ]
            if wildcard_statements:
                severity = (
                    "HIGH"
                    if any(not statement["condition"] for statement in wildcard_statements)
                    else "MEDIUM"
                )
                findings.append(
                    Finding(
                        check_id="kms-key-policy-wildcard-principal",
                        service="kms",
                        resource_id=metadata.get("Arn", key_id),
                        severity=severity,
                        title="KMS key policy grants access to a wildcard principal",
                        description=(
                            "An Allow statement in the key policy names a wildcard principal. "
                            "Conditions, if present, still require security review."
                        ),
                        remediation=(
                            "Replace wildcard principals with approved account, role, or service "
                            "principals and retain only necessary actions and conditions."
                        ),
                        evidence={"wildcard_allow_statements": wildcard_statements},
                        business_impact=(
                            "An overly broad key policy can expose the ability to decrypt "
                            "sensitive data or alter cryptographic permissions."
                        ),
                    )
                )
    return findings
