import json
import re
from typing import Any
from urllib.parse import unquote

from sentinelforge.models import Finding

PRIVILEGE_ACTIONS = (
    "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachUserPolicy",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:CreatePolicyVersion",
    "iam:PassRole",
    "iam:PutGroupPolicy",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
    "iam:SetDefaultPolicyVersion",
    "iam:UpdateAssumeRolePolicy",
    "sts:AssumeRole",
)

ESCALATION_COMBINATIONS = (
    (
        ("iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"),
        "A principal can create and activate a managed-policy version.",
        "A new default policy version can grant additional permissions to identities "
        "that use that policy.",
    ),
    (
        (
            "iam:AttachRolePolicy",
            "iam:PassRole",
        ),
        "A principal can attach role policies and pass the same role to a service.",
        "A service given a role may exercise permissions attached by the principal.",
    ),
    (
        (
            "iam:PutRolePolicy",
            "iam:PassRole",
        ),
        "A principal can edit a role's inline policy and pass that role to a service.",
        "A service given a role may exercise permissions added by the principal.",
    ),
    (
        ("iam:UpdateAssumeRolePolicy", "sts:AssumeRole"),
        "A principal can change a role's trust policy and request that role's credentials.",
        "Changing a trust relationship and then assuming the role may provide access "
        "to permissions the principal did not previously have.",
    ),
    (
        ("iam:AttachUserPolicy", "iam:CreateAccessKey"),
        "A principal can attach a policy and create credentials for the same IAM user.",
        "The newly created access key may be used with permissions added to that user.",
    ),
    (
        ("iam:PutUserPolicy", "iam:CreateAccessKey"),
        "A principal can edit a user's inline policy and create credentials for that user.",
        "The newly created access key may be used with permissions added to that user.",
    ),
    (
        ("iam:AttachUserPolicy", "iam:CreateLoginProfile"),
        "A principal can attach a policy and create console credentials for the same IAM user.",
        "The new console credential may be used with permissions added to that user.",
    ),
    (
        ("iam:PutUserPolicy", "iam:CreateLoginProfile"),
        "A principal can edit a user's inline policy and create console credentials for that user.",
        "The new console credential may be used with permissions added to that user.",
    ),
)


def decode_policy_document(document: object) -> dict[str, Any]:
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except json.JSONDecodeError:
            document = json.loads(unquote(document))
    if not isinstance(document, dict):
        raise ValueError("IAM policy document must be a JSON object")
    return document


def _as_list(value: object) -> list:
    if isinstance(value, list):
        return value
    return [value] if value is not None else []


def _statements(document: dict[str, Any]) -> list[dict[str, Any]]:
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    return [item for item in statements if isinstance(item, dict)]


def _matches(pattern: str, value: str) -> bool:
    expression = "".join(
        ".*" if character == "*" else "." if character == "?" else re.escape(character)
        for character in pattern
    )
    return re.fullmatch(expression, value, flags=re.IGNORECASE) is not None


def statement_allows_action(statement: dict[str, Any], action: str) -> bool:
    return any(
        isinstance(pattern, str) and _matches(pattern, action)
        for pattern in _as_list(statement.get("Action"))
    )


def _resource_scopes_overlap(left: str, right: str) -> bool:
    if left == "*" or right == "*" or left == right:
        return True
    if "*" in left or "?" in left:
        return _matches(left, right) and not ("*" in right or "?" in right)
    if "*" in right or "?" in right:
        return _matches(right, left) and not ("*" in left or "?" in left)
    return False


def _policy_evidence(source: dict[str, Any], statement: dict[str, Any]) -> dict[str, Any]:
    context = {
        key: source[key]
        for key in (
            "policy_arn",
            "policy_name",
            "default_version_id",
            "inline_policy_name",
            "attachment_count",
            "principal_arn",
            "inherited_from_group",
        )
        if source.get(key) is not None
    }
    return {"policy": context, "statement": statement}


def analyze_policy_findings(
    resource_id: str,
    policies: list[dict[str, Any]],
) -> list[Finding]:
    wildcard_actions: list[dict[str, Any]] = []
    wildcard_resources: list[dict[str, Any]] = []
    administrators: list[dict[str, Any]] = []
    conditional_administrators: list[dict[str, Any]] = []
    unmodeled_statements: list[dict[str, Any]] = []

    for policy in policies:
        document = decode_policy_document(policy["document"])
        for statement in _statements(document):
            if statement.get("Effect") != "Allow":
                continue
            actions = [
                action
                for action in _as_list(statement.get("Action"))
                if isinstance(action, str)
            ]
            resources = [
                resource
                for resource in _as_list(statement.get("Resource"))
                if isinstance(resource, str)
            ]
            evidence = _policy_evidence(policy, statement)

            if any("*" in action or "?" in action for action in actions):
                wildcard_actions.append(evidence)
            if "*" in resources:
                wildcard_resources.append(evidence)
            if "NotAction" in statement or "NotResource" in statement:
                unmodeled_statements.append(evidence)

            if "*" in actions and "*" in resources:
                if statement.get("Condition"):
                    conditional_administrators.append(evidence)
                else:
                    administrators.append(evidence)

    findings: list[Finding] = []
    if wildcard_actions:
        severity_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
        severity = "LOW"
        for evidence in wildcard_actions:
            statement = evidence["statement"]
            actions = [
                action
                for action in _as_list(statement.get("Action"))
                if isinstance(action, str)
            ]
            resources = _as_list(statement.get("Resource"))
            if "*" in actions and "*" in resources:
                candidate = "HIGH"
            elif any(action == "*" or action.endswith(":*") for action in actions):
                candidate = "MEDIUM"
            elif "*" in resources:
                candidate = "MEDIUM"
            else:
                candidate = "LOW"
            if severity_order[candidate] > severity_order[severity]:
                severity = candidate
        findings.append(
            Finding(
                check_id="iam-wildcard-policy",
                service="iam",
                resource_id=resource_id,
                severity=severity,
                title="IAM policy grants wildcard actions",
                description=(
                    "At least one Allow statement uses wildcard actions. This is not by itself "
                    "proof of administrator access; review the reported resource scopes and "
                    "conditions. Conditions are shown but are not evaluated."
                ),
                remediation=(
                    "Replace wildcard actions with the required actions and retain only the "
                    "resource scope and conditions needed by the workload."
                ),
                evidence={"policy_statements": wildcard_actions},
                business_impact=(
                    "A compromised identity may perform more actions than intended, including "
                    "changing or accessing resources covered by the policy."
                ),
            )
        )

    if wildcard_resources:
        privilege_sensitive = any(
            statement_allows_action(evidence["statement"], action)
            for evidence in wildcard_resources
            for action in PRIVILEGE_ACTIONS
        )
        findings.append(
            Finding(
                check_id="iam-wildcard-resource",
                service="iam",
                resource_id=resource_id,
                severity="HIGH" if privilege_sensitive else "MEDIUM",
                title="IAM policy applies permissions to all resources",
                description=(
                    "At least one Allow statement uses Resource '*'. The impact depends on the "
                    "actions in each reported statement; wildcard resource scope does not alone "
                    "mean administrator access."
                ),
                remediation=(
                    "Scope resource-level actions to the specific resources required. For actions "
                    "that require Resource '*', document the reason and restrict them with "
                    "supported conditions."
                ),
                evidence={"policy_statements": wildcard_resources},
                business_impact=(
                    "If the listed actions can change or expose resources, a compromised identity "
                    "may affect resources beyond its intended workload."
                ),
            )
        )

    if administrators:
        findings.append(
            Finding(
                check_id="iam-admin-access",
                service="iam",
                resource_id=resource_id,
                severity="CRITICAL",
                title="IAM policy grants unrestricted administrator access",
                description=(
                    "An Allow statement grants Action '*' on Resource '*' with no Condition."
                ),
                remediation=(
                    "Replace the unrestricted grant with narrowly scoped actions and resources."
                ),
                evidence={"policy_statements": administrators},
                business_impact=(
                    "A compromised identity could control or destroy account resources, expose "
                    "data, or establish persistent access."
                ),
            )
        )

    if conditional_administrators:
        findings.append(
            Finding(
                check_id="iam-conditional-admin-access",
                service="iam",
                resource_id=resource_id,
                severity="HIGH",
                title="IAM policy grants wildcard actions and resources behind a condition",
                description=(
                    "An Allow statement grants Action '*' on Resource '*'. Its Condition is "
                    "included as API evidence but is not evaluated, so it is not treated as a "
                    "security boundary by this scanner."
                ),
                remediation=(
                    "Replace wildcard grants with least-privilege permissions. Independently "
                    "validate any required condition keys and values."
                ),
                evidence={"policy_statements": conditional_administrators},
                business_impact=(
                    "If the condition is absent from a request, ineffective, or too permissive, "
                    "the identity may have account-wide administrative access."
                ),
            )
        )

    if unmodeled_statements:
        findings.append(
            Finding(
                check_id="iam-policy-scope-requires-review",
                service="iam",
                resource_id=resource_id,
                severity="LOW",
                title="IAM policy uses a negated action or resource scope",
                description=(
                    "The policy contains NotAction or NotResource in an Allow statement. This "
                    "scanner does not expand those constructs into effective permissions."
                ),
                remediation=(
                    "Review the policy's effective permissions with an IAM policy simulator or "
                    "an equivalent policy-analysis process."
                ),
                evidence={"policy_statements": unmodeled_statements},
                business_impact=(
                    "A broad permission grant may be missed if a negated policy scope is not "
                    "reviewed."
                ),
            )
        )

    return findings


def _grants_for_action(
    policies: list[dict[str, Any]],
    action: str,
) -> list[dict[str, Any]]:
    grants: list[dict[str, Any]] = []
    for policy in policies:
        document = decode_policy_document(policy["document"])
        for statement in _statements(document):
            if statement.get("Effect") != "Allow" or not statement_allows_action(
                statement, action
            ):
                continue
            resources = [
                resource
                for resource in _as_list(statement.get("Resource"))
                if isinstance(resource, str)
            ]
            if resources:
                grants.append(
                    {
                        "policy": {
                            key: policy[key]
                            for key in (
                                "policy_arn",
                                "policy_name",
                                "default_version_id",
                                "inline_policy_name",
                                "inherited_from_group",
                            )
                            if policy.get(key) is not None
                        },
                        "statement": statement,
                        "resources": resources,
                    }
                )
    return grants


def analyze_privilege_escalation(
    resource_id: str,
    policies: list[dict[str, Any]],
) -> list[Finding]:
    if any(
        statement.get("Effect") == "Allow"
        and "*" in _as_list(statement.get("Action"))
        and "*" in _as_list(statement.get("Resource"))
        for policy in policies
        for statement in _statements(decode_policy_document(policy["document"]))
    ):
        return []

    findings: list[Finding] = []
    for actions, title, impact in ESCALATION_COMBINATIONS:
        left_grants = _grants_for_action(policies, actions[0])
        right_grants = _grants_for_action(policies, actions[1])
        paths = []
        for left in left_grants:
            for right in right_grants:
                if any(
                    _resource_scopes_overlap(left_resource, right_resource)
                    for left_resource in left["resources"]
                    for right_resource in right["resources"]
                ):
                    paths.append(
                        {
                            "first_permission": left,
                            "second_permission": right,
                        }
                    )
        if not paths:
            continue
        findings.append(
            Finding(
                check_id="iam-privilege-escalation-path",
                service="iam",
                resource_id=resource_id,
                severity="HIGH",
                title=title,
                description=(
                    "Allow statements for both permissions apply to intersecting resource "
                    "scopes. This is a potential escalation path, not proof that all runtime "
                    "conditions or target-service requirements are satisfied."
                ),
                remediation=(
                    "Remove the permission combination or narrow the affected resources and "
                    "conditions. Review the target role or policy before relying on this access."
                ),
                evidence={"permission_combinations": paths},
                business_impact=impact,
            )
        )
    return findings
