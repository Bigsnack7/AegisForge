from datetime import datetime, timezone

from botocore.exceptions import ClientError

from sentinelforge.checks.iam_analysis import (
    analyze_policy_findings,
    analyze_privilege_escalation,
    decode_policy_document,
    statement_allows_action,
)
from sentinelforge.models import Finding

ROLE_ASSUME_ACTIONS = (
    "sts:AssumeRole",
    "sts:AssumeRoleWithSAML",
    "sts:AssumeRoleWithWebIdentity",
)


def _as_list(value: object) -> list:
    if isinstance(value, list):
        return value
    return [value] if value is not None else []


def _wildcard_principal(statement: dict) -> bool:
    principal = statement.get("Principal")
    if principal == "*":
        return True
    return isinstance(principal, dict) and any(
        value == "*" or (isinstance(value, list) and "*" in value)
        for value in principal.values()
    )


def _account_id_from_principal(principal: str) -> str | None:
    if len(principal) == 12 and principal.isdigit():
        return principal
    parts = principal.split(":")
    if principal.startswith("arn:") and len(parts) > 4:
        account_id = parts[4]
        if len(account_id) == 12 and account_id.isdigit():
            return account_id
    return None


def _has_restrictive_trust_condition(statement: dict) -> bool:
    conditions = statement.get("Condition", {})
    if not isinstance(conditions, dict):
        return False
    for operator, values_by_key in conditions.items():
        if operator.lower() != "stringequals" or not isinstance(values_by_key, dict):
            continue
        for key in ("aws:PrincipalOrgID", "aws:PrincipalArn", "sts:ExternalId"):
            values = _as_list(values_by_key.get(key))
            if values and all(
                isinstance(value, str) and value and "*" not in value and "?" not in value
                for value in values
            ):
                return True
    return False


def _utc_datetime(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _too_old(value: datetime | None, days: int = 90) -> bool:
    return bool(
        value is not None
        and (datetime.now(timezone.utc) - _utc_datetime(value)).days >= days
    )


def _inline_policy_documents(
    client,
    *,
    principal: str,
    principal_name: str,
    list_operation: str,
    list_parameter: str,
    policy_operation: str,
    policy_parameter: str,
    result_key: str,
) -> list[dict]:
    policy_names = [
        policy_name
        for page in client.get_paginator(list_operation).paginate(
            **{list_parameter: principal_name}
        )
        for policy_name in page.get(result_key, [])
    ]
    policies = []
    for policy_name in policy_names:
        document = getattr(client, policy_operation)(
            **{policy_parameter: principal_name, "PolicyName": policy_name}
        )["PolicyDocument"]
        policies.append(
            {
                "document": document,
                "inline_policy_name": policy_name,
                "principal_arn": principal,
            }
        )
    return policies


def _attached_policy_documents(
    client,
    *,
    operation: str,
    parameter: str,
    principal_name: str,
    policy_cache: dict[str, dict],
) -> list[dict]:
    policies = []
    for page in client.get_paginator(operation).paginate(
        **{parameter: principal_name}
    ):
        for attached in page.get("AttachedPolicies", []):
            policy_arn = attached["PolicyArn"]
            if policy_arn not in policy_cache:
                policy = client.get_policy(PolicyArn=policy_arn)["Policy"]
                version = policy["DefaultVersionId"]
                document = client.get_policy_version(
                    PolicyArn=policy_arn,
                    VersionId=version,
                )["PolicyVersion"]["Document"]
                policy_cache[policy_arn] = {
                    "document": document,
                    "policy_arn": policy_arn,
                    "policy_name": policy.get("PolicyName", attached.get("PolicyName")),
                    "default_version_id": version,
                    "attachment_count": policy.get("AttachmentCount"),
                }
            policies.append(policy_cache[policy_arn])
    return policies


def scan_iam(client, account_id: str | None = None) -> list[Finding]:
    findings: list[Finding] = []
    managed_policy_cache: dict[str, dict] = {}

    try:
        policy = client.get_account_password_policy()["PasswordPolicy"]
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code")
        if code == "NoSuchEntity":
            policy = {}
        else:
            raise

    weak = []
    if policy:
        minimum = policy.get("MinimumPasswordLength", 0)
        if minimum < 14:
            weak.append("minimum_length")
        if not policy.get("RequireSymbols"):
            weak.append("require_symbols")
        if not policy.get("RequireNumbers"):
            weak.append("require_numbers")
        if not policy.get("RequireUppercaseCharacters"):
            weak.append("require_uppercase")
        if not policy.get("RequireLowercaseCharacters"):
            weak.append("require_lowercase")
    else:
        weak = [
            "password_policy_missing",
            "minimum_length",
            "require_symbols",
            "require_numbers",
            "require_uppercase",
            "require_lowercase",
        ]

    if weak:
        findings.append(
            Finding(
                check_id="iam-weak-password-policy",
                service="iam",
                resource_id="aws-account",
                severity="HIGH",
                title="IAM account password policy is weak or missing",
                description="The account password policy does not meet the baseline.",
                remediation="Apply the repository password-policy baseline.",
                evidence={
                    "password_policy_present": bool(policy),
                    "weak_controls": weak,
                    "observed_controls": {
                        "MinimumPasswordLength": policy.get("MinimumPasswordLength"),
                        "RequireSymbols": policy.get("RequireSymbols"),
                        "RequireNumbers": policy.get("RequireNumbers"),
                        "RequireUppercaseCharacters": policy.get(
                            "RequireUppercaseCharacters"
                        ),
                        "RequireLowercaseCharacters": policy.get(
                            "RequireLowercaseCharacters"
                        ),
                    },
                },
                business_impact=(
                    "Weak account passwords increase the likelihood of credential compromise "
                    "and unauthorized console access."
                ),
            )
        )

    group_policy_documents: dict[str, list[dict]] = {}
    group_records: dict[str, dict] = {}
    group_pages = client.get_paginator("list_groups").paginate()
    for page in group_pages:
        for group in page.get("Groups", []):
            group_name = group["GroupName"]
            group_arn = group.get("Arn", group_name)
            group_records[group_name] = group
            policies = _inline_policy_documents(
                client,
                principal=group_arn,
                principal_name=group_name,
                list_operation="list_group_policies",
                list_parameter="GroupName",
                policy_operation="get_group_policy",
                policy_parameter="GroupName",
                result_key="PolicyNames",
            )
            policies.extend(
                _attached_policy_documents(
                    client,
                    operation="list_attached_group_policies",
                    parameter="GroupName",
                    principal_name=group_name,
                    policy_cache=managed_policy_cache,
                )
            )
            group_policy_documents[group_name] = policies
            findings.extend(analyze_policy_findings(group_arn, policies))
            findings.extend(analyze_privilege_escalation(group_arn, policies))

    paginator = client.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page.get("Users", []):
            user_name = user["UserName"]
            user_arn = user.get("Arn", user_name)
            password_last_used = user.get("PasswordLastUsed")
            if _too_old(password_last_used):
                findings.append(
                    Finding(
                        check_id="iam-inactive-console-credential",
                        service="iam",
                        resource_id=user.get("Arn", user_name),
                        severity="MEDIUM",
                        title="IAM console password has not been used for at least 90 days",
                        description=(
                            "The IAM user response reports a console password last used 90 or "
                            "more days ago."
                        ),
                        remediation=(
                            "Confirm ownership and service dependencies, then remove console "
                            "access or rotate the password through the approved identity process."
                        ),
                        evidence={
                            "user_name": user_name,
                            "password_last_used": password_last_used.isoformat(),
                            "user_created": user.get("CreateDate").isoformat()
                            if user.get("CreateDate")
                            else None,
                        },
                        business_impact=(
                            "Dormant console credentials can remain available for reuse after "
                            "account compromise or credential theft."
                        ),
                    )
                )
            try:
                login_profile = client.get_login_profile(UserName=user_name).get(
                    "LoginProfile", {}
                )
            except ClientError as error:
                if error.response.get("Error", {}).get("Code") != "NoSuchEntity":
                    raise
                login_profile = None
            if (
                login_profile
                and password_last_used is None
                and _too_old(login_profile.get("CreateDate"))
            ):
                findings.append(
                    Finding(
                        check_id="iam-inactive-console-credential",
                        service="iam",
                        resource_id=user.get("Arn", user_name),
                        severity="MEDIUM",
                        title=(
                            "IAM console password has never been used and is at least 90 days old"
                        ),
                        description=(
                            "A login profile exists, has no recorded password use, and was "
                            "created at least 90 days ago."
                        ),
                        remediation=(
                            "Confirm ownership and service dependencies, then remove console "
                            "access or rotate the password through the approved identity process."
                        ),
                        evidence={
                            "user_name": user_name,
                            "password_last_used": None,
                            "login_profile_created": login_profile["CreateDate"].isoformat(),
                        },
                        business_impact=(
                            "Unused console credentials may be abused without detection and "
                            "increase the available attack surface."
                        ),
                    )
                )
            user_policies = _inline_policy_documents(
                client,
                principal=user_arn,
                principal_name=user_name,
                list_operation="list_user_policies",
                list_parameter="UserName",
                policy_operation="get_user_policy",
                policy_parameter="UserName",
                result_key="PolicyNames",
            )
            user_policies.extend(
                _attached_policy_documents(
                    client,
                    operation="list_attached_user_policies",
                    parameter="UserName",
                    principal_name=user_name,
                    policy_cache=managed_policy_cache,
                )
            )
            effective_policies = list(user_policies)
            for group_page in client.get_paginator("list_groups_for_user").paginate(
                UserName=user_name
            ):
                for user_group in group_page.get("Groups", []):
                    group_name = user_group["GroupName"]
                    group_record = group_records.get(group_name, user_group)
                    if group_name not in group_policy_documents:
                        group_arn = group_record.get("Arn", group_name)
                        group_policies = _inline_policy_documents(
                            client,
                            principal=group_arn,
                            principal_name=group_name,
                            list_operation="list_group_policies",
                            list_parameter="GroupName",
                            policy_operation="get_group_policy",
                            policy_parameter="GroupName",
                            result_key="PolicyNames",
                        )
                        group_policies.extend(
                            _attached_policy_documents(
                                client,
                                operation="list_attached_group_policies",
                                parameter="GroupName",
                                principal_name=group_name,
                                policy_cache=managed_policy_cache,
                            )
                        )
                        group_policy_documents[group_name] = group_policies
                        group_records[group_name] = group_record
                        findings.extend(analyze_policy_findings(group_arn, group_policies))
                        findings.extend(
                            analyze_privilege_escalation(group_arn, group_policies)
                        )
                    effective_policies.extend(
                        {
                            **group_policy,
                            "inherited_from_group": {
                                key: user_group[key]
                                for key in ("GroupName", "Arn")
                                if key in user_group
                            },
                        }
                        for group_policy in group_policy_documents[group_name]
                    )
            findings.extend(analyze_policy_findings(user_arn, effective_policies))
            findings.extend(analyze_privilege_escalation(user_arn, effective_policies))

            access_keys = [
                key
                for key_page in client.get_paginator("list_access_keys").paginate(
                    UserName=user_name
                )
                for key in key_page.get("AccessKeyMetadata", [])
            ]
            for key in access_keys:
                if key.get("Status") != "Active":
                    continue
                last_used = client.get_access_key_last_used(AccessKeyId=key["AccessKeyId"]).get(
                    "AccessKeyLastUsed", {}
                )
                last_used_date = last_used.get("LastUsedDate")
                if last_used_date is not None:
                    is_unused = _too_old(last_used_date)
                else:
                    is_unused = _too_old(key.get("CreateDate"))
                if not is_unused:
                    key_age_is_long = _too_old(key.get("CreateDate"))
                    if key_age_is_long:
                        findings.append(
                            Finding(
                                check_id="iam-long-lived-access-key",
                                service="iam",
                                resource_id=key["AccessKeyId"],
                                severity="MEDIUM",
                                title="Active IAM access key is at least 90 days old",
                                description=(
                                    "The access key is active and its creation date is at least "
                                    "90 days old, even though AWS reports recent use."
                                ),
                                remediation=(
                                    "Replace long-lived user keys with role-based temporary "
                                    "credentials where possible; otherwise rotate through the "
                                    "approved process."
                                ),
                                evidence={
                                    "user_name": user_name,
                                    "status": key["Status"],
                                    "create_date": str(key.get("CreateDate", "")),
                                    "last_used_date": str(last_used_date or ""),
                                },
                                business_impact=(
                                    "A long-lived key that remains in use has a larger exposure "
                                    "window if copied into code, logs, or build systems."
                                ),
                            )
                        )
                else:
                    findings.append(
                        Finding(
                            check_id="iam-unused-access-key",
                            service="iam",
                            resource_id=key["AccessKeyId"],
                            severity="MEDIUM",
                            title="IAM access key may be unused",
                            description=(
                                "The access key is active and has no use, or no recorded use, "
                                "for at least 90 days."
                            ),
                            remediation=(
                                "Confirm ownership and workload dependencies, then deactivate "
                                "the reviewed unused key."
                            ),
                            evidence={
                                "user_name": user_name,
                                "status": key["Status"],
                                "create_date": str(key.get("CreateDate", "")),
                                "last_used_date": str(last_used_date or ""),
                            },
                            business_impact=(
                                "An unused active access key remains a credential that can be "
                                "misused if it is exposed or stolen."
                            ),
                        )
                    )

    role_pages = client.get_paginator("list_roles").paginate()
    for page in role_pages:
        for role in page.get("Roles", []):
            role_arn = role["Arn"]
            role_policies = _inline_policy_documents(
                client,
                principal=role_arn,
                principal_name=role["RoleName"],
                list_operation="list_role_policies",
                list_parameter="RoleName",
                policy_operation="get_role_policy",
                policy_parameter="RoleName",
                result_key="PolicyNames",
            )
            role_policies.extend(
                _attached_policy_documents(
                    client,
                    operation="list_attached_role_policies",
                    parameter="RoleName",
                    principal_name=role["RoleName"],
                    policy_cache=managed_policy_cache,
                )
            )
            findings.extend(analyze_policy_findings(role_arn, role_policies))
            findings.extend(analyze_privilege_escalation(role_arn, role_policies))

            trust = decode_policy_document(role.get("AssumeRolePolicyDocument", {}))
            statements = trust.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]
            risky = [
                statement
                for statement in statements
                if statement.get("Effect") == "Allow"
                and _wildcard_principal(statement)
                and any(
                    statement_allows_action(statement, action)
                    for action in ROLE_ASSUME_ACTIONS
                )
            ]
            if risky:
                severity = (
                    "MEDIUM"
                    if all(_has_restrictive_trust_condition(statement) for statement in risky)
                    else "HIGH"
                )
                findings.append(
                    Finding(
                        check_id="iam-risky-role-trust-policy",
                        service="iam",
                        resource_id=role["Arn"],
                        severity=severity,
                        title="IAM role trust policy allows a wildcard principal",
                        description=(
                            "The role trust policy contains an Allow statement with Principal '*'. "
                            "Conditions, if present, still require security review."
                        ),
                        remediation=(
                            "Limit trusted principals to approved accounts, roles, or services and "
                            "use restrictive conditions such as organization or external-ID checks "
                            "where appropriate."
                        ),
                        evidence={
                            "role_name": role.get("RoleName"),
                            "wildcard_trust_statements": [
                                {
                                    "principal": statement.get("Principal"),
                                    "action": statement.get("Action"),
                                    "condition": statement.get("Condition"),
                                }
                                for statement in risky
                            ],
                        },
                        business_impact=(
                            "An external or unintended principal may assume the role and access "
                            "its permissions, enabling data exposure or account changes."
                        ),
                    )
                )

            own_account_id = account_id or role_arn.split(":")[4]
            for statement in statements:
                if statement.get("Effect") != "Allow":
                    continue
                if not any(
                    statement_allows_action(statement, action)
                    for action in ROLE_ASSUME_ACTIONS
                ):
                    continue
                principals = statement.get("Principal", {})
                aws_principals = _as_list(principals.get("AWS")) if isinstance(
                    principals, dict
                ) else _as_list(principals)
                external_accounts = sorted(
                    {
                        principal_account
                        for principal in aws_principals
                        if isinstance(principal, str)
                        for principal_account in [_account_id_from_principal(principal)]
                        if principal_account and principal_account != own_account_id
                    }
                )
                if not external_accounts:
                    continue
                findings.append(
                    Finding(
                        check_id="iam-cross-account-role-trust",
                        service="iam",
                        resource_id=role_arn,
                        severity=(
                            "MEDIUM"
                            if _has_restrictive_trust_condition(statement)
                            else "HIGH"
                        ),
                        title="IAM role trusts an external AWS account",
                        description=(
                            "An Allow trust statement names AWS principals from another account. "
                            "Any Condition is included as evidence but is not evaluated for "
                            "effectiveness."
                        ),
                        remediation=(
                            "Confirm the external relationship is intended, restrict trusted "
                            "principals to the required roles, and independently validate "
                            "conditions such as organization or external-ID requirements."
                        ),
                        evidence={
                            "external_account_ids": external_accounts,
                            "trust_statement": statement,
                        },
                        business_impact=(
                            "An external identity that satisfies the trust policy may obtain "
                            "temporary credentials for this role and use its permissions."
                        ),
                    )
                )
    return findings
