import json
from urllib.parse import unquote

from botocore.exceptions import ClientError

from sentinelforge.models import Finding

PUBLIC_ACCESS_BLOCK_SETTINGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def _is_missing_configuration(error: ClientError, expected_code: str) -> bool:
    return error.response.get("Error", {}).get("Code") == expected_code


def _denies_insecure_transport(statements: list[dict], bucket_arn: str) -> bool:
    for statement in statements:
        if statement.get("Effect") != "Deny":
            continue
        actions = statement.get("Action", [])
        actions = actions if isinstance(actions, list) else [actions]
        if not any(action in ("*", "s3:*") for action in actions):
            continue
        resources = statement.get("Resource", [])
        resources = resources if isinstance(resources, list) else [resources]
        covers_bucket_and_objects = "*" in resources or (
            bucket_arn in resources and f"{bucket_arn}/*" in resources
        )
        if not covers_bucket_and_objects:
            continue
        for operator_values in statement.get("Condition", {}).values():
            for key, value in operator_values.items():
                values = value if isinstance(value, list) else [value]
                if key.lower() == "aws:securetransport" and any(
                    str(item).lower() == "false" for item in values
                ):
                    return True
    return False


def _public_access_block_finding(
    resource_id: str, config: dict[str, bool] | None
) -> Finding | None:
    disabled = [
        name for name in PUBLIC_ACCESS_BLOCK_SETTINGS if not config or not config.get(name, False)
    ]
    if not disabled:
        return None

    return Finding(
        check_id="s3-public-access-block",
        service="s3",
        resource_id=resource_id,
        severity="HIGH",
        title="S3 public-access protections are missing or incomplete",
        description="All four S3 Block Public Access settings should be enabled.",
        remediation=(
            "Review public access requirements, then enable all four Block Public Access settings."
        ),
        evidence={"disabled_settings": disabled},
        business_impact=(
            "Publicly reachable buckets can disclose, alter, or destroy sensitive objects."
        ),
    )


def scan_s3(client, control_client, account_id: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        account_block = control_client.get_public_access_block(AccountId=account_id)[
            "PublicAccessBlockConfiguration"
        ]
    except ClientError as error:
        if not _is_missing_configuration(error, "NoSuchPublicAccessBlockConfiguration"):
            raise
        account_block = None

    account_finding = _public_access_block_finding("aws-account", account_block)
    if account_finding:
        findings.append(account_finding)
    account_protects_public_access = bool(account_block) and all(
        account_block.get(setting, False) for setting in PUBLIC_ACCESS_BLOCK_SETTINGS
    )

    paginator = client.get_paginator("list_buckets")
    for page in paginator.paginate():
        for bucket in page.get("Buckets", []):
            name = bucket["Name"]
            location = client.get_bucket_location(Bucket=name).get("LocationConstraint")
            bucket_region = location or "us-east-1"
            bucket_arn = f"arn:aws:s3:::{name}"

            try:
                bucket_block = client.get_public_access_block(Bucket=name)[
                    "PublicAccessBlockConfiguration"
                ]
            except ClientError as error:
                if not _is_missing_configuration(error, "NoSuchPublicAccessBlockConfiguration"):
                    raise
                bucket_block = None

            if not account_protects_public_access:
                bucket_finding = _public_access_block_finding(bucket_arn, bucket_block)
                if bucket_finding:
                    findings.append(bucket_finding)

            try:
                acl = client.get_bucket_acl(Bucket=name)
                public_grants = [
                    {
                        "permission": grant.get("Permission"),
                        "uri": grant.get("Grantee", {}).get("URI"),
                    }
                    for grant in acl.get("Grants", [])
                    if grant.get("Grantee", {}).get("URI", "").endswith(
                        ("/AllUsers", "/AuthenticatedUsers")
                    )
                ]
                acl_access_is_effectively_ignored = bool(
                    (
                        account_block
                        and account_block.get("IgnorePublicAcls", False)
                    )
                    or (
                        bucket_block
                        and bucket_block.get("IgnorePublicAcls", False)
                    )
                )
                if public_grants:
                    severity = "LOW" if acl_access_is_effectively_ignored else "HIGH"
                    findings.append(
                        Finding(
                            check_id="s3-public-bucket-acl",
                            service="s3",
                            resource_id=bucket_arn,
                            severity=severity,
                            title="S3 bucket ACL grants access to a broad group",
                            description=(
                                "The bucket ACL grants permissions to AllUsers or "
                                "AuthenticatedUsers. "
                                + (
                                    "S3 Block Public Access currently ignores these grants."
                                    if acl_access_is_effectively_ignored
                                    else "No effective IgnorePublicAcls setting was found."
                                )
                            ),
                            remediation=(
                                "Remove broad ACL grants and use an explicit least-privilege "
                                "bucket policy where access is required."
                            ),
                            evidence={
                                "public_grants": public_grants,
                                "effectively_ignored": acl_access_is_effectively_ignored,
                            },
                            business_impact=(
                                "Broad ACL grants could expose object metadata or contents, or "
                                "allow unauthorized changes if public-access protections are "
                                "removed."
                                if acl_access_is_effectively_ignored
                                else "Broad ACL grants can expose object metadata or contents, or "
                                "allow unauthorized changes."
                            ),
                        )
                    )
            except ClientError as error:
                code = error.response.get("Error", {}).get("Code")
                if code not in ("AccessControlListNotSupported",):
                    raise

            try:
                policy_status = client.get_bucket_policy_status(Bucket=name)
                if policy_status.get("PolicyStatus", {}).get("IsPublic", False):
                    public_policy_is_restricted = bool(
                        (
                            account_block
                            and account_block.get("RestrictPublicBuckets", False)
                        )
                        or (
                            bucket_block
                            and bucket_block.get("RestrictPublicBuckets", False)
                        )
                    )
                    findings.append(
                        Finding(
                            check_id="s3-bucket-policy-public",
                            service="s3",
                            resource_id=bucket_arn,
                            severity="MEDIUM" if public_policy_is_restricted else "HIGH",
                            title="S3 bucket policy is classified as public",
                            description=(
                                "AWS reports that the bucket policy is public. "
                                + (
                                    "RestrictPublicBuckets currently limits external access."
                                    if public_policy_is_restricted
                                    else "No effective RestrictPublicBuckets setting was found."
                                )
                            ),
                            remediation=(
                                "Remove public principals or public actions from the bucket policy."
                            ),
                            evidence={
                                "policy_status": "public",
                                "effectively_restricted": public_policy_is_restricted,
                            },
                            business_impact=(
                                "If public-access protections are removed, unauthorized parties "
                                "may read, modify, or delete business objects, causing data "
                                "exposure or integrity loss."
                                if public_policy_is_restricted
                                else "Unauthorized parties may read, modify, or delete business "
                                "objects, causing data exposure or integrity loss."
                            ),
                        )
                    )
            except ClientError as error:
                code = error.response.get("Error", {}).get("Code")
                if code not in ("NoSuchBucketPolicy", "NoSuchPolicy"):
                    raise

            try:
                policy_response = client.get_bucket_policy(Bucket=name)
            except ClientError as error:
                if error.response.get("Error", {}).get("Code") in (
                    "NoSuchBucketPolicy",
                    "NoSuchPolicy",
                ):
                    policy_response = None
                else:
                    raise
            if policy_response:
                policy_document = policy_response["Policy"]
                if isinstance(policy_document, str):
                    try:
                        policy_document = json.loads(policy_document)
                    except json.JSONDecodeError:
                        policy_document = json.loads(unquote(policy_document))
                statements = policy_document.get("Statement", [])
                if isinstance(statements, dict):
                    statements = [statements]
                transport_denies = _denies_insecure_transport(statements, bucket_arn)
            else:
                transport_denies = False
            if not transport_denies:
                findings.append(
                    Finding(
                        check_id="s3-insecure-transport-not-denied",
                        service="s3",
                        resource_id=bucket_arn,
                        severity="LOW",
                        title="S3 bucket policy does not explicitly deny insecure transport",
                        description=(
                            "No policy statement was found that denies requests when "
                            "aws:SecureTransport is false."
                        ),
                        remediation=(
                            "Add and test a bucket-policy Deny for aws:SecureTransport=false, "
                            "ensuring required AWS service integrations remain functional."
                        ),
                        evidence={
                            "bucket_policy_present": policy_response is not None,
                            "secure_transport_deny_present": False,
                        },
                        business_impact=(
                            "If clients use unencrypted HTTP, network observers may intercept "
                            "requests or data in transit."
                        ),
                    )
                )

            try:
                encryption = client.get_bucket_encryption(Bucket=name)
            except ClientError as error:
                if not _is_missing_configuration(
                    error, "ServerSideEncryptionConfigurationNotFoundError"
                ):
                    raise
                encryption = None
            rules = encryption.get("Rules", []) if encryption else []
            default_rule = next((rule for rule in rules if not rule.get("Filter")), None)
            if default_rule is None:
                findings.append(
                    Finding(
                        check_id="s3-default-encryption",
                        service="s3",
                        resource_id=bucket_arn,
                        severity="LOW",
                        title="S3 bucket has no explicit default-encryption configuration",
                        description=(
                            "No explicit bucket encryption rule was returned. S3 automatically "
                            "encrypts new object uploads with SSE-S3 by default; this result "
                            "indicates no explicit bucket-level algorithm or key policy."
                        ),
                        remediation=(
                            "Confirm the S3-managed default meets policy. Configure an explicit "
                            "SSE-KMS rule only when customer-managed key controls are required; "
                            "this does not encrypt existing objects."
                        ),
                        evidence={
                            "bucket_region": bucket_region,
                            "explicit_encryption_configuration": encryption is not None,
                            "default_rule_found": False,
                            "configured_rule_count": len(rules),
                        },
                        business_impact=(
                            "The bucket may not satisfy controls requiring explicit encryption "
                            "configuration or customer-managed keys; this API result alone does "
                            "not establish the encryption status of existing objects."
                        ),
                    )
                )
            else:
                encryption_default = default_rule.get("ApplyServerSideEncryptionByDefault", {})
                algorithm = encryption_default.get("SSEAlgorithm")
                if algorithm not in ("AES256", "aws:kms", "aws:kms:dsse"):
                    findings.append(
                        Finding(
                            check_id="s3-unexpected-encryption-type",
                            service="s3",
                            resource_id=bucket_arn,
                            severity="MEDIUM",
                            title="S3 bucket has an unexpected default encryption type",
                            description=(
                                "Default encryption is configured with an algorithm outside the "
                                "recognized SSE-S3, SSE-KMS, or DSSE-KMS set."
                            ),
                            remediation=(
                                "Set an approved SSE-S3, SSE-KMS, or DSSE-KMS default encryption "
                                "rule."
                            ),
                            evidence={
                                "bucket_region": bucket_region,
                                "algorithm": algorithm,
                                "kms_key_id": encryption_default.get("KMSMasterKeyID"),
                                "bucket_key_enabled": default_rule.get("BucketKeyEnabled"),
                            },
                            business_impact=(
                                "Encryption may not meet the organization's key-management or "
                                "audit requirements."
                            ),
                        )
                    )

            versioning = client.get_bucket_versioning(Bucket=name)
            if versioning.get("Status") != "Enabled":
                findings.append(
                    Finding(
                        check_id="s3-versioning-disabled",
                        service="s3",
                        resource_id=bucket_arn,
                        severity="MEDIUM",
                        title="S3 bucket versioning is disabled",
                        description="Object deletion and overwrite recovery are not protected.",
                        remediation="Enable bucket versioning.",
                        evidence={
                            "bucket_region": bucket_region,
                            "versioning_status": versioning.get("Status", "Disabled"),
                        },
                        business_impact=(
                            "Accidental or malicious overwrites and deletions may be difficult "
                            "to recover from."
                        ),
                    )
                )

    return findings
