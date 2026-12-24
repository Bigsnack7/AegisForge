import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

import boto3
from botocore.exceptions import ClientError

from aegisforge.reporting import mask_account_id
from aegisforge.scanner import APPROVED_REGION


def allowed_buckets() -> set[str]:
    return {
        name.strip()
        for name in os.environ.get("AEGISFORGE_REMEDIATION_BUCKETS", "").split(",")
        if name.strip()
    }


def allowed_iam_roles() -> set[str]:
    return {
        name.strip()
        for name in os.environ.get("AEGISFORGE_REMEDIATION_IAM_ROLES", "").split(",")
        if name.strip()
    }


def protected_resource_patterns() -> list[str]:
    patterns = [
        "arn:aws:s3:::*tf*",
        "arn:aws:s3:::*-audit*",
        "arn:aws:cloudtrail:*:*:trail/*",
        "arn:aws:iam::*:role/aegisforge-*",
        "arn:aws:iam::*:role/honeypot-soc-dev-github-*",
        "arn:aws:iam::*:oidc-provider/token.actions.githubusercontent.com",
        "*-linux-honeypot",
        "*-web-honeypot",
        "*-windows-honeypot",
    ]
    configured = os.environ.get("AEGISFORGE_PROTECTED_RESOURCE_PATTERNS", "")
    patterns.extend(name.strip() for name in configured.split(",") if name.strip())

    exceptions_path = Path("config/exceptions.yaml")
    if not exceptions_path.exists():
        exceptions_path = Path("config/aegisforge-exceptions.json")
    if exceptions_path.exists():
        if exceptions_path.suffix.lower() in (".yaml", ".yml"):
            import yaml

            document = yaml.safe_load(exceptions_path.read_text(encoding="utf-8"))
        else:
            document = json.loads(exceptions_path.read_text(encoding="utf-8"))
        for exception in document.get("exceptions", []):
            resource = exception.get("resource_id")
            if resource and resource not in ("*", ""):
                patterns.append(resource)
    return patterns


def _matches_protected(resource_arn: str) -> str | None:
    import fnmatch

    for pattern in protected_resource_patterns():
        if fnmatch.fnmatch(resource_arn, pattern) or fnmatch.fnmatch(
            resource_arn.lower(), pattern.lower()
        ):
            return pattern
    return None


def _actor(session, published: bool) -> tuple[str, str]:
    caller = session.client("sts", region_name=APPROVED_REGION).get_caller_identity()
    return caller["Account"], caller["Arn"]


def _require_reason(reason: str | None) -> str:
    if not reason or not reason.strip():
        raise ValueError("A non-empty operator reason is required for every remediation operation.")
    return reason.strip()


def _check_account(expected_account: str, actual_account: str) -> None:
    if actual_account != expected_account:
        raise ValueError("Connected account does not match expected account.")


def _check_bucket_region(s3, bucket: str) -> str:
    location = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    bucket_region = {"EU": "eu-west-1"}.get(location, location or APPROVED_REGION)
    if bucket_region != APPROVED_REGION:
        raise ValueError(
            f"Bucket region {bucket_region} is outside the approved region {APPROVED_REGION}."
        )
    return bucket_region


def _read_rollback(
    rollback_path: str | Path,
    *,
    resource: str,
    expected_account: str,
    actual_account: str,
) -> dict:
    rollback = json.loads(Path(rollback_path).read_text(encoding="utf-8"))
    if rollback.get("resource") != resource:
        raise ValueError("Rollback file resource does not match the requested resource.")
    if rollback.get("account_id") != expected_account or actual_account != expected_account:
        raise ValueError("Rollback file and connected account must match expected account.")
    return rollback


def _matches_expected(actual: dict | None, expected: dict | None) -> bool:
    if actual is None or expected is None:
        return actual is expected
    return all(actual.get(key) == value for key, value in expected.items())


def _list_attached_role_policies(iam, role_name: str) -> list[dict]:
    paginator = iam.get_paginator("list_attached_role_policies")
    return [
        policy
        for page in paginator.paginate(RoleName=role_name)
        for policy in page.get("AttachedPolicies", [])
    ]


def _normalise_trust_policy(document: dict | str) -> dict:
    if isinstance(document, dict):
        return document
    if isinstance(document, str):
        for candidate in (document, unquote(document)):
            try:
                parsed = json.loads(candidate)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                return parsed
    raise ValueError("IAM trust policy response is not a JSON object.")


def _trust_policy_digest(policy: dict) -> str:
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _require_allowed_iam_role(role_name: str) -> None:
    if not role_name or role_name not in allowed_iam_roles():
        raise ValueError("The IAM role is not in AEGISFORGE_REMEDIATION_IAM_ROLES.")


def _record_audit(
    audit_path: str | Path,
    *,
    action: str,
    resource: str,
    account_id: str,
    actor_arn: str,
    old_state,
    new_state,
    result: str,
    status: str,
    reason: str,
    published: bool = False,
    extra: dict | None = None,
    planned_changes: dict | None = None,
    mode: str | None = None,
) -> dict:
    record = {
        "record_type": "remediation",
        "schema_version": "1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "resource": resource,
        "actor_arn": actor_arn,
        "account_id": mask_account_id(account_id) if published else account_id,
        "region": APPROVED_REGION,
        "reason": reason,
        "old_state": old_state,
        "new_state": new_state,
        "status": status,
        "result": result,
        "mode": mode or ("apply" if status in ("applied", "rolled-back") else "plan"),
    }
    if extra:
        record.update(extra)
    if planned_changes:
        record["planned_changes"] = planned_changes
    _append_audit(audit_path, record)
    return record


def remediate_s3_default_encryption(
    bucket: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_bucket: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    published: bool = False,
    rollback_path: str | Path = "aegisforge-rollback.json",
    confirm_action: str | None = None,
    confirm_dependency: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    if not bucket or bucket not in allowed_buckets():
        raise ValueError("The bucket is not in AEGISFORGE_REMEDIATION_BUCKETS.")
    bucket_arn = f"arn:aws:s3:::{bucket}"
    if apply and (
        confirm_account != expected_account
        or confirm_bucket != bucket
        or confirm_action != f"SET_DEFAULT_ENCRYPTION:{bucket}"
    ):
        raise ValueError(
            "Apply requires exact account, bucket, and "
            "SET_DEFAULT_ENCRYPTION:<bucket> confirmations."
        )

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    sts = aws_session.client("sts", region_name=APPROVED_REGION)
    caller = sts.get_caller_identity()
    actual_account = caller["Account"]
    actor_arn = caller["Arn"]
    protected_by = _matches_protected(bucket_arn)
    if protected_by:
        audit = {
            "record_type": "remediation",
            "schema_version": "1.0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": "s3-default-encryption",
            "resource": bucket_arn,
            "actor_arn": actor_arn,
            "account_id": (mask_account_id(actual_account) if published else actual_account),
            "region": APPROVED_REGION,
            "mode": "apply" if apply else "dry-run",
            "reason": reason,
            "old_state": None,
            "new_state": None,
            "status": "refused-protected",
            "result": "BLOCKED",
            "matched_deny_list": protected_by,
        }
        _append_audit(audit_path, audit)
        raise ValueError(
            f"Refusing protected resource {bucket_arn}; matched deny-list {protected_by}"
        )
    if actual_account != expected_account:
        raise ValueError(f"Connected account {actual_account} does not match expected account.")
    s3 = aws_session.client("s3", region_name=APPROVED_REGION)
    bucket_region = _check_bucket_region(s3, bucket)
    desired_encryption = {
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
    }
    audit = {
        "record_type": "remediation",
        "schema_version": "1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "s3-default-encryption",
        "resource": bucket_arn,
        "account_id": (mask_account_id(actual_account) if published else actual_account),
        "region": APPROVED_REGION,
        "bucket_region": bucket_region,
        "mode": "apply" if apply else "plan",
        "actor_arn": actor_arn,
        "reason": reason,
        "planned_changes": {"ServerSideEncryptionConfiguration": desired_encryption},
    }

    try:
        try:
            current = s3.get_bucket_encryption(Bucket=bucket)
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code")
            if code != "ServerSideEncryptionConfigurationNotFoundError":
                raise
            current = None

        try:
            s3.get_bucket_website(Bucket=bucket)
            in_use = {"bucket_website": True}
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") not in (
                "NoSuchWebsiteConfiguration",
                "XNoSuchWebsiteConfiguration",
            ):
                raise
            in_use = {"bucket_website": False}

        audit["dependencies"] = in_use
        audit["old_state"] = current
        audit["new_state"] = current

        if in_use["bucket_website"] and not confirm_dependency:
            audit.update(
                status="refused-in-use-dependency",
                changed=False,
                result="BLOCKED",
            )
            _append_audit(audit_path, audit)
            raise ValueError(
                "Bucket serves a website; require --confirm-dependency before remediation."
            )

        if apply:
            rollback = {
                "schema_version": "1.0",
                "action": "s3-default-encryption",
                "resource": bucket_arn,
                "account_id": actual_account,
                "region": APPROVED_REGION,
                "old_state": current,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            Path(rollback_path).write_text(
                json.dumps(rollback, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

        if current:
            audit.update(status="already-configured", changed=False)
        elif not apply:
            audit.update(status="planned", changed=False, new_state=desired_encryption)
        else:
            s3.put_bucket_encryption(
                Bucket=bucket,
                ServerSideEncryptionConfiguration=desired_encryption,
            )
            try:
                new_state = s3.get_bucket_encryption(Bucket=bucket)
            except ClientError as error:
                new_state = {"verification_error": error.response["Error"]["Code"]}
            verified = any(
                rule.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm") == "AES256"
                for rule in new_state.get("Rules", [])
            )
            audit.update(
                status="applied" if verified else "verification-failed",
                changed=True,
                new_state=new_state,
                result="SUCCESS" if verified else "VERIFICATION_ERROR",
            )
    except ClientError as error:
        audit.update(
            status="failed",
            changed=False,
            error_code=error.response.get("Error", {}).get("Code", "Unknown"),
        )
        _append_audit(audit_path, audit)
        raise

    _append_audit(audit_path, audit)
    return audit


def _append_audit(path: str | Path, record: dict) -> None:
    with Path(path).open("a", encoding="utf-8") as audit_file:
        audit_file.write(json.dumps(record, sort_keys=True, default=str) + "\n")


def rollback_s3_default_encryption(
    bucket: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_bucket: str | None,
    confirm_action: str | None,
    rollback_path: str | Path,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    session=None,
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    rollback = json.loads(Path(rollback_path).read_text(encoding="utf-8"))
    if rollback.get("resource") != f"arn:aws:s3:::{bucket}":
        raise ValueError("Rollback file resource does not match the requested bucket.")
    if rollback.get("account_id") != expected_account:
        raise ValueError("Rollback file account does not match the requested account.")
    if bucket not in allowed_buckets():
        raise ValueError("The bucket is not in AEGISFORGE_REMEDIATION_BUCKETS.")
    if (
        confirm_account != expected_account
        or confirm_bucket != bucket
        or confirm_action != f"ROLLBACK_DEFAULT_ENCRYPTION:{bucket}"
    ):
        raise ValueError(
            "Rollback requires exact account, bucket, and "
            "ROLLBACK_DEFAULT_ENCRYPTION:<bucket> confirmations."
        )

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    caller = aws_session.client("sts", region_name=APPROVED_REGION).get_caller_identity()
    actual_account = caller["Account"]
    actor_arn = caller["Arn"]
    if actual_account != expected_account:
        raise ValueError(f"Connected account {actual_account} does not match expected account.")

    bucket_arn = f"arn:aws:s3:::{bucket}"
    protected_by = _matches_protected(bucket_arn)
    if protected_by:
        raise ValueError(f"Refusing protected rollback resource {bucket_arn}.")

    s3 = aws_session.client("s3", region_name=APPROVED_REGION)
    old_state = rollback.get("old_state")
    if old_state:
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": old_state["Rules"],
            },
        )
    else:
        s3.delete_bucket_encryption(Bucket=bucket)

    try:
        new_state = s3.get_bucket_encryption(Bucket=bucket)
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code")
        if code == "ServerSideEncryptionConfigurationNotFoundError":
            new_state = None
        else:
            raise
    verified = new_state is None if old_state is None else _matches_expected(new_state, old_state)

    audit = {
        "record_type": "remediation",
        "schema_version": "1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "rollback-s3-default-encryption",
        "resource": bucket_arn,
        "actor_arn": actor_arn,
        "account_id": mask_account_id(actual_account) if published else actual_account,
        "region": APPROVED_REGION,
        "mode": "apply",
        "reason": reason,
        "old_state": rollback.get("old_state"),
        "new_state": new_state,
        "status": "rolled-back" if verified else "verification-failed",
        "result": "SUCCESS" if verified else "VERIFICATION_ERROR",
    }
    _append_audit(audit_path, audit)
    return audit


def remediate_s3_public_access_block(
    bucket: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    rollback_path: str | Path = "aegisforge-rollback.json",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    if bucket not in allowed_buckets():
        raise ValueError("The bucket is not in AEGISFORGE_REMEDIATION_BUCKETS.")
    resource = f"arn:aws:s3:::{bucket}"
    if apply and (
        confirm_account != expected_account
        or confirm_action != f"ENABLE_S3_PUBLIC_ACCESS_BLOCK:{bucket}"
    ):
        raise ValueError(
            "Apply requires exact account and public-access-block action confirmation."
        )
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected resource {resource}.")

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    s3 = aws_session.client("s3", region_name=APPROVED_REGION)
    _check_bucket_region(s3, bucket)
    try:
        old_state = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as error:
        if error.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
            raise
        old_state = None

    desired = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    if apply and old_state != desired:
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "enable-s3-public-access-block",
                    "resource": resource,
                    "account_id": account_id,
                    "old_state": old_state,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration=desired,
        )
        new_state = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        verified = _matches_expected(new_state, desired)
        status = "applied" if verified else "verification-failed"
        result = "SUCCESS" if verified else "VERIFICATION_ERROR"
    elif old_state == desired:
        new_state = old_state
        status, result = "already-configured", "SUCCESS"
    else:
        new_state = desired
        status, result = "planned", "PLANNED"

    return _record_audit(
        audit_path,
        action="enable-s3-public-access-block",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        reason=reason,
        published=published,
        planned_changes={"PublicAccessBlockConfiguration": desired},
    )


def rollback_s3_public_access_block(
    bucket: str,
    expected_account: str,
    confirm_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    if bucket not in allowed_buckets():
        raise ValueError("The bucket is not in AEGISFORGE_REMEDIATION_BUCKETS.")
    if confirm_action != f"ROLLBACK_S3_PUBLIC_ACCESS_BLOCK:{bucket}":
        raise ValueError("Rollback action confirmation is not exact.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    resource = f"arn:aws:s3:::{bucket}"
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected rollback resource {resource}.")
    if confirm_account != expected_account:
        raise ValueError("Rollback account confirmation does not match expected account.")
    rollback = _read_rollback(
        rollback_path,
        resource=resource,
        expected_account=expected_account,
        actual_account=account_id,
    )
    s3 = aws_session.client("s3", region_name=APPROVED_REGION)
    _check_bucket_region(s3, bucket)
    old_state = rollback.get("old_state")
    if old_state:
        s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration=old_state,
        )
        new_state = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    else:
        s3.delete_public_access_block(Bucket=bucket)
        try:
            new_state = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        except ClientError as error:
            if error.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
                raise
            new_state = None
    verified = new_state is None if old_state is None else _matches_expected(new_state, old_state)
    return _record_audit(
        audit_path,
        action="rollback-s3-public-access-block",
        resource=f"arn:aws:s3:::{bucket}",
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status="rolled-back" if verified else "verification-failed",
        result="SUCCESS" if verified else "VERIFICATION_ERROR",
        reason=reason,
        published=published,
    )


def remediate_s3_versioning(
    bucket: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    rollback_path: str | Path = "aegisforge-rollback.json",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    if bucket not in allowed_buckets():
        raise ValueError("The bucket is not in AEGISFORGE_REMEDIATION_BUCKETS.")
    resource = f"arn:aws:s3:::{bucket}"
    if apply and (
        confirm_account != expected_account or confirm_action != f"ENABLE_S3_VERSIONING:{bucket}"
    ):
        raise ValueError("Apply requires exact account and versioning action confirmation.")
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected resource {resource}.")

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    s3 = aws_session.client("s3", region_name=APPROVED_REGION)
    _check_bucket_region(s3, bucket)
    old_state = s3.get_bucket_versioning(Bucket=bucket)
    desired = {"Status": "Enabled"}
    if apply and old_state.get("Status") != "Enabled":
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "enable-s3-versioning",
                    "resource": resource,
                    "account_id": account_id,
                    "old_state": old_state,
                    "rollback_note": (
                        "Suspend versioning; AWS cannot fully remove it after enabling."
                    ),
                },
                indent=2,
                sort_keys=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        s3.put_bucket_versioning(
            Bucket=bucket,
            VersioningConfiguration=desired,
        )
        new_state = s3.get_bucket_versioning(Bucket=bucket)
        verified = new_state.get("Status") == "Enabled"
        status = "applied" if verified else "verification-failed"
        result = "SUCCESS" if verified else "VERIFICATION_ERROR"
    elif old_state.get("Status") == "Enabled":
        new_state = old_state
        status, result = "already-configured", "SUCCESS"
    else:
        new_state = desired
        status, result = "planned", "PLANNED"
    return _record_audit(
        audit_path,
        action="enable-s3-versioning",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        reason=reason,
        published=published,
        extra={"rollback_note": "Suspend versioning; AWS cannot fully remove it."},
        planned_changes={"VersioningConfiguration": desired},
    )


def remediate_security_group_ssh_rdp(
    security_group_id: str,
    port: int,
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    rollback_path: str | Path = "aegisforge-rollback.json",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    if port not in (22, 3389):
        raise ValueError("Only SSH 22 or RDP 3389 remediation is allowed.")
    resource = (
        f"arn:aws:ec2:{APPROVED_REGION}:{expected_account}:security-group/{security_group_id}"
    )
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected security group {resource}.")
    if apply and (
        confirm_account != expected_account
        or confirm_action != f"REVOKE_PUBLIC_{port}:{security_group_id}"
    ):
        raise ValueError("Apply requires exact account and security-group rule confirmation.")

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    ec2 = aws_session.client("ec2", region_name=APPROVED_REGION)
    response = ec2.describe_security_groups(GroupIds=[security_group_id])
    group = response["SecurityGroups"][0]
    protected_by_name = _matches_protected(str(group.get("GroupName", "")))
    if protected_by_name:
        raise ValueError(
            f"Refusing protected security group {resource}; "
            f"matched deny-list {protected_by_name}"
        )

    rules = []
    for permission in group.get("IpPermissions", []):
        if permission.get("FromPort") != port or permission.get("ToPort") != port:
            continue
        public_ipv4 = [
            item
            for item in permission.get("IpRanges", [])
            if item.get("CidrIp") in ("0.0.0.0/0",)
        ]
        public_ipv6 = [
            item
            for item in permission.get("Ipv6Ranges", [])
            if item.get("CidrIpv6") == "::/0"
        ]
        if not public_ipv4 and not public_ipv6:
            continue
        public_permission = {
            key: permission[key]
            for key in ("IpProtocol", "FromPort", "ToPort")
            if key in permission
        }
        if public_ipv4:
            public_permission["IpRanges"] = public_ipv4
        if public_ipv6:
            public_permission["Ipv6Ranges"] = public_ipv6
        rules.append(public_permission)
    if apply and rules:
        rollback = {
            "schema_version": "1.0",
            "action": f"revoke-public-{port}",
            "resource": resource,
            "account_id": account_id,
            "old_state": {"rules": rules},
        }
        Path(rollback_path).write_text(
            json.dumps(rollback, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        for rule in rules:
            ec2.revoke_security_group_ingress(
                GroupId=security_group_id,
                IpPermissions=[rule],
            )
    new_state = ec2.describe_security_groups(GroupIds=[security_group_id])
    remaining = new_state["SecurityGroups"][0].get("IpPermissions", [])
    verified = not any(rule in remaining for rule in rules)
    if not rules:
        status, result = "already-configured", "SUCCESS"
    elif apply:
        status = "applied" if verified else "verification-failed"
        result = "SUCCESS" if verified else "VERIFICATION_ERROR"
    else:
        status, result = "planned", "PLANNED"
    return _record_audit(
        audit_path,
        action=f"revoke-public-{port}",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state={"rules": rules},
        new_state=new_state,
        status=status,
        result=result,
        reason=reason,
        published=published,
        planned_changes={"revoke_ip_permissions": rules},
    )


def remediate_iam_password_policy(
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    policy_path: str | Path = "config/iam-password-policy.json",
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    rollback_path: str | Path = "aegisforge-rollback.json",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    resource = f"arn:aws:iam::{expected_account}:account-password-policy"
    if apply and (
        confirm_account != expected_account or confirm_action != "APPLY_IAM_PASSWORD_POLICY"
    ):
        raise ValueError("Apply requires exact account and password-policy action confirmation.")
    policy = json.loads(Path(policy_path).read_text(encoding="utf-8"))
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    iam = aws_session.client("iam", region_name=APPROVED_REGION)
    try:
        old_state = iam.get_account_password_policy()["PasswordPolicy"]
    except ClientError as error:
        if error.response["Error"]["Code"] == "NoSuchEntity":
            old_state = None
        else:
            raise
    if apply and not _matches_expected(old_state or {}, policy):
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "apply-iam-password-policy",
                    "resource": resource,
                    "account_id": account_id,
                    "old_state": old_state,
                },
                indent=2,
                sort_keys=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        iam.update_account_password_policy(**policy)
        new_state = iam.get_account_password_policy()["PasswordPolicy"]
        verified = _matches_expected(new_state, policy)
        status = "applied" if verified else "verification-failed"
        result = "SUCCESS" if verified else "VERIFICATION_ERROR"
    elif old_state and _matches_expected(old_state, policy):
        new_state = old_state
        status, result = "already-configured", "SUCCESS"
    else:
        new_state = policy
        status, result = "planned", "PLANNED"
    return _record_audit(
        audit_path,
        action="apply-iam-password-policy",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        reason=reason,
        published=published,
        planned_changes={"UpdateAccountPasswordPolicy": policy},
    )


def remediate_unused_access_key(
    access_key_id: str,
    user_name: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    rollback_path: str | Path = "aegisforge-rollback.json",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    resource = f"arn:aws:iam::{expected_account}:access-key/{access_key_id}"
    if apply and (
        confirm_account != expected_account
        or confirm_action != f"DEACTIVATE_ACCESS_KEY:{access_key_id}"
    ):
        raise ValueError("Apply requires exact account and access-key action confirmation.")
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected resource {resource}.")

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    iam = aws_session.client("iam", region_name=APPROVED_REGION)
    metadata = iam.list_access_keys(UserName=user_name)["AccessKeyMetadata"]
    old_state = next(
        (item for item in metadata if item["AccessKeyId"] == access_key_id),
        None,
    )
    if old_state is None:
        raise ValueError("Access key not found for the named IAM user.")
    if old_state.get("Status") == "Active" and apply:
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "deactivate-access-key",
                    "resource": resource,
                    "account_id": account_id,
                    "user_name": user_name,
                    "old_state": {"Status": old_state["Status"]},
                },
                indent=2,
                sort_keys=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        iam.update_access_key(
            UserName=user_name,
            AccessKeyId=access_key_id,
            Status="Inactive",
        )
        new_state = next(
            (
                item
                for item in iam.list_access_keys(UserName=user_name)["AccessKeyMetadata"]
                if item["AccessKeyId"] == access_key_id
            ),
            {},
        )
        verified = new_state.get("Status") == "Inactive"
        status = "applied" if verified else "verification-failed"
        result = "SUCCESS" if verified else "VERIFICATION_ERROR"
    elif old_state.get("Status") == "Inactive":
        new_state = old_state
        status, result = "already-configured", "SUCCESS"
    else:
        new_state = {"Status": "Inactive"}
        status, result = "planned", "PLANNED"
    return _record_audit(
        audit_path,
        action="deactivate-access-key",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        reason=reason,
        published=published,
        planned_changes={"Status": "Inactive"},
    )


def rollback_access_key(
    access_key_id: str,
    user_name: str,
    expected_account: str,
    confirm_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    if confirm_action != f"REACTIVATE_ACCESS_KEY:{access_key_id}":
        raise ValueError("Rollback action confirmation is not exact.")
    if confirm_account != expected_account:
        raise ValueError("Rollback account confirmation does not match expected account.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    resource = f"arn:aws:iam::{expected_account}:access-key/{access_key_id}"
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected rollback resource {resource}.")
    rollback = _read_rollback(
        rollback_path,
        resource=resource,
        expected_account=expected_account,
        actual_account=account_id,
    )
    if rollback.get("user_name") != user_name:
        raise ValueError("Rollback file IAM user does not match the requested user.")
    old_status = rollback.get("old_state", {}).get("Status")
    if old_status not in ("Active", "Inactive"):
        raise ValueError("Rollback file contains an unsupported access-key status.")
    iam = aws_session.client("iam", region_name=APPROVED_REGION)
    iam.update_access_key(
        UserName=user_name,
        AccessKeyId=access_key_id,
        Status=old_status,
    )
    new_state = next(
        (
            item
            for item in iam.list_access_keys(UserName=user_name)["AccessKeyMetadata"]
            if item["AccessKeyId"] == access_key_id
        ),
        {},
    )
    verified = new_state.get("Status") == old_status
    return _record_audit(
        audit_path,
        action="reactivate-access-key",
        resource=rollback["resource"],
        account_id=account_id,
        actor_arn=actor_arn,
        old_state={"Status": "Inactive"},
        new_state=new_state,
        status="rolled-back" if verified else "verification-failed",
        result="SUCCESS" if verified else "VERIFICATION_ERROR",
        reason=reason,
        published=published,
    )


def remediate_iam_role_policy_attachment(
    role_name: str,
    policy_arn: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    rollback_path: str | Path = "aegisforge-rollback.json",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    _require_allowed_iam_role(role_name)
    if not isinstance(policy_arn, str) or not (
        policy_arn.startswith(f"arn:aws:iam::{expected_account}:policy/")
        or policy_arn.startswith("arn:aws:iam::aws:policy/")
    ):
        raise ValueError("Use an in-account or AWS-managed IAM policy ARN.")
    if apply and (
        confirm_account != expected_account
        or confirm_action != f"DETACH_IAM_ROLE_POLICY:{role_name}:{policy_arn}"
    ):
        raise ValueError("Apply requires exact account, role, and policy-attachment confirmation.")

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    iam = aws_session.client("iam", region_name=APPROVED_REGION)
    role = iam.get_role(RoleName=role_name)["Role"]
    resource = role["Arn"]
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected IAM role {resource}.")
    attachment = next(
        (
            item
            for item in _list_attached_role_policies(iam, role_name)
            if item.get("PolicyArn") == policy_arn
        ),
        None,
    )
    if attachment is None:
        old_state = {"attached": False, "policy_arn": policy_arn}
        new_state = old_state
        status, result = "already-configured", "SUCCESS"
    elif apply:
        old_state = {"attached": True, "policy": attachment}
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "detach-iam-role-policy",
                    "resource": resource,
                    "account_id": account_id,
                    "role_name": role_name,
                    "policy_arn": policy_arn,
                    "old_state": old_state,
                },
                indent=2,
                sort_keys=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        try:
            iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
            still_attached = any(
                item.get("PolicyArn") == policy_arn
                for item in _list_attached_role_policies(iam, role_name)
            )
        except ClientError as error:
            _record_audit(
                audit_path,
                action="detach-iam-role-policy",
                resource=resource,
                account_id=account_id,
                actor_arn=actor_arn,
                old_state=old_state,
                new_state={"attached": None, "policy_arn": policy_arn},
                status="failed",
                result="API_ERROR",
                reason=reason,
                published=published,
                planned_changes={"detach_policy_arn": policy_arn},
                extra={"error_code": error.response.get("Error", {}).get("Code", "Unknown")},
                mode="apply",
            )
            raise
        new_state = {"attached": still_attached, "policy_arn": policy_arn}
        verified = not still_attached
        status = "applied" if verified else "verification-failed"
        result = "SUCCESS" if verified else "VERIFICATION_ERROR"
    else:
        old_state = {"attached": True, "policy": attachment}
        new_state = {"attached": False, "policy_arn": policy_arn}
        status, result = "planned", "PLANNED"

    return _record_audit(
        audit_path,
        action="detach-iam-role-policy",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        reason=reason,
        published=published,
        planned_changes={"detach_policy_arn": policy_arn},
        mode="apply" if apply else "plan",
    )


def rollback_iam_role_policy_attachment(
    role_name: str,
    policy_arn: str,
    expected_account: str,
    confirm_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    _require_allowed_iam_role(role_name)
    if confirm_account != expected_account or confirm_action != (
        f"ATTACH_IAM_ROLE_POLICY:{role_name}:{policy_arn}"
    ):
        raise ValueError("Rollback requires exact account, role, and policy confirmation.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    iam = aws_session.client("iam", region_name=APPROVED_REGION)
    role = iam.get_role(RoleName=role_name)["Role"]
    resource = role["Arn"]
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected IAM role {resource}.")
    rollback = _read_rollback(
        rollback_path,
        resource=resource,
        expected_account=expected_account,
        actual_account=account_id,
    )
    if (
        rollback.get("action") != "detach-iam-role-policy"
        or rollback.get("role_name") != role_name
        or rollback.get("policy_arn") != policy_arn
    ):
        raise ValueError("Rollback file does not match the requested role and policy.")
    saved_attachment = rollback.get("old_state", {}).get("policy")
    if (
        rollback.get("old_state", {}).get("attached") is not True
        or not isinstance(saved_attachment, dict)
        or saved_attachment.get("PolicyArn") != policy_arn
    ):
        raise ValueError("Rollback file does not prove that the policy was previously attached.")
    attached = any(
        item.get("PolicyArn") == policy_arn for item in _list_attached_role_policies(iam, role_name)
    )
    if not attached:
        iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    verified = any(
        item.get("PolicyArn") == policy_arn for item in _list_attached_role_policies(iam, role_name)
    )
    return _record_audit(
        audit_path,
        action="attach-iam-role-policy",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state={"attached": False, "policy_arn": policy_arn},
        new_state={"attached": verified, "policy_arn": policy_arn},
        status="rolled-back" if verified else "verification-failed",
        result="SUCCESS" if verified else "VERIFICATION_ERROR",
        reason=reason,
        published=published,
        planned_changes={"attach_policy_arn": policy_arn},
    )


def remediate_iam_role_trust_policy(
    role_name: str,
    policy_path: str | Path,
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    rollback_path: str | Path = "aegisforge-rollback.json",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    _require_allowed_iam_role(role_name)
    proposed_policy = json.loads(Path(policy_path).read_text(encoding="utf-8"))
    if not isinstance(proposed_policy, dict) or not isinstance(
        proposed_policy.get("Statement"), (dict, list)
    ):
        raise ValueError("Trust policy file must contain a JSON object with Statement.")
    proposed_digest = _trust_policy_digest(proposed_policy)
    required_confirmation = f"SET_IAM_ROLE_TRUST_POLICY:{role_name}:sha256:{proposed_digest}"
    if apply and (confirm_account != expected_account or confirm_action != required_confirmation):
        raise ValueError(
            "Apply requires exact account and trust-policy confirmation from the plan."
        )

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    iam = aws_session.client("iam", region_name=APPROVED_REGION)
    role = iam.get_role(RoleName=role_name)["Role"]
    resource = role["Arn"]
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected IAM role {resource}.")
    old_state = _normalise_trust_policy(role["AssumeRolePolicyDocument"])
    if old_state == proposed_policy:
        new_state = old_state
        status, result = "already-configured", "SUCCESS"
    elif apply:
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "set-iam-role-trust-policy",
                    "resource": resource,
                    "account_id": account_id,
                    "role_name": role_name,
                    "old_state": old_state,
                    "proposed_state": proposed_policy,
                    "rollback_confirmation": (
                        f"RESTORE_IAM_ROLE_TRUST_POLICY:{role_name}:sha256:"
                        f"{_trust_policy_digest(old_state)}"
                    ),
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        try:
            iam.update_assume_role_policy(
                RoleName=role_name,
                PolicyDocument=json.dumps(proposed_policy, separators=(",", ":")),
            )
            new_role = iam.get_role(RoleName=role_name)["Role"]
            new_state = _normalise_trust_policy(new_role["AssumeRolePolicyDocument"])
        except ClientError as error:
            _record_audit(
                audit_path,
                action="set-iam-role-trust-policy",
                resource=resource,
                account_id=account_id,
                actor_arn=actor_arn,
                old_state=old_state,
                new_state=proposed_policy,
                status="failed",
                result="API_ERROR",
                reason=reason,
                published=published,
                planned_changes={"AssumeRolePolicyDocument": proposed_policy},
                extra={
                    "error_code": error.response.get("Error", {}).get("Code", "Unknown"),
                    "required_confirmation": required_confirmation,
                },
                mode="apply",
            )
            raise
        verified = new_state == proposed_policy
        status = "applied" if verified else "verification-failed"
        result = "SUCCESS" if verified else "VERIFICATION_ERROR"
    else:
        new_state = proposed_policy
        status, result = "planned", "PLANNED"

    return _record_audit(
        audit_path,
        action="set-iam-role-trust-policy",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        reason=reason,
        published=published,
        extra={"required_confirmation": required_confirmation},
        planned_changes={"AssumeRolePolicyDocument": proposed_policy},
        mode="apply" if apply else "plan",
    )


def rollback_iam_role_trust_policy(
    role_name: str,
    expected_account: str,
    confirm_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    _require_allowed_iam_role(role_name)
    if confirm_account != expected_account:
        raise ValueError("Rollback requires exact account confirmation.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    iam = aws_session.client("iam", region_name=APPROVED_REGION)
    role = iam.get_role(RoleName=role_name)["Role"]
    resource = role["Arn"]
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected IAM role {resource}.")
    rollback = _read_rollback(
        rollback_path,
        resource=resource,
        expected_account=expected_account,
        actual_account=account_id,
    )
    if (
        rollback.get("action") != "set-iam-role-trust-policy"
        or rollback.get("role_name") != role_name
    ):
        raise ValueError("Rollback file does not match the requested IAM role.")
    old_state = rollback.get("old_state")
    if not isinstance(old_state, dict) or not old_state.get("Statement"):
        raise ValueError("Rollback file does not contain the original trust policy.")
    required_confirmation = (
        f"RESTORE_IAM_ROLE_TRUST_POLICY:{role_name}:sha256:{_trust_policy_digest(old_state)}"
    )
    if (
        confirm_action != required_confirmation
        or rollback.get("rollback_confirmation") != required_confirmation
    ):
        raise ValueError(
            "Rollback requires exact trust-policy confirmation from the rollback file."
        )
    current_state = _normalise_trust_policy(role["AssumeRolePolicyDocument"])
    if current_state == old_state:
        new_state = current_state
    else:
        proposed_state = rollback.get("proposed_state")
        if not isinstance(proposed_state, dict) or current_state != proposed_state:
            raise ValueError(
                "Current trust policy drifted; refusing to overwrite it during rollback."
            )
        iam.update_assume_role_policy(
            RoleName=role_name,
            PolicyDocument=json.dumps(old_state, separators=(",", ":")),
        )
        new_role = iam.get_role(RoleName=role_name)["Role"]
        new_state = _normalise_trust_policy(new_role["AssumeRolePolicyDocument"])
    verified = new_state == old_state
    return _record_audit(
        audit_path,
        action="restore-iam-role-trust-policy",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=rollback.get("proposed_state"),
        new_state=new_state,
        status="rolled-back" if verified else "verification-failed",
        result="SUCCESS" if verified else "VERIFICATION_ERROR",
        reason=reason,
        published=published,
        planned_changes={"AssumeRolePolicyDocument": old_state},
        mode="rollback",
    )


def remediate_ebs_default_encryption(
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    rollback_path: str | Path = "aegisforge-rollback.json",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    resource = f"arn:aws:ec2:{APPROVED_REGION}:{expected_account}:ebs-default-encryption"
    if apply and (
        confirm_account != expected_account
        or confirm_action != f"ENABLE_EBS_DEFAULT_ENCRYPTION:{APPROVED_REGION}"
    ):
        raise ValueError("Apply requires exact account and region action confirmation.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    ec2 = aws_session.client("ec2", region_name=APPROVED_REGION)
    old_state = ec2.get_ebs_encryption_by_default()
    if apply and not old_state.get("EbsEncryptionByDefault", False):
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "enable-ebs-default-encryption",
                    "resource": resource,
                    "account_id": account_id,
                    "old_state": old_state,
                    "warning": "Account-wide per-region setting.",
                },
                indent=2,
                sort_keys=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        ec2.enable_ebs_encryption_by_default()
        new_state = ec2.get_ebs_encryption_by_default()
        verified = new_state.get("EbsEncryptionByDefault") is True
        status = "applied" if verified else "verification-failed"
        result = "SUCCESS" if verified else "VERIFICATION_ERROR"
    elif old_state.get("EbsEncryptionByDefault") is True:
        new_state = old_state
        status, result = "already-configured", "SUCCESS"
    else:
        new_state = {"EbsEncryptionByDefault": True}
        status, result = "planned", "PLANNED"
    return _record_audit(
        audit_path,
        action="enable-ebs-default-encryption",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        reason=reason,
        published=published,
        extra={"warning": "Account-wide setting; it does not encrypt existing volumes."},
        planned_changes={"EbsEncryptionByDefault": True},
    )


def rollback_ebs_default_encryption(
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    if (
        confirm_account != expected_account
        or confirm_action != f"DISABLE_EBS_DEFAULT_ENCRYPTION:{APPROVED_REGION}"
    ):
        raise ValueError("Rollback requires exact account and region action confirmation.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    resource = f"arn:aws:ec2:{APPROVED_REGION}:{expected_account}:ebs-default-encryption"
    rollback = _read_rollback(
        rollback_path,
        resource=resource,
        expected_account=expected_account,
        actual_account=account_id,
    )
    old_state = rollback.get("old_state", {})
    if old_state.get("EbsEncryptionByDefault") is True:
        raise ValueError("Rollback would disable EBS encryption that was already enabled.")
    ec2 = aws_session.client("ec2", region_name=APPROVED_REGION)
    ec2.disable_ebs_encryption_by_default()
    new_state = ec2.get_ebs_encryption_by_default()
    verified = new_state.get("EbsEncryptionByDefault") is False
    return _record_audit(
        audit_path,
        action="disable-ebs-default-encryption",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state={"EbsEncryptionByDefault": True},
        new_state=new_state,
        status="rolled-back" if verified else "verification-failed",
        result="SUCCESS" if verified else "VERIFICATION_ERROR",
        reason=reason,
        published=published,
    )


def remediate_cloudtrail_logging(
    trail_arn: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    fixture_allowlist: str | None = None,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    rollback_path: str | Path = "aegisforge-rollback.json",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    allowed = {
        item.strip()
        for item in (
            fixture_allowlist or os.environ.get("AEGISFORGE_CLOUDTRAIL_FIXTURE_ARNS", "")
        ).split(",")
        if item.strip()
    }
    if trail_arn not in allowed:
        raise ValueError("CloudTrail remediation requires an explicit approved fixture ARN.")
    if apply and (
        confirm_account != expected_account
        or confirm_action != f"START_CLOUDTRAIL_LOGGING:{trail_arn}"
    ):
        raise ValueError("Apply requires exact account and trail action confirmation.")

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    cloudtrail = aws_session.client("cloudtrail", region_name=APPROVED_REGION)
    old_state = cloudtrail.get_trail_status(Name=trail_arn)
    if apply and old_state.get("IsLogging") is not True:
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "start-cloudtrail-logging",
                    "resource": trail_arn,
                    "account_id": account_id,
                    "old_state": old_state,
                },
                indent=2,
                sort_keys=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        cloudtrail.start_logging(Name=trail_arn)
        new_state = cloudtrail.get_trail_status(Name=trail_arn)
        verified = new_state.get("IsLogging") is True
        status = "applied" if verified else "verification-failed"
        result = "SUCCESS" if verified else "VERIFICATION_ERROR"
    elif old_state.get("IsLogging") is True:
        new_state = old_state
        status, result = "already-configured", "SUCCESS"
    else:
        new_state = {"IsLogging": True}
        status, result = "planned", "PLANNED"
    return _record_audit(
        audit_path,
        action="start-cloudtrail-logging",
        resource=trail_arn,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        reason=reason,
        published=published,
        extra={"fixture_only": True},
        planned_changes={"start_logging": trail_arn},
    )


def rollback_cloudtrail_logging(
    trail_arn: str,
    expected_account: str,
    confirm_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    fixture_allowlist: str | None,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    allowed = {
        item.strip()
        for item in (
            fixture_allowlist or os.environ.get("AEGISFORGE_CLOUDTRAIL_FIXTURE_ARNS", "")
        ).split(",")
        if item.strip()
    }
    if trail_arn not in allowed:
        raise ValueError("CloudTrail rollback requires an explicit approved fixture ARN.")
    if confirm_action != f"STOP_CLOUDTRAIL_LOGGING:{trail_arn}":
        raise ValueError("Rollback action confirmation is not exact.")
    if confirm_account != expected_account:
        raise ValueError("Rollback account confirmation does not match expected account.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    rollback = _read_rollback(
        rollback_path,
        resource=trail_arn,
        expected_account=expected_account,
        actual_account=account_id,
    )
    if rollback.get("old_state", {}).get("IsLogging") is not False:
        raise ValueError("Rollback would stop a trail that was already logging.")
    cloudtrail = aws_session.client("cloudtrail", region_name=APPROVED_REGION)
    cloudtrail.stop_logging(Name=trail_arn)
    new_state = cloudtrail.get_trail_status(Name=trail_arn)
    verified = new_state.get("IsLogging") is False
    return _record_audit(
        audit_path,
        action="stop-cloudtrail-logging",
        resource=trail_arn,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state={"IsLogging": True},
        new_state=new_state,
        status="rolled-back" if verified else "verification-failed",
        result="SUCCESS" if verified else "VERIFICATION_ERROR",
        reason=reason,
        published=published,
        extra={"fixture_only": True},
    )


def rollback_iam_password_policy(
    expected_account: str,
    confirm_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    if confirm_action != "RESTORE_IAM_PASSWORD_POLICY":
        raise ValueError("Rollback action confirmation is not exact.")
    if confirm_account != expected_account:
        raise ValueError("Rollback account confirmation does not match expected account.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    resource = f"arn:aws:iam::{expected_account}:account-password-policy"
    rollback = _read_rollback(
        rollback_path,
        resource=resource,
        expected_account=expected_account,
        actual_account=account_id,
    )
    iam = aws_session.client("iam", region_name=APPROVED_REGION)
    old_state = rollback.get("old_state")
    if old_state:
        iam.update_account_password_policy(**old_state)
    else:
        iam.delete_account_password_policy()
    try:
        new_state = iam.get_account_password_policy()["PasswordPolicy"]
    except ClientError as error:
        if error.response["Error"]["Code"] == "NoSuchEntity":
            new_state = None
        else:
            raise
    expected_state = rollback.get("old_state")
    verified = _matches_expected(new_state, expected_state)
    return _record_audit(
        audit_path,
        action="restore-iam-password-policy",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=rollback.get("old_state"),
        new_state=new_state,
        status="rolled-back" if verified else "verification-failed",
        result="SUCCESS" if verified else "VERIFICATION_ERROR",
        reason=reason,
        published=published,
    )


def rollback_s3_versioning(
    bucket: str,
    expected_account: str,
    confirm_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    if confirm_action != f"SUSPEND_S3_VERSIONING:{bucket}":
        raise ValueError("Rollback action confirmation is not exact.")
    if bucket not in allowed_buckets():
        raise ValueError("The bucket is not in AEGISFORGE_REMEDIATION_BUCKETS.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    resource = f"arn:aws:s3:::{bucket}"
    if confirm_account != expected_account:
        raise ValueError("Rollback account confirmation does not match expected account.")
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected rollback resource {resource}.")
    rollback = _read_rollback(
        rollback_path,
        resource=resource,
        expected_account=expected_account,
        actual_account=account_id,
    )
    s3 = aws_session.client("s3", region_name=APPROVED_REGION)
    _check_bucket_region(s3, bucket)
    s3.put_bucket_versioning(
        Bucket=bucket,
        VersioningConfiguration={"Status": "Suspended"},
    )
    new_state = s3.get_bucket_versioning(Bucket=bucket)
    verified = new_state.get("Status") == "Suspended"
    return _record_audit(
        audit_path,
        action="suspend-s3-versioning",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=rollback.get("old_state"),
        new_state=new_state,
        status="rolled-back" if verified else "verification-failed",
        result="SUCCESS" if verified else "VERIFICATION_ERROR",
        reason=reason,
        published=published,
        extra={"rollback_note": "Versioning was suspended; historical versions remain."},
    )


def rollback_security_group_rule(
    security_group_id: str,
    port: int,
    expected_account: str,
    confirm_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "aegisforge-remediation.jsonl",
    published: bool = False,
    reason: str | None = None,
) -> dict:
    reason = _require_reason(reason)
    if port not in (22, 3389):
        raise ValueError("Only SSH 22 or RDP 3389 rollback is allowed.")
    if confirm_action != f"AUTHORIZE_PUBLIC_{port}:{security_group_id}":
        raise ValueError("Rollback action confirmation is not exact.")
    if confirm_account != expected_account:
        raise ValueError("Rollback account confirmation does not match expected account.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    _check_account(expected_account, account_id)
    resource = (
        f"arn:aws:ec2:{APPROVED_REGION}:{expected_account}:security-group/{security_group_id}"
    )
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected rollback resource {resource}.")
    rollback = _read_rollback(
        rollback_path,
        resource=resource,
        expected_account=expected_account,
        actual_account=account_id,
    )
    ec2 = aws_session.client("ec2", region_name=APPROVED_REGION)
    for rule in rollback["old_state"]["rules"]:
        ec2.authorize_security_group_ingress(
            GroupId=security_group_id,
            IpPermissions=[rule],
        )
    new_state = ec2.describe_security_groups(GroupIds=[security_group_id])
    restored_permissions = new_state["SecurityGroups"][0].get("IpPermissions", [])
    verified = all(rule in restored_permissions for rule in rollback["old_state"]["rules"])
    return _record_audit(
        audit_path,
        action=f"authorize-public-{port}",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state={"rules": []},
        new_state=new_state,
        status="rolled-back" if verified else "verification-failed",
        result="SUCCESS" if verified else "VERIFICATION_ERROR",
        reason=reason,
        published=published,
    )
