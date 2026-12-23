import json
import os
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from aegisforge.scanner import APPROVED_REGION, scan_account


CLOUDTRAIL_EVENTS = {
    "PutBucketAcl",
    "PutBucketPolicy",
    "PutBucketPublicAccessBlock",
    "DeleteBucketPublicAccessBlock",
    "PutAccountPublicAccessBlock",
    "DeleteAccountPublicAccessBlock",
    "AuthorizeSecurityGroupIngress",
    "ModifySecurityGroupRules",
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "PutEventSelectors",
}


def _csv_env(name: str, default: str = "") -> set[str]:
    return {item.strip() for item in os.environ.get(name, default).split(",") if item.strip()}


def _json_env(name: str, default: str = "") -> list[str]:
    raw = os.environ.get(name, default)
    if not raw:
        return []
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{name} must be a JSON array") from exc
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"{name} must be a JSON array of strings")
    return value


def _detail(event: dict[str, Any]) -> dict[str, Any]:
    detail = event.get("detail")
    return detail if isinstance(detail, dict) else {}


def _is_cloudtrail_event(event: dict[str, Any]) -> bool:
    return event.get("source") == "aws.cloudtrail" or (
        isinstance(event.get("detail"), dict)
        and event["detail"].get("eventSource", "").endswith(".amazonaws.com")
    )


def _is_failed(detail: dict[str, Any]) -> bool:
    return bool(detail.get("errorCode") or detail.get("errorCodePresent"))


def _user_identity(detail: dict[str, Any]) -> str:
    identity = detail.get("userIdentity")
    if not isinstance(identity, dict):
        return "unknown"
    if identity.get("arn"):
        return str(identity["arn"])
    return str(identity.get("principalId") or "unknown")


def _session_issuer(detail: dict[str, Any]) -> str | None:
    identity = detail.get("userIdentity")
    if not isinstance(identity, dict):
        return None
    context = identity.get("sessionContext")
    if not isinstance(context, dict):
        return None
    issuer = context.get("sessionIssuer")
    if not isinstance(issuer, dict):
        return None
    arn = issuer.get("arn")
    return str(arn) if arn else None


def _source_ip(detail: dict[str, Any]) -> str:
    return str(detail.get("sourceIPAddress") or "unknown")


def _request_parameters(detail: dict[str, Any]) -> dict[str, Any]:
    params = detail.get("requestParameters")
    return params if isinstance(params, dict) else {}


def _resource(detail: dict[str, Any], event_name: str) -> str:
    params = _requestParameters(detail)
    for key in ("bucketName", "groupId", "securityGroupId", "name", "trailName"):
        if params.get(key):
            return str(params[key])
    resources = detail.get("resources")
    if isinstance(resources, list):
        for resource in resources:
            if isinstance(resource, dict) and resource.get("ARN"):
                return str(resource["ARN"])
            if isinstance(resource, str):
                return resource
    if detail.get("resources") and isinstance(detail["resources"], list):
        return str(detail["resources"][0])
    return event_name


# Kept as a small alias so CloudTrail's camel-case requestParameters shape is explicit.
def _requestParameters(detail: dict[str, Any]) -> dict[str, Any]:
    return _request_parameters(detail)


def _dry_run() -> bool:
    return os.environ.get("DRY_RUN", "true").lower() not in ("false", "0", "no")


def _public_cidr(cidr: str) -> bool:
    return cidr in ("0.0.0.0/0", "::/0")


def _bpa_all_true(config: dict[str, Any]) -> bool | None:
    if not config:
        return None
    keys = (
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    )
    return all(bool(config.get(key, False)) for key in keys)


def _client(name: str) -> Any:
    return boto3.client(name)


def _get_bucket_policy(s3: Any, bucket: str) -> dict[str, Any] | None:
    try:
        response = s3.get_bucket_policy(Bucket=bucket)
        policy = json.loads(response["Policy"])
        return policy if isinstance(policy, dict) else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") in (
            "NoSuchBucketPolicy",
            "NoSuchEntity",
        ):
            return None
        raise


def _policy_is_public(policy: dict[str, Any] | None) -> bool:
    if not policy:
        return False
    for statement in policy.get("Statement", []):
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal")
        if principal == "*":
            return True
        if isinstance(principal, dict):
            for value in principal.values():
                if value == "*" or (isinstance(value, list) and "*" in value):
                    return True
    return False


def _bucket_acl_is_public(s3: Any, bucket: str) -> bool:
    acl = s3.get_bucket_acl(Bucket=bucket)
    public_uris = {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }
    return any(
        grant.get("Grantee", {}).get("URI") in public_uris
        for grant in acl.get("Grants", [])
    )


def _bucket_pab(s3: Any, bucket: str) -> dict[str, Any] | None:
    try:
        response = s3.get_public_access_block(Bucket=bucket)
        config = response.get("PublicAccessBlockConfiguration")
        return config if isinstance(config, dict) else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") in (
            "NoSuchPublicAccessBlockConfiguration",
            "NoSuchConfiguration",
        ):
            return None
        raise


def _account_pab(s3control: Any, account: str) -> dict[str, Any] | None:
    try:
        response = s3control.get_public_access_block(AccountId=account)
        config = response.get("PublicAccessBlockConfiguration")
        return config if isinstance(config, dict) else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") in (
            "NoSuchPublicAccessBlockConfiguration",
            "NoSuchConfiguration",
        ):
            return None
        raise


def _put_bucket_pab(s3: Any, bucket: str) -> None:
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )


def _put_account_pab(s3control: Any, account: str) -> None:
    s3control.put_public_access_block(
        AccountId=account,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )


def _port_specs(specs: list[str]) -> list[tuple[int, int]]:
    result: list[tuple[int, int]] = []
    for spec in specs:
        normalized = spec.strip().lower()
        if normalized in ("all", "all traffic", "-1"):
            result.append((-1, -1))
            continue
        if "-" in spec:
            start, end = (int(item) for item in spec.split("-", 1))
        else:
            start = end = int(spec)
        if not (0 <= start <= end <= 65535):
            raise ValueError(f"Invalid port specification: {spec}")
        result.append((start, end))
    return result


def _permission_matches_ports(permission: dict[str, Any], specs: list[tuple[int, int]]) -> bool:
    protocol = str(permission.get("IpProtocol", "-1"))
    if any(start == -1 for start, _ in specs):
        return True
    if protocol == "-1":
        return True
    start = permission.get("FromPort")
    end = permission.get("ToPort")
    if start is None or end is None:
        return False
    rule_start, rule_end = int(start), int(end)
    return any(rule_start <= spec_end and spec_start <= rule_end for spec_start, spec_end in specs)


def _public_permission(permission: dict[str, Any]) -> dict[str, Any] | None:
    public = dict(permission)
    public["IpRanges"] = [
        item for item in permission.get("IpRanges", []) if _public_cidr(str(item.get("CidrIp")))
    ]
    public["Ipv6Ranges"] = [
        item for item in permission.get("Ipv6Ranges", []) if _public_cidr(str(item.get("CidrIpv6")))
    ]
    if not public["IpRanges"] and not public["Ipv6Ranges"]:
        return None
    for prefix_list_key in ("PrefixListIds", "UserIdGroupPairs"):
        public[prefix_list_key] = []
    return public


def _audit_outcome(detail: dict[str, Any], outcome: dict[str, Any]) -> None:
    bucket = os.environ.get("AUDIT_BUCKET")
    if not bucket:
        return
    prefix = os.environ.get("AUDIT_KEY_PREFIX", "aegisforge/remediation").strip("/")
    now = datetime.now(timezone.utc)
    event_id = str(detail.get("eventID") or now.strftime("%Y%m%dT%H%M%S%fZ"))
    key = f"{prefix}/{now:%Y/%m/%d}/{event_id}.json"
    outcome["reportS3Key"] = key
    _client("s3").put_object(
        Bucket=bucket,
        Key=key,
        Body=json.dumps(outcome, sort_keys=True).encode("utf-8"),
        ContentType="application/json",
        ServerSideEncryption="AES256",
    )


def _mask_account(account: str) -> str:
    if account.isdigit() and len(account) == 12:
        return f"****-****-{account[-4:]}"
    return "unknown"


def _publish_outcome(outcome: dict[str, Any]) -> None:
    topic_arn = os.environ.get("ALERT_TOPIC_ARN")
    if not topic_arn:
        return
    _client("sns").publish(
        TopicArn=topic_arn,
        Subject=f"AegisForge {outcome['severity']} {outcome['action']}",
        Message=json.dumps(outcome, sort_keys=True),
    )


def _base_outcome(detail: dict[str, Any], event_name: str, action: str) -> dict[str, Any]:
    return {
        "severity": "HIGH",
        "account": _mask_account(str(detail.get("recipientAccountId") or "")),
        "region": str(detail.get("awsRegion") or os.environ.get("AWS_REGION", "unknown")),
        "resource": _resource(detail, event_name),
        "actor": _user_identity(detail),
        "sourceIp": _source_ip(detail),
        "action": action,
        "eventName": event_name,
    }


def _handle_s3(detail: dict[str, Any], event_name: str) -> tuple[str, str]:
    params = _request_parameters(detail)
    account = str(detail.get("recipientAccountId") or "")
    bucket_allowlist = _csv_env("S3_ALLOWLIST_BUCKETS")
    account_allowlist = _csv_env("S3_ALLOWLIST_ACCOUNTS")
    bucket = str(params.get("bucketName") or params.get("bucket") or "")

    if event_name in ("PutAccountPublicAccessBlock", "DeleteAccountPublicAccessBlock"):
        if account and account in account_allowlist:
            return "ALLOWLISTED", "account is allowlisted"
        s3control = _client("s3control")
        config = _account_pab(s3control, account)
        if _bpa_all_true(config or {}):
            return "SAFE", "account public access block is fully enabled"
        if _dry_run():
            return "DRY_RUN", "account public access block would be restored"
        _put_account_pab(s3control, account)
        return "REMEDIATED", "account public access block restored"

    s3 = _client("s3")
    if not bucket:
        return "ALERT_ONLY", "bucket name unavailable"
    if bucket in bucket_allowlist:
        return "ALLOWLISTED", "bucket is allowlisted"

    config = _bucket_pab(s3, bucket)
    pab_enabled = _bpa_all_true(config or {})
    risky = event_name in (
        "PutBucketPublicAccessBlock",
        "DeleteBucketPublicAccessBlock",
    ) and not pab_enabled
    if event_name in ("PutBucketAcl", "PutBucketPolicy"):
        risky = (not pab_enabled) and (
            _bucket_acl_is_public(s3, bucket)
            or _policy_is_public(_get_bucket_policy(s3, bucket))
        )
    if not risky:
        return "SAFE", "current bucket state is not publicly risky"
    if _dry_run():
        return "DRY_RUN", "bucket public access block would be restored"
    _put_bucket_pab(s3, bucket)
    return "REMEDIATED", "bucket public access block restored"


def _handle_security_group(detail: dict[str, Any], event_name: str) -> tuple[str, str]:
    ec2 = _client("ec2")
    params = _request_parameters(detail)
    group_id = str(params.get("groupId") or params.get("securityGroupId") or "")
    group_name = str(params.get("groupName") or "")
    if not group_id and not group_name:
        return "ALERT_ONLY", "security group identifier unavailable"
    try:
        specs = _json_env("SG_PORTS", '["22","3389"]')
        port_specs = _port_specs(specs)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid SG_PORTS configuration: {exc}") from exc

    describe = (
        ec2.describe_security_groups(GroupIds=[group_id])
        if group_id
        else ec2.describe_security_groups(GroupNames=[group_name])
    )
    groups = describe.get("SecurityGroups", [])
    if not groups:
        return "SAFE", "security group no longer exists"

    group = groups[0]
    protected_ids = set(_json_env("PROTECTED_SECURITY_GROUP_IDS"))
    protected_names = set(_json_env("PROTECTED_SECURITY_GROUP_NAMES"))
    protected = (
        str(group.get("GroupId")) in protected_ids
        or str(group.get("GroupName")) in protected_names
    )
    protected_ports = {22, 80, 3389, 445}

    offending: list[dict[str, Any]] = []
    for permission in group.get("IpPermissions", []):
        if protected:
            protocol = str(permission.get("IpProtocol", "-1"))
            if protocol == "-1":
                continue
            rule_start = permission.get("FromPort")
            rule_end = permission.get("ToPort")
            if rule_start is not None and rule_end is not None:
                start, end = int(rule_start), int(rule_end)
                if any(start <= port <= end for port in protected_ports):
                    continue
        if not _permission_matches_ports(permission, port_specs):
            continue
        public_permission = _public_permission(permission)
        if public_permission:
            offending.append(public_permission)
    if not offending:
        return "SAFE", "no matching public ingress remains"
    if _dry_run():
        return "DRY_RUN", f"{len(offending)} offending ingress rule(s) would be revoked"
    ec2.revoke_security_group_ingress(GroupId=groups[0]["GroupId"], IpPermissions=offending)
    return "REMEDIATED", f"{len(offending)} offending ingress rule(s) revoked"


def _handle_cloudtrail(detail: dict[str, Any], event_name: str) -> tuple[str, str]:
    cloudtrail = _client("cloudtrail")
    params = _request_parameters(detail)
    trail_name = str(params.get("name") or params.get("trailName") or "")
    if event_name == "StopLogging":
        if not trail_name:
            return "ALERT_ONLY", "trail name unavailable"
        status = cloudtrail.get_trail_status(Name=trail_name)
        if status.get("IsLogging"):
            return "SAFE", "trail is already logging"
        if _dry_run():
            return "DRY_RUN", "StartLogging would be called"
        cloudtrail.start_logging(Name=trail_name)
        return "REMEDIATED", "trail logging started"
    if event_name in ("DeleteTrail", "UpdateTrail", "PutEventSelectors"):
        return "ALERT_ONLY", "CloudTrail control-plane change requires operator review"
    return "UNSUPPORTED", "event is not handled"


def process_cloudtrail_event(event: dict[str, Any], context: Any | None = None) -> dict[str, Any]:
    detail = _detail(event)
    event_name = str(detail.get("eventName") or "")
    if event_name not in CLOUDTRAIL_EVENTS:
        return {"status": "IGNORED", "reason": "event not in response allowlist"}
    if _is_failed(detail):
        outcome = _base_outcome(detail, event_name, "FAILED_API_CALL")
        outcome["severity"] = "MEDIUM"
        outcome["actionTaken"] = "FAILED_API_CALL"
        outcome["reason"] = "CloudTrail records failed API call"
        _audit_outcome(detail, outcome)
        _publish_outcome(outcome)
        return outcome

    execution_role = os.environ.get("EXECUTION_ROLE_ARN")
    issuer = _session_issuer(detail)
    if execution_role and issuer == execution_role:
        outcome = _base_outcome(detail, event_name, "SKIPPED_SELF_TRIGGER")
        outcome["severity"] = "MEDIUM"
        outcome["actionTaken"] = "SKIPPED_SELF_TRIGGER"
        outcome["reason"] = "event actor matches Lambda execution role"
        _audit_outcome(detail, outcome)
        _publish_outcome(outcome)
        return outcome

    try:
        if event_name in (
            "PutBucketAcl",
            "PutBucketPolicy",
            "PutBucketPublicAccessBlock",
            "DeleteBucketPublicAccessBlock",
            "PutAccountPublicAccessBlock",
            "DeleteAccountPublicAccessBlock",
        ):
            action, reason = _handle_s3(detail, event_name)
        elif event_name in ("AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"):
            action, reason = _handle_security_group(detail, event_name)
        else:
            action, reason = _handle_cloudtrail(detail, event_name)
    except (BotoCoreError, ClientError, ValueError) as exc:
        outcome = _base_outcome(detail, event_name, "ERROR")
        outcome["severity"] = "HIGH"
        outcome["actionTaken"] = "ERROR"
        outcome["reason"] = str(exc)
        _audit_outcome(detail, outcome)
        _publish_outcome(outcome)
        return outcome

    outcome = _base_outcome(detail, event_name, action)
    outcome["actionTaken"] = action
    outcome["reason"] = reason
    if action == "REMEDIATED":
        outcome["severity"] = "CRITICAL"
    elif action in ("DRY_RUN", "ALERT_ONLY"):
        outcome["severity"] = "HIGH"
    else:
        outcome["severity"] = "MEDIUM"
    _audit_outcome(detail, outcome)
    _publish_outcome(outcome)
    return outcome


def publish_scan_report(report: dict[str, Any]) -> dict[str, str]:
    bucket = os.environ["REPORT_BUCKET"]
    prefix = os.environ.get("REPORT_KEY_PREFIX", "aegisforge").strip("/")
    account_id = report["scan"]["account_id"]
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    body = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")

    latest_key = f"{prefix}/latest.json"
    dated_key = f"{prefix}/history/{account_id}/{timestamp}.json"
    s3 = boto3.client("s3")
    for key in (dated_key, latest_key):
        s3.put_object(
            Bucket=bucket,
            Key=key,
            Body=body,
            ContentType="application/json",
            ServerSideEncryption="AES256",
        )
    return {"latest_key": latest_key, "dated_key": dated_key}


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    if _is_cloudtrail_event(event):
        outcome = process_cloudtrail_event(event, context)
        return {
            "statusCode": 200 if outcome.get("actionTaken") != "ERROR" else 500,
            "body": json.dumps(outcome, sort_keys=True),
        }

    report = scan_account(region=os.environ.get("AWS_REGION", APPROVED_REGION))
    keys = publish_scan_report(report)
    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "account_id": report["scan"]["account_id"],
                "findings": len(report["findings"]),
                "risk_score": report["risk"]["score"],
                **keys,
            },
            sort_keys=True,
        ),
    }
