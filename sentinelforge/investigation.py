import hashlib
import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from sentinelforge.aws_readonly import ReadOnlyAWSClient
from sentinelforge.scanner import APPROVED_REGION

MAX_EVENT_HISTORY_DAYS = 90
MAX_LOOKUP_PAGE_SIZE = 50
DEFAULT_MAX_EVENTS = 5000
MAX_EVENT_LIMIT = 50000
DEFAULT_MAX_WEB_LOG_EVENTS = 5000
MAX_WEB_LOG_EVENT_LIMIT = 50000
MAX_FILTER_LOG_EVENTS_PAGE_SIZE = 10000
WEB_ACCESS_LOG_GROUP_PATTERN = re.compile(r"^/honeypot/[a-z0-9-]{1,16}/web/access$")

_IAM_POLICY_EVENTS = {
    "AddUserToGroup",
    "AttachGroupPolicy",
    "AttachRolePolicy",
    "AttachUserPolicy",
    "CreatePolicy",
    "CreatePolicyVersion",
    "CreateRole",
    "DeleteGroupPolicy",
    "DeletePolicy",
    "DeletePolicyVersion",
    "DeleteRole",
    "DeleteRolePermissionsBoundary",
    "DeleteUserPolicy",
    "DetachGroupPolicy",
    "DetachRolePolicy",
    "DetachUserPolicy",
    "PutGroupPolicy",
    "PutRolePolicy",
    "PutUserPolicy",
    "RemoveUserFromGroup",
    "SetDefaultPolicyVersion",
    "UpdateAssumeRolePolicy",
    "UpdateRole",
    "UpdateRoleDescription",
    "UpdateRolePermissionsBoundary",
}
_SECURITY_GROUP_EVENTS = {
    "AuthorizeSecurityGroupEgress",
    "AuthorizeSecurityGroupIngress",
    "CreateSecurityGroup",
    "DeleteSecurityGroup",
    "ModifySecurityGroupRules",
    "RevokeSecurityGroupEgress",
    "RevokeSecurityGroupIngress",
    "UpdateSecurityGroupRuleDescriptionsEgress",
    "UpdateSecurityGroupRuleDescriptionsIngress",
}
_S3_POLICY_EVENTS = {"DeleteBucketPolicy", "PutBucketAcl", "PutBucketPolicy"}
_CLOUDTRAIL_CONFIG_EVENTS = {
    "CreateTrail",
    "DeleteTrail",
    "PutEventSelectors",
    "StartLogging",
    "StopLogging",
    "UpdateTrail",
}
_SENSITIVE_KEY_PARTS = ("secret", "password", "token", "authorization", "credential")
_PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}


def _utc_datetime(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        raise ValueError("CloudTrail event time must be a datetime or ISO-8601 string.")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("CloudTrail event time must include a timezone.")
    return parsed.astimezone(timezone.utc)


def _iso_datetime(value: Any) -> str:
    if isinstance(value, datetime):
        return _utc_datetime(value).isoformat()
    return _utc_datetime(value).isoformat()


def _sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        sanitized = {}
        for key, item in value.items():
            if any(part in str(key).casefold() for part in _SENSITIVE_KEY_PARTS):
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = _sanitize(item)
        return sanitized
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    return value


def _identity(event: dict[str, Any]) -> dict[str, str]:
    user = event.get("userIdentity")
    if not isinstance(user, dict):
        return {}
    identity = {}
    fields = {
        "type": "type",
        "arn": "arn",
        "principal_id": "principalId",
        "account_id": "accountId",
        "user_name": "userName",
    }
    for output_name, event_name in fields.items():
        value = user.get(event_name)
        if isinstance(value, str) and value:
            identity[output_name] = value
    context = user.get("sessionContext")
    issuer = context.get("sessionIssuer") if isinstance(context, dict) else None
    issuer_arn = issuer.get("arn") if isinstance(issuer, dict) else None
    if isinstance(issuer_arn, str) and issuer_arn:
        identity["session_issuer_arn"] = issuer_arn
    return identity


def _resource_ids(event: dict[str, Any]) -> list[str]:
    values = set()
    resources = event.get("resources")
    if not isinstance(resources, list):
        return []
    for resource in resources:
        if not isinstance(resource, dict):
            continue
        for field in ("ARN", "arn", "ResourceName", "resourceName", "resourceId"):
            value = resource.get(field)
            if isinstance(value, str) and value:
                values.add(value)
    return sorted(values)


def _event_timestamp(event: dict[str, Any]) -> datetime:
    value = event.get("eventTime")
    return _utc_datetime(value)


def _parse_lookup_event(record: dict[str, Any]) -> dict[str, Any]:
    encoded_event = record.get("CloudTrailEvent")
    if not isinstance(encoded_event, str):
        raise ValueError("LookupEvents record has no CloudTrailEvent JSON string.")
    event = json.loads(encoded_event)
    if not isinstance(event, dict):
        raise ValueError("CloudTrailEvent must decode to a JSON object.")

    lookup_fields = {
        "eventID": "EventId",
        "eventName": "EventName",
        "eventSource": "EventSource",
        "eventTime": "EventTime",
    }
    for event_field, lookup_field in lookup_fields.items():
        if event_field not in event and record.get(lookup_field) is not None:
            value = record[lookup_field]
            event[event_field] = _iso_datetime(value) if event_field == "eventTime" else value
    event_resources = event.get("resources")
    if not isinstance(event_resources, list):
        event_resources = []
    lookup_resources = record.get("Resources")
    if isinstance(lookup_resources, list):
        event["resources"] = [*event_resources, *lookup_resources]
    else:
        event["resources"] = event_resources
    if not event.get("eventName") or not event.get("eventSource"):
        raise ValueError("CloudTrail event is missing its name or source.")
    timestamp = _event_timestamp(event)
    event["eventTime"] = timestamp.isoformat()
    if not event.get("eventID"):
        canonical = json.dumps(event, sort_keys=True, default=str, separators=(",", ":"))
        event["eventID"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return event


def _validate_web_log_group(log_group: str) -> None:
    if not WEB_ACCESS_LOG_GROUP_PATTERN.fullmatch(log_group):
        raise ValueError(
            "The web access log group must match /honeypot/<environment>/web/access."
        )


def _filter_web_log_events(
    client: Any,
    log_group: str,
    start_time: datetime,
    end_time: datetime,
    max_events: int,
) -> tuple[list[dict[str, Any]], bool]:
    events: list[dict[str, Any]] = []
    next_token = None
    seen_tokens = set()
    truncated = False

    while True:
        remaining = max_events - len(events)
        request = {
            "logGroupName": log_group,
            "startTime": int(start_time.timestamp() * 1000),
            "endTime": int(end_time.timestamp() * 1000),
            "limit": min(MAX_FILTER_LOG_EVENTS_PAGE_SIZE, remaining),
            "startFromHead": True,
        }
        if next_token is not None:
            request["nextToken"] = next_token
        response = client.filter_log_events(**request)
        page_events = response.get("events", [])
        if not isinstance(page_events, list):
            raise ValueError("FilterLogEvents response 'events' must be a list.")
        if any(not isinstance(item, dict) for item in page_events):
            raise ValueError("FilterLogEvents returned a non-object event.")
        events.extend(page_events)
        token = response.get("nextToken")
        if len(events) >= max_events:
            truncated = bool(token)
            break
        if not token:
            break
        if token in seen_tokens:
            raise RuntimeError("FilterLogEvents returned a repeated pagination token.")
        seen_tokens.add(token)
        next_token = token

    return events, truncated


def _parse_web_log_event(
    record: dict[str, Any],
    log_group: str,
    region: str,
) -> dict[str, Any]:
    message = record.get("message")
    if not isinstance(message, str):
        raise ValueError("CloudWatch log event is missing its message.")
    try:
        payload = json.loads(message)
    except json.JSONDecodeError as error:
        raise ValueError("Web access log message is not valid JSON.") from error
    if not isinstance(payload, dict):
        raise ValueError("Web access log message must decode to a JSON object.")

    timestamp = record.get("timestamp")
    if not isinstance(timestamp, int) or isinstance(timestamp, bool) or timestamp < 0:
        raise ValueError("CloudWatch log event timestamp must be a non-negative integer.")
    log_stream = record.get("logStreamName")
    if not isinstance(log_stream, str) or not log_stream:
        raise ValueError("CloudWatch log event is missing its log stream name.")
    event_time = datetime.fromtimestamp(timestamp / 1000, timezone.utc).isoformat()

    cloudwatch_event_id = record.get("eventId")
    if not isinstance(cloudwatch_event_id, str) or not cloudwatch_event_id:
        identity = json.dumps(
            {
                "group": log_group,
                "stream": log_stream,
                "timestamp": timestamp,
                "message": message,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        cloudwatch_event_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()

    method = payload.get("method")
    path = payload.get("path")
    event_name = (
        f"{method} {path}"
        if isinstance(method, str) and isinstance(path, str)
        else "Web access log event"
    )
    source_ip = payload.get("src_ip")
    if not isinstance(source_ip, str) or not source_ip:
        source_ip = None
    else:
        try:
            ipaddress.ip_address(source_ip)
        except ValueError:
            source_ip = None

    sanitized_message = _sanitize(payload)
    api_evidence = {
        "event_id": cloudwatch_event_id,
        "timestamp": timestamp,
        "ingestion_time": record.get("ingestionTime"),
        "log_group": log_group,
        "log_stream": log_stream,
        "message": sanitized_message,
    }
    return {
        "eventID": f"cloudwatch:{cloudwatch_event_id}",
        "eventName": event_name,
        "eventSource": "honeypot.web",
        "eventTime": event_time,
        "awsRegion": region,
        "sourceIPAddress": source_ip,
        "resources": [
            {"resourceId": f"log-group:{log_group}"},
            {"resourceId": f"log-stream:{log_stream}"},
        ],
        "_honeypot_web": {
            "honeytoken": payload.get("honeytoken"),
            "credential_submission": payload.get("credential_submission") is True,
            "evidence": api_evidence,
        },
    }


def _has_public_ingress(event: dict[str, Any]) -> bool:
    request = event.get("requestParameters")
    if not isinstance(request, dict):
        return False
    pending = [request]
    while pending:
        current = pending.pop()
        for key, value in current.items():
            normalized_key = re.sub(r"[^a-z]", "", str(key).casefold())
            if "cidr" in normalized_key and isinstance(value, str):
                if value.strip() in _PUBLIC_CIDRS:
                    return True
            if isinstance(value, dict):
                pending.append(value)
            elif isinstance(value, list):
                pending.extend(item for item in value if isinstance(item, dict))
    return False


def _is_denied(event: dict[str, Any]) -> bool:
    error_code = event.get("errorCode")
    if not isinstance(error_code, str):
        return False
    normalized = re.sub(r"[^a-z]", "", error_code.casefold())
    return normalized.endswith(
        (
            "accessdenied",
            "accessdeniedexception",
            "unauthorizedoperation",
            "unauthorizedexception",
            "unauthorized",
            "notauthorized",
            "forbidden",
            "forbiddenexception",
        )
    )


def _is_authentication_failure(event: dict[str, Any]) -> bool:
    error_code = event.get("errorCode")
    if not isinstance(error_code, str):
        return False
    normalized = re.sub(r"[^a-z]", "", error_code.casefold())
    return normalized.endswith(
        (
            "expiredtoken",
            "invalidclienttokenid",
            "invalididentitytoken",
            "invalidsignatureexception",
            "signaturedoesnotmatch",
            "tokenrefreshrequired",
            "unrecognizedclientexception",
        )
    )


def _cross_account_assumption(event: dict[str, Any]) -> bool:
    request = event.get("requestParameters")
    role_arn = request.get("roleArn") if isinstance(request, dict) else None
    if not isinstance(role_arn, str):
        return False
    arn_parts = role_arn.split(":", 5)
    target_account = arn_parts[4] if len(arn_parts) == 6 else None
    identity = _identity(event)
    actor_account = identity.get("account_id")
    return bool(target_account and actor_account and target_account != actor_account)


def _detection(
    *,
    rule_id: str,
    severity: str,
    category: str,
    risk_score: int,
    recommendation: str,
    event: dict[str, Any],
    account_id: str,
    region: str,
    evidence_source: str = "cloudtrail_event",
    evidence_payload: Any | None = None,
) -> dict[str, Any]:
    event_id = str(event["eventID"])
    detection_identity = f"{account_id}:{region}:{rule_id}:{event_id}"
    detection_id = hashlib.sha256(detection_identity.encode("utf-8")).hexdigest()
    identity = _identity(event)
    return {
        "detection_id": detection_id,
        "rule_id": rule_id,
        "event_id": event_id,
        "event_time": event["eventTime"],
        "event_name": event["eventName"],
        "severity": severity,
        "category": category,
        "risk_score": risk_score,
        "identity": identity,
        "source_ip": event.get("sourceIPAddress"),
        "resource_ids": _resource_ids(event),
        "evidence": {
            evidence_source: _sanitize(event if evidence_payload is None else evidence_payload)
        },
        "recommended_action": recommendation,
    }


def _detect_honeypot_web_events(
    events: list[dict[str, Any]],
    account_id: str,
    region: str,
) -> list[dict[str, Any]]:
    detections = []
    probes_by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for event in events:
        details = event["_honeypot_web"]
        evidence = details["evidence"]
        source_ip = event.get("sourceIPAddress")
        if details.get("honeytoken"):
            detections.append(
                _detection(
                    rule_id="AF-WEB-001",
                    severity="MEDIUM",
                    category="Web Honeypot Reconnaissance",
                    risk_score=65,
                    recommendation=(
                        "Review the requested path and source IP; correlate this probe with "
                        "other requests and AWS activity from the same source."
                    ),
                    event=event,
                    account_id=account_id,
                    region=region,
                    evidence_source="cloudwatch_log_event",
                    evidence_payload=evidence,
                )
            )
            if isinstance(source_ip, str):
                probes_by_ip[source_ip].append(event)

        if details.get("credential_submission"):
            detections.append(
                _detection(
                    rule_id="AF-WEB-002",
                    severity="HIGH",
                    category="Credential Threat",
                    risk_score=85,
                    recommendation=(
                        "Investigate the source and submitted field names. The honeypot records "
                        "field names and a submission flag, not submitted credential values."
                    ),
                    event=event,
                    account_id=account_id,
                    region=region,
                    evidence_source="cloudwatch_log_event",
                    evidence_payload=evidence,
                )
            )

    window = timedelta(minutes=10)
    for source_ip, probes in probes_by_ip.items():
        probes.sort(key=_event_timestamp)
        start = 0
        last_alert: datetime | None = None
        for end, event in enumerate(probes):
            event_time = _event_timestamp(event)
            while event_time - _event_timestamp(probes[start]) > window:
                start += 1
            active_probes = probes[start : end + 1]
            if len(active_probes) < 3 or (
                last_alert is not None and event_time - last_alert < window
            ):
                continue
            evidence = {
                "source_ip": source_ip,
                "window_start": active_probes[0]["eventTime"],
                "window_end": event["eventTime"],
                "probe_count": len(active_probes),
                "events": [
                    probe["_honeypot_web"]["evidence"] for probe in active_probes[-10:]
                ],
            }
            detections.append(
                _detection(
                    rule_id="AF-WEB-003",
                    severity="HIGH",
                    category="Web Honeypot Reconnaissance",
                    risk_score=80,
                    recommendation=(
                        "Investigate the repeated honeytoken probes from this source, review "
                        "the requested paths, and correlate the source IP with AWS events."
                    ),
                    event=event,
                    account_id=account_id,
                    region=region,
                    evidence_source="cloudwatch_probe_window",
                    evidence_payload=evidence,
                )
            )
            last_alert = event_time

    return detections


def detect_event(event: dict[str, Any], account_id: str, region: str) -> list[dict[str, Any]]:
    event_name = event["eventName"]
    event_source = event["eventSource"]
    event_source = event_source.casefold() if isinstance(event_source, str) else ""
    identity = _identity(event)
    user_type = identity.get("type", "").casefold()
    detections = []

    def add(
        rule_id: str,
        severity: str,
        category: str,
        score: int,
        recommendation: str,
    ) -> None:
        detections.append(
            _detection(
                rule_id=rule_id,
                severity=severity,
                category=category,
                risk_score=score,
                recommendation=recommendation,
                event=event,
                account_id=account_id,
                region=region,
            )
        )

    if user_type == "root":
        add(
            "AF-ROOT-001",
            "CRITICAL",
            "Identity Threat",
            100,
            (
                "Investigate the root activity, validate the operator and source, and use an IAM "
                "principal for routine administration."
            ),
        )

    if _is_denied(event):
        add(
            "AF-AUTH-001",
            "HIGH",
            "Authentication & Authorization",
            85,
            (
                "Review the denied API, principal, source IP, and surrounding events for probing "
                "or unauthorized access."
            ),
        )

    if _is_authentication_failure(event):
        add(
            "AF-AUTH-003",
            "MEDIUM",
            "Authentication & Authorization",
            70,
            (
                "Review the failed API authentication, credential provider, source IP, and nearby "
                "successful requests."
            ),
        )

    if event_source == "iam.amazonaws.com" and event_name in _IAM_POLICY_EVENTS:
        add(
            "AF-IAM-001",
            "HIGH",
            "Identity Threat",
            85,
            (
                "Review the IAM change, compare the resulting permissions with approved policy, "
                "and validate the actor."
            ),
        )

    if event_source == "iam.amazonaws.com" and event_name == "CreateAccessKey":
        add(
            "AF-IAM-002",
            "HIGH",
            "Credential Threat",
            90,
            (
                "Validate the key owner and business need; rotate or deactivate the key if "
                "creation was not approved."
            ),
        )

    if event_source == "ec2.amazonaws.com" and event_name in _SECURITY_GROUP_EVENTS:
        public_ingress = event_name == "AuthorizeSecurityGroupIngress" and _has_public_ingress(
            event
        )
        add(
            "AF-NET-001",
            "HIGH" if public_ingress else "MEDIUM",
            "Network Threat",
            90 if public_ingress else 65,
            (
                "Inspect the new internet-wide ingress rule and remove it unless it is explicitly "
                "required and approved."
                if public_ingress
                else "Review the security-group change against the approved network baseline and "
                "confirm its intended effect."
            ),
        )

    if event_source == "s3.amazonaws.com" and event_name in _S3_POLICY_EVENTS:
        add(
            "AF-S3-001",
            "HIGH",
            "Storage Access Change",
            80,
            (
                "Review the bucket policy or ACL diff and verify that public and cross-account "
                "access remains intentional."
            ),
        )

    if (
        event_name
        in {
            "AssumeRole",
            "AssumeRoleWithSAML",
            "AssumeRoleWithWebIdentity",
        }
        and event_source == "sts.amazonaws.com"
    ):
        federated_assumption = event_name != "AssumeRole"
        if federated_assumption or _cross_account_assumption(event):
            add(
                "AF-IAM-003",
                "HIGH" if _cross_account_assumption(event) else "MEDIUM",
                "Identity Threat",
                85 if _cross_account_assumption(event) else 65,
                (
                    "Validate the source principal, target role trust policy, session context, "
                    "and business purpose."
                ),
            )

    if event_source == "cloudtrail.amazonaws.com" and event_name in _CLOUDTRAIL_CONFIG_EVENTS:
        critical_change = event_name in {"DeleteTrail", "StopLogging"}
        high_impact_change = event_name in {"PutEventSelectors", "UpdateTrail"}
        add(
            "AF-CT-001",
            ("CRITICAL" if critical_change else "HIGH" if high_impact_change else "MEDIUM"),
            "Defense Evasion",
            100 if critical_change else 85 if high_impact_change else 60,
            (
                "Immediately verify that audit logging is still active and investigate the actor; "
                "restore logging if this was unauthorized."
                if critical_change
                else "Review the trail configuration diff and confirm management-event coverage, "
                "integrity validation, and encryption."
            ),
        )

    response = event.get("responseElements")
    console_result = response.get("ConsoleLogin") if isinstance(response, dict) else None
    if (
        event_name == "ConsoleLogin"
        and event_source == "signin.amazonaws.com"
        and (
            console_result == "Failure"
            or re.sub(r"[^a-z]", "", str(event.get("errorCode", "")).casefold()) == "signinfailure"
        )
    ):
        add(
            "AF-AUTH-002",
            "MEDIUM",
            "Authentication & Authorization",
            70,
            (
                "Correlate the failed sign-in with nearby attempts, source IP, identity, and "
                "successful logins."
            ),
        )

    return detections


def _correlation_keys(event: dict[str, Any]) -> list[tuple[str, str]]:
    keys = set()
    identity = _identity(event)
    for identity_field in ("arn", "principal_id", "session_issuer_arn", "user_name"):
        value = identity.get(identity_field)
        if value:
            keys.add((f"identity:{identity_field}", value))
    source_ip = event.get("sourceIPAddress")
    if isinstance(source_ip, str) and source_ip.strip() and source_ip != "-":
        try:
            ipaddress.ip_address(source_ip)
        except ValueError:
            pass
        else:
            keys.add(("source_ip", source_ip))
    for resource in _resource_ids(event):
        keys.add(("resource", resource))
    return sorted(keys)


def build_timeline(
    event_records: list[dict[str, Any]],
    detections: list[dict[str, Any]],
    correlation_window: timedelta,
) -> list[dict[str, Any]]:
    by_event_id: dict[str, dict[str, Any]] = {}
    for event in event_records:
        by_event_id[str(event["eventID"])] = event
    ordered = sorted(
        by_event_id.values(),
        key=lambda item: (_event_timestamp(item), str(item["eventID"])),
    )
    indices_by_key: dict[tuple[str, str], list[int]] = defaultdict(list)
    for index, event in enumerate(ordered):
        for key in _correlation_keys(event):
            indices_by_key[key].append(index)

    related: dict[int, dict[int, set[str]]] = defaultdict(lambda: defaultdict(set))
    for key, indices in indices_by_key.items():
        for left, right in zip(indices, indices[1:]):
            delta = _event_timestamp(ordered[right]) - _event_timestamp(ordered[left])
            if delta <= correlation_window:
                context_type = key[0].split(":", maxsplit=1)[0]
                related[left][right].add(context_type)
                related[right][left].add(context_type)

    detections_by_event: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for detection in detections:
        detections_by_event[detection["event_id"]].append(detection)

    timeline = []
    for index, event in enumerate(ordered):
        event_id = str(event["eventID"])
        correlations = []
        for related_index, shared_context in related[index].items():
            related_event = ordered[related_index]
            delta_seconds = abs(
                (_event_timestamp(related_event) - _event_timestamp(event)).total_seconds()
            )
            correlations.append(
                {
                    "event_id": str(related_event["eventID"]),
                    "time_delta_seconds": int(delta_seconds),
                    "shared_context": sorted(shared_context),
                }
            )
        correlations.sort(key=lambda item: (item["time_delta_seconds"], item["event_id"]))
        identity = _identity(event)
        timeline.append(
            {
                "event_id": event_id,
                "event_time": event["eventTime"],
                "event_name": event["eventName"],
                "event_source": event["eventSource"],
                "region": event.get("awsRegion"),
                "identity": identity,
                "source_ip": event.get("sourceIPAddress"),
                "resource_ids": _resource_ids(event),
                "detection_ids": [
                    item["detection_id"] for item in detections_by_event.get(event_id, [])
                ],
                "rule_ids": [item["rule_id"] for item in detections_by_event.get(event_id, [])],
                "correlations": correlations,
            }
        )
    return timeline


def _validate_time_range(start_time: datetime, end_time: datetime) -> tuple[datetime, datetime]:
    start = _utc_datetime(start_time)
    end = _utc_datetime(end_time)
    now = datetime.now(timezone.utc)
    if start >= end:
        raise ValueError("Investigation start time must be earlier than end time.")
    if end > now:
        raise ValueError("Investigation end time cannot be in the future.")
    if end - start > timedelta(days=MAX_EVENT_HISTORY_DAYS):
        raise ValueError("CloudTrail Event History supports at most a 90-day query window.")
    if start < now - timedelta(days=MAX_EVENT_HISTORY_DAYS):
        raise ValueError("Investigation start time is outside CloudTrail's 90-day Event History.")
    return start, end


def investigate_cloudtrail(
    *,
    start_time: datetime,
    end_time: datetime,
    region: str = APPROVED_REGION,
    max_events: int = DEFAULT_MAX_EVENTS,
    correlation_window: timedelta = timedelta(minutes=15),
    honeypot_web_log_group: str | None = None,
    max_web_log_events: int = DEFAULT_MAX_WEB_LOG_EVENTS,
    session: Any | None = None,
) -> dict[str, Any]:
    if region != APPROVED_REGION:
        raise ValueError(f"Investigation is locked to {APPROVED_REGION}; got {region}.")
    start, end = _validate_time_range(start_time, end_time)
    if max_events < 1:
        raise ValueError("max_events must be a positive integer.")
    if max_events > MAX_EVENT_LIMIT:
        raise ValueError(f"max_events cannot exceed {MAX_EVENT_LIMIT}.")
    if max_web_log_events < 1:
        raise ValueError("max_web_log_events must be a positive integer.")
    if max_web_log_events > MAX_WEB_LOG_EVENT_LIMIT:
        raise ValueError(f"max_web_log_events cannot exceed {MAX_WEB_LOG_EVENT_LIMIT}.")
    if honeypot_web_log_group is not None:
        _validate_web_log_group(honeypot_web_log_group)
    if correlation_window <= timedelta(0):
        raise ValueError("correlation_window must be positive.")
    if correlation_window > timedelta(days=1):
        raise ValueError("correlation_window cannot exceed 24 hours.")

    started_at = datetime.now(timezone.utc)
    aws_session = session or boto3.Session(region_name=region)
    caller = ReadOnlyAWSClient(
        aws_session.client("sts", region_name=region), "sts"
    ).get_caller_identity()
    cloudtrail = ReadOnlyAWSClient(
        aws_session.client(
            "cloudtrail",
            region_name=region,
            config=Config(retries={"mode": "adaptive", "max_attempts": 10}),
        ),
        "cloudtrail",
    )
    paginator = cloudtrail.get_paginator("lookup_events")
    records = []
    truncated = False
    for page in paginator.paginate(
        StartTime=start,
        EndTime=end,
        PaginationConfig={"PageSize": MAX_LOOKUP_PAGE_SIZE},
    ):
        for record in page.get("Events", []):
            if len(records) >= max_events:
                truncated = True
                break
            records.append(record)
        if truncated:
            break

    events = []
    processing_errors = []
    for record in records:
        event_id = record.get("EventId")
        try:
            events.append(_parse_lookup_event(record))
        except (TypeError, ValueError) as error:
            processing_errors.append(
                {
                    "event_id": event_id,
                    "error_type": type(error).__name__,
                    "error": str(error),
                }
            )

    cloudtrail_event_count = len(events)
    cloudtrail_truncated = truncated
    detections = [
        detection
        for event in events
        for detection in detect_event(event, caller["Account"], region)
    ]
    web_coverage: dict[str, Any] = {
        "status": "NOT_REQUESTED",
        "log_group": None,
        "records_received": 0,
        "events_processed": 0,
        "truncated": False,
        "processing_errors": [],
        "error": None,
    }
    web_events: list[dict[str, Any]] = []
    if honeypot_web_log_group is not None:
        web_coverage["log_group"] = honeypot_web_log_group
        try:
            logs = ReadOnlyAWSClient(
                aws_session.client(
                    "logs",
                    region_name=region,
                    config=Config(retries={"mode": "adaptive", "max_attempts": 10}),
                ),
                "logs",
            )
            web_records, web_truncated = _filter_web_log_events(
                logs,
                honeypot_web_log_group,
                start,
                end,
                max_web_log_events,
            )
            web_coverage["records_received"] = len(web_records)
            web_coverage["truncated"] = web_truncated
            for record in web_records:
                try:
                    web_events.append(
                        _parse_web_log_event(record, honeypot_web_log_group, region)
                    )
                except (TypeError, ValueError) as error:
                    web_coverage["processing_errors"].append(
                        {
                            "event_id": record.get("eventId"),
                            "error_type": type(error).__name__,
                            "error": str(error),
                        }
                    )
            web_coverage["events_processed"] = len(web_events)
            detections.extend(
                _detect_honeypot_web_events(web_events, caller["Account"], region)
            )
            web_coverage["status"] = (
                "INCOMPLETE"
                if web_truncated or web_coverage["processing_errors"]
                else "COMPLETE"
            )
        except (BotoCoreError, ClientError, RuntimeError, ValueError) as error:
            if isinstance(error, ClientError):
                error_details = error.response.get("Error", {})
                error_code = error_details.get("Code", "Unknown")
                error_message = error_details.get("Message", str(error))
            else:
                error_code = type(error).__name__
                error_message = str(error)
            web_coverage["status"] = "ERROR"
            web_coverage["error"] = {
                "error_code": error_code,
                "message": error_message,
            }

    events.extend(web_events)
    truncated = truncated or web_coverage["truncated"]
    started_text = started_at.isoformat()
    completed_text = datetime.now(timezone.utc).isoformat()
    sources = ["CloudTrail Event History management events"]
    if honeypot_web_log_group is not None:
        sources.append(f"CloudWatch Logs: {honeypot_web_log_group}")
    return {
        "schema_version": "1.0",
        "tool": "AegisForge AWS investigation",
        "scan": {
            "account_id": caller["Account"],
            "region": region,
            "source": "; ".join(sources),
            "sources": sources,
            "started_at": started_text,
            "completed_at": completed_text,
            "requested_start_time": start.isoformat(),
            "requested_end_time": end.isoformat(),
            "event_count": len(events),
            "event_count_by_source": {
                "cloudtrail": cloudtrail_event_count,
                "honeypot_web_access": len(web_events),
            },
            "detection_count": len(detections),
            "read_only": True,
        },
        "coverage": {
            "history_retention_days": MAX_EVENT_HISTORY_DAYS,
            "records_received": len(records),
            "max_events": max_events,
            "truncated": truncated,
            "truncation_by_source": {
                "cloudtrail": cloudtrail_truncated,
                "honeypot_web_access": web_coverage["truncated"],
            },
            "processing_errors": processing_errors,
            "honeypot_web_access": web_coverage,
            "limitations": [
                "CloudTrail Event History is regional and limited to the most recent 90 days.",
                (
                    "This investigation reads management events; it does not query CloudTrail "
                    "Lake or S3 data events."
                ),
                "Each AWS account and Region must be investigated separately.",
                (
                    "CloudWatch integration reads only the explicitly selected web access "
                    "log group; coverage depends on the CloudWatch agent delivering events."
                ),
            ],
        },
        "detections": detections,
        "timeline": build_timeline(events, detections, correlation_window),
        "correlation_window_seconds": int(correlation_window.total_seconds()),
    }
