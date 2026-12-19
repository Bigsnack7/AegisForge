from sentinelforge.models import Finding


def _management_event_coverage(
    event_selectors: list[dict],
    advanced_selectors: list[dict],
) -> tuple[bool, bool]:
    if not event_selectors and not advanced_selectors:
        return True, True

    read_events = False
    write_events = False
    if event_selectors:
        for selector in event_selectors:
            if not selector.get("IncludeManagementEvents", False):
                continue
            if selector.get("ExcludeManagementEventSources"):
                continue
            read_write_type = selector.get("ReadWriteType", "All")
            if read_write_type in ("All", "ReadOnly"):
                read_events = True
            if read_write_type in ("All", "WriteOnly"):
                write_events = True
        return read_events, write_events

    for selector in advanced_selectors:
        fields = selector.get("FieldSelectors", [])
        category_fields = [
            field for field in fields if field.get("Field") == "eventCategory"
        ]
        if len(category_fields) != 1:
            continue
        category_field = category_fields[0]
        if "Management" not in category_field.get("Equals", []):
            continue
        if any(
            key not in ("Field", "Equals") and values
            for key, values in category_field.items()
        ):
            continue

        other_fields = [field for field in fields if field is not category_field]
        if any(field.get("Field") != "readOnly" for field in other_fields):
            continue
        if len(other_fields) > 1:
            continue
        if not other_fields:
            read_events = True
            write_events = True
            continue

        read_only_field = other_fields[0]
        if any(
            key not in ("Field", "Equals") and values
            for key, values in read_only_field.items()
        ):
            continue
        values = {str(value).lower() for value in read_only_field.get("Equals", [])}
        if values == {"true", "false"}:
            read_events = True
            write_events = True
        elif values == {"true"}:
            read_events = True
        elif values == {"false"}:
            write_events = True

    return read_events, write_events


def scan_cloudtrail(client) -> list[Finding]:
    findings: list[Finding] = []
    trails = client.describe_trails(includeShadowTrails=False).get("trailList", [])
    if not trails:
        return [
            Finding(
                check_id="cloudtrail-no-trail",
                service="cloudtrail",
                resource_id="aws-account",
                severity="CRITICAL",
                title="No CloudTrail trail is configured in the approved region",
                description=(
                    "The scanner found no trail in us-east-1. Organization trails and "
                    "trails in other regions are outside this regional check."
                ),
                remediation="Configure and validate a CloudTrail trail for the account.",
                evidence={"region": "us-east-1", "trail_count": len(trails)},
                business_impact=(
                    "Without API audit records, incident responders may be unable to determine "
                    "who changed resources or accessed account services."
                ),
            )
        ]

    for trail in trails:
        trail_arn = trail.get("TrailARN", trail.get("Name", "unknown-trail"))
        status = client.get_trail_status(Name=trail_arn)
        if not status.get("IsLogging", False):
            findings.append(
                Finding(
                    check_id="cloudtrail-not-logging",
                    service="cloudtrail",
                    resource_id=trail_arn,
                    severity="CRITICAL",
                    title="CloudTrail trail is not actively logging",
                    description="The trail's current status reports IsLogging=false.",
                    remediation="Review the trail configuration and start logging.",
                    evidence={
                        "is_logging": status.get("IsLogging"),
                        "latest_delivery_error": status.get("LatestDeliveryError"),
                        "latest_digest_delivery_error": status.get("LatestDigestDeliveryError"),
                    },
                    business_impact=(
                        "Administrative activity may go unrecorded, delaying incident response "
                        "and weakening audit evidence."
                    ),
                )
            )
        if status.get("LatestDeliveryError") or status.get("LatestDigestDeliveryError"):
            findings.append(
                Finding(
                    check_id="cloudtrail-delivery-failing",
                    service="cloudtrail",
                    resource_id=trail_arn,
                    severity="HIGH",
                    title="CloudTrail reports log or digest delivery errors",
                    description=(
                        "The latest trail status contains a log-delivery or digest-delivery "
                        "error."
                    ),
                    remediation=(
                        "Resolve the reported destination, permissions, or KMS error and confirm "
                        "successful log and digest delivery."
                    ),
                    evidence={
                        "latest_delivery_error": status.get("LatestDeliveryError"),
                        "latest_digest_delivery_error": status.get("LatestDigestDeliveryError"),
                    },
                    business_impact=(
                        "Audit events may be missing from the protected destination, creating "
                        "blind spots during incident response."
                    ),
                )
            )
        if not trail.get("IsMultiRegionTrail", False):
            findings.append(
                Finding(
                    check_id="cloudtrail-single-region",
                    service="cloudtrail",
                    resource_id=trail_arn,
                    severity="HIGH",
                    title="CloudTrail trail does not cover multiple regions",
                    description="The configured trail is not marked as multi-region.",
                    remediation="Review whether a multi-region trail is required for this account.",
                    evidence={"is_multi_region_trail": False},
                    business_impact=(
                        "Activity in other AWS regions may not be captured, leaving gaps in "
                        "investigation and compliance evidence."
                    ),
                )
            )
        if not trail.get("LogFileValidationEnabled", False):
            findings.append(
                Finding(
                    check_id="cloudtrail-log-validation-disabled",
                    service="cloudtrail",
                    resource_id=trail_arn,
                    severity="MEDIUM",
                    title="CloudTrail log-file validation is disabled",
                    description="Digest-file validation is not enabled for this trail.",
                    remediation="Enable log-file validation after reviewing the trail.",
                    evidence={"log_file_validation_enabled": False},
                    business_impact=(
                        "Undetected modification or deletion of delivered log files can reduce "
                        "confidence in audit evidence."
                    ),
                )
            )
        detail = client.get_trail(Name=trail_arn)
        trail_detail = detail.get("Trail", trail)
        if not trail_detail.get("KmsKeyId"):
            findings.append(
                Finding(
                    check_id="cloudtrail-no-kms",
                    service="cloudtrail",
                    resource_id=trail_arn,
                    severity="MEDIUM",
                    title="CloudTrail trail is not configured with a KMS key",
                    description="The trail does not report customer-managed KMS encryption.",
                    remediation=(
                        "Review KMS requirements and cost before assigning a trail key."
                    ),
                    evidence={
                        "kms_key_id": trail_detail.get("KmsKeyId"),
                        "s3_bucket": trail_detail.get("S3BucketName"),
                    },
                    business_impact=(
                        "Trail files may not meet the organization's encryption and key-control "
                        "requirements."
                    ),
                )
            )
        selectors = client.get_event_selectors(TrailName=trail_arn)
        event_selectors = selectors.get("EventSelectors", [])
        advanced_selectors = selectors.get("AdvancedEventSelectors", [])
        read_events, write_events = _management_event_coverage(
            event_selectors,
            advanced_selectors,
        )
        management_events_enabled = read_events and write_events
        if not management_events_enabled:
            findings.append(
                Finding(
                    check_id="cloudtrail-management-events-disabled",
                    service="cloudtrail",
                    resource_id=trail_arn,
                    severity="HIGH",
                    title="CloudTrail is not recording all management events",
                    description=(
                        "The trail's event selectors do not include both read and write "
                        "management events."
                    ),
                    remediation=(
                        "Configure the trail to record all required management events, including "
                        "both read and write events."
                    ),
                    evidence={
                        "event_selectors": event_selectors,
                        "advanced_event_selectors": advanced_selectors,
                    },
                    business_impact=(
                        "Control-plane changes may go unaudited, undermining detection, "
                        "attribution, and incident investigation."
                    ),
                )
            )
    return findings
