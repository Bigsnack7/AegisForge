from sentinelforge.models import Finding


def _public_ranges(permission: dict) -> list[str]:
    ranges = [
        item["CidrIp"]
        for item in permission.get("IpRanges", [])
        if item.get("CidrIp") == "0.0.0.0/0"
    ]
    ranges.extend(
        item["CidrIpv6"]
        for item in permission.get("Ipv6Ranges", [])
        if item.get("CidrIpv6") == "::/0"
    )
    return ranges


def scan_ec2(client, region: str = "us-east-1") -> list[Finding]:
    findings: list[Finding] = []
    group_pages = client.get_paginator("describe_security_groups").paginate()
    for page in group_pages:
        for group in page.get("SecurityGroups", []):
            group_id = group["GroupId"]
            for permission in group.get("IpPermissions", []):
                public_ranges = _public_ranges(permission)
                if not public_ranges:
                    continue
                protocol = permission.get("IpProtocol", "unknown")
                from_port = permission.get("FromPort")
                to_port = permission.get("ToPort")
                findings.append(
                    Finding(
                        check_id="ec2-public-ingress",
                        service="ec2",
                        resource_id=group_id,
                        severity="HIGH",
                        title="Security group permits ingress from the entire internet",
                        description=(
                            "A security-group ingress rule includes 0.0.0.0/0 or ::/0. "
                            "Intentionally exposed honeypot listeners are still reported."
                        ),
                        remediation=(
                            "Restrict the ingress CIDR to approved sources or document and "
                            "accept the intended honeypot exposure."
                        ),
                        evidence={
                            "protocol": protocol,
                            "from_port": from_port,
                            "to_port": to_port,
                            "public_ranges": public_ranges,
                            "group_name": group.get("GroupName"),
                            "group_id": group_id,
                        },
                        business_impact=(
                            "An internet-reachable service may be exploited to gain access, "
                            "disrupt workloads, or pivot into the VPC."
                        ),
                    )
                )

    instance_pages = client.get_paginator("describe_instances").paginate()
    for page in instance_pages:
        for reservation in page.get("Reservations", []):
            for instance in reservation.get("Instances", []):
                public_ip = instance.get("PublicIpAddress")
                if not public_ip or instance.get("State", {}).get("Name") != "running":
                    continue
                findings.append(
                    Finding(
                        check_id="ec2-public-instance",
                        service="ec2",
                        resource_id=instance["InstanceId"],
                        severity="MEDIUM",
                        title="Running EC2 instance has a public IPv4 address",
                        description=(
                            "The instance is running and AWS reports an associated public IPv4 "
                            "address. Actual reachability also depends on routing and security "
                            "group rules."
                        ),
                        remediation=(
                            "Remove public addressing unless required; use private subnets and "
                            "approved managed access paths where possible."
                        ),
                        evidence={
                            "public_ip_address": public_ip,
                            "subnet_id": instance.get("SubnetId"),
                            "vpc_id": instance.get("VpcId"),
                            "security_group_ids": [
                                group.get("GroupId")
                                for group in instance.get("SecurityGroups", [])
                            ],
                            "state": instance.get("State", {}).get("Name"),
                        },
                        business_impact=(
                            "A public address increases the attack surface and can expose a "
                            "workload if network controls permit inbound traffic."
                        ),
                    )
                )

    volume_pages = client.get_paginator("describe_volumes").paginate()
    for page in volume_pages:
        for volume in page.get("Volumes", []):
            if volume.get("Encrypted", False):
                continue
            findings.append(
                Finding(
                    check_id="ec2-unencrypted-ebs-volume",
                    service="ec2",
                    resource_id=volume["VolumeId"],
                    severity="HIGH",
                    title="EBS volume is not encrypted",
                    description="The EBS volume is reported as unencrypted.",
                    remediation=(
                        "Plan an encrypted replacement volume and data migration; "
                        "enabling account encryption defaults does not encrypt this volume."
                    ),
                    evidence={
                        "encrypted": volume.get("Encrypted"),
                        "state": volume.get("State"),
                        "availability_zone": volume.get("AvailabilityZone"),
                        "attached_instance_ids": [
                            attachment.get("InstanceId")
                            for attachment in volume.get("Attachments", [])
                        ],
                    },
                    business_impact=(
                        "A copied or accessed volume snapshot can expose data at rest, including "
                        "credentials, personal information, or business records."
                    ),
                )
            )

    snapshot_pages = client.get_paginator("describe_snapshots").paginate(OwnerIds=["self"])
    for page in snapshot_pages:
        for snapshot in page.get("Snapshots", []):
            snapshot_id = snapshot["SnapshotId"]
            permissions = client.describe_snapshot_attribute(
                SnapshotId=snapshot_id,
                Attribute="createVolumePermission",
            ).get("CreateVolumePermissions", [])
            public = any(permission.get("Group") == "all" for permission in permissions)
            if not public:
                continue
            findings.append(
                Finding(
                    check_id="ebs-snapshot-public",
                    service="ebs",
                    resource_id=snapshot_id,
                    severity="HIGH",
                    title="EBS snapshot is shared publicly",
                    description=(
                        "The snapshot's create-volume permissions include the public group "
                        "'all'."
                    ),
                    remediation=(
                        "Remove the public create-volume permission and verify whether the "
                        "snapshot was copied or used by an external account."
                    ),
                    evidence={
                        "snapshot_id": snapshot_id,
                        "volume_id": snapshot.get("VolumeId"),
                        "encrypted": snapshot.get("Encrypted"),
                        "state": snapshot.get("State"),
                        "public_permission": True,
                    },
                    business_impact=(
                        "Anyone with AWS access may be able to create a volume from the snapshot "
                        "and access sensitive data stored in it."
                    ),
                )
            )

    try:
        ebs_default = client.get_ebs_encryption_by_default()
    except AttributeError as error:
        raise RuntimeError("EC2 client does not support EBS encryption posture checks.") from error
    if not ebs_default.get("EbsEncryptionByDefault", False):
        findings.append(
            Finding(
                check_id="ec2-ebs-default-encryption-disabled",
                service="ec2",
                resource_id=region,
                severity="HIGH",
                title="EBS default encryption is disabled",
                description="New EBS volumes are not automatically encrypted by default.",
                remediation="Enable account-wide EBS encryption by default in us-east-1.",
                evidence={
                    "region": region,
                    "ebs_encryption_by_default": ebs_default.get(
                        "EbsEncryptionByDefault"
                    ),
                },
                business_impact=(
                    "Newly created EBS volumes may be stored without encryption at rest, "
                    "increasing the impact of unauthorized storage access."
                ),
            )
        )
    return findings
