from sentinelforge.checks.base import Check, CheckContext
from sentinelforge.checks.cloudtrail import scan_cloudtrail
from sentinelforge.checks.ec2 import scan_ec2
from sentinelforge.checks.iam import scan_iam
from sentinelforge.checks.kms import scan_kms
from sentinelforge.checks.s3 import scan_s3
from sentinelforge.checks.vpc import scan_vpc
from sentinelforge.models import Finding


class S3Check:
    check_id = "S3-POSTURE"
    service = "s3"
    required_permissions = (
        "s3:ListAllMyBuckets",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketLocation",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketAcl",
        "s3:GetBucketPolicy",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetBucketPolicyStatus",
    )

    def run(self, context: CheckContext) -> list[Finding]:
        return scan_s3(
            context.clients["s3"],
            context.clients["s3control"],
            context.account_id,
        )


class EC2Check:
    check_id = "EC2-EBS-POSTURE"
    service = "ec2"
    required_permissions = (
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVolumes",
        "ec2:DescribeInstances",
        "ec2:DescribeSnapshots",
        "ec2:DescribeSnapshotAttribute",
        "ec2:GetEbsEncryptionByDefault",
    )

    def run(self, context: CheckContext) -> list[Finding]:
        return scan_ec2(context.clients["ec2"], context.region)


class CloudTrailCheck:
    check_id = "CLOUDTRAIL-POSTURE"
    service = "cloudtrail"
    required_permissions = (
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetTrail",
        "cloudtrail:GetEventSelectors",
    )

    def run(self, context: CheckContext) -> list[Finding]:
        return scan_cloudtrail(context.clients["cloudtrail"])


class IAMCheck:
    check_id = "IAM-POSTURE"
    service = "iam"
    required_permissions = (
        "iam:GetAccountPasswordPolicy",
        "iam:ListUsers",
        "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:ListRoles",
        "iam:ListGroups",
        "iam:ListGroupsForUser",
        "iam:ListAttachedUserPolicies",
        "iam:ListAttachedGroupPolicies",
        "iam:ListAttachedRolePolicies",
        "iam:GetLoginProfile",
        "iam:ListUserPolicies",
        "iam:GetUserPolicy",
        "iam:ListGroupPolicies",
        "iam:GetGroupPolicy",
        "iam:ListRolePolicies",
        "iam:GetRolePolicy",
    )

    def run(self, context: CheckContext) -> list[Finding]:
        return scan_iam(context.clients["iam"], context.account_id)


class VPCCheck:
    check_id = "VPC-POSTURE"
    service = "ec2"
    required_permissions = (
        "ec2:DescribeVpcs",
        "ec2:DescribeFlowLogs",
        "ec2:DescribeSubnets",
        "ec2:DescribeRouteTables",
    )

    def run(self, context: CheckContext) -> list[Finding]:
        return scan_vpc(context.clients["ec2"], context.region)


class KMSCheck:
    check_id = "KMS-POSTURE"
    service = "kms"
    required_permissions = (
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
        "kms:GetKeyPolicy",
    )

    def run(self, context: CheckContext) -> list[Finding]:
        return scan_kms(context.clients["kms"])


def build_check_registry() -> dict[str, Check]:
    checks = (
        S3Check(),
        EC2Check(),
        CloudTrailCheck(),
        IAMCheck(),
        VPCCheck(),
        KMSCheck(),
    )
    return {check.check_id: check for check in checks}
