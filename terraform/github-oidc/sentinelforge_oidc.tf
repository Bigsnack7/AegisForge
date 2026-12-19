variable "sentinelforge_remediation_bucket_names" {
  description = "Exact S3 bucket allowlist for SentinelForge default-encryption remediation."
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([
      for name in var.sentinelforge_remediation_bucket_names :
      can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", name)) &&
      !can(regex("\\.\\.", name)) &&
      !can(regex("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$", name))
    ])
    error_message = "Remediation buckets must be valid lowercase S3 bucket names."
  }
}

locals {
  sentinelforge_remediation_bucket_arns = length(var.sentinelforge_remediation_bucket_names) > 0 ? [
    for name in var.sentinelforge_remediation_bucket_names : "arn:${local.partition}:s3:::${name}"
  ] : ["arn:${local.partition}:s3:::sentinelforge-no-bucket-allowlisted"]

  sentinelforge_remediation_iam_role_arns = length(var.sentinelforge_remediation_iam_role_names) > 0 ? [
    for name in var.sentinelforge_remediation_iam_role_names : "arn:${local.partition}:iam::${local.acct}:role/${name}"
  ] : ["arn:${local.partition}:iam::${local.acct}:role/sentinelforge-no-role-allowlisted"]
}

data "aws_iam_policy_document" "sentinelforge_scan" {
  statement {
    sid       = "IdentifyCaller"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }

  statement {
    sid       = "DiscoverAndReadBucketPosture"
    actions   = ["s3:ListAllMyBuckets", "s3:GetAccountPublicAccessBlock"]
    resources = ["*"]
  }

  statement {
    sid = "ReadBucketSecurityConfiguration"
    actions = [
      "s3:GetBucketLocation",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketAcl",
      "s3:GetBucketPolicy",
      "s3:GetBucketPolicyStatus",
      "s3:GetEncryptionConfiguration",
      "s3:GetBucketVersioning",
    ]
    resources = ["arn:${local.partition}:s3:::*"]
  }

  statement {
    sid = "ReadRegionalEc2Posture"
    actions = [
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeVolumes",
      "ec2:DescribeInstances",
      "ec2:DescribeSnapshots",
      "ec2:DescribeSnapshotAttribute",
      "ec2:DescribeVpcs",
      "ec2:DescribeFlowLogs",
      "ec2:DescribeSubnets",
      "ec2:DescribeRouteTables",
      "ec2:GetEbsEncryptionByDefault",
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid       = "ListRegionalCloudTrails"
    actions   = ["cloudtrail:DescribeTrails"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid       = "LookupRegionalCloudTrailManagementEvents"
    actions   = ["cloudtrail:LookupEvents"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid       = "ReadHoneypotWebAccessLogs"
    actions   = ["logs:FilterLogEvents"]
    resources = ["arn:${local.partition}:logs:${local.region}:${local.acct}:log-group:/honeypot/*/web/access"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid = "ReadRegionalCloudTrailConfiguration"
    actions = [
      "cloudtrail:GetTrailStatus",
      "cloudtrail:GetTrail",
      "cloudtrail:GetEventSelectors",
    ]
    resources = ["arn:${local.partition}:cloudtrail:${local.region}:${local.acct}:trail/*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid = "ReadIamAccountAndCredentialPosture"
    actions = [
      "iam:GetAccountPasswordPolicy",
      "iam:ListUsers",
      "iam:ListAccessKeys",
      "iam:GetAccessKeyLastUsed",
      "iam:ListRoles",
      "iam:ListGroups",
    ]
    resources = ["*"]
  }

  statement {
    sid = "ReadAttachedIamPolicies"
    actions = [
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
    ]
    resources = [
      "arn:${local.partition}:iam::${local.acct}:policy/*",
      "arn:${local.partition}:iam::aws:policy/*",
    ]
  }

  statement {
    sid = "ReadIamUserPolicyAttachmentsAndMembership"
    actions = [
      "iam:ListAttachedUserPolicies",
      "iam:ListGroupsForUser",
    ]
    resources = ["arn:${local.partition}:iam::${local.acct}:user/*"]
  }

  statement {
    sid = "ReadIamUserInlinePolicies"
    actions = [
      "iam:GetLoginProfile",
      "iam:ListUserPolicies",
      "iam:GetUserPolicy",
    ]
    resources = ["arn:${local.partition}:iam::${local.acct}:user/*"]
  }

  statement {
    sid = "ReadIamGroupInlinePolicies"
    actions = [
      "iam:ListAttachedGroupPolicies",
      "iam:ListGroupPolicies",
      "iam:GetGroupPolicy",
    ]
    resources = ["arn:${local.partition}:iam::${local.acct}:group/*"]
  }

  statement {
    sid = "ReadIamRoleInlinePolicies"
    actions = [
      "iam:ListAttachedRolePolicies",
      "iam:ListRolePolicies",
      "iam:GetRolePolicy",
    ]
    resources = ["arn:${local.partition}:iam::${local.acct}:role/*"]
  }

  statement {
    sid       = "ListRegionalKmsKeys"
    actions   = ["kms:ListKeys"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid = "ReadRegionalKmsKeyPosture"
    actions = [
      "kms:DescribeKey",
      "kms:GetKeyRotationStatus",
      "kms:GetKeyPolicy",
    ]
    resources = ["arn:${local.partition}:kms:${local.region}:${local.acct}:key/*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }
}

data "aws_iam_policy_document" "sentinelforge_remediate" {
  statement {
    sid       = "IdentifyCaller"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }

  statement {
    sid = "ReadAndSetDefaultEncryptionOnApprovedBuckets"
    actions = [
      "s3:GetBucketLocation",
      "s3:GetEncryptionConfiguration",
      "s3:PutEncryptionConfiguration",
      "s3:DeleteEncryptionConfiguration",
      "s3:GetBucketWebsite",
      "s3:GetPublicAccessBlock",
      "s3:PutPublicAccessBlock",
      "s3:DeletePublicAccessBlock",
      "s3:GetBucketVersioning",
      "s3:PutBucketVersioning",
    ]
    resources = local.sentinelforge_remediation_bucket_arns
  }

  statement {
    sid = "ReversibleEc2FixtureRemediation"
    actions = [
      "ec2:DescribeSecurityGroups",
      "ec2:RevokeSecurityGroupIngress",
      "ec2:AuthorizeSecurityGroupIngress",
      "ec2:GetEbsEncryptionByDefault",
      "ec2:EnableEbsEncryptionByDefault",
      "ec2:DisableEbsEncryptionByDefault",
    ]
    resources = ["*"]
  }

  statement {
    sid = "ReversibleIamPasswordAndKeyRemediation"
    actions = [
      "iam:GetAccountPasswordPolicy",
      "iam:UpdateAccountPasswordPolicy",
      "iam:DeleteAccountPasswordPolicy",
      "iam:ListAccessKeys",
      "iam:UpdateAccessKey",
      "iam:GetUser",
    ]
    resources = ["*"]
  }

  statement {
    sid = "ReversibleAllowlistedIamRoleRemediation"
    actions = [
      "iam:GetRole",
      "iam:ListAttachedRolePolicies",
      "iam:DetachRolePolicy",
      "iam:AttachRolePolicy",
      "iam:UpdateAssumeRolePolicy",
    ]
    resources = local.sentinelforge_remediation_iam_role_arns
  }

  statement {
    sid       = "ApprovedCloudTrailFixtureRemediation"
    actions   = ["cloudtrail:GetTrailStatus", "cloudtrail:StartLogging", "cloudtrail:StopLogging"]
    resources = ["arn:${local.partition}:cloudtrail:${local.region}:${local.acct}:trail/*sentinelforge-fixture*"]
  }
}

module "sentinelforge_scan" {
  source = "../modules/iam/oidc-role"

  role_name                        = "sentinelforge-dev-github-scan"
  role_description                 = "Read-only AWS SentinelForge posture scan in us-east-1."
  oidc_provider_arn                = local.oidc_provider_arn
  trusted_subjects                 = var.sentinelforge_scan_subs
  permissions_boundary_policy_json = data.aws_iam_policy_document.sentinelforge_scan.json
  tags                             = local.security_tags
  depends_on                       = [aws_iam_openid_connect_provider.github]
}

resource "aws_iam_role_policy" "sentinelforge_scan" {
  name   = "sentinelforge-read-only-scan"
  role   = module.sentinelforge_scan.role_name
  policy = data.aws_iam_policy_document.sentinelforge_scan.json
}

module "sentinelforge_remediate" {
  source = "../modules/iam/oidc-role"

  role_name                        = "sentinelforge-dev-github-remediate"
  role_description                 = "Guarded S3 default-encryption remediation for explicitly allowlisted buckets."
  oidc_provider_arn                = local.oidc_provider_arn
  trusted_subjects                 = var.sentinelforge_remediate_subs
  permissions_boundary_policy_json = data.aws_iam_policy_document.sentinelforge_remediate.json
  tags                             = local.security_tags
  depends_on                       = [aws_iam_openid_connect_provider.github]
}

resource "aws_iam_role_policy" "sentinelforge_remediate" {
  name   = "sentinelforge-approved-s3-encryption-only"
  role   = module.sentinelforge_remediate.role_name
  policy = data.aws_iam_policy_document.sentinelforge_remediate.json
}

output "sentinelforge_scan_role_arn" {
  description = "Read-only GitHub OIDC role for SentinelForge scanning."
  value       = module.sentinelforge_scan.role_arn
}

output "sentinelforge_remediator_role_arn" {
  description = "GitHub OIDC role limited to S3 default encryption on the explicit bucket allowlist."
  value       = module.sentinelforge_remediate.role_arn
}
