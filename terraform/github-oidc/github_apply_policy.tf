data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  acct              = data.aws_caller_identity.current.account_id
  partition         = data.aws_partition.current.partition
  region            = var.aws_region
  prefix            = "honeypot-soc-dev"
  oidc_provider_arn = "arn:${local.partition}:iam::${local.acct}:oidc-provider/token.actions.githubusercontent.com"
  state_bucket_arn  = "arn:${local.partition}:s3:::${var.state_bucket_name}"
  lab_bucket_arn    = "arn:${local.partition}:s3:::${local.prefix}-*"
  lab_role_arn      = "arn:${local.partition}:iam::${local.acct}:role/${local.prefix}-*"
  lab_log_group_arns = [
    "arn:${local.partition}:logs:${local.region}:${local.acct}:log-group:/honeypot/*/*:*",
    "arn:${local.partition}:logs:${local.region}:${local.acct}:log-group:${local.prefix}/*:*",
  ]
  lab_query_definition_arn = "arn:${local.partition}:logs:${local.region}:${local.acct}:query-definition:*honeypot*"
  lab_topic_arn            = "arn:${local.partition}:sns:${local.region}:${local.acct}:${local.prefix}-*"
  lab_subscription_arn     = "arn:${local.partition}:sns:${local.region}:${local.acct}:${local.prefix}-*:*"
  lab_event_rule_arn       = "arn:${local.partition}:events:${local.region}:${local.acct}:rule/${local.prefix}-*"
  lab_trail_arn            = "arn:${local.partition}:cloudtrail:${local.region}:${local.acct}:trail/${local.prefix}-management-trail"
  lab_budget_arn           = "arn:${local.partition}:budgets::${local.acct}:budget/${local.prefix}-*"
  instance_role_arn        = "arn:${local.partition}:iam::${local.acct}:role/${local.prefix}-instance"
  flow_logs_role_arn       = "arn:${local.partition}:iam::${local.acct}:role/${local.prefix}-vpc-flow-logs"
  config_role_arn          = "arn:${local.partition}:iam::${local.acct}:role/${local.prefix}-config-recorder"
  instance_boundary_arn    = "arn:${local.partition}:iam::${local.acct}:policy/${local.prefix}-instance-role-boundary"
  flow_boundary_arn        = "arn:${local.partition}:iam::${local.acct}:policy/${local.prefix}-vpc-flow-logs-role-boundary"
  config_boundary_arn      = "arn:${local.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
  github_role_arns = [
    "arn:${local.partition}:iam::${local.acct}:role/${local.prefix}-github-plan",
    "arn:${local.partition}:iam::${local.acct}:role/${local.prefix}-github-apply",
    "arn:${local.partition}:iam::${local.acct}:role/${local.prefix}-github-destroy",
    "arn:${local.partition}:iam::${local.acct}:role/aegisforge-dev-github-scan",
    "arn:${local.partition}:iam::${local.acct}:role/aegisforge-dev-github-remediate",
  ]
}

data "aws_iam_policy_document" "plan_permissions" {
  statement {
    sid       = "LocateStateBucket"
    actions   = ["s3:GetBucketLocation"]
    resources = [local.state_bucket_arn]
  }

  statement {
    sid       = "ListStatePrefix"
    actions   = ["s3:ListBucket"]
    resources = [local.state_bucket_arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = [var.state_key, "${var.state_key}.tflock"]
    }
  }

  statement {
    sid       = "ReadTerraformState"
    actions   = ["s3:GetObject"]
    resources = ["${local.state_bucket_arn}/${var.state_key}"]
  }

  statement {
    sid       = "ManageTerraformLock"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = ["${local.state_bucket_arn}/${var.state_key}.tflock"]
  }

  statement {
    sid = "ReadLabBucketConfiguration"
    actions = [
      "s3:GetBucketAcl", "s3:GetBucketLocation", "s3:GetBucketPolicy",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketOwnershipControls", "s3:GetEncryptionConfiguration",
      "s3:GetBucketVersioning", "s3:GetLifecycleConfiguration",
      "s3:GetBucketTagging", "s3:ListBucket",
    ]
    resources = [local.lab_bucket_arn]
  }

  statement {
    sid       = "ReadRegionalInfrastructure"
    actions   = ["ec2:Describe*"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid       = "ReadTerraformLogsAndAlarms"
    actions   = ["logs:Describe*", "logs:ListTagsForResource", "cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid       = "ReadNotificationAndEventResources"
    actions   = ["sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource"]
    resources = [local.lab_topic_arn]
  }

  statement {
    sid       = "ReadLabSubscriptions"
    actions   = ["sns:GetSubscriptionAttributes"]
    resources = [local.lab_subscription_arn]
  }

  statement {
    sid       = "ReadLabEventRules"
    actions   = ["events:DescribeRule", "events:ListTargetsByRule", "events:ListTagsForResource"]
    resources = [local.lab_event_rule_arn]
  }

  statement {
    sid       = "ReadAuditAndSecurityServices"
    actions   = ["cloudtrail:DescribeTrails", "cloudtrail:ListTrails", "config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus", "config:DescribeDeliveryChannels", "config:DescribeConfigRules", "guardduty:ListDetectors", "securityhub:DescribeHub"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid       = "ReadLabTrail"
    actions   = ["cloudtrail:GetTrail", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors", "cloudtrail:ListTags"]
    resources = [local.lab_trail_arn]
  }

  statement {
    sid       = "ReadLabConfigRules"
    actions   = ["config:GetComplianceDetailsByConfigRule"]
    resources = ["arn:${local.partition}:config:${local.region}:${local.acct}:config-rule/${local.prefix}-*"]
  }

  statement {
    sid       = "ReadLabSecurityServices"
    actions   = ["guardduty:GetDetector", "guardduty:ListTagsForResource", "securityhub:GetEnabledStandards", "securityhub:ListTagsForResource"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid       = "ReadBudgetConfiguration"
    actions   = ["budgets:DescribeBudget", "budgets:DescribeNotificationsForBudget", "budgets:DescribeSubscribersForNotification", "budgets:ViewBudget"]
    resources = [local.lab_budget_arn]
  }

  statement {
    sid     = "ReadLabIamRolesAndProfiles"
    actions = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies", "iam:ListRoleTags", "iam:GetInstanceProfile", "iam:ListInstanceProfilesForRole"]
    resources = [
      local.lab_role_arn,
      "arn:${local.partition}:iam::${local.acct}:instance-profile/${local.prefix}-*",
    ]
  }

  statement {
    sid     = "ReadAttachedAwsManagedPolicies"
    actions = ["iam:GetPolicy", "iam:GetPolicyVersion"]
    resources = [
      "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore",
      local.config_boundary_arn,
      local.instance_boundary_arn,
      local.flow_boundary_arn,
    ]
  }

  statement {
    sid       = "ReadAmiParameter"
    actions   = ["ssm:GetParameter", "ssm:GetParameters"]
    resources = ["arn:${local.partition}:ssm:${local.region}::parameter/aws/service/*"]
  }

  statement {
    sid       = "IdentifyCallerAndValidatePolicies"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }

  statement {
    sid       = "ValidateIamPolicies"
    actions   = ["access-analyzer:ValidatePolicy"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }
}

data "aws_iam_policy_document" "apply" {
  statement {
    actions   = ["s3:GetBucketLocation"]
    resources = [local.state_bucket_arn]
  }

  statement {
    actions   = ["s3:ListBucket"]
    resources = [local.state_bucket_arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = [var.state_key, "${var.state_key}.tflock"]
    }
  }

  statement {
    actions = [
      "ec2:AssociateRouteTable", "ec2:AttachInternetGateway",
      "ec2:AuthorizeSecurityGroupEgress", "ec2:AuthorizeSecurityGroupIngress",
      "ec2:CreateFlowLogs", "ec2:CreateInternetGateway", "ec2:CreateRoute",
      "ec2:CreateRouteTable", "ec2:CreateSecurityGroup", "ec2:CreateSubnet", "ec2:CreateTags",
      "ec2:CreateVpc", "ec2:CreateNetworkInterface", "ec2:Describe*",
      "ec2:DetachInternetGateway", "ec2:DisassociateRouteTable",
      "ec2:ModifyInstanceAttribute", "ec2:ModifySecurityGroupRules",
      "ec2:ModifySubnetAttribute", "ec2:ModifyVpcAttribute",
      "ec2:ReplaceRoute", "ec2:ReplaceRouteTableAssociation",
      "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress",
      "ec2:RunInstances", "ec2:CreateVolume", "ec2:ModifyVolume",
      "logs:DescribeLogGroups", "logs:DescribeQueryDefinitions", "logs:DescribeMetricFilters",
      "cloudwatch:DescribeAlarms",
      "cloudtrail:DescribeTrails", "cloudtrail:ListTrails",
      "config:PutConfigurationRecorder", "config:DescribeConfigurationRecorders",
      "config:DescribeConfigurationRecorderStatus", "config:PutDeliveryChannel",
      "config:DescribeDeliveryChannels", "config:StartConfigurationRecorder",
      "config:PutConfigRule", "config:DescribeConfigRules", "config:GetComplianceDetailsByConfigRule",
      "guardduty:CreateDetector", "guardduty:UpdateDetector", "guardduty:GetDetector",
      "guardduty:ListDetectors", "guardduty:TagResource", "guardduty:UntagResource",
      "guardduty:ListTagsForResource",
      "securityhub:EnableSecurityHub", "securityhub:DescribeHub",
      "securityhub:GetEnabledStandards", "securityhub:BatchEnableStandards",
      "securityhub:UpdateSecurityHubConfiguration", "securityhub:ListTagsForResource",
      "securityhub:TagResource", "securityhub:UntagResource",
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    actions = [
      "s3:GetObject", "s3:PutObject", "s3:DeleteObject",
    ]
    resources = [
      "${local.state_bucket_arn}/${var.state_key}",
      "${local.state_bucket_arn}/${var.state_key}.tflock",
    ]
  }

  statement {
    actions   = ["ssm:GetParameter", "ssm:GetParameters"]
    resources = ["arn:${local.partition}:ssm:${local.region}::parameter/aws/service/*"]
  }

  statement {
    actions = [
      "s3:CreateBucket", "s3:GetBucketAcl", "s3:GetBucketLocation",
      "s3:GetBucketPolicy", "s3:PutBucketPolicy",
      "s3:GetBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock",
      "s3:GetBucketOwnershipControls", "s3:PutBucketOwnershipControls",
      "s3:GetEncryptionConfiguration", "s3:PutEncryptionConfiguration",
      "s3:GetBucketVersioning", "s3:PutBucketVersioning", "s3:GetLifecycleConfiguration",
      "s3:PutLifecycleConfiguration", "s3:GetBucketTagging", "s3:PutBucketTagging",
      "s3:ListBucket",
    ]
    resources = [local.lab_bucket_arn]
  }

  statement {
    actions = [
      "logs:CreateLogGroup", "logs:PutRetentionPolicy", "logs:ListTagsForResource",
      "logs:TagResource", "logs:UntagResource", "logs:PutMetricFilter",
    ]
    resources = local.lab_log_group_arns
  }

  statement {
    actions   = ["logs:PutQueryDefinition"]
    resources = [local.lab_query_definition_arn]
  }

  statement {
    actions = [
      "sns:CreateTopic", "sns:GetTopicAttributes", "sns:SetTopicAttributes",
      "sns:Subscribe", "sns:TagResource", "sns:UntagResource", "sns:ListTagsForResource",
    ]
    resources = [local.lab_topic_arn]
  }

  statement {
    actions = [
      "sns:GetSubscriptionAttributes", "sns:SetSubscriptionAttributes",
    ]
    resources = [local.lab_subscription_arn]
  }

  statement {
    actions = [
      "events:PutRule", "events:DescribeRule", "events:PutTargets",
      "events:ListTargetsByRule", "events:EnableRule", "events:TagResource",
      "events:UntagResource", "events:ListTagsForResource",
    ]
    resources = [local.lab_event_rule_arn]
  }

  statement {
    actions   = ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource", "cloudwatch:UntagResource", "cloudwatch:ListTagsForResource"]
    resources = ["arn:${local.partition}:cloudwatch:${local.region}:${local.acct}:alarm:${local.prefix}-*"]
  }

  statement {
    actions = [
      "budgets:CreateBudget", "budgets:ModifyBudget", "budgets:DescribeBudget",
      "budgets:CreateNotification", "budgets:UpdateNotification",
      "budgets:DeleteNotification", "budgets:DescribeNotificationsForBudget",
      "budgets:CreateSubscriber", "budgets:UpdateSubscriber", "budgets:DeleteSubscriber",
      "budgets:DescribeSubscribersForNotification", "budgets:ViewBudget",
    ]
    resources = [local.lab_budget_arn]
  }

  statement {
    actions   = ["cloudtrail:CreateTrail", "cloudtrail:UpdateTrail", "cloudtrail:StartLogging", "cloudtrail:PutEventSelectors", "cloudtrail:GetTrail", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors", "cloudtrail:AddTags", "cloudtrail:RemoveTags", "cloudtrail:ListTags"]
    resources = [local.lab_trail_arn]
  }

}

data "aws_iam_policy_document" "apply_iam" {
  statement {
    actions = [
      "iam:GetRole", "iam:UpdateRole", "iam:UpdateAssumeRolePolicy",
      "iam:TagRole", "iam:UntagRole", "iam:ListRoleTags",
      "iam:PutRolePolicy", "iam:GetRolePolicy", "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole",
      "iam:CreateInstanceProfile", "iam:GetInstanceProfile", "iam:AddRoleToInstanceProfile",
      "iam:TagInstanceProfile", "iam:UntagInstanceProfile",
    ]
    resources = [
      local.lab_role_arn,
      "arn:${local.partition}:iam::${local.acct}:instance-profile/${local.prefix}-*",
    ]
  }

  statement {
    actions   = ["iam:CreateRole"]
    resources = [local.instance_role_arn]
    condition {
      test     = "ArnEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.instance_boundary_arn]
    }
  }

  statement {
    actions   = ["iam:CreateRole"]
    resources = [local.flow_logs_role_arn]
    condition {
      test     = "ArnEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.flow_boundary_arn]
    }
  }

  statement {
    actions   = ["iam:CreateRole"]
    resources = [local.config_role_arn]
    condition {
      test     = "ArnEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.config_boundary_arn]
    }
  }

  statement {
    actions   = ["iam:PutRolePermissionsBoundary"]
    resources = [local.instance_role_arn]
    condition {
      test     = "ArnEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.instance_boundary_arn]
    }
  }

  statement {
    actions   = ["iam:PutRolePermissionsBoundary"]
    resources = [local.flow_logs_role_arn]
    condition {
      test     = "ArnEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.flow_boundary_arn]
    }
  }

  statement {
    actions   = ["iam:PutRolePermissionsBoundary"]
    resources = [local.config_role_arn]
    condition {
      test     = "ArnEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.config_boundary_arn]
    }
  }

  statement {
    actions   = ["iam:CreatePolicy", "iam:GetPolicy", "iam:GetPolicyVersion"]
    resources = [local.instance_boundary_arn, local.flow_boundary_arn]
  }

  statement {
    actions   = ["iam:AttachRolePolicy"]
    resources = [local.instance_role_arn]
    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = ["arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"]
    }
  }

  statement {
    actions   = ["iam:AttachRolePolicy"]
    resources = [local.config_role_arn]
    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = [local.config_boundary_arn]
    }
  }

  statement {
    actions   = ["iam:PassRole"]
    resources = [local.instance_role_arn]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ec2.amazonaws.com"]
    }
  }

  statement {
    actions   = ["iam:PassRole"]
    resources = [local.config_role_arn]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["config.amazonaws.com"]
    }
  }

  statement {
    actions   = ["iam:PassRole"]
    resources = [local.flow_logs_role_arn]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["vpc-flow-logs.amazonaws.com"]
    }
  }

  statement {
    actions   = ["iam:CreateServiceLinkedRole"]
    resources = ["arn:${local.partition}:iam::${local.acct}:role/aws-service-role/*"]
    condition {
      test     = "StringEquals"
      variable = "iam:AWSServiceName"
      values   = ["guardduty.amazonaws.com", "securityhub.amazonaws.com", "config.amazonaws.com"]
    }
  }

  statement {
    effect = "Deny"
    actions = [
      "iam:UpdateRole", "iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy",
      "iam:DeleteRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
      "iam:DeleteRole", "iam:TagRole", "iam:UntagRole",
      "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
    ]
    resources = concat(
      local.github_role_arns,
      ["arn:${local.partition}:iam::${local.acct}:oidc-provider/token.actions.githubusercontent.com"],
    )
  }
}

data "aws_iam_policy_document" "apply_boundary" {
  statement {
    actions   = ["s3:GetBucketLocation"]
    resources = [local.state_bucket_arn]
  }

  statement {
    actions   = ["s3:ListBucket"]
    resources = [local.state_bucket_arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = [var.state_key, "${var.state_key}.tflock"]
    }
  }

  statement {
    actions = [
      "s3:GetObject", "s3:PutObject", "s3:DeleteObject",
    ]
    resources = [
      "${local.state_bucket_arn}/${var.state_key}",
      "${local.state_bucket_arn}/${var.state_key}.tflock",
    ]
  }

  statement {
    actions   = ["ssm:GetParameter", "ssm:GetParameters"]
    resources = ["arn:${local.partition}:ssm:${local.region}::parameter/aws/service/*"]
  }

  statement {
    actions = [
      "ec2:AssociateRouteTable", "ec2:AttachInternetGateway",
      "ec2:AuthorizeSecurityGroupEgress", "ec2:AuthorizeSecurityGroupIngress",
      "ec2:CreateFlowLogs", "ec2:CreateInternetGateway", "ec2:CreateRoute",
      "ec2:CreateRouteTable", "ec2:CreateSecurityGroup", "ec2:CreateSubnet",
      "ec2:CreateTags", "ec2:CreateVpc", "ec2:CreateNetworkInterface",
      "ec2:Describe*", "ec2:DetachInternetGateway", "ec2:DisassociateRouteTable",
      "ec2:ModifyInstanceAttribute", "ec2:ModifySecurityGroupRules",
      "ec2:ModifySubnetAttribute", "ec2:ModifyVpcAttribute", "ec2:ReplaceRoute",
      "ec2:ReplaceRouteTableAssociation", "ec2:RevokeSecurityGroupEgress",
      "ec2:RevokeSecurityGroupIngress", "ec2:RunInstances", "ec2:CreateVolume",
      "ec2:ModifyVolume", "logs:Describe*", "cloudwatch:DescribeAlarms",
      "cloudtrail:DescribeTrails", "cloudtrail:ListTrails",
      "config:PutConfigurationRecorder", "config:Describe*",
      "config:PutDeliveryChannel", "config:StartConfigurationRecorder",
      "config:PutConfigRule", "config:GetComplianceDetailsByConfigRule",
      "guardduty:CreateDetector", "guardduty:UpdateDetector", "guardduty:Get*",
      "guardduty:List*", "guardduty:TagResource", "guardduty:UntagResource",
      "securityhub:EnableSecurityHub", "securityhub:Describe*", "securityhub:Get*",
      "securityhub:BatchEnableStandards", "securityhub:UpdateSecurityHubConfiguration",
      "securityhub:List*", "securityhub:TagResource", "securityhub:UntagResource",
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    actions = [
      "iam:Get*", "iam:List*", "iam:UpdateRole", "iam:UpdateAssumeRolePolicy",
      "iam:TagRole", "iam:UntagRole", "iam:PutRolePolicy", "iam:CreatePolicy",
      "iam:CreateInstanceProfile", "iam:AddRoleToInstanceProfile",
      "iam:TagInstanceProfile", "iam:UntagInstanceProfile",
    ]
    resources = ["arn:${local.partition}:iam::${local.acct}:*/${local.prefix}-*"]
  }

  statement {
    actions   = ["iam:CreateRole", "iam:PutRolePermissionsBoundary"]
    resources = [local.lab_role_arn]
    condition {
      test     = "ArnEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.instance_boundary_arn, local.flow_boundary_arn, local.config_boundary_arn]
    }
  }

  statement {
    actions   = ["iam:AttachRolePolicy"]
    resources = [local.lab_role_arn]
    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = ["arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore", local.config_boundary_arn]
    }
  }

  statement {
    actions   = ["iam:PassRole"]
    resources = [local.lab_role_arn]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ec2.amazonaws.com", "config.amazonaws.com", "vpc-flow-logs.amazonaws.com"]
    }
  }

  statement {
    actions   = ["iam:CreateServiceLinkedRole"]
    resources = ["arn:${local.partition}:iam::${local.acct}:role/aws-service-role/*"]
    condition {
      test     = "StringEquals"
      variable = "iam:AWSServiceName"
      values   = ["guardduty.amazonaws.com", "securityhub.amazonaws.com", "config.amazonaws.com"]
    }
  }

  statement {
    actions = [
      "s3:CreateBucket", "s3:GetBucket*", "s3:GetEncryptionConfiguration",
      "s3:PutBucketPolicy", "s3:PutBucketPublicAccessBlock",
      "s3:PutBucketOwnershipControls",
      "s3:PutEncryptionConfiguration", "s3:PutBucketVersioning",
      "s3:PutLifecycleConfiguration", "s3:PutBucketTagging", "s3:ListBucket",
    ]
    resources = [local.lab_bucket_arn]
  }

  statement {
    actions   = ["logs:CreateLogGroup", "logs:PutRetentionPolicy", "logs:List*", "logs:TagResource", "logs:UntagResource", "logs:PutMetricFilter"]
    resources = local.lab_log_group_arns
  }

  statement {
    actions   = ["logs:PutQueryDefinition"]
    resources = [local.lab_query_definition_arn]
  }

  statement {
    actions   = ["sns:CreateTopic", "sns:GetTopicAttributes", "sns:ListTagsForResource", "sns:SetTopicAttributes", "sns:Subscribe", "sns:TagResource", "sns:UntagResource"]
    resources = [local.lab_topic_arn]
  }

  statement {
    actions   = ["sns:GetSubscriptionAttributes", "sns:SetSubscriptionAttributes"]
    resources = [local.lab_subscription_arn]
  }

  statement {
    actions   = ["events:PutRule", "events:Describe*", "events:List*", "events:PutTargets", "events:EnableRule", "events:TagResource", "events:UntagResource"]
    resources = [local.lab_event_rule_arn]
  }

  statement {
    actions   = ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource", "cloudwatch:UntagResource", "cloudwatch:ListTagsForResource"]
    resources = ["arn:${local.partition}:cloudwatch:${local.region}:${local.acct}:alarm:${local.prefix}-*"]
  }

  statement {
    actions   = ["budgets:CreateBudget", "budgets:ModifyBudget", "budgets:Describe*", "budgets:CreateNotification", "budgets:UpdateNotification", "budgets:DeleteNotification", "budgets:CreateSubscriber", "budgets:UpdateSubscriber", "budgets:DeleteSubscriber", "budgets:ViewBudget"]
    resources = [local.lab_budget_arn]
  }

  statement {
    actions   = ["cloudtrail:CreateTrail", "cloudtrail:UpdateTrail", "cloudtrail:StartLogging", "cloudtrail:PutEventSelectors", "cloudtrail:Get*", "cloudtrail:AddTags", "cloudtrail:RemoveTags", "cloudtrail:ListTags"]
    resources = [local.lab_trail_arn]
  }
}

data "aws_iam_policy_document" "destroy_boundary" {
  statement {
    actions   = ["s3:GetBucketLocation"]
    resources = [local.state_bucket_arn]
  }

  statement {
    actions   = ["s3:ListBucket"]
    resources = [local.state_bucket_arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = [var.state_key, "${var.state_key}.tflock"]
    }
  }

  statement {
    actions = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = [
      "${local.state_bucket_arn}/${var.state_key}",
      "${local.state_bucket_arn}/${var.state_key}.tflock",
    ]
  }

  statement {
    actions = [
      "ec2:Describe*", "ec2:DeleteFlowLogs", "ec2:DeleteInternetGateway",
      "ec2:DeleteRoute", "ec2:DeleteRouteTable", "ec2:DeleteSecurityGroup",
      "ec2:DeleteSubnet", "ec2:DeleteTags", "ec2:DeleteVpc",
      "ec2:DetachInternetGateway", "ec2:DisassociateRouteTable",
      "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress",
      "ec2:TerminateInstances", "logs:Describe*", "cloudwatch:DescribeAlarms",
      "cloudtrail:DescribeTrails", "cloudtrail:ListTrails",
      "config:Describe*", "config:StopConfigurationRecorder",
      "config:DeleteConfigRule", "config:DeleteDeliveryChannel",
      "config:DeleteConfigurationRecorder", "config:GetComplianceDetailsByConfigRule",
      "guardduty:List*", "guardduty:GetDetector", "guardduty:DeleteDetector",
      "securityhub:DescribeHub", "securityhub:GetEnabledStandards",
      "securityhub:ListTagsForResource", "securityhub:DisableSecurityHub",
      "securityhub:BatchDisableStandards",
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    actions = [
      "iam:Get*", "iam:List*", "iam:DeleteRole", "iam:DeleteRolePolicy",
      "iam:DeleteRolePermissionsBoundary", "iam:DetachRolePolicy",
      "iam:DeleteInstanceProfile", "iam:RemoveRoleFromInstanceProfile",
    ]
    resources = [
      local.lab_role_arn,
      "arn:${local.partition}:iam::${local.acct}:instance-profile/${local.prefix}-*",
    ]
  }

  statement {
    actions = ["iam:GetPolicy", "iam:GetPolicyVersion", "iam:DeletePolicy"]
    resources = [
      local.instance_boundary_arn,
      local.flow_boundary_arn,
    ]
  }

  statement {
    actions = [
      "s3:DeleteBucket", "s3:DeleteBucketPolicy",
      "s3:DeleteBucketPublicAccessBlock", "s3:DeleteBucketOwnershipControls",
      "s3:PutEncryptionConfiguration", "s3:PutBucketVersioning",
      "s3:DeleteLifecycleConfiguration", "s3:DeleteBucketTagging",
    ]
    resources = [local.lab_bucket_arn]
  }

  statement {
    actions   = ["logs:DeleteLogGroup", "logs:DeleteRetentionPolicy", "logs:DeleteMetricFilter"]
    resources = local.lab_log_group_arns
  }

  statement {
    actions   = ["logs:DeleteQueryDefinition"]
    resources = [local.lab_query_definition_arn]
  }

  statement {
    actions   = ["cloudwatch:DeleteAlarms"]
    resources = ["arn:${local.partition}:cloudwatch:${local.region}:${local.acct}:alarm:${local.prefix}-*"]
  }

  statement {
    actions   = ["sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:DeleteTopic"]
    resources = [local.lab_topic_arn]
  }

  statement {
    actions   = ["sns:GetSubscriptionAttributes", "sns:Unsubscribe"]
    resources = [local.lab_subscription_arn]
  }

  statement {
    actions   = ["events:Describe*", "events:List*", "events:RemoveTargets", "events:DeleteRule", "events:DisableRule"]
    resources = [local.lab_event_rule_arn]
  }

  statement {
    actions   = ["budgets:Describe*", "budgets:DeleteBudget", "budgets:DeleteNotification", "budgets:DeleteSubscriber"]
    resources = [local.lab_budget_arn]
  }

  statement {
    actions   = ["cloudtrail:Get*", "cloudtrail:StopLogging", "cloudtrail:DeleteTrail"]
    resources = [local.lab_trail_arn]
  }

  statement {
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }

  statement {
    effect    = "Deny"
    actions   = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
    resources = ["${local.lab_bucket_arn}/*"]
  }
}

data "aws_iam_policy_document" "destroy" {
  statement {
    sid       = "LocateStateBucket"
    actions   = ["s3:GetBucketLocation"]
    resources = [local.state_bucket_arn]
  }

  statement {
    sid       = "ListStatePrefix"
    actions   = ["s3:ListBucket"]
    resources = [local.state_bucket_arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = [var.state_key, "${var.state_key}.tflock"]
    }
  }

  statement {
    sid     = "ManageTerraformStateAndLock"
    actions = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = [
      "${local.state_bucket_arn}/${var.state_key}",
      "${local.state_bucket_arn}/${var.state_key}.tflock",
    ]
  }

  statement {
    sid       = "ReadResourcesForDestroy"
    actions   = ["ec2:Describe*", "logs:Describe*", "cloudwatch:DescribeAlarms", "cloudtrail:DescribeTrails", "config:Describe*", "guardduty:ListDetectors", "securityhub:DescribeHub"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid     = "ReadLabIamForDestroy"
    actions = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies", "iam:GetInstanceProfile", "iam:ListInstanceProfilesForRole"]
    resources = [
      local.lab_role_arn,
      "arn:${local.partition}:iam::${local.acct}:instance-profile/${local.prefix}-*",
    ]
  }

  statement {
    sid       = "ReadLabNotificationsAndRulesForDestroy"
    actions   = ["sns:GetTopicAttributes", "sns:GetSubscriptionAttributes", "sns:ListSubscriptionsByTopic", "events:DescribeRule", "events:ListTargetsByRule"]
    resources = [local.lab_topic_arn, local.lab_subscription_arn, local.lab_event_rule_arn]
  }

  statement {
    sid       = "ReadLabTrailForDestroy"
    actions   = ["cloudtrail:GetTrail", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors"]
    resources = [local.lab_trail_arn]
  }

  statement {
    sid       = "ReadLabConfigRulesForDestroy"
    actions   = ["config:GetComplianceDetailsByConfigRule"]
    resources = ["arn:${local.partition}:config:${local.region}:${local.acct}:config-rule/${local.prefix}-*"]
  }

  statement {
    sid       = "ReadLabSecurityServicesForDestroy"
    actions   = ["guardduty:GetDetector", "guardduty:ListTagsForResource", "securityhub:GetEnabledStandards", "securityhub:ListTagsForResource"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid       = "ReadLabBudgetsForDestroy"
    actions   = ["budgets:DescribeBudget", "budgets:DescribeNotificationsForBudget", "budgets:DescribeSubscribersForNotification"]
    resources = [local.lab_budget_arn]
  }

  statement {
    sid = "DeleteLabVpcResources"
    actions = [
      "ec2:DeleteFlowLogs", "ec2:DeleteInternetGateway", "ec2:DeleteRoute",
      "ec2:DeleteRouteTable", "ec2:DeleteSecurityGroup", "ec2:DeleteSubnet",
      "ec2:DeleteTags", "ec2:DeleteVpc", "ec2:DetachInternetGateway",
      "ec2:DisassociateRouteTable", "ec2:RevokeSecurityGroupEgress",
      "ec2:RevokeSecurityGroupIngress", "ec2:TerminateInstances",
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid = "DeleteLabIamRolesAndProfiles"
    actions = [
      "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:DeleteRolePermissionsBoundary",
      "iam:DetachRolePolicy", "iam:DeleteInstanceProfile", "iam:RemoveRoleFromInstanceProfile",
    ]
    resources = [
      local.lab_role_arn,
      "arn:${local.partition}:iam::${local.acct}:instance-profile/${local.prefix}-*",
    ]
  }

  statement {
    sid       = "DetachAllowListedManagedPolicies"
    actions   = ["iam:DetachRolePolicy"]
    resources = [local.instance_role_arn]
    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = ["arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"]
    }
  }

  statement {
    sid       = "DetachConfigPolicyFromConfigRole"
    actions   = ["iam:DetachRolePolicy"]
    resources = [local.config_role_arn]
    condition {
      test     = "ArnEquals"
      variable = "iam:PolicyARN"
      values   = [local.config_boundary_arn]
    }
  }

  statement {
    sid       = "DeleteServiceRoleBoundaryPolicies"
    actions   = ["iam:DeletePolicy", "iam:GetPolicy", "iam:GetPolicyVersion"]
    resources = [local.instance_boundary_arn, local.flow_boundary_arn]
  }

  statement {
    sid = "DeleteLabBucketResources"
    actions = [
      "s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:DeleteBucketPublicAccessBlock",
      "s3:DeleteBucketOwnershipControls", "s3:PutEncryptionConfiguration",
      "s3:PutBucketVersioning", "s3:DeleteLifecycleConfiguration",
      "s3:DeleteBucketTagging",
    ]
    resources = [local.lab_bucket_arn]
  }

  statement {
    sid       = "DeleteLabLogsAndMetricFilters"
    actions   = ["logs:DeleteLogGroup", "logs:DeleteRetentionPolicy", "logs:DeleteMetricFilter"]
    resources = local.lab_log_group_arns
  }

  statement {
    sid       = "DeleteLabSavedQueries"
    actions   = ["logs:DeleteQueryDefinition"]
    resources = [local.lab_query_definition_arn]
  }

  statement {
    sid       = "DeleteLabAlarms"
    actions   = ["cloudwatch:DeleteAlarms"]
    resources = ["arn:${local.partition}:cloudwatch:${local.region}:${local.acct}:alarm:${local.prefix}-*"]
  }

  statement {
    sid       = "DoNotDeleteAuditObjects"
    effect    = "Deny"
    actions   = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
    resources = ["${local.lab_bucket_arn}/*"]
  }

  statement {
    sid       = "ReadCallerIdentity"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }

  statement {
    sid       = "DeleteLabNotificationsAndRules"
    actions   = ["sns:DeleteTopic", "sns:Unsubscribe"]
    resources = [local.lab_topic_arn, local.lab_subscription_arn]
  }

  statement {
    sid       = "DeleteLabEventRules"
    actions   = ["events:RemoveTargets", "events:DeleteRule", "events:DisableRule"]
    resources = [local.lab_event_rule_arn]
  }

  statement {
    sid       = "DeleteLabBudgets"
    actions   = ["budgets:DeleteBudget", "budgets:DeleteNotification", "budgets:DeleteSubscriber"]
    resources = [local.lab_budget_arn]
  }

  statement {
    sid       = "StopAndDeleteLabTrail"
    actions   = ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"]
    resources = [local.lab_trail_arn]
  }

  statement {
    sid       = "ListTrailsForProviderRefresh"
    actions   = ["cloudtrail:DescribeTrails", "cloudtrail:ListTrails"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid       = "DeleteConfigAndSecurityServices"
    actions   = ["config:StopConfigurationRecorder", "config:DeleteConfigRule", "config:DeleteDeliveryChannel", "config:DeleteConfigurationRecorder", "guardduty:DeleteDetector", "securityhub:DisableSecurityHub", "securityhub:BatchDisableStandards"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid    = "DenyChangesToGithubDeploymentTrust"
    effect = "Deny"
    actions = [
      "iam:UpdateRole", "iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy",
      "iam:DeleteRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
      "iam:DeleteRole", "iam:TagRole", "iam:UntagRole",
      "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
    ]
    resources = concat(
      local.github_role_arns,
      ["arn:${local.partition}:iam::${local.acct}:oidc-provider/token.actions.githubusercontent.com"],
    )
  }
}

resource "aws_iam_policy" "github_apply" {
  name   = "${local.prefix}-github-apply"
  policy = data.aws_iam_policy_document.apply_iam.json
}

resource "aws_iam_role_policy_attachment" "github_apply" {
  role       = module.github_apply.role_name
  policy_arn = aws_iam_policy.github_apply.arn
}

resource "aws_iam_role_policy" "github_apply_resources" {
  name   = "terraform-apply-resources"
  role   = module.github_apply.role_name
  policy = data.aws_iam_policy_document.apply.json
}

resource "aws_iam_role_policy" "github_destroy" {
  name   = "terraform-destroy"
  role   = module.github_destroy.role_name
  policy = data.aws_iam_policy_document.destroy.json
}
