data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  audit_bucket_name = "${var.name_prefix}-${data.aws_caller_identity.current.account_id}-${var.aws_region}-audit"
  trail_name        = "${var.name_prefix}-management-trail"
  config_rules = merge(
    {
      cloudtrail-enabled                     = "CLOUD_TRAIL_ENABLED"
      cloudtrail-log-file-validation-enabled = "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED"
      s3-bucket-public-read-prohibited       = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
      s3-bucket-public-write-prohibited      = "S3_BUCKET_PUBLIC_WRITE_PROHIBITED"
      root-account-mfa-enabled               = "ROOT_ACCOUNT_MFA_ENABLED"
      iam-user-mfa-enabled                   = "IAM_USER_MFA_ENABLED"
      encrypted-volumes                      = "ENCRYPTED_VOLUMES"
    },
    var.enable_vpc_flow_logs ? {
      vpc-flow-logs-enabled = "VPC_FLOW_LOGS_ENABLED"
    } : {}
  )
  health_namespaces = {
    for name in keys(var.health_log_groups) : name => "Honeypot/${var.name_prefix}/health/${name}"
  }
}

resource "aws_s3_bucket" "audit" {
  #checkov:skip=CKV_AWS_18:S3 server-access logging would need a separate destination bucket; object-level data events are not enabled to avoid extra storage and event charges.
  #checkov:skip=CKV_AWS_144:Cross-region replication would violate the approved us-east-1-only scope and add transfer and storage costs.
  #checkov:skip=CKV_AWS_145:SSE-S3 AES256 is configured explicitly and meets the server-side encryption requirement without KMS request costs.
  #checkov:skip=CKV2_AWS_62:No bucket-event consumer is required; CloudTrail management auditing and digest validation cover the configured audit workflow.
  bucket        = local.audit_bucket_name
  force_destroy = false

  tags = {
    Name        = local.audit_bucket_name
    DataPurpose = "CloudTrailAndOptionalConfig"
  }
}

resource "aws_s3_bucket_ownership_controls" "audit" {
  bucket = aws_s3_bucket.audit.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "audit" {
  bucket                  = aws_s3_bucket.audit.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "audit" {
  bucket = aws_s3_bucket.audit.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id

  rule {
    id     = "expire-audit-objects"
    status = "Enabled"

    filter {
      prefix = ""
    }

    expiration {
      days = var.audit_log_retention_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }

    noncurrent_version_expiration {
      noncurrent_days = var.audit_log_retention_days
    }
  }
}

data "aws_iam_policy_document" "audit_bucket" {
  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.audit.arn, "${aws_s3_bucket.audit.arn}/*"]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid    = "CloudTrailBucketAclCheck"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.audit.arn]
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:cloudtrail:${var.aws_region}:${data.aws_caller_identity.current.account_id}:trail/${local.trail_name}"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }

  statement {
    sid    = "CloudTrailWrite"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit.arn}/cloudtrail/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:cloudtrail:${var.aws_region}:${data.aws_caller_identity.current.account_id}:trail/${local.trail_name}"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }

  dynamic "statement" {
    for_each = var.enable_aws_config ? [1] : []

    content {
      sid    = "ConfigBucketAclCheck"
      effect = "Allow"
      principals {
        type        = "Service"
        identifiers = ["config.amazonaws.com"]
      }
      actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
      resources = [aws_s3_bucket.audit.arn]
      condition {
        test     = "StringEquals"
        variable = "aws:SourceAccount"
        values   = [data.aws_caller_identity.current.account_id]
      }
    }
  }

  dynamic "statement" {
    for_each = var.enable_aws_config ? [1] : []

    content {
      sid    = "ConfigWrite"
      effect = "Allow"
      principals {
        type        = "Service"
        identifiers = ["config.amazonaws.com"]
      }
      actions   = ["s3:PutObject"]
      resources = ["${aws_s3_bucket.audit.arn}/config/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]
      condition {
        test     = "StringEquals"
        variable = "s3:x-amz-acl"
        values   = ["bucket-owner-full-control"]
      }
      condition {
        test     = "StringEquals"
        variable = "aws:SourceAccount"
        values   = [data.aws_caller_identity.current.account_id]
      }
    }
  }
}

resource "aws_s3_bucket_policy" "audit" {
  bucket = aws_s3_bucket.audit.id
  policy = data.aws_iam_policy_document.audit_bucket.json
}

resource "aws_cloudtrail" "management" {
  #checkov:skip=CKV_AWS_252:CloudTrail log-file delivery notifications are intentionally omitted; CloudWatch alarms use the dedicated alert topic without periodic delivery noise.
  #checkov:skip=CKV_AWS_35:The destination bucket explicitly enforces SSE-S3 AES256; CloudTrail log-file validation is enabled and no KMS key is required for server-side encryption.
  #checkov:skip=CKV2_AWS_10:S3 is the authoritative CloudTrail archive; duplicating every management event into CloudWatch Logs adds ingestion cost without a current detection use case.
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.audit.id
  s3_key_prefix                 = "cloudtrail"
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  enable_logging                = true

  event_selector {
    include_management_events = true
    read_write_type           = "All"
  }

  depends_on = [
    aws_s3_bucket_policy.audit,
    aws_s3_bucket_ownership_controls.audit,
    aws_s3_bucket_public_access_block.audit,
    aws_s3_bucket_server_side_encryption_configuration.audit,
    aws_s3_bucket_versioning.audit,
    aws_s3_bucket_lifecycle_configuration.audit,
  ]

  tags = {
    Name = local.trail_name
  }
}

resource "aws_sns_topic" "alerts" {
  #checkov:skip=CKV_AWS_26:The topic carries CloudWatch alarm state and metric metadata only; KMS encryption adds request charges and requires service-publisher key permissions.
  name = "${var.name_prefix}-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

data "aws_iam_policy_document" "alerts_topic" {
  statement {
    sid    = "AllowCloudTrailResponseLambdaPublish"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/${var.name_prefix}-cloudtrail-response"]
    }
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid    = "AllowEventBridgePublishFromLabRules"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:events:${var.aws_region}:${data.aws_caller_identity.current.account_id}:rule/${var.name_prefix}-*"]
    }
  }

  statement {
    sid    = "AllowCloudWatchAlarmPublishFromLab"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:cloudwatch:${var.aws_region}:${data.aws_caller_identity.current.account_id}:alarm:${var.name_prefix}-*"]
    }
  }
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = data.aws_iam_policy_document.alerts_topic.json
}

resource "aws_budgets_budget" "monthly" {
  count = var.enable_budget ? 1 : 0

  name         = "${var.name_prefix}-monthly-spend"
  budget_type  = "COST"
  limit_amount = tostring(var.budget_limit_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = [50, 80, 100]

    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.budget_alert_email]
    }
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.budget_alert_email]
  }
}

resource "aws_guardduty_detector" "this" {
  #checkov:skip=CKV2_AWS_3:GuardDuty is deliberately disabled by default due usage-based charges and is enabled only through an explicit reviewed input.
  count  = var.enable_guardduty ? 1 : 0
  enable = true

  tags = {
    Name = "${var.name_prefix}-guardduty"
  }
}

resource "aws_securityhub_account" "this" {
  count                     = var.enable_security_hub ? 1 : 0
  enable_default_standards  = false
  control_finding_generator = "SECURITY_CONTROL"

  depends_on = [aws_guardduty_detector.this]
}

resource "aws_securityhub_standards_subscription" "foundational" {
  count = var.enable_security_hub ? 1 : 0

  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"

  depends_on = [aws_securityhub_account.this]
}

resource "aws_cloudwatch_event_rule" "guardduty" {
  count = var.enable_guardduty ? 1 : 0
  name  = "${var.name_prefix}-guardduty-findings"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
  })

  tags = {
    Name = "${var.name_prefix}-guardduty-findings"
  }
}

resource "aws_cloudwatch_event_target" "guardduty" {
  count     = var.enable_guardduty ? 1 : 0
  rule      = aws_cloudwatch_event_rule.guardduty[0].name
  target_id = "honeypot-alerts"
  arn       = aws_sns_topic.alerts.arn

  depends_on = [aws_sns_topic_policy.alerts]
}

resource "aws_cloudwatch_event_rule" "security_hub" {
  count = var.enable_security_hub ? 1 : 0
  name  = "${var.name_prefix}-security-hub-findings"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
  })
}

resource "aws_cloudwatch_event_target" "security_hub" {
  count     = var.enable_security_hub ? 1 : 0
  rule      = aws_cloudwatch_event_rule.security_hub[0].name
  target_id = "honeypot-alerts"
  arn       = aws_sns_topic.alerts.arn

  depends_on = [aws_sns_topic_policy.alerts]
}

resource "aws_cloudwatch_event_rule" "config_compliance" {
  count = var.enable_aws_config ? 1 : 0
  name  = "${var.name_prefix}-config-compliance-changes"

  event_pattern = jsonencode({
    source      = ["aws.config"]
    detail-type = ["Config Rules Compliance Change"]
  })
}

resource "aws_cloudwatch_event_target" "config_compliance" {
  count     = var.enable_aws_config ? 1 : 0
  rule      = aws_cloudwatch_event_rule.config_compliance[0].name
  target_id = "honeypot-alerts"
  arn       = aws_sns_topic.alerts.arn

  depends_on = [aws_sns_topic_policy.alerts]
}

data "aws_iam_policy_document" "config_assume_role" {
  count = var.enable_aws_config ? 1 : 0

  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:config:${var.aws_region}:${data.aws_caller_identity.current.account_id}:*"]
    }
  }
}

resource "aws_iam_role" "config" {
  count                = var.enable_aws_config ? 1 : 0
  name                 = "${var.name_prefix}-config-recorder"
  assume_role_policy   = data.aws_iam_policy_document.config_assume_role[0].json
  permissions_boundary = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_iam_role_policy_attachment" "config" {
  count      = var.enable_aws_config ? 1 : 0
  role       = aws_iam_role.config[0].name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_config_configuration_recorder" "this" {
  count    = var.enable_aws_config ? 1 : 0
  name     = "${var.name_prefix}-recorder"
  role_arn = aws_iam_role.config[0].arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "this" {
  count          = var.enable_aws_config ? 1 : 0
  name           = "${var.name_prefix}-delivery"
  s3_bucket_name = aws_s3_bucket.audit.id
  s3_key_prefix  = "config"

  depends_on = [
    aws_config_configuration_recorder.this,
    aws_s3_bucket_policy.audit,
    aws_s3_bucket_ownership_controls.audit,
    aws_s3_bucket_public_access_block.audit,
    aws_s3_bucket_server_side_encryption_configuration.audit,
    aws_s3_bucket_versioning.audit,
    aws_s3_bucket_lifecycle_configuration.audit,
  ]
}

resource "aws_config_configuration_recorder_status" "this" {
  count      = var.enable_aws_config ? 1 : 0
  name       = aws_config_configuration_recorder.this[0].name
  is_enabled = true

  depends_on = [
    aws_config_delivery_channel.this,
    aws_iam_role_policy_attachment.config
  ]
}

resource "aws_config_config_rule" "baseline" {
  for_each = var.enable_aws_config ? local.config_rules : {}

  name = "${var.name_prefix}-${each.key}"

  source {
    owner             = "AWS"
    source_identifier = each.value
  }

  depends_on = [aws_config_configuration_recorder_status.this]
}

resource "aws_cloudwatch_log_metric_filter" "health" {
  for_each = var.health_log_groups

  name           = "${var.name_prefix}-${each.key}-heartbeat"
  log_group_name = each.value
  pattern        = "{ $.status = \"healthy\" }"

  metric_transformation {
    name          = "HealthyHeartbeat"
    namespace     = local.health_namespaces[each.key]
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "health" {
  for_each = var.health_log_groups

  alarm_name          = "${var.name_prefix}-${each.key}-heartbeat-missing"
  alarm_description   = "No healthy service heartbeat was observed for ${each.key}; inspect the host, service, and CloudWatch Agent."
  namespace           = local.health_namespaces[each.key]
  metric_name         = "HealthyHeartbeat"
  statistic           = "Sum"
  period              = 900
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]

  depends_on = [aws_cloudwatch_log_metric_filter.health]
}

resource "aws_cloudwatch_metric_alarm" "ec2_status" {
  for_each = var.instance_ids

  alarm_name          = "${var.name_prefix}-${each.key}-ec2-status-failed"
  alarm_description   = "EC2 instance status check failed for ${each.key}."
  namespace           = "AWS/EC2"
  metric_name         = "StatusCheckFailed"
  dimensions          = { InstanceId = each.value }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_sqs_queue" "cloudtrail_response_dlq" {
  count = var.enable_cloudtrail_response ? 1 : 0

  name                      = "${var.name_prefix}-cloudtrail-response-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

data "aws_iam_policy_document" "cloudtrail_response_dlq" {
  count = var.enable_cloudtrail_response ? 1 : 0

  statement {
    sid    = "AllowEventBridgeSendFailedTargets"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.cloudtrail_response_dlq[0].arn]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.cloudtrail_response[0].arn]
    }
  }
}

resource "aws_sqs_queue_policy" "cloudtrail_response_dlq" {
  count = var.enable_cloudtrail_response ? 1 : 0

  queue_url = aws_sqs_queue.cloudtrail_response_dlq[0].id
  policy    = data.aws_iam_policy_document.cloudtrail_response_dlq[0].json
}

data "archive_file" "cloudtrail_response" {
  count = var.enable_cloudtrail_response ? 1 : 0

  type        = "zip"
  source_dir  = "${path.module}/../../.."
  output_path = "${path.module}/cloudtrail-response.zip"
  excludes = [
    ".git",
    ".github",
    ".pytest_cache",
    ".venv",
    "terraform",
    "tests",
    "docs",
    "__pycache__",
    "*.pyc",
    "*.egg-info",
    "aegisforge-dashboard.sqlite3"
  ]
}

data "aws_iam_policy_document" "cloudtrail_response_assume" {
  count = var.enable_cloudtrail_response ? 1 : 0

  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "cloudtrail_response" {
  count = var.enable_cloudtrail_response ? 1 : 0

  name               = "${var.name_prefix}-cloudtrail-response"
  assume_role_policy = data.aws_iam_policy_document.cloudtrail_response_assume[0].json
}

resource "aws_iam_role_policy_attachment" "cloudtrail_response_basic" {
  count = var.enable_cloudtrail_response ? 1 : 0

  role       = aws_iam_role.cloudtrail_response[0].name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "cloudtrail_response" {
  count = var.enable_cloudtrail_response ? 1 : 0

  statement {
    sid = "InspectAndRemediateS3"
    actions = [
      "s3:GetBucketAcl",
      "s3:GetBucketPolicy",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetAccountPublicAccessBlock",
      "s3:PutBucketPublicAccessBlock",
      "s3:PutAccountPublicAccessBlock"
    ]
    resources = ["*"]
  }

  statement {
    sid       = "WriteResponseAuditObjects"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit.arn}/aegisforge/remediation/*"]
  }

  statement {
    sid = "InspectAndRemediateSecurityGroups"
    actions = [
      "ec2:DescribeSecurityGroups",
      "ec2:RevokeSecurityGroupIngress"
    ]
    resources = ["*"]
  }

  statement {
    sid = "InspectAndRestoreCloudTrail"
    actions = [
      "cloudtrail:GetTrailStatus",
      "cloudtrail:StartLogging"
    ]
    resources = ["*"]
  }

  statement {
    sid       = "PublishOutcome"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "SendToDeadLetterQueue"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.cloudtrail_response_dlq[0].arn]
  }
}

resource "aws_iam_role_policy" "cloudtrail_response" {
  count = var.enable_cloudtrail_response ? 1 : 0

  name   = "cloudtrail-response-least-privilege"
  role   = aws_iam_role.cloudtrail_response[0].id
  policy = data.aws_iam_policy_document.cloudtrail_response[0].json
}

resource "aws_cloudwatch_log_group" "cloudtrail_response" {
  count = var.enable_cloudtrail_response ? 1 : 0

  name              = "/aws/lambda/${var.name_prefix}-cloudtrail-response"
  retention_in_days = 14
}

resource "aws_lambda_function" "cloudtrail_response" {
  count = var.enable_cloudtrail_response ? 1 : 0

  function_name    = "${var.name_prefix}-cloudtrail-response"
  role             = aws_iam_role.cloudtrail_response[0].arn
  filename         = data.archive_file.cloudtrail_response[0].output_path
  source_code_hash = data.archive_file.cloudtrail_response[0].output_base64sha256
  handler          = "aegisforge.lambda_handler.lambda_handler"
  runtime          = "python3.12"
  architectures    = ["x86_64"]
  timeout          = 60
  memory_size      = 256

  dead_letter_config {
    target_arn = aws_sqs_queue.cloudtrail_response_dlq[0].arn
  }

  environment {
    variables = {
      AWS_REGION                   = var.aws_region
      EXECUTION_ROLE_ARN           = aws_iam_role.cloudtrail_response[0].arn
      ALERT_TOPIC_ARN              = aws_sns_topic.alerts.arn
      AUDIT_BUCKET                 = aws_s3_bucket.audit.id
      AUDIT_KEY_PREFIX             = "aegisforge/remediation"
      DRY_RUN                      = tostring(var.cloudtrail_response_dry_run)
      S3_ALLOWLIST_BUCKETS         = join(",", var.cloudtrail_response_s3_allowlist_buckets)
      S3_ALLOWLIST_ACCOUNTS        = join(",", var.cloudtrail_response_s3_allowlist_accounts)
      SG_PORTS                     = jsonencode(var.cloudtrail_response_security_group_ports)
      PROTECTED_SECURITY_GROUP_IDS = jsonencode(values(var.protected_security_group_ids))
      PROTECTED_SECURITY_GROUP_NAMES = jsonencode([
        for decoy in keys(var.protected_security_group_ids) :
        "${var.name_prefix}-${decoy}-honeypot"
      ])
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.cloudtrail_response,
    aws_iam_role_policy_attachment.cloudtrail_response_basic,
    aws_iam_role_policy.cloudtrail_response
  ]
}

resource "aws_cloudwatch_event_rule" "cloudtrail_response" {
  count = var.enable_cloudtrail_response ? 1 : 0

  name        = "${var.name_prefix}-cloudtrail-risky-change"
  description = "Route selected CloudTrail management events to AegisForge response"

  event_pattern = jsonencode({
    source = ["aws.cloudtrail"]
    detail = {
      eventSource = [
        "s3.amazonaws.com",
        "ec2.amazonaws.com",
        "cloudtrail.amazonaws.com"
      ]
      eventName = [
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
        "PutEventSelectors"
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "cloudtrail_response_lambda" {
  count = var.enable_cloudtrail_response ? 1 : 0

  rule      = aws_cloudwatch_event_rule.cloudtrail_response[0].name
  target_id = "aegisforge-response"
  arn       = aws_lambda_function.cloudtrail_response[0].arn

  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 2
  }

  dead_letter_config {
    arn = aws_sqs_queue.cloudtrail_response_dlq[0].arn
  }

  depends_on = [aws_sqs_queue_policy.cloudtrail_response_dlq]
}

resource "aws_cloudwatch_event_target" "cloudtrail_response_sns" {
  count = var.enable_cloudtrail_response ? 1 : 0

  rule      = aws_cloudwatch_event_rule.cloudtrail_response[0].name
  target_id = "immediate-alert"
  arn       = aws_sns_topic.alerts.arn

  input_transformer {
    input_paths = {
      event_name = "$.detail.eventName"
      region     = "$.region"
      time       = "$.time"
    }
    input_template = "\"AegisForge CloudTrail alert | severity=HIGH check=<event_name> resource=CloudTrailEvent region=<region> account=****-****-masked status=RECEIVED time=<time> reportS3Key=pending\""
  }

  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 2
  }

  depends_on = [
    aws_sns_topic_policy.alerts,
    aws_sqs_queue_policy.cloudtrail_response_dlq,
  ]
}

resource "aws_lambda_permission" "cloudtrail_response_events" {
  count = var.enable_cloudtrail_response ? 1 : 0

  statement_id  = "AllowExecutionFromCloudTrailEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.cloudtrail_response[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.cloudtrail_response[0].arn
}

resource "aws_cloudwatch_metric_alarm" "cloudtrail_response_errors" {
  count = var.enable_cloudtrail_response ? 1 : 0

  alarm_name          = "${var.name_prefix}-cloudtrail-response-errors"
  alarm_description   = "AegisForge CloudTrail response Lambda invocation failed."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  dimensions          = { FunctionName = aws_lambda_function.cloudtrail_response[0].function_name }
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
}
