data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  bucket_name = "${var.name_prefix}-sentinelforge-reports-${data.aws_caller_identity.current.account_id}"
}

resource "aws_s3_bucket" "reports" {
  count = var.enabled ? 1 : 0

  bucket = local.bucket_name

  tags = {
    Name      = "${var.name_prefix}-sentinelforge-reports"
    Component = "SentinelForge"
  }
}

resource "aws_s3_bucket_public_access_block" "reports" {
  count = var.enabled ? 1 : 0

  bucket                  = aws_s3_bucket.reports[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "reports" {
  count = var.enabled ? 1 : 0

  bucket = aws_s3_bucket.reports[0].id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "reports" {
  count = var.enabled ? 1 : 0

  bucket = aws_s3_bucket.reports[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "reports" {
  count = var.enabled ? 1 : 0

  bucket = aws_s3_bucket.reports[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "reports" {
  count = var.enabled ? 1 : 0

  bucket = aws_s3_bucket.reports[0].id
  rule {
    id     = "expire-old-reports"
    status = "Enabled"
    filter {}
    expiration {
      days = var.report_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

resource "aws_s3_bucket_policy" "reports_tls" {
  count = var.enabled ? 1 : 0

  bucket = aws_s3_bucket.reports[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.reports[0].arn,
          "${aws_s3_bucket.reports[0].arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })
}

data "archive_file" "lambda" {
  count = var.enabled ? 1 : 0

  type        = "zip"
  source_dir  = "${path.module}/../../.."
  output_path = "${path.module}/sentinelforge-lambda.zip"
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
    "sentinelforge-dashboard.sqlite3"
  ]
}

data "aws_iam_policy_document" "lambda_assume" {
  count = var.enabled ? 1 : 0

  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "scanner" {
  count = var.enabled ? 1 : 0

  name               = "${var.name_prefix}-sentinelforge-scanner"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume[0].json
}

resource "aws_iam_role_policy_attachment" "lambda_basic" {
  count = var.enabled ? 1 : 0

  role       = aws_iam_role.scanner[0].name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "scanner" {
  count = var.enabled ? 1 : 0

  statement {
    sid = "ReadPosture"
    actions = [
      "sts:GetCallerIdentity",
      "iam:Get*", "iam:List*", "iam:GenerateCredentialReport",
      "s3:Get*", "s3:List*",
      "ec2:Describe*", "ec2:Get*",
      "cloudtrail:Describe*", "cloudtrail:Get*", "cloudtrail:List*", "cloudtrail:LookupEvents",
      "kms:Describe*", "kms:Get*", "kms:List*"
    ]
    resources = ["*"]
  }

  statement {
    sid       = "PublishReport"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.reports[0].arn}/*"]
  }
}

resource "aws_iam_role_policy" "scanner" {
  count = var.enabled ? 1 : 0

  name   = "sentinelforge-readonly-and-report"
  role   = aws_iam_role.scanner[0].id
  policy = data.aws_iam_policy_document.scanner[0].json
}

resource "aws_cloudwatch_log_group" "scanner" {
  count = var.enabled ? 1 : 0

  name              = "/aws/lambda/${var.name_prefix}-sentinelforge-scanner"
  retention_in_days = 14
}

resource "aws_lambda_function" "scanner" {
  count = var.enabled ? 1 : 0

  function_name    = "${var.name_prefix}-sentinelforge-scanner"
  role             = aws_iam_role.scanner[0].arn
  filename         = data.archive_file.lambda[0].output_path
  source_code_hash = data.archive_file.lambda[0].output_base64sha256
  handler          = "sentinelforge.lambda_handler.lambda_handler"
  runtime          = "python3.12"
  architectures    = ["x86_64"]
  timeout          = 300
  memory_size      = 1024

  environment {
    variables = {
      AWS_REGION        = var.aws_region
      REPORT_BUCKET     = aws_s3_bucket.reports[0].id
      REPORT_KEY_PREFIX = "sentinelforge"
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.scanner,
    aws_iam_role_policy_attachment.lambda_basic,
    aws_iam_role_policy.scanner
  ]
}

resource "aws_cloudwatch_event_rule" "scanner" {
  count = var.enabled ? 1 : 0

  name                = "${var.name_prefix}-sentinelforge-hourly"
  description         = "Run the read-only SentinelForge posture scan"
  schedule_expression = var.schedule_expression
}

resource "aws_cloudwatch_event_target" "scanner" {
  count = var.enabled ? 1 : 0

  rule      = aws_cloudwatch_event_rule.scanner[0].name
  target_id = "sentinelforge-scanner"
  arn       = aws_lambda_function.scanner[0].arn
}

resource "aws_lambda_permission" "eventbridge" {
  count = var.enabled ? 1 : 0

  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.scanner[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.scanner[0].arn
}
