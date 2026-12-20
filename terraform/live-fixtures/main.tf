provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "AegisForge"
      Environment = "live-fixture"
      ManagedBy   = "Terraform"
      FixtureOnly = "true"
      DataClass   = "SecurityTest"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  prefix = "aegisforge-fixture-${var.fixture_suffix}"
}

resource "aws_security_group" "open_ssh" {
  count       = var.enable_insecure_fixtures ? 1 : 0
  name        = "${local.prefix}-open-22"
  description = "Unattached live-proof fixture; TCP 22 open to the internet"

  ingress {
    description = "Intentional live-proof finding"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "unattached_wildcard" {
  count       = var.enable_insecure_fixtures ? 1 : 0
  name        = "${local.prefix}-unattached-wildcard"
  description = "Unattached live-proof policy fixture"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_s3_bucket" "insecure" {
  count  = var.enable_insecure_fixtures ? 1 : 0
  bucket = "${local.prefix}-${data.aws_caller_identity.current.account_id}"
}

resource "aws_s3_bucket_public_access_block" "fixture" {
  count  = var.enable_insecure_fixtures ? 1 : 0
  bucket = aws_s3_bucket.insecure[0].id

  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_versioning" "fixture" {
  count  = var.enable_insecure_fixtures ? 1 : 0
  bucket = aws_s3_bucket.insecure[0].id

  versioning_configuration {
    status = "Suspended"
  }
}

resource "aws_iam_account_password_policy" "weak" {
  count                          = var.enable_weak_password_policy ? 1 : 0
  minimum_password_length        = 6
  require_lowercase_characters   = false
  require_numbers                = false
  require_uppercase_characters   = false
  require_symbols                = false
  allow_users_to_change_password = true
  max_password_age               = 0
  password_reuse_prevention      = 0
  hard_expiry                    = false
}

resource "aws_iam_user" "fixture" {
  count = var.enable_unused_access_key ? 1 : 0
  name  = "${local.prefix}-user"
}

resource "aws_iam_access_key" "fixture" {
  count  = var.enable_unused_access_key ? 1 : 0
  user   = aws_iam_user.fixture[0].name
  status = "Active"
}
